'use strict';
// Zero-dependency Node app:
//   GET /     -> "ok"
//   GET /sub  -> base64 subscription (two vless:// links, Chinese remarks)
//   GET /clash -> Clash Meta YAML (two VLESS WS+TLS proxies)
//   WS  /ws   -> VLESS over WebSocket (TCP only)
// Config (uuid + node domains) lives in config.json. NOTE: this repo is
// public, so the UUID is public too — anyone can use the nodes.
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8080;
const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
const UUID = (process.env.UUID || config.uuid).toLowerCase();
const uuidBytes = Buffer.from(UUID.replace(/-/g, ''), 'hex');

function subscription() {
  const links = config.nodes.map((n) => {
    const params = new URLSearchParams({
      encryption: 'none',
      security: 'tls',
      type: 'ws',
      host: n.domain,
      path: '/ws',
      sni: n.domain,
    });
    return `vless://${UUID}@${n.domain}:443?${params.toString()}#${encodeURIComponent(n.name)}`;
  });
  return Buffer.from(links.join('\n'), 'utf8').toString('base64');
}

function yamlStr(s) {
  return JSON.stringify(String(s));
}

function clashConfig() {
  const names = config.nodes.map((n) => n.name);
  const proxies = config.nodes.map((n) => [
    `  - name: ${yamlStr(n.name)}`,
    '    type: vless',
    `    server: ${yamlStr(n.domain)}`,
    '    port: 443',
    `    uuid: ${yamlStr(UUID)}`,
    '    network: ws',
    '    tls: true',
    '    udp: false',
    `    servername: ${yamlStr(n.domain)}`,
    '    ws-opts:',
    '      path: /ws',
    '      headers:',
    `        Host: ${yamlStr(n.domain)}`,
  ].join('\n')).join('\n');
  return [
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'ipv6: false',
    'proxies:',
    proxies,
    'proxy-groups:',
    '  - name: PROXY',
    '    type: select',
    '    proxies:',
    ...names.map((name) => `      - ${yamlStr(name)}`),
    'rules:',
    '  - MATCH,PROXY',
    '',
  ].join('\n');
}

// ---------- minimal WebSocket (RFC 6455) ----------
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function wsAccept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

function wsSend(socket, data) {
  if (socket.destroyed) return;
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x82, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x82; header[1] = 126; header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x82; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2);
  }
  socket.write(Buffer.concat([header, data]));
}

function wsSendControl(socket, opcode, payload = Buffer.alloc(0)) {
  if (socket.destroyed) return;
  socket.write(Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload]));
}

// Parses frames from a growing buffer; calls onMessage(Buffer) for complete
// (reassembled) data messages. Returns remaining unconsumed buffer.
function makeFrameParser(socket, onMessage, onClose) {
  let buf = Buffer.alloc(0);
  let fragments = [];
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < offset + 2) return;
        len = buf.readUInt16BE(offset); offset += 2;
      } else if (len === 127) {
        if (buf.length < offset + 8) return;
        len = Number(buf.readBigUInt64BE(offset)); offset += 8;
      }
      let mask = null;
      if (masked) {
        if (buf.length < offset + 4) return;
        mask = buf.subarray(offset, offset + 4); offset += 4;
      }
      if (buf.length < offset + len) return;
      let payload = Buffer.from(buf.subarray(offset, offset + len));
      buf = buf.subarray(offset + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];

      if (opcode === 0x8) { onClose(); return; }
      if (opcode === 0x9) { wsSendControl(socket, 0x0a, payload); continue; }
      if (opcode === 0x0a) continue;
      // data frame (0x1 text / 0x2 binary) or continuation (0x0)
      fragments.push(payload);
      if (fin) {
        const msg = Buffer.concat(fragments);
        fragments = [];
        onMessage(msg);
      }
    }
  };
}

// ---------- VLESS ----------
function handleVless(socket) {
  let stage = 'header';
  let headerBuf = Buffer.alloc(0);
  let upstream = null;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    if (upstream) upstream.destroy();
    socket.destroy();
  };

  const feed = makeFrameParser(socket, (msg) => {
    if (closed) return;
    if (stage === 'relay') {
      if (upstream && !upstream.destroyed) upstream.write(msg);
      return;
    }
    headerBuf = Buffer.concat([headerBuf, msg]);
    // version(1) uuid(16) addonLen(1) addons command(1) port(2) addrType(1) addr
    if (headerBuf.length < 18) return;
    const version = headerBuf[0];
    const reqUuid = headerBuf.subarray(1, 17);
    if (!reqUuid.equals(uuidBytes)) { cleanup(); return; }
    const addonLen = headerBuf[17];
    const cmdOff = 18 + addonLen;
    if (headerBuf.length < cmdOff + 4) return;
    const command = headerBuf[cmdOff];
    if (command !== 1) { cleanup(); return; } // TCP only
    const port = headerBuf.readUInt16BE(cmdOff + 1);
    const addrType = headerBuf[cmdOff + 3];
    let addr = null;
    let addrEnd = 0;
    if (addrType === 1) { // IPv4
      if (headerBuf.length < cmdOff + 8) return;
      addr = [...headerBuf.subarray(cmdOff + 4, cmdOff + 8)].join('.');
      addrEnd = cmdOff + 8;
    } else if (addrType === 2) { // domain
      if (headerBuf.length < cmdOff + 5) return;
      const dLen = headerBuf[cmdOff + 4];
      if (headerBuf.length < cmdOff + 5 + dLen) return;
      addr = headerBuf.subarray(cmdOff + 5, cmdOff + 5 + dLen).toString('utf8');
      addrEnd = cmdOff + 5 + dLen;
    } else if (addrType === 3) { // IPv6
      if (headerBuf.length < cmdOff + 20) return;
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(headerBuf.readUInt16BE(cmdOff + 4 + i * 2).toString(16));
      addr = parts.join(':');
      addrEnd = cmdOff + 20;
    } else { cleanup(); return; }

    const firstPayload = headerBuf.subarray(addrEnd);
    stage = 'relay';
    upstream = net.connect(port, addr, () => {
      // VLESS response header: version + addon length 0
      wsSend(socket, Buffer.from([version, 0]));
      if (firstPayload.length) upstream.write(firstPayload);
    });
    upstream.on('data', (d) => wsSend(socket, d));
    upstream.on('error', cleanup);
    upstream.on('close', cleanup);
  }, cleanup);

  socket.on('data', feed);
  socket.on('error', cleanup);
  socket.on('close', cleanup);
}

// ---------- HTTP ----------
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(subscription());
  } else if (url.pathname === '/clash') {
    res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' });
    res.end(clashConfig());
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== '/ws' || !key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAccept(key)}\r\n\r\n`
  );
  socket.setNoDelay(true);
  handleVless(socket);
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));
