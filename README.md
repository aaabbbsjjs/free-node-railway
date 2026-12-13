# free-node-railway

Node 网页应用（零依赖）：

- `GET /` 返回 `ok`
- `WS /ws` VLESS over WebSocket（TCP）
- `GET /sub` 返回 base64 编码订阅（美国加利福尼亚 + 新加坡两条，中文备注）
- `GET /clash` 返回 Clash Meta YAML（两条 VLESS WS+TLS、PROXY 选择组、MATCH 规则）

监听端口：`PORT` 环境变量，默认 8080。Railway 部署时目标端口填 8080。

配置在 `config.json`：UUID 与两条节点的域名。部署拿到 Railway 公开域名后，
把 `config.json` 里两个 `PLACEHOLDER-*.up.railway.app` 换成真实域名再提交，
服务自动重新部署，`/sub` 即返回真实订阅。

⚠️ 本仓库公开，UUID 随仓库公开，等于节点公开、任何人可用。
建议交付后转私有仓库或更换 UUID。
