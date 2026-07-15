# xlat-proxy

一个简单、标准的 SOCKS5 代理服务端(RFC 1928 + RFC 1929),出口侧强制走 464XLAT:
所有目的地必须是 IPv4(字面量或可解析出 A 记录的域名),服务端将 IPv4 按
RFC 6052 嵌入 NAT64 前缀后以 **tcp6 强制 IPv6 拨号**,流量经 NAT64/PLAT 出口,
不存在 IPv4 回退路径。

## 行为规则

| 客户端请求 | 处理 |
|---|---|
| ATYP=IPv4 字面量 | 接受(使用 WKP 时拒绝非全局地址,见下) |
| ATYP=域名 | 仅查 A 记录;无 A 记录/解析失败 → 拒绝 `0x04` (host unreachable) |
| ATYP=IPv6(含 `::ffff:a.b.c.d`) | 拒绝 `0x08` (address type not supported) |
| CMD=CONNECT | 支持 |
| CMD=BIND / UDP ASSOCIATE | 拒绝 `0x07` (command not supported) |
| 认证 | 仅用户名/密码(RFC 1929, METHOD=0x02);未配置凭据拒绝启动 |

**WKP 保护**:使用默认 Well-Known Prefix `64:ff9b::/96` 时,按 RFC 6052 §3.1
拒绝嵌入非全局 IPv4(RFC1918 私网、CGNAT 100.64/10、loopback、link-local、
组播、TEST-NET、240/4 等)。自定义前缀时放行,由部署者对前缀用途负责。

## 构建与运行

```sh
go build -o xlat-proxy .
./xlat-proxy -users 'alice:s3cret,bob:hunter2'
```

建议用环境变量传凭据(命令行参数在 `ps` 中可见):

```sh
export XLAT_PROXY_USERS='alice:s3cret'
./xlat-proxy -listen 127.0.0.1:1080
```

## 参数

| flag | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `-listen` | `XLAT_PROXY_LISTEN` | `:1080` | 监听地址 |
| `-users` | `XLAT_PROXY_USERS` | (必填) | `user:pass` 逗号分隔,密码可含 `:` |
| `-nat64-prefix` | `XLAT_PROXY_NAT64_PREFIX` | `64:ff9b::/96` | NAT64 前缀,支持 /32 /40 /48 /56 /64 /96 |
| `-dns` | `XLAT_PROXY_DNS` | 系统解析器 | A 查询的上游 DNS(`host` 或 `host:port`,支持 IPv6) |
| `-max-conns` | | `0` | 最大并发连接数,`0` 表示无限制;满载时直接拒绝新连接 |
| `-dial-timeout` | | `10s` | 解析+拨号超时 |
| `-handshake-timeout` | | `10s` | greeting/auth/request 阶段超时 |
| `-idle-timeout` | | `5m` | relay 阶段空闲超时,`0` 禁用;每次读/写重置计时器 |
| `-log-level` | `XLAT_PROXY_LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |

## 客户端示例

```sh
# socks5h: 域名交给代理解析(推荐)
curl -x 'socks5h://alice:s3cret@127.0.0.1:1080' http://example.com

# IPv4 字面量也可以
curl -x 'socks5://alice:s3cret@127.0.0.1:1080' http://93.184.216.34
```

## 部署前提

- 运行主机必须有 IPv6 连通性,且存在到达 NAT64/PLAT 前缀的路由(464XLAT
  的 CLAT 侧由本程序承担,PLAT 由网络提供)。
- 解析域名用的 DNS 必须经 IPv6 可达(DNS64 环境下 A 查询原样透传,返回真实
  IPv4,正是本程序所需)。
- SOCKS5 用户名/密码为明文传输,仅在受信网络或 SSH/TLS 隧道内暴露监听端口。

## 测试

```sh
go test ./...
```

覆盖:RFC 6052 全部六种前缀长度的嵌入向量、非全局地址判定、认证成败、
IPv6/AAAA-only/私网目标拒绝、CONNECT 成功路径的字节级端到端转发。
