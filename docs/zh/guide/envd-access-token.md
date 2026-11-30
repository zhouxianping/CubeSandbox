# envd Access Token

模板通过 `--expose-port` 声明的端口（包括 envd 的 `49983`）在节点网络上也可以
以 `<nodeIP>:<hostPort>` 直接访问（见[沙箱间互访](/zh/guide/sandbox-to-sandbox)）。
这条路径不经过 CubeProxy，[限制公开访问](/zh/guide/restrict-public-access)等
CubeProxy 侧的校验对它不生效。

为了让 envd 在这条路径上也不接受未鉴权的调用，Cube Sandbox 复用 E2B envd 自带的
access token：没有在 `X-Access-Token` 请求头中带上该沙箱 token 的请求，envd
一律拒绝。校验在沙箱内完成，与请求经由哪条路径到达 envd 无关。

## 工作方式

- 每个沙箱（create、clone、fork、从快照创建）都会分配独立的 token。create、
  connect、resume、fork 以及查询单个沙箱的接口以 `envdAccessToken` 字段返回；
  列表接口不返回。
- Cube Sandbox 在 `169.254.169.254` 提供兼容 Firecracker 的元数据服务（MMDS），
  发布 token 的 SHA-512。所有沙箱都能访问它，不受出站策略限制。envd 用它判断
  修改 token 的请求是否合法。
- 当模板中的 envd 以沙箱模式运行（不带 `-isnotfc`）时，Cubelet 在沙箱启动后
  通过 envd `/init` 设置 token。clone / fork 出的沙箱会换成新 token，源沙箱的
  token 在其中失效。

Cube Sandbox、E2B 的 Python/JS 以及 Go SDK 会读取 `envdAccessToken` 并自动带上
`X-Access-Token`，无需修改代码。

## 哪些沙箱受保护

| 模板 / 快照 | 返回 token | envd 校验 token |
| --- | --- | --- |
| envd 不带 `-isnotfc`（本版本之后构建的模板） | 是 | 是 |
| envd 带 `-isnotfc`（本版本之前构建的模板） | 是 | 否，需要重建模板 |
| 不含 envd | 是 | 不适用 |
| 升级前创建的沙箱 | 否 | 否 |

模板中的 envd 是否以沙箱模式运行，会在构建模板时自动探测，并记录为
`cube.master.components.envd.sandbox-mode` annotation。

## 直接调用 envd

绕过 SDK 的客户端需要自行带上 token：

```bash
curl -H "X-Access-Token: $ENVD_ACCESS_TOKEN" \
     http://<nodeIP>:<hostPort>/envs
```

不带 token 时，受保护的 envd 返回 `401`。`GET /health` 不需要 token。

## 升级注意事项

1. 先升级所有节点的 Cubelet，再重建模板。依赖元数据服务的 envd 若被调度到尚未
   升级的节点，每次 `/init` 都要等元数据查询超时。
2. 元数据服务监听 cube-dev 地址的 TCP `8254` 端口。宿主机防火墙若过滤 INPUT 链，
   需要放行从 cube-dev 网卡到该端口的流量。
3. 重建以 `-isnotfc` 启动 envd 的模板。`cube-entrypoint.sh` 和注入的 envd 不再
   添加该参数；自定义 entrypoint 也需要去掉它。

## 已知限制

- **混合版本集群。** 依赖元数据服务的 envd 若被调度到尚未升级的节点，每次
  `/init` 都要等元数据查询超时。没有技术兜底，只能按上文顺序升级。
- **快照携带源沙箱 token。** 从沙箱 commit 出的快照，其内存镜像中包含源沙箱的
  token。从快照创建的沙箱会换成自己的 token，但能读取快照存储的人可以拿到
  源沙箱的 token。
- **clone/fork 窗口。** 从 clone / fork 启动到其 `/init` 设置新 token 之间，子沙箱
  仍接受源沙箱的 token。只有已经持有源 token 的调用方可以利用这个窗口。
- **节点上的明文 token。** Cubelet 把 token 保存在沙箱的 `OriginalRequest`（本地
  bolt 存储）里，以便沙箱重启时重新设置相同的 token。只有配置了重启策略的
  沙箱才会这样保存。能拿到节点 root 权限的人可以读取它——但 root 本来就足以
  直接进入沙箱。
- **Redis key 残留。** token key 不设 TTL。删除失败只打 warn、不会让 destroy 失败，
  因此 key 可能残留。它对应的沙箱已不存在，其中的 token 无法使用。
- **guest 内原地重启 envd。** 沙箱内的进程若原地重启 envd（而非经由 Cubelet 的
  重启策略），在下一次 `/init` 之前 envd 没有 token。元数据服务仍能阻止他人设置
  别的 token。检测并补发 token 计划在后续版本实现。
- **第三方 envd 客户端。** 绕过 SDK、直接调用受保护 envd 且不带 `X-Access-Token`
  的客户端会收到 `401`。需要改为读取 `envdAccessToken` 并带上该请求头。
  `GET /health` 不需要 token。
- **上游 Go envd。** E2B 官方 envd 镜像同样会写 sandbox marker，因此也受支持。
  去掉 `-isnotfc` 还会启用它的内存限制管理、CPU 管理、OOM watcher 和
  `PinMMDSRoute` iptables 规则。这些原本是为 Firecracker VM 设计的，在"VM 内
  容器"的部署形态下应先做回归测试，再上线这类模板。
