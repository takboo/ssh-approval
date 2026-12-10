# 撤销与清理

关闭、到期或掉线后，任务取消可用认证并清理它拥有的运行资源。

## Sub-features

- `close-active` 关闭活动任务并验证重复关闭。
- `close-pending` 认证等待审批时关闭任务。
- `expiry-disconnect` 硬到期和断线都撤销任务。
- `concurrent-isolation` 关闭一个任务后同源的另一任务仍可用。

## How to get to it (user POV)

- `ssh-approval close TASK`，随后再次关闭或尝试 `run`。
- `open` 指定短 `--ttl`，等待到期后查看状态或尝试认证。
- 回连连接断开或审批端 agent 停止响应后再次尝试 `run`。
- 分别 `open` 两个任务，只关闭其中一个。

## Driving it with Go E2E

前置条件是[夹具与 Doctor](../SKILL.md)正常。

- 设 `run_filter='^TestE2E(OpenRunClose|PendingApprovalRevokedOnClose|HardExpiry|MidTaskDisconnect|ConcurrentTasks)$'`。确认任务目录和 OpenSSH 转发 socket 被回收，已撤销任务的后续认证失败。
- 在途签名用例等模拟 agent 收到请求再关闭任务，随后放开审批。挂起的 CLI 请求应退出非零，默认 agent 签名计数为零。
- 并发用例确认两个任务拥有不同 ID 与 socket。关闭一个后，另一个仍能经审批端签名，然后也可独立关闭。

## Gotchas

- race 夹具给硬到期用例留有更长 TTL。等待测试自己完成。
- 已建立的 SSH 会话需要独立管理。此处观察的是任务代理与随后的认证。
