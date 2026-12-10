---
name: verify-approval-revocation
description: 穷举 ssh-approval 回连代理在 close、硬到期与签名请求交错时的撤销边界。修改 Receive、代理连接登记或关闭流程时使用。
disable-model-invocation: true
---

# 验证任务代理的撤销边界

从仓库根目录运行。检查使用仓库已锁定的 Go 版本和标准库，按广度优先遍历[有限状态模型](../../../internal/approval/revocation_model_test.go)。该命令无需启动 SSH 或绑定 socket，并在 `mise run check` 的 Go 测试中运行。

```sh
mise exec -- go test -count=1 -v ./internal/approval -run '^TestRevocationModel'
```

## 需要成立的行为

- 代理完成关闭临界区后，尚未登记的处理协程不能再登记连接。否则撤销后的任务可能重新打开一条代理路径。
- 关闭临界区返回时，已登记连接应全部关闭。否则等待签名的请求可能仍占着转发通道。
- 主关闭调用返回前，接收循环和所有已接收客户端的处理协程都应退出。否则任务可能带着未回收的运行资源结束。

正常模型通过时，日志给出到达的状态数。关闭与到期各自必须能到达封闭前签名待处理和关闭返回两种状态。三种故意破坏的模型分别跳过关闭标记检查、已登记连接回收和协程等待，每种都必须触发对应断言。失败显示一条最短交错，按顺序与下表代码对照，并复跑受影响的 CLI 用例。实现与模型一致且行为破坏时报告代码问题。模型缺失或错误地合并了真实步骤时，按源码修正模型后重跑。

## 范围和源码位置

| 模型事件 | 源码 |
| --- | --- |
| close RPC 通知、硬到期到达、进入关闭清理 | [`serveControl` 与 `Receive`](../../../internal/approval/receive.go) |
| 接收客户端并将它纳入等待范围 | [`startAgentProxy` 与 `agentProxy.acceptLoop`](../../../internal/approval/receive.go) |
| 校验并 dial 上游，按同一个互斥锁检查关闭标记并登记两个连接，双向复制及结束 | [`agentProxy.handleClient`](../../../internal/approval/receive.go) |
| 停止监听，关闭已登记连接，等接收循环和处理协程退出 | [`agentProxy.Close`](../../../internal/approval/receive.go) |

模型从一个就绪任务开始，有一个关闭调用所有者和两个客户端。每个客户端最多建立一次连接、发送一次签名请求。close 通知与 TTL 到期都可以先于实际关闭临界区，已有连接的 I/O 可在关闭动作完成前发生。模型结论限于这些有限状态的安全性。实际撤销延迟、协程调度进度、内核缓冲、签名在上游何时执行、任务目录清理和已建立的 SSH 会话需在运行环境中分别实测。

用现有 CLI 路径核对实际回收。该命令需要允许本机 Unix socket 和 IPv4 回环。模拟审批收到签名请求后，测试先关闭任务，再放开应答。验收点是关闭成功、任务与转发 socket 被回收、挂起的认证失败和默认 agent 未签名。在隔离检出中移除 `agentProxy.Close` 对已登记连接的关闭循环时，这条测试会报 `close during pending approval failed`。恢复后应通过。

```sh
mise exec -- go test -race -count=1 -timeout 120s -v ./cmd/ssh-approval \
  -run '^TestE2EPendingApprovalRevokedOnClose$'
```

源码对齐提交为 `6f45a66f4a325fedeb376c6474811f06e7b7322c`。用 `git diff 6f45a66f4a325fedeb376c6474811f06e7b7322c -- internal/approval/receive.go` 核查后续改动。重新核对受影响的模型事件、三种破坏样本和 CLI 路径后，再更新对齐提交。用 `/maintain-formal-verification-skill` 检查后续漂移。
