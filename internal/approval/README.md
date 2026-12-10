# internal/approval

任务从[执行端发起](open.go)，由[审批端发起回连](approve.go)，再由[执行端持有转发会话](receive.go)。

| 改动涉及 | 源码 |
| --- | --- |
| 查看状态、执行命令与关闭任务 | [状态](status.go) · [执行](run.go) · [关闭](close.go) |
| SSH 配置与 agent 归属 | [配置检查](sshguard.go) · [agent 识别](agent.go) |
| 任务状态与文件归属 | [状态目录](state.go) · [字段和校验](types.go) |

状态根目录要保持简短，以满足 macOS 的 Unix socket 路径长度限制。变更凭据路由或清理逻辑时按[安全边界](../../SECURITY.md)核对。
