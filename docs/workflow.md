# 实施与验证

一个切片回答一个可以实际观察的问题。例如，审批端拒绝签名后，执行端的 SSH 命令应退出失败，另一项并发任务仍能使用自己的连接。开始前写出发起者、命令、前置状态及预期结果。

本项目选用 poteto 的 pstack 中三条原则。

| 原则 | 在这个项目中如何使用 |
| --- | --- |
| Outcome-Oriented Execution | 以两端用户实际完成 SSH、Git 和应用重连为验收。各方向分别记录结果，Go 独立通过验收后退役旧原型。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-outcome-oriented-execution/SKILL.md) |
| Boundary Discipline | 在 CLI 参数、受限触发请求、回连 socket 和清理路径进入程序时核对来源与归属。内部逻辑处理已校验的任务、别名和到期时间，SSH 协议与签名交给原有工具。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-boundary-discipline/SKILL.md) |
| Build the Lever | 将“默认 agent 有没有误签、过期后能否再签、关闭一项有没有误伤另一项”做成可重复执行的行为测试。让评审者用同一入口复验。真实两机和人工弹窗保留独立验收记录。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-build-the-lever/SKILL.md) |

先通过 CLI 运行可重复的失败用例，做出最短可工作的实现，再核对输出、退出状态和资源归属。审查凭据路由时，让另一位审阅者复核拒绝、并发与清理的证据。用本机假 agent 通过测试，只记录本地结果；两台实机按方向分别验证，人在审批端实际允许或拒绝后再记录人工结果。技术验证、人工验收与对外发布分别登记。下一步从[活动计划](plans/task-approval.md)接手。

提交前运行 `mise run check`。CI 结果以对应提交的实际运行记录为准。验证中使用脱敏的命令和结果，操作真机时在本地记录资源归属，清理自己的测试任务后再交接。
