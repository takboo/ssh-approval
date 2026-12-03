# Agent 协作约定

- **接手**按[本地运行](README.md)准备锁定工具链。首次审阅 `mise.toml` 后执行 `mise trust`，运行 `mise install --locked go gitleaks`，用 `mise exec -- go run ./cmd/ssh-approval --help` 核对当前入口。从[文档导航](docs/README.md)找到当前计划。
- **实现**按[工作流](docs/workflow.md)选择一个从用户入口可验证的行为。任务状态、两向验收与 Python 原型退役的依据记在[双向 Go 计划](docs/plans/task-approval.md)。
- **审查**涉及 agent 选择、连接复用、失败回退和资源清理时，逐项对照[安全边界](SECURITY.md)。报告实际跑过的方向、命令和结果；需要人在另一端确认的项目单独标注。
- **提交**运行 `mise run check`。示例用虚构别名或占位符，验证记录只保留可公开的结果。文档与相应行为在同一改动中更新。
