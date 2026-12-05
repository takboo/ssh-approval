# Agent 协作约定

- **接手**按[本地运行](README.md)准备锁定工具链。首次审阅 `mise.toml` 后执行 `mise trust`，运行 `mise install --locked go gitleaks`，用 `mise exec -- go run ./cmd/ssh-approval --help` 核对当前入口。从[文档导航](docs/README.md)找到当前计划。
- **实现**按[工作流](docs/workflow.md)选择一个从用户入口可验证的行为。任务状态、两向验收与 Python 原型退役的依据记在[双向 Go 计划](docs/plans/task-approval.md)。
- **审查**涉及 agent 选择、连接复用、失败回退和资源清理时，逐项对照[安全边界](SECURITY.md)。报告实际跑过的方向、命令和结果；需要人在另一端确认的项目单独标注。
- **提交**运行 `mise run check`。示例用虚构别名或占位符，验证记录只保留可公开的结果。文档与相应行为在同一改动中更新。

<!-- prod-skills:default-workflow:start -->
## 默认交付路由（`prod-ship`）

- 当自然语言请求涉及非平凡功能实现、重构或缺陷修复时（无需显式输入斜杠命令），默认采用 `prod-ship`（若当前宿主已安装）：主会话保持在架构与协调层，将实现与独立只读审查分开委派（禁止开发与审查直接循环），自动串联 `prod-audit` → `prod-settle` → `prod-verify` → `prod-gate`，并在提交或推送前停止（除非明确授权）。若当前宿主未安装其中任意技能，则使用可用工具直接遵循同等的职责分离、`docs/workflow.md` 验证矩阵与提交前停止约束，并如实报告缺失的技能或隔离缺口。
- 轻量级 Level 0 小缺陷或纯文档修正保持精简（若已安装则走 `prod-repro` → `prod-verify`，否则先复现再按 `docs/workflow.md` 验证，不开启 L2 计划仪式）；当请求仅授权诊断或定位时，输出结论并严格停在诊断边界，不改动生产代码。
<!-- prod-skills:default-workflow:end -->
