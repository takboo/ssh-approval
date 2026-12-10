# 实施与验证

修复前用用户入口复现。审查凭据路由时，独立复核拒绝、并发与清理的证据。

## 变更面验证矩阵

| 改动 | 运行 |
| --- | --- |
| 文档与技能说明 | `mise exec -- go run ./tools/doccheck` |
| Go 与 CLI | `mise run check`，相关 CLI 路径按[回环验证技能](../.agents/skills/verify-ssh-approval/SKILL.md)重跑并留证 |
| 回连代理的连接登记、到期与关闭 | `mise run check` 包含[有限状态撤销检查](../.agents/skills/verify-approval-revocation/SKILL.md) |
| 工具链、门禁、脚本与 GitHub Actions | `mise run check` 和 `mise run release-smoke`（需要环境提供 Ruby） |

提交应匹配跑过检查的内容。行为与相关文档同步更新。

## 验收记录

- 本机回环和模拟 agent 只记本地结果。CI 结果以对应提交的运行记录为准。
- 双机实测按方向记录任务生命周期、受限触发、拒绝后无回退，以及关闭、超时和断线后的资源回收。操作真机时记录资源归属，交接前清理自己的测试任务。
- 人工允许和拒绝分别由审批端实测并记录。对外发布另行记录，注明仍缺的证据。公开记录按[安全边界](../SECURITY.md)脱敏。
