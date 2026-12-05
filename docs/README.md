# 文档导航

新会话从[根 README](../README.md)核对可运行入口，按下面的索引接手。

| 读者要解决的问题 | 入口 |
| --- | --- |
| 当前命令、开发约定和验证方法 | [命令](../README.md) · [Agent 约定](../AGENTS.md) · [工作流](workflow.md) |
| 谁能请求签名、如何判断拒绝和撤销 | [安全边界](../SECURITY.md) |
| 下一步做什么、两机如何验收、何时退役 Python | [已批准的双向 Go 计划](plans/task-approval.md) |

## L1 现行文档（当前已验证的磁盘事实）

| 模块 / 主题 | 入口 |
| --- | --- |
| 仓库总览与协作约定 | [README.md](../README.md) · [AGENTS.md](../AGENTS.md) |
| 安全边界与凭据约束 | [SECURITY.md](../SECURITY.md) |
| 工程工作流与变更面验证矩阵 | [docs/workflow.md](workflow.md) |
| 任务状态机与双跳回连核心模块 | [internal/approval/README.md](../internal/approval/README.md) |

## L2 活动计划（按需开启，完成后结算删除）

- [双向 SSH 签名转发的 Go 实施计划](plans/task-approval.md) — 进行中（已完成 `open`/`status`/`run`/`close` 本地回环切片，持续跟踪双机真机剩余项与 Python 原型退役条件）。

## 未承诺待办（Backlog）

- [docs/backlog.md](backlog.md) — 记录尚未承诺的候选想法、开放决策与外部探针依赖（既非 L1 事实，也非已批准的 L2 计划）。

## L3 探索性 RFC（`EXPLORATORY / UNVERIFIED`）

| RFC | 唤醒 / 退场条件 |
| --- | --- |
| *(暂无)* | — |

这里采用轻量 EGM 分层规则：
1. **L1（现行文档）**包括根 README、安全边界、工作流以及 `internal/*/README.md`，只记录当前已实现、已验证的行为、适用约束与工程约定。新增模块后，把稳定调用约定放到靠近源码的 README。
2. **L2（活动计划）**位于 `docs/plans/`，只记录已批准的下一步、验收标准与进度。计划完成时把实测通过的长期行为移回 L1，同一改动清理计划和引用；取消的计划也应清理。
3. **Backlog（未承诺待办）**位于 `docs/backlog.md`，仅记录未承诺候选与探针依赖。
4. **L3（探索性 RFC）**位于 `docs/design/rfc-*.md`，绝不作为实施规范；文档必须携带 `EXPLORATORY / UNVERIFIED` 状态横幅与明确退场条件，并在采纳为 L2、否决或过期时随同索引项一并删除。
