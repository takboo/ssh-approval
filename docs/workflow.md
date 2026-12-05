# 实施与验证

一个切片回答一个可以实际观察的问题。例如，审批端拒绝签名后，执行端的 SSH 命令应退出失败，另一项并发任务仍能使用自己的连接。开始前写出发起者、命令、前置状态及预期结果。

本项目选用 poteto 的 pstack 中三条原则。

| 原则 | 在这个项目中如何使用 |
| --- | --- |
| Outcome-Oriented Execution | 以无人值守任务实际完成 SSH 与 Git 远端签名验收为目标。各方向分别记录结果，Go 独立通过验收后退役旧原型。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-outcome-oriented-execution/SKILL.md) |
| Boundary Discipline | 在 CLI 参数、受限触发请求、回连 socket 和清理路径进入程序时核对来源与归属。内部逻辑处理已校验的任务、别名和到期时间，SSH 协议与签名交给原有工具。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-boundary-discipline/SKILL.md) |
| Build the Lever | 将“默认 agent 有没有误签、过期后能否再签、关闭一项有没有误伤另一项”做成可重复执行的行为测试。让评审者用同一入口复验。真实两机和人工弹窗保留独立验收记录。[上游原则](https://github.com/cursor/plugins/blob/main/pstack/skills/principle-build-the-lever/SKILL.md) |

先通过 CLI 运行可重复的失败用例，做出最短可工作的实现，再核对输出、退出状态和资源归属。审查凭据路由时，让另一位审阅者复核拒绝、并发与清理的证据。用本机假 agent 通过测试，只记录本地结果；两台实机按方向分别验证，人在审批端实际允许或拒绝后再记录人工结果。技术验证、人工验收与对外发布分别登记。下一步从[活动计划](plans/task-approval.md)接手。

提交前运行 `mise run check`。CI 结果以对应提交的实际运行记录为准。验证中使用脱敏的命令和结果，操作真机时在本地记录资源归属，清理自己的测试任务后再交接。

## 证据等级

| 证据等级 | 能证明什么 | 不能证明什么 |
| --- | --- | --- |
| **本地行为（Local Behavioral）** | 指定输入、失败路径与本机回环 OpenSSH / 模拟 agent 下的实现行为 | 真实双机网络拓扑、真机 Bitwarden 桌面弹窗或真实外部目标 |
| **真实集成（Real Integration）** | 命名目标环境（例如两台真实 Mac 经 tailnet 与 OpenSSH 互通）上的实际链路行为 | 未测试的另一方向、其他机器配置或未覆盖的故障模式 |
| **人工验收（Human Acceptance）** | 经记录的人工操作验收（如审批端逐次允许/拒绝弹窗与终端结果） | 未记录范围或未验证的边界条件 |

## 变更面验证矩阵

仅登记本仓库中真实存在且可通过的命令。每次变更取所触及文件与调用方对应行的并集执行。

| 变更面 | 必跑命令 | 关键失败断言 | 证据等级 |
| --- | --- | --- | --- |
| 文档（`docs/`、`**/README.md`、`AGENTS.md`、`SECURITY.md`） | `mise exec -- go run ./tools/doccheck` | 零失效本地链接、合法 `#anchor` 标题锚点、`internal/*` 非空 `README.md`、零孤儿 L3 RFC 且符合状态与退场横幅 | 本地行为（Local Behavioral） |
| Go 核心代码与 CLI（`cmd/`、`internal/`、`go.mod`） | `mise exec -- go vet ./...`；`mise exec -- go test -race -timeout 120s ./...`；`mise run build` | `open`/`status`/`run`/`close`/`approve`/`receive` 状态机、状态只读零签名不续期、两次复用、审批拒绝无回退、断线与硬到期清理、并发隔离及路径归属校验全部通过 | 本地行为（Local Behavioral） |
| 工具链、门禁与安全脚本（`tools/`、`scripts/`、`.githooks/`、`mise.toml`、`.github/`） | `mise run check`；`mise exec -- go test -v ./tools/release ./tools/doccheck`；四平台打包冒烟（`mise exec -- go run ./tools/release --version v0.0.0-test --repo takboo/ssh-approval --out-dir <tmp>` + `SHA256SUMS` 校验 + `ruby -c <tmp>/Formula/ssh-approval.rb`） | `gofmt` 无漂移、`go vet` / `go test` / `doccheck` / `build` 通过、Git hooks 拦截私密路径/密钥/冲突标记、暂存区无敏感信息泄露、四平台产物与 `SHA256SUMS` 一致且 Formula 通过 `ruby -c` 语法校验 | 本地行为（Local Behavioral） |
| 双机互通与人工弹窗验收行为 | 按[活动计划](plans/task-approval.md)验收表分方向（`A → B`、`B → A`）记录脱敏结果 | 受限触发拒绝越权命令与转发、审批端人工允许/拒绝可区分且无回退、关闭/超时后资源彻底回收 | 真实集成（Real Integration） / 人工验收（Human Acceptance） |

## 完成标准（Definition of Done）

- 缺陷修复在动手修改前记录可复现的失败用例，采用最小根因改动。
- 变更面验证矩阵中所有命中命令在精确的候选 Git 树上全部通过，且清理临时测试产物。
- 触及的 L1 `README.md` 与本验证矩阵在同一改动中同步更新；已完成的 L2 计划将其长期契约结算回 L1 后一并删除计划与索引项。
- 未运行更高等级验证（如双机真机集成或人工弹窗验收）时，如实说明未验证范围。
