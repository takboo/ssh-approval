# 双向 SSH 签名转发的 Go 实施计划

**状态：进行中，已完成第一个本地切片（Go CLI + 本机 OpenSSH 回环自动化验证）。** 两台 Mac 安装同一个 Go CLI，可在某个任务中分别担任执行端和审批端。本人在审批端操作现有 Bitwarden SSH agent。执行任务的一端应能按需发起连接，免去为点击弹窗而远程控制桌面。

## 新会话从这里开始

1. 在仓库根目录审阅 `mise.toml`，首次使用需运行 `mise trust`。运行 `mise install --locked go gitleaks` 后，用 `mise exec -- go run ./cmd/ssh-approval --help` 和 `mise run check` 核对当前工程。此阶段可直接运行帮助与版本查询。
2. 先完成下文的**第一个切片**。转发使用已有 OpenSSH，取用该任务自己的 socket；审批端、执行端和 SSH/Git 目标用虚构别名测试。现场配置和原型在各自机器上管理。
3. 将真正跑过的场景写进下方验收表。一段链路的成功只更新它对应的语言、方向和用例。

## 已有证据

早期 shell/Python 原型从**审批端**开启一个 30 分钟的转发窗口，已在一个方向观察到执行端的既有 SSH/Herdr 重新连接、使用 `git ls-remote <remote> HEAD` 读取私有仓库的 HEAD、签名请求到达审批端，以及限时命令正常退出。这组观察覆盖单向原型。执行端自行开启、两端角色互换、任务 ID 复用、Go 清理与拒绝后无回退、Git 写入和逐次人工批准/拒绝，都还需要各自的证据。

## 已批准的连接方式

两台 Mac 预先配置普通 OpenSSH，经 tailnet 互通。用实际的 SSH 服务、认证身份和策略分别验证下面两条连接。能在 tailnet 上互相 ping 只能说明网络可达。若目标在 tailnet 地址的 22 端口启用了 Tailscale SSH，需要另外核对实际承接连接的服务；受限触发依赖普通 OpenSSH 执行对应公钥的限制。

1. **执行端 → 审批端，触发回连。** 执行端用独立于 Bitwarden 的专用 SSH 身份调用审批端预置的固定命令。该公钥只接受预期来源，设置 `restrict` 和强制命令，仅触发已配置的回连。审批端核对请求参数和任务归属。此身份不授通用 shell 或 agent/端口转发。
2. **审批端 → 执行端，带回 agent。** 审批端按本机配置选择回连身份，显式使用自己的 Bitwarden agent 完成回连认证，并通过 OpenSSH 的标准 agent forwarding 将该 socket 提供给执行端。执行端仅接收本任务这条回连所建的 socket。两端互换角色时按相同的两条路径单独配置、验证。
3. **执行端 → 目标，运行业务。** 任务使用回连带来的 agent 发起新的 SSH 或 Git 认证。回连身份认证和业务身份认证都可能需要签名，所以一次操作可能出现两次人工确认。任务复用只复用连接与选择的 agent，工具不缓存批准。

回连时分别核对 OpenSSH 的 `IdentityAgent`（回连登录用哪个 agent）和 `ForwardAgent`（向对端提供哪个 agent）。执行端登录 shell 可能把 `SSH_AUTH_SOCK` 重新指回本机 Bitwarden。验收时用可区分的签名请求确认实际去向，仅检查 socket 文件存在不能证明转发成功。

## 用户入口草案

以下是待实现和验证的 CLI 语义。具体参数以实现后的 `--help` 为准。

```text
ssh-approval open --via <审批端SSH别名> --host <目标SSH别名>
ssh-approval run <任务ID> -- <程序> [参数...]
ssh-approval close <任务ID>
```

- `open` 从执行端触发回连，核对本任务可用的 agent 并返回任务 ID。每个任务自创建起 **30 分钟硬到期**，后续调用不能续期。打开任务无需导出密钥。
- `run` 根据 ID 选中任务，同一任务可由多个 shell 分次调用并传递原始参数与退出码。Git 通过 SSH 远程访问，执行端使用该任务选定的 agent；普通 SSH 用同一入口。任务状态应可检查，包括审批端、目标、是否可用和剩余时间。
- 例如，同一任务里先执行 `run <任务ID> -- git push`，稍后执行 `run <任务ID> -- git fetch`。在连接有效且未到期时，这两次调用共用一次 `open`。新的 SSH 认证是否再次弹窗，由审批端 Bitwarden 的设置决定。
- **Herdr 重连。** 已运行且无法重启的工具保留自己的进程环境。仅为一个明确的 SSH 别名临时接入该任务，让 Herdr 下一次新建的连接使用选定的 agent。重连完成即撤除该别名接入，提前关闭、失败或硬到期也要清理。普通 SSH 继续使用原有设置。单个别名内其他同用户进程的访问边界见[安全说明](../../SECURITY.md)。
- `close` 撤掉本任务的转发，使再次使用此 ID 发起新操作得到可解释的失败。任务超时、断线和异常退出也要验证。其他任务和正常 SSH 路径应继续可用。

## 第一个切片

在本机准备两个可区分的临时 agent，模拟本地默认 agent 和审批端。先写一条通过 CLI 执行的失败用例：打开一个任务，为同一 ID 连续执行两次测试签名，再关闭并尝试第三次。成功标准是两次请求都进入选定 agent，关闭后的请求失败，默认 agent 收到零次签名，自己的临时资源已回收。

从这里补最少的 Go 代码，使 `open → run → close` 通过。对同一入口补上审批端拒绝和中途断线两条路径，检查非零退出和本地 agent 的调用次数；两个任务同时存在时，关闭其一仍应能运行另一个。测试控制用的 agent 模拟响应即可，签名转发由 OpenSSH 承担。随后替换为两台真实 Mac，再独立验证另一个方向。

**本地自动化验证记录（非真机/非人工验收）：** 已通过 `mise exec -- go test -race -timeout 120s ./...` 与 `mise run check` 在本机 macOS 上使用真实 OpenSSH（`ssh` + 三个非特权 `127.0.0.1` 回环 `sshd`）与两个可区分的纯标准库 Ed25519 模拟 SSH agent 验证以下 Go CLI 场景：

- `open → run #1 → run #2 → close → run #3`（含 `GIT_SSH_COMMAND` 经内部 `ssh-exec` 预检）：两次 `ssh` 与 `GIT_SSH_COMMAND` 业务签名均进入审批端模拟 agent，本地默认 agent 签名次数为 `0`；`close` 后任务目录、可撤销任务代理 socket（`a.sock`）与转发 socket 均被清理，重复 `close` 幂等返回 0，关闭后 `run` 非零失败。
- 等待审批期间主动关闭：`run -- ssh` 在审批端模拟 agent 挂起等待签名期间执行 `close`，`a.sock` 代理立即断开连接并清理任务目录与转发 socket，随后放行挂起签名响应后该 `run -- ssh` 非零失败且本地默认 agent 签名次数为 `0`。
- 审批端拒绝签名与策略防回退：业务拒绝时目标侧授权了本地默认 agent，拒绝后 `run` 非零退出且本地默认 agent 签名次数为 `0`（允许后同一有效任务可继续发起新认证）；配置显式 `IdentityFile <磁盘私钥>`（直连 `ssh` 与 `GIT_SSH_COMMAND`）及调用方传入活跃 ControlMaster `-S <socket>`（含 `-S " none "`）均在 `ssh -G` 预检阶段被拒绝，单测另验证 `ProxyCommand`、`PKCS11Provider` 与 `ForkAfterAuthentication` 拒绝规则；`open` 阶段被拒绝后自动清理待处理任务目录。
- 中途断线（终止回连 `ssh` 进程或关闭审批端模拟 agent）：后续 `run` 非零失败、默认 agent 签名次数为 `0`，回连断开或 `ping` 探测到失效 agent 后任务被撤销并回收任务目录与转发 socket。
- 并发双任务：关闭任务 1 后任务 1 失败并清理，任务 2 仍可通过指定 agent 完成签名。
- 硬到期（`--ttl 5s` / `-race` 下 `10s`）：到期前 `run` 成功且不续期，到期后自动回收并在后续 `run` 返回非零失败；`--ttl 0s`/`< 1s`/`31m`、TTL 溢出值、仅查最近一层 `sshd`（不回溯外层 SSH 会话）、祖先 `sshd` 探测不可用、路径穿越、FIFO `state.json` 不阻塞、符号链接目录/`state.json`/临时文件、残留活跃转发 socket 与目录内非预期文件均被拒绝且保留现场。
- 多密钥 agent 精确选钥（`TestE2EMultiKeyAgentSelection`）：审批端模拟 agent 持有 10 把 Ed25519 密钥，执行端与目标端 `sshd` 均设置 `MaxAuthTries=6` 且仅授权第 8 把密钥；`ssh_config` 为两者配置 `IdentityFile <key8.pub>` + `IdentitiesOnly yes`（磁盘同目录故意保留对应私钥 `key8`），`open` 与后续 `run`（`ssh` 及 `GIT_SSH_COMMAND`）均通过第 8 把密钥成功且默认 agent 签名次数为 `0`；另设仅授权第 2 把密钥的目标配合 `IdentityFile <key1.pub>` + `IdentitiesOnly yes` 证实 OpenSSH 不会回退尝试 agent 中未列出的其他密钥；审批端拒绝时非零失败且绝不回退到磁盘同级私钥或默认 agent，`close` 彻底清理；单测同步覆盖合法 `.pub` 及多行远端命令放行，以及私钥、含 `PRIVATE KEY`/截断或混合非法密钥的 `.pub`、符号链接/FIFO/`..` 穿越、展开 `~/` 后含 `%`/`$`/控制字符、尾随空格/CR 与选项/目标内嵌换行拒绝。
- 任务状态查询（`status` / `--json`、`TestStatus`、`TestStatusCLI`、`TestE2EStatus`）：活跃任务返回退出码 `0` 与 `via`/`host`/`state`/`available`/`remaining`/`expires_at`（不暴露令牌哈希或内部 socket/配置路径，且零签名、不续期硬 TTL）；断线、硬到期、不可用或已关闭任务返回退出码 `1` 且本地默认 agent 签名次数为 `0`；符号链接、不安全权限与 FIFO `state.json` 均快速 fail-closed。

以上仅覆盖本机回环自动化证据；下表记录两台真机 `A → B` 与 `B → A` 两个方向的核心实机验证结果，其余未测项（`status`、Git 只读、Herdr 重连、实机断线/超时/并发等）均保持 `待测`。

## 验收与退役

下表中的 A、B 是本次试验的两台可信 Mac。箭头从**执行端**指向**审批端**。用目标侧可重复的只读操作验证，在记录中保留方向、操作、结果和剩余事项。用户确认需要的 Git 写入使用专用测试仓库并单列结果。

| Go 版验收项 | A → B | B → A |
| --- | --- | --- |
| 执行端能用受限身份触发，通用命令和转发被拒绝；审批端回连选定 agent | 已通过（首轮确认受限触发拒绝通用命令与转发、真实 macOS `sshd-session` 经 `lsof` 核验；第二轮 `b52ca82` 在执行端 `authorized_keys` 零写入且 `MaxAuthTries=6` 下，经 `IdentityFile <.pub>` + `IdentitiesOnly yes` 直接使用审批端 11 把密钥中的第 8 把现有授权公钥完成回连） | 已通过（`b52ca82`：受限触发拒绝 `id` 退出 `1`；执行端 `authorized_keys` 零写入且 `AllowAgentForwarding=yes`、`MaxAuthTries=6` 下，经 `IdentityFile <.pub>` + `IdentitiesOnly yes` 使用审批端 11 把密钥中的第 1 把现有授权公钥完成回连；`lsof` 确认同 UID 回连 `sshd-session` 持有转发 socket 且外层驱动零转发） |
| 查看任务状态；换 shell 的两次独立 CLI 调用复用同一 ID，到期不延期 | 部分通过（两轮实机均验证 `open` → 两次独立只读 SSH `run` 复用同一 ID → 连续两次 `close` → 关闭后 `run` 失败；`status` 状态查看、跨 shell 与到期不延期仍待测） | 部分通过（实机验证 `open` → 两次独立只读 SSH `run` 复用同一 ID → 连续两次 `close` → 关闭后 `run` 失败；`status` 状态查看、跨 shell 与到期不延期仍待测） |
| 新 SSH 连接、Git 只读访问选定该 agent；既有 Herdr 重连后撤下单别名接入 | 部分通过（新 SSH 经任务 `a.sock` 且仅提供选定公钥已通过；Git 只读访问与 Herdr 单别名重连/撤下待测） | 部分通过（两次独立只读 SSH 均经任务 `a.sock` 且仅提供 1 把选定公钥通过；可选 Git `ls-remote` 因公钥认证退出 `128` 仍待指定对应 `.pub` 复测；Herdr 单别名重连/撤下待测） |
| 人在审批端区分回连与业务签名，分别验证允许、拒绝和执行端结果 | 已通过（审批端开启逐次询问后分别确认回连允许、业务允许及业务人工点击拒绝 Deny 返回 `255`；验证后已恢复审批端原有偏好设置） | 已通过（审批端开启逐次询问后分别确认回连允许、业务允许及业务人工点击拒绝 Deny 返回 `255`） |
| 拒绝或断线后新认证失败，无其他凭据或已认证连接掩盖失败 | 部分通过（实机人工 Deny 后返回 `255`，SSH 调试日志确认任务 `a.sock` 拒签且无本地 agent、密码、ControlMaster 或磁盘私钥回退；实机中途断线待测） | 部分通过（实机人工 Deny 后返回 `255`，日志与生效配置确认任务 `a.sock` 唯一公钥被目标接受后由审批端拒签，无本地 agent、密码、磁盘私钥或 ControlMaster 回退；实机中途断线待测） |
| 主动关闭、超时和中断后本任务收回；重复关闭、并行任务和原 SSH 路径均按预期处理 | 部分通过（两轮实机均验证主动 `close`、重复 `close` 幂等、任务目录与转发 socket 清理及关闭后 `run` 失败；超时、中断、并行任务与原 SSH 路径待测） | 部分通过（实机验证主动 `close`、重复 `close` 幂等、任务目录与转发 socket 清理及关闭后 `run` 失败；超时、中断、并行任务与原 SSH 路径待测） |

**Python 原型退役条件。** 验证期间，旧原型留在仓库外的现有位置。Go 产品独立运行。等上表两向真机和人工验收通过、原调用者已切换到 Go 后，移除两端属于原型的入口、专属配置和工作目录里的原型脚本。退役后复测 Git、SSH 与 Herdr。把已验证的行为更新到 README、帮助和安全说明，再移除本计划及引用。打包发布另行决定。
