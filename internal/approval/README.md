# internal/approval

`internal/approval` 仅使用 Go 标准库实现 `ssh-approval` 的本地任务状态机与 OpenSSH 双跳回连生命周期。

## 模块入口

- `Open(ctx, OpenOptions)`：校验 `--via`、`--host` 与硬到期时间 `--ttl`（`>= 1s` 且 `<= 30m`），创建归属当前用户的任务目录（`0700`）与待就绪的 `state.json`（`0600`，仅保存令牌的 SHA-256 哈希），通过 `ssh -G` 预检触发端配置，从触发环境剥离 `SSH_AUTH_SOCK`，调用审批端受限强制命令（禁用 `IdentityAgent`、`ForwardAgent`、端口转发、`ProxyJump`、`ProxyCommand`、`PKCS11Provider` 与 `ForkAfterAuthentication`），并在 `r.sock` 上等待 `receive` 就绪信号。失败时通过 `Close` 回滚；若回滚失败，在错误中附带任务 ID 及含 `--state-dir` 的重试命令以便手动清理。
- `Approve(ctx, ApproveOptions)`：作为审批端 `authorized_keys` 的 `restrict,command="..."` 强制命令运行，严格解析 `SSH_ORIGINAL_COMMAND`（`open <taskID> <token> <host> <ttlSeconds>`，带防溢出的秒数范围校验），核验审批端 agent Unix socket，通过 `ssh -G` 预检回连配置（含 `ForwardAgent == --agent`），以独立会话（`Setsid`）启动回连 `ssh -n -T` 将该 agent 转发回执行端，收到 `READY` 后退出并将回连进程留在后台；超时、取消或读取失败时按整组进程回收回连 `ssh`。
- `Receive(ctx, ReceiveOptions)`：在执行端的回连 SSH 会话中运行，校验任务目录归属、待就绪状态、硬到期时间与常量时间比较的令牌哈希；仅从**最近一层**属于当前 `euid` 的 `sshd` / `sshd-session` 祖先进程解析 OpenSSH 转发 socket（绝不回溯到外层 SSH 会话），并通过可撤销的任务代理 socket（`<taskDir>/a.sock`，跟踪所有活跃客户端与上游连接）对外暴露；在暴露 `c.sock` 之前先原子写入含 `AgentSock`（`<taskDir>/a.sock`）与 `ForwardedSock` 的 `state.json`，随后在 `c.sock` 上响应 `ping`/`close`，向 `r.sock` 与标准输出发送 `READY` 并把 stdio 重定向到 `/dev/null`，保持会话直至收到 `close`、硬到期、中断信号、`ping` 探测失败或转发 socket 消失。退出时先关闭 `a.sock` 并强行断开所有跟踪连接，使挂起等待审批的 `run -- ssh` 立即失败并让 `sshd` 及时清理 `ForwardedSock`。
- `Run(ctx, RunOptions)` / `SSHExec(ctx, SSHExecOptions)`：校验任务目录归属、`ready` 状态、未过期的硬到期时间（绝不续期）、`<taskDir>/a.sock` 与 `ForwardedSock` 身份，以及 `c.sock` 的 `ping` 存活探测（通过 `SSH_AGENTC_REQUEST_IDENTITIES` 探测远端 agent，探测失败即撤销失效任务）。直接执行的 `ssh` 与 Git 经 `GIT_SSH_COMMAND` 调用的内部 `ssh-exec` 在真正启动 `ssh` 前都会经过 `validateGuardedSSH`（`ssh -G` 预检）。
- `Close(ctx, CloseOptions)`：在不阻塞 FIFO 的前提下校验目录与 `state.json` 归属，向 `c.sock` 发送 `close`，最多等待 2 秒确认 `receive` 与 `sshd` 已删除转发 agent socket，随后移除 `<taskDir>`。若路径归属有歧义或超时后转发 socket 仍存在，则保留 `<taskDir>` 现场并返回非零错误。对已关闭或不存在的任务重复调用 `Close` 保持幂等。

## 状态布局与安全边界

- 默认状态根目录：`/tmp/ssh-approval-<uid>`（`0700`），刻意保持短路径以避开 macOS Unix domain socket 的 104 字节 `sun_path` 上限。
- 任务目录：`<stateDir>/<taskID>`，其中 `<taskID>` 严格匹配 `^t-[0-9a-f]{16}$`。目录内仅允许 `state.json`、`state.json.tmp`、`state.json.tmp.<16hex>`、`c.sock`、`r.sock` 与 `a.sock`。
- 目录校验使用 `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` + `fstat`；原子状态写入使用随机命名的 `state.json.tmp.<16hex>` 并以 `O_WRONLY|O_CREATE|O_EXCL|O_NOFOLLOW` 创建；`ReadState` 先以 `os.Lstat` 拒绝符号链接与非常规文件，再以 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` 打开（避免在 FIFO 上阻塞）并核对 `state.TaskID == taskID`；`RemoveOwnedTaskDir` 逐项核验后才删除，遇到任何歧义均保留现场并报错。
- 转发 agent 识别仅检查最近一层 `euid` 归属的 `sshd` / `sshd-session` 祖先进程（macOS 使用 `lsof`，Linux 读取 `/proc`），既能在登录 shell 覆盖 `SSH_AUTH_SOCK` 时恢复真正的转发 socket，又不会误用外层 SSH 会话的 agent；若最近一层 `sshd` 无法探测，则 fail-closed 拒绝启动。
- `ssh -G` 预检在最终解析后的 OpenSSH 配置上强制要求：`IdentityAgent` 等于 `state.AgentSock`（`approve` 中等于 `--agent`），`ForwardAgent` 在 `approve` 中等于 `--agent`（`open` 中禁用），`ControlMaster` 禁用，`ControlPath` 必须缺席，`ControlPersist` 禁用，`BatchMode=yes`，`PreferredAuthentications=publickey`，禁用密码、键盘交互与 GSSAPI 认证，`ProxyJump` / `ProxyCommand` / `PKCS11Provider` 缺席或为 `none`，`ForkAfterAuthentication` 禁用，`PubkeyAuthentication=yes`；预检拒绝任意参数中的 `NUL` 以及 SSH 选项/目标中的 `CR`/`LF`（保留多行远端命令），`IdentityFile` 允许 `none` 或经严格校验的 `.pub` 常规公钥文件（展开 `~/` 前后均拒绝符号链接/FIFO、`..` 分量、控制字符与 `%`/`$` 展开，拒绝 `PRIVATE KEY` 并通过 `ssh-keygen -l -f -` 逐行核验完整 OpenSSH 公钥），且不强制覆盖 `IdentitiesOnly=no`，以支持在多密钥 Bitwarden agent 上通过 `IdentityFile <key.pub>` + `IdentitiesOnly yes` 精确选中单个密钥而不触发 `MaxAuthTries`。
