# ssh-approval

在一台 Mac 上运行的开发任务，有时需要人到那台机器的桌面批准 SSH 签名。ssh-approval 的目标是让任务继续在原处运行，让人能在手边那台 Mac 的现有 SSH agent 上确认。两台 Mac 可以互换角色，第一阶段面向 macOS、OpenSSH 和 Bitwarden 桌面版。

**当前已完成 Go CLI 双向任务转发主链路与实机验证。** CLI 提供 `open`、`status`、`run`、`close`（以及审批端/执行端双跳回连辅助命令 `approve`、`receive`）与帮助、版本查询，已在两台真实 Mac 双向及本机 OpenSSH 回环测试中验证受限触发、多密钥精确选钥、跨 shell 复用、SSH/Git 签名、人工允许/拒绝无回退、断线、并发与 30 分钟硬到期清理。常驻应用（如 Herdr）重连接入作为待确认候选项记在[未承诺待办](docs/backlog.md)。

## 本地运行

先审阅仓库根目录中的 `mise.toml`。首次在可信检出中运行 `mise trust`，再安装锁定的工具，使用同一套 Go 运行入口。

```sh
mise install --locked go gitleaks
mise exec -- go run ./cmd/ssh-approval --help
mise exec -- go run ./cmd/ssh-approval version
```

任务级入口示例（使用虚构 SSH 别名）：

```sh
task_id=$(ssh-approval open --via approver --host target)
ssh-approval status "$task_id"
ssh-approval run "$task_id" -- ssh target echo ok
ssh-approval run "$task_id" -- git ls-remote git@target:owner/repo.git HEAD
ssh-approval close "$task_id"
```

双向触发与目标配置约定（使用虚构别名占位）：
- **受限触发（执行端 → 审批端）**：为触发方向生成独立于 Bitwarden 的专用密钥对，在审批端 `~/.ssh/authorized_keys` 中使用 `restrict,command="/opt/homebrew/bin/ssh-approval approve --to <executor> --agent <bitwarden-sock> --remote-bin /opt/homebrew/bin/ssh-approval"` 仅允许发起任务回连（不授予通用 shell 或端口/agent 转发）。
- **多密钥精确选钥**：审批端回连别名及执行端业务目标别名推荐在 `~/.ssh/config` 中配置 `IdentityFile <key.pub>` 与 `IdentitiesOnly yes`，避免多密钥 Bitwarden agent 触发目标侧 `MaxAuthTries`。
- **硬到期不续期**：每个任务默认 30 分钟硬到期（可用 `--ttl` 缩短，`>= 1s` 且 `<= 30m`），`status` 与 `run` 均不续期，到期后自动回收。

模块状态与调用约定见 [internal/approval/README.md](internal/approval/README.md)。

开发构建的版本输出为 `ssh-approval dev`，也接受 `--version`。参与开发时运行 `mise run setup` 为当前仓库启用 Git hooks。已有自定义 hooks 时，setup 会提示如何保留原配置。`mise run check` 运行工程检查，`mise run build` 生成 `bin/ssh-approval`。运行这个 Go CLI 无需 Python。

## 安装与发布

### 通过 Homebrew 安装

可在 macOS 与 Linux 上通过 Homebrew 安装与升级：

```sh
brew install takboo/tap/ssh-approval
ssh-approval version
ssh-approval --help
```

### 为 AI Agent 安装 Skill

安装 CLI 后，可通过 `npx skills` 将仓库内置的 [skills/ssh-approval/SKILL.md](skills/ssh-approval/SKILL.md) 安装到支持 Agent Skills 的宿主，让 Agent 在无人值守机器遇到 SSH/Git 签名受阻或需要远端审批时自动按规范调用 `ssh-approval`：

```sh
npx skills add takboo/ssh-approval
```

### 手动下载并校验 Release 压缩包

每个 GitHub Release 提供 `darwin`/`linux` × `arm64`/`amd64` 四个预编译归档与 `SHA256SUMS`。下载目标平台归档及 `SHA256SUMS` 后先校验哈希，再解压运行：

```sh
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS
# Linux
sha256sum -c --ignore-missing SHA256SUMS

tar -xzf ssh-approval_<version>_<os>_<arch>.tar.gz
./ssh-approval_<version>_<os>_<arch>/ssh-approval version
```

### 维护者标签发布前置条件

推送符合 `vX.Y.Z`（正式版）或 `vX.Y.Z-<pre>`（预发布）格式的 tag 将触发 `.github/workflows/release.yml`：完成双平台检查后构建四平台归档、校验 `SHA256SUMS` 并创建 GitHub Release；仅正式版 tag 会更新 Homebrew Tap Formula。首次公开自动化发布前，维护者需手工完成三项外部准备：

1. 将 `takboo/ssh-approval` 设为 **Public** 仓库（以便 Homebrew 无需鉴权下载 Release tarball）；
2. 创建并初始化公开仓库 `takboo/homebrew-tap`；
3. 在 `takboo/ssh-approval` 仓库 Secrets 中配置仅授予 `takboo/homebrew-tap` `Contents: Read and write` 权限的 Fine-grained PAT（`HOMEBREW_TAP_TOKEN`）。

从[文档导航](docs/README.md)进入工作流与交接。从[安全边界](SECURITY.md)了解访问转发 socket 的实际权限。本项目采用 [MIT 许可证](LICENSE)。
