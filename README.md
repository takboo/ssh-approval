# ssh-approval

在一台 Mac 上运行的开发任务，有时需要人到那台机器的桌面批准 SSH 签名。ssh-approval 的目标是让任务继续在原处运行，让人能在手边那台 Mac 的现有 SSH agent 上确认。两台 Mac 可以互换角色，第一阶段面向 macOS、OpenSSH 和 Bitwarden 桌面版。

**Go CLI 的任务转发已在两台 Mac 双向验收。** 验收覆盖受限触发、多密钥选钥、跨 shell 复用、SSH/Git 认证、人工允许和拒绝、断线、并发与硬到期清理。常驻应用重连接入见[未承诺待办](docs/backlog.md)。

## 本地运行

先审阅仓库根目录中的 `mise.toml`。首次在可信检出中运行 `mise trust`，再安装锁定的工具，使用同一套 Go 运行入口。

```sh
mise install --locked go gitleaks
mise exec -- go run ./cmd/ssh-approval --help
mise exec -- go run ./cmd/ssh-approval version
```

任务级入口示例（使用虚构 SSH 别名）：

```sh
(
  set -e
  task_id=$(ssh-approval open --via approver --host target)
  trap 'result=$?
    close_result=0
    ssh-approval close "$task_id" || close_result=$?
    if [ "$result" -ne 0 ]; then exit "$result"; fi
    exit "$close_result"
  ' EXIT
  ssh-approval status "$task_id"
  ssh-approval run "$task_id" -- ssh target echo ok
  ssh-approval run "$task_id" -- ssh -J jump target echo ok
  ssh-approval run "$task_id" -- git ls-remote git@target:owner/repo.git HEAD
)
```

业务 SSH 支持 `-J jump`、`-o ProxyJump=jump`，也支持 SSH 配置中的 `ProxyJump`，包括 `run` 启动的 Git SSH。跳板和目标分别用同一个任务 agent 完成认证，跳板可以通过 SSH 别名配置 `HostName`、`User`、`Port` 和 `.pub` 公钥选钥。多跳按 `-J jump1,jump2` 的顺序连接，逗号链为后续跳板指定上一跳。首跳自身还有 `ProxyJump` 时，请把完整路径写成一条逗号链。生效的 `ProxyCommand` 或不支持的跳板地址会在建立 SSH 连接前报错。

双向触发与目标配置约定（使用虚构别名占位）：
- **受限触发（执行端 → 审批端）**：为触发方向生成独立于 Bitwarden 的专用密钥对，在审批端 `~/.ssh/authorized_keys` 中使用 `restrict,command="/opt/homebrew/bin/ssh-approval approve --to <executor> --agent <bitwarden-sock> --remote-bin /opt/homebrew/bin/ssh-approval"` 仅允许发起任务回连（不授予通用 shell 或端口/agent 转发）。
- **多密钥精确选钥**：审批端回连别名及执行端业务目标别名推荐在 `~/.ssh/config` 中配置 `IdentityFile <key.pub>` 与 `IdentitiesOnly yes`，避免多密钥 Bitwarden agent 触发目标侧 `MaxAuthTries`。

参与开发时运行 `mise run setup` 启用 Git hooks。检查和验收入口见[工作流](docs/workflow.md)。

## 安装与发布

### 通过 Homebrew 安装

可在 macOS 与 Linux 上通过 Homebrew 安装与升级：

```sh
brew install takboo/tap/ssh-approval
ssh-approval version
ssh-approval --help
```

### 为 AI Agent 安装 Skill

安装 CLI 后，可为支持 Agent Skills 的宿主安装[审批技能](skills/ssh-approval/SKILL.md)。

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
