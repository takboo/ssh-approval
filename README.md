# ssh-approval

在一台 Mac 上运行的开发任务，有时需要人到那台机器的桌面批准 SSH 签名。ssh-approval 的目标是让任务继续在原处运行，让人能在手边那台 Mac 的现有 SSH agent 上确认。两台 Mac 可以互换角色，第一阶段面向 macOS、OpenSSH 和 Bitwarden 桌面版。

**当前已实现 Go CLI 本地任务转发主链路。** CLI 已提供 `open`、`status`、`run`、`close`（以及审批端/执行端双跳回连辅助命令 `approve`、`receive`）与帮助、版本查询，并在本机通过真实 OpenSSH 回环测试验证了状态检查、两次复用、审批拒绝无回退、断线、并发与硬到期清理。两台真机双向验收与人工弹窗确认仍在[实施计划](docs/plans/task-approval.md)中跟踪；常驻应用（如 Herdr）重连接入作为待确认候选项记在[未承诺待办](docs/backlog.md)。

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
ssh-approval close "$task_id"
```

模块状态与调用约定见 [internal/approval/README.md](internal/approval/README.md)。

开发构建的版本输出为 `ssh-approval dev`，也接受 `--version`。参与开发时运行 `mise run setup` 为当前仓库启用 Git hooks。已有自定义 hooks 时，setup 会提示如何保留原配置。`mise run check` 运行工程检查，`mise run build` 生成 `bin/ssh-approval`。运行这个 Go CLI 无需 Python。

从[文档导航](docs/README.md)进入工作流与交接。从[安全边界](SECURITY.md)了解访问转发 socket 的实际权限。本项目采用 [MIT 许可证](LICENSE)。
