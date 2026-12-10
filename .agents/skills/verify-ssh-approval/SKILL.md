---
name: verify-ssh-approval
description: 用编译后的 ssh-approval CLI、OpenSSH 回环和一次性模拟 agent 验证任务发起、凭据路由、状态、撤销与清理。
disable-model-invocation: true
---

# 验证 ssh-approval CLI

从仓库根目录运行。先查[功能图](features/README.md)，按改动选测试。需要仓库已锁定的 Go 工具链、支持 SSH 提交签名的 Git、OpenSSH 的 `ssh`、`ssh-keygen` 和可由当前用户启动的 `sshd`，以及本机 Unix socket 和 IPv4 回环权限。夹具以当前用户在 `127.0.0.1` 上启动自己的 `sshd`，使用临时端口、配置、状态目录、密钥和两个模拟 agent。保留用户的 SSH 配置和既有 agent。OpenSSH 还可能在系统或当前用户的 agent 目录创建自己的临时转发 socket。

## Launch

在一个 POSIX shell 里依次执行 Launch、Doctor、Drive 和 Cleanup。CLI 每次调用退出。先构建一个临时二进制用于检查入口，端到端夹具会从同一检出自行构建带 race 检测的二进制，并等待回环监听和任务回连就绪。

```sh
set -eu
umask 077
mkdir -p .local
evidence=$(mktemp -d .local/verify-ssh-approval.XXXXXX)
scratch=$(mktemp -d /tmp/ssh-approval-doctor.XXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
git rev-parse HEAD > "$evidence/revision"
git status --short > "$evidence/worktree"
mise exec -- go build -trimpath -o "$scratch/ssh-approval" ./cmd/ssh-approval
```

## Doctor

```sh
command -v git
command -v ssh
command -v ssh-keygen
test -x /usr/sbin/sshd || command -v sshd
mise exec -- go version > "$evidence/go-version"
git --version > "$evidence/git-version"
"$scratch/ssh-approval" version > "$evidence/version"
"$scratch/ssh-approval" --help > "$evidence/help"
grep -qx 'ssh-approval dev' "$evidence/version"
grep -q '^Usage: ssh-approval ' "$evidence/help"
```

这验证工具和命令入口。回环绑定、临时 SSH 登录和任务就绪由实际 Drive 验证。绑定被权限拒绝时保留报错，记录对应路径未验证。

## Drive

默认跑全部回环用例。如果只验证单项，在运行前把 `run_filter` 设为功能图里的值。将 `drive_status` 保留到 Cleanup，返回测试的原始退出码。

```sh
run_filter=${run_filter:-'^TestE2E'}
printf '%s\n' "$run_filter" > "$evidence/run-filter"
drive_status=0
mise exec -- go test -race -count=1 -timeout 120s -v ./cmd/ssh-approval \
  -run "$run_filter" > "$evidence/drive.log" 2>&1 || drive_status=$?
printf '%s\n' "$drive_status" > "$evidence/exit-code"
cat "$evidence/drive.log"
```

## Evidence

提交检出版本、运行筛选和退出码，以及执行到的测试名和[功能图](features/README.md)对应的用户行为。退出码为零时仍需核对日志确实包含所选用例。夹具从编译后的 CLI 采集退出码和输出，并核对两个模拟 agent 的签名计数、Git 提交签名与远端 HEAD、任务状态和资源回收。对外引用前按[安全边界](../../../SECURITY.md)脱敏，保留原始日志在 `.local/`。双机双向的 Bitwarden 人工允许、拒绝和现场清理由[项目工作流](../../../docs/workflow.md)另行验收。

## Cleanup

Go 测试自行关闭它启动的代理与进程，并移除自己在 `/tmp` 创建的目录。正常退出时由 OpenSSH 释放自己的转发 socket，生命周期用例会核对相应路径消失。异常中断后按本次测试实际记录的 PID、临时目录和任务归属检查残留，仅清理这次运行确认拥有的资源。

```sh
rm -rf -- "$scratch"
trap - EXIT
test -s "$evidence/drive.log"
test -f "$evidence/exit-code"
printf '%s\n' "$evidence"
exit "$drive_status"
```

## Helpers

直接使用[现有 Go 端到端夹具](../../../cmd/ssh-approval/e2e_test.go)。用 `/maintain-verification-skill` 随 CLI 的用户路径更新功能图。
