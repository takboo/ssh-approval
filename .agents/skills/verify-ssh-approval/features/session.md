# 任务发起与命令运行

执行端发起任务，审批端回连。用户用任务 ID 发起多次 SSH 认证并签署 Git 提交，最后关闭任务。

## Sub-features

- `open-callback` 通过受限触发得到可用的任务。
- `run-ssh` 用同一任务执行多个 SSH 命令。
- `run-git-ssh` 让 Git 通过任务 agent 查询远端 HEAD。
- `run-git-sign` 用任务 agent 签署提交，验证签名。

## How to get to it (user POV)

- `ssh-approval open --via approver --host target`。
- `ssh-approval run TASK -- ssh target echo ok`。
- `ssh-approval run TASK -- git ls-remote git@target:owner/repo.git HEAD` 由 Git 使用包装后的 SSH 命令。
- 配置 Git 的 SSH 签名公开密钥后，用 `ssh-approval run TASK -- git commit -S` 签署提交。

## Driving it with Go E2E

前置条件是[夹具与 Doctor](../SKILL.md)正常。夹具补入私有配置和状态目录参数，`TASK` 使用本次 `open` 返回值。

- 设 `run_filter='^TestE2EOpenRunClose$'`。确认 `open` 返回任务 ID，回连产生任务专属 socket，审批 agent 签名。
- 同一用例检查两次直接 SSH 分别输出 `ok1`、`ok2`。
- 夹具启动真实 Git 命令。`git commit -S` 通过任务代理签名，临时 allowed-signers 文件随后验证该提交。`git ls-remote` 经目标夹具的 SSH 返回同一提交的 HEAD。各步均核对审批 agent 签名，执行端默认 agent 签名计数始终为零。

## Gotchas

- Git 提交和远端查询都用回环夹具的临时仓库，签名验证用夹具生成的公钥。实际代码托管服务需要独立的实机验收记录。
