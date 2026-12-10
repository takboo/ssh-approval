# 凭据选择与拒绝

显式选中审批端密钥，模拟审批拒绝，并确认本地凭据和复用连接无法替代受控认证。

## Sub-features

- `reject-without-fallback` 验证拒绝及随后重新允许。
- `identity-policy` 验证磁盘私钥和外部连接复用受限。
- `key-selection` 验证多个候选密钥下按公开密钥选取。

## How to get to it (user POV)

- 通过 `open` 发起任务，在 `run TASK -- ssh target` 请求签名时拒绝或允许。
- 对有多把密钥的 agent，在回连或目标主机配置公开密钥 `IdentityFile` 与 `IdentitiesOnly yes`。
- Git 的 SSH 子进程复用同一任务的受控凭据路径。

## Driving it with Go E2E

前置条件是[夹具与 Doctor](../SKILL.md)正常。只用夹具提供的临时凭据和回环目标。

- 设 `run_filter='^TestE2E(ApproverRejectAndPolicyGuards|MultiKeyAgentSelection)$'`。确认审批端拒绝后退出非零且默认 agent 签名为零。重新允许后同一任务可用。
- 同组用例确认磁盘私钥和连接复用被策略拒绝，回连签名被拒绝时清理任务目录。
- 多密钥用例确认选定的密钥能在有限认证次数内成功，未列出的密钥不能接替。直接 SSH 与 Git SSH 包装均检查。

## Gotchas

- 模拟 agent 的允许或拒绝只证明本地路径。人工弹窗与真实 agent 的持久配置需要单独记录。
