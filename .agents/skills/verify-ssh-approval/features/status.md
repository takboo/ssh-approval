# 查看任务状态

用户可从文字或 JSON 查询任务状态、可用性、剩余时间和到期时间。

## Sub-features

- `status-ready` 显示可用任务和有效 TTL。
- `status-unavailable` 显示断线时的不可用原因。
- `status-absent` 在关闭、到期或回连被回收后返回不存在。

## How to get to it (user POV)

- `ssh-approval status TASK`。
- `ssh-approval status TASK --json`。

## Driving it with Go E2E

前置条件是[夹具与 Doctor](../SKILL.md)正常。

- 设 `run_filter='^TestE2EStatus$'`。确认文本与 JSON 都给出 `available=true` 和同一到期时间。查询不引发签名、续期或内部路径泄漏。
- 同一组用例确认探测到审批 agent 断线时，任务尚在也会返回带原因的 `available=false` JSON 和退出码 1。
- 显式关闭、到期或回连资源收回后，查询返回退出码 1，标准错误提示已关闭或不存在。日志需出现三个对应的子用例。

## Gotchas

- 关闭后没有任务记录时，`--json` 的标准输出为空。记录仍在但不可用时，`--json` 可以输出结构化原因。
