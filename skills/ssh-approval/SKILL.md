---
name: ssh-approval
description: >
  Use ssh-approval when the user requests SSH or Git signing via a trusted
  peer Mac's Bitwarden agent, or when an unattended local approval prompt is
  known to block SSH or Git.
---

# ssh-approval

1. Use the approver alias the user named, then fall back to the configured `SSH_APPROVAL_VIA` value, as `--via`. If neither is known, read only SSH host declarations and ask the user to confirm the restricted trigger alias, even if there is only one `approve-*` candidate.
2. Open with `ssh-approval open --via approver --host target` using the confirmed aliases. Keep the returned task ID for related commands. If the CLI is missing, report `brew install takboo/tap/ssh-approval` and stop.
3. Wrap the requested command with `ssh-approval run "$task_id" -- ssh target ...` or `ssh-approval run "$task_id" -- git ...`. For a requested jump route, preserve `ssh -J jump target ...` or the effective `ProxyJump` SSH configuration. The jump and target authenticate separately using the task agent. Inspect with `ssh-approval status "$task_id"`.
4. Stop on failure and report the original diagnostic. Authentication errors and exit codes alone leave the cause open. On refusal, timeout, or loss of the approver, keep the credential route and end the attempt. Close the task you opened with `ssh-approval close "$task_id"`.
