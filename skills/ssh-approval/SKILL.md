---
name: ssh-approval
description: >-
  Request on-demand SSH or Git signing approval from a trusted peer Mac's
  Bitwarden SSH agent via the ssh-approval CLI. Use ONLY when unattended local
  SSH/Git signing fails, times out, or is locked, or when the user asks to
  approve SSH/Git authentication on another Mac. Do not use for normal local
  SSH/Git operations that succeed or for non-SSH credentials.
---

# ssh-approval

Use `ssh-approval` to run SSH or Git commands on an unattended Mac while the human approves the SSH signature on another trusted Mac's Bitwarden SSH agent.

## When to Use

- **Use** when a local `ssh` or Git-over-SSH command fails or hangs because no human is at this Mac to approve Bitwarden (e.g., `sign_and_send_pubkey: signing failed`, `Permission denied (publickey)`, or locked local agent), **or** when the user explicitly asks to approve SSH/Git via another Mac.
- **Do NOT use** when normal local `ssh`/`git` already succeeds, for purely local Git commands (`git status`, `git diff`, `git commit`), or for non-SSH auth (HTTPS tokens, API keys, `sudo`).

## 1. Discover `--via` Safely (Read-Only)

Resolve the restricted trigger alias in this order (never read or print private key files):

1. Use `$SSH_APPROVAL_VIA` if set and non-empty.
2. Otherwise scan `Host` aliases matching `approve-*` in `~/.ssh/config` and `~/.ssh/config.d/*.conf`:
   ```sh
   grep -Eh '^Host[[:space:]]+approve-' ~/.ssh/config ~/.ssh/config.d/*.conf 2>/dev/null
   ```
   - If exactly one `approve-*` alias exists, use it.
   - If none or multiple exist, ask the user which `--via <alias>` to use.
3. If `ssh-approval` is not installed, tell the user to install it with `brew install takboo/tap/ssh-approval` and stop.

## 2. Task Lifecycle

```sh
task_id=$(ssh-approval open --via <approver-alias> --host <target-host>)
ssh-approval run "$task_id" -- <git-or-ssh-command>
ssh-approval close "$task_id"
```

- **Reuse one task**: Run multiple related `git`/`ssh` commands in the same task with the same `task_id` rather than calling `open` repeatedly.
- **Check state without renewing TTL**: Use `ssh-approval status "$task_id"` (or `--json`). Tasks expire strictly after their hard TTL (default 30m; shorten with `--ttl` if desired) and never auto-renew.
- **Always close**: Run `ssh-approval close "$task_id"` when finished or on error (closing is idempotent).

## 3. Hard Stop Rules & Troubleshooting

- **Human denial (`255` / `128`)**: If the approver rejects the signature or the task fails auth, **stop immediately and report the failure**. Never retry in a loop and never fall back to local agents, disk private keys, or ControlMaster sessions.
- **Multi-key `MaxAuthTries` failure**: If the target rejects with `Too many authentication failures`, advise pinning `IdentityFile <key.pub>` and `IdentitiesOnly yes` for `<target-host>` in `~/.ssh/config` (never point `IdentityFile` at a disk private key for Bitwarden-backed targets).
