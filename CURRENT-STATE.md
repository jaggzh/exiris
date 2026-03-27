# Current State — 2026-03-25

## What works

**Filesystem sandboxing (Landlock)** — fully functional.

- Ordered first-match-wins rules: `deny`, `ro`, `rw`
- Deny-before-allow rule ordering works (e.g., deny `/etc/shadow` before allowing `/etc` as ro)
- Auto-allows the target command's directory and cwd for read access
- File vs directory access bits handled correctly (file-only bits masked for non-directories)
- Catch-all `path = "/"` / `access = "deny"` provides whitelist mode
- Test results (6/6 pass):
  - Write to allowed `/tmp` path: ✓
  - Read `/etc/passwd`: ✓
  - Write to ro dir `/etc`: correctly denied ✓
  - Read `/etc/shadow` (denied by rule order): correctly denied ✓
  - Write to unruled `/opt`: correctly denied ✓
  - Read `/usr/bin`: ✓

**Profile system** — functional.

- TOML profiles in `~/.config/sb/profiles/`
- `sb manage list|create|edit|test|log`
- Auto-profile selection by cwd/exe regex patterns, with confirmation prompt
- Explicit `--profile` / `-p` flag
- Alias matching
- `--dry-run` shows resolved config as JSON

**seccomp-notify mechanism** — verified working on kernel 6.12.

- BPF filter installs correctly (Seccomp: 2, Seccomp_filters: 1 in `/proc/self/status`)
- Notify fd is `anon_inode:seccomp notify`, correctly transferred via SCM_RIGHTS
- Notifications received across `exec()` — the kernel delivers them to the parent supervisor
- Tested on: Debian 13 (trixie), kernel 6.12.57+deb13-amd64, unprivileged user (uid=1000)

Test output confirming cross-exec notification delivery:
```
[child] fd 3 -> anon_inode:seccomp notify
[child] Seccomp: 2 / Seccomp_filters: 1
[child] About to exec /tmp/sb-test-helper.py...
[helper] Seccomp: 2 / Seccomp_filters: 1
[helper] About to call connect('1.1.1.1', 443)...
[parent] *** NOTIFICATION #1: pid=1580927 syscall=42 ***
[parent] Sent ALLOW
[helper] connect() SUCCEEDED in 0.018s
[result] *** SECCOMP-NOTIFY WORKS ACROSS EXEC ***
```

## What doesn't work yet

**MOST** Network interception and prompting for rules IS actually working right now, but see Known issues and gaps below.

**Network interception in sb-supervisor** — seccomp-notify works in isolation (standalone tests pass), but the full sb-supervisor does not receive notifications from the sandboxed process. The child runs freely and exits before the supervisor's `ioctl(RECV)` returns anything (it gets ENOENT = child already exited, no pending notifications).

The isolated tests prove the kernel mechanism is sound. The remaining bug is in how sb-supervisor specifically sets up the filter or notify loop — likely a subtle difference from the working tests (interaction with Landlock setup, fork/exec ordering, or the combined BPF filter targeting multiple syscalls vs the test's single-syscall filter). This is the primary blocker.

**Overlay filesystem** — code is written but untested. Requires root for the overlayfs mount. Architecture is: mount overlay, drop privs, exec child in the overlay, report captured writes after exit, optionally commit.

**GUI prompts (yad/zenity)** — code is written, untested (can't test until network interception works).

**TUI prompts** — same, untested.

**Logging** — log directory creation works, but no network events have been logged yet since interception isn't reaching the supervisor.

## Known issues and gaps

- **DNS opacity**: sb sees IP addresses, not hostnames. Reverse DNS lookup is attempted in the prompt dialog for context, but matching rules against hostnames requires DNS-level interception (not yet implemented). Workaround: use OpenSnitch alongside sb for DNS-level visibility.
- **Filesystem deny logging**: Landlock silently returns EACCES. To see what was denied, run with `strace -e trace=open,openat` alongside sb, or use auditd (requires root). Future: fanotify integration.
- **sendmsg not filtered**: removed from the BPF filter to enable SCM_RIGHTS fd passing during setup. Programs using `sendmsg` with `msg_name` for network I/O (rare) won't be intercepted. Nearly all programs use `connect()` + `send()` or `sendto()`.
- **Landlock errno 77 on /dev/stdout, /dev/stderr**: these are symlinks to `/proc/self/fd/N` which Landlock can't add rules for (ENOTSUP). Not harmful — stdout/stderr still work because the underlying fd is already open.

## Architecture notes

- `sb` (launcher): profile resolution, argument parsing, config assembly. Pure Python, no privileged ops.
- `sb-supervisor` (enforcement): fork/exec, Landlock setup, seccomp filter install, notification loop, user prompting. Runs as the parent process supervising the sandboxed child.
- Filesystem: Landlock LSM (kernel 5.13+). Zero overhead, invisible to the process, thread-safe, survives exec.
- Network: seccomp with `SECCOMP_RET_USER_NOTIF` (kernel 5.9+). Pauses the syscall mid-flight, notifies the supervisor, waits for verdict. The supervisor prompts the user and allows or denies.
- BPF filter targets: `socket(41)` for SOCK_RAW detection, `connect(42)` for TCP, `sendto(44)` for UDP.
- fd passing: SCM_RIGHTS over a Unix socketpair. Works because `sendmsg` is intentionally excluded from the BPF filter.

## Next steps

1. Fix the supervisor notify loop (the only remaining blocker for functional network interception)
2. Validate TUI and GUI prompting
3. Add `-v` / `-vv` verbosity levels
4. Test overlay mode with sudo
5. Add fs access logging specifiers (`ro`, `rwL`, `rLwL`, etc.)
6. Interactive fs rule modification during deny events
