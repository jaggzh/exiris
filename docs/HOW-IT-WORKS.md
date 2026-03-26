# HOW-IT-WORKS.md — Architecture & Mechanism Guide

Brief and intentionally non-exhaustive. Things are still changing.

---

## The Big Picture

`sb` is a supervisor that wraps a target program with two kernel
enforcement mechanisms:

- **Landlock** restricts filesystem access (which dirs can be read/written)
- **seccomp-notify** intercepts network syscalls so the supervisor can
  allow, deny, or prompt the user before the syscall completes

The target program doesn't know it's sandboxed. There's no ptrace, no
LD_PRELOAD, no container. The kernel silently enforces the restrictions.

---

## Process Model

```
   sb (launcher)
     │
     │  reads profile, builds config
     │
     └─── exec ──► sb-supervisor
                      │
                      │  sets up overlay (if enabled, needs root)
                      │  creates socketpair for fd passing
                      │
                      ├── fork ──► CHILD
                      │              │
                      │              ├─ Landlock (kernel enforces fs rules)
                      │              ├─ seccomp filter installed
                      │              │    connect/sendto/socket → USER_NOTIF
                      │              │    everything else → ALLOW
                      │              ├─ sends notify fd to parent (SCM_RIGHTS)
                      │              ├─ waits for ack
                      │              └─ execvp(target program)
                      │
                      └── PARENT (supervisor loop)
                           │
                           ├─ receives notify fd
                           └─ enters ioctl loop:
                                recv notification
                                inspect syscall args
                                check rules / prompt user
                                send allow/deny response
```

The parent is unrestricted — no Landlock, no seccomp. It needs full
access to `/proc`, the filesystem (for logs), and the display (for
GUI prompts).

---

## How seccomp-notify Works (the core mechanism)

This is the part that may be unfamiliar. Normal seccomp kills or rejects
syscalls. `SECCOMP_RET_USER_NOTIF` is different — it **pauses** the
syscall mid-flight and sends a notification to a supervisor process.

The sequence for a single intercepted `connect()` call:

```
Target process                    Supervisor (parent)
─────────────                    ──────────────────
calls connect(fd, addr, len)
  │
  ├─ kernel matches BPF filter
  ├─ syscall is PAUSED
  ├─ notification queued ───────► ioctl(NOTIF_RECV) returns
  │                                │
  │   (process is frozen here,     ├─ reads /proc/pid/mem to get
  │    the connect() hasn't        │   the sockaddr (IP + port)
  │    happened yet — no           │
  │    timeout is running)         ├─ checks profile rules
  │                                │
  │                                ├─ if no rule matches:
  │                                │   show TUI/GUI prompt
  │                                │   (target stays frozen)
  │                                │
  │                                ├─ user decides allow/deny
  │                                │
  │                                └─ ioctl(NOTIF_SEND, response)
  │                                     │
  ◄─────────────────────────────────────┘
  │
  ├─ if CONTINUE: syscall executes normally
  │   connect() returns 0 (or normal error)
  │
  └─ if EACCES: syscall returns -1, errno=EACCES
     connect() fails with Permission denied
```

Key points:
- The target process is genuinely suspended at the kernel level.
  Application-level timeouts haven't started because `connect()` hasn't
  returned yet.
- The supervisor reads the target's memory directly via `/proc/pid/mem`
  to inspect syscall arguments (e.g., the destination IP address).
- The supervisor responds with either CONTINUE (let the syscall proceed)
  or an error code (fail the syscall with that errno).

The BPF filter (function `build_seccomp_filter` in sb-supervisor) is a
small program that runs in the kernel on every syscall. It checks the
syscall number and returns USER_NOTIF for the ones we care about, ALLOW
for everything else.

Relevant code: `build_seccomp_filter()`, `install_seccomp_filter()`,
`run_notify_loop()` in sb-supervisor.

---

## How Landlock Works

Landlock is simpler. Before exec, the child:

1. Creates a ruleset describing what access types it governs
2. Adds rules granting specific access to specific directory trees
3. Calls `landlock_restrict_self()` to activate

After that, any access not explicitly granted is denied with EACCES.
There's no notification, no supervisor involvement, no way to modify
the rules after activation. It's purely enforcement.

The ordered-rules system in the profile is a *sb* concept, not a
Landlock one. sb processes the rules top-down (first match wins) and
translates them into the flat set of Landlock path rules. The
deny-all catch-all at the end works by simply not granting access to
the root directory.

Relevant code: `setup_landlock()`, `process_fs_rules()`,
`_add_landlock_rule()` in sb-supervisor.

---

## The fd Passing Problem

The seccomp notify fd is created in the child (because the child is the
one installing the filter), but the parent needs it (to supervise).
We use SCM_RIGHTS over a Unix socketpair to transfer the fd.

This only works because `sendmsg` is NOT in our seccomp filter. If it
were, the child's sendmsg would block waiting for the supervisor to
respond, but the supervisor would be blocked waiting to receive the fd.
See LEARNINGS.md for the full story.

Relevant code: `send_fd()`, `recv_fd()`, and the fork section in
`main()`.

---

## Profile Resolution

`sb` (the launcher) resolves which profile to apply:

1. Explicit: `--profile NAME` → look up by filename or alias
2. Auto: resolve target exe (which + realpath), match against
   `exe_patterns` and `cwd_patterns` in all profiles
3. Default: deny-all-network, read-only-system-dirs

Multiple matches → error, user must be explicit.
Auto-match → confirmation prompt (skip with `--force`).

Relevant code: `resolve_profile()`, `find_profiles_auto()`,
`resolve_target_exes()` in sb.

---

## Overlay Mode (sketch, not yet functional)

When `overlay = true` in a profile, the supervisor mounts an overlayfs
before forking:

- **lower:** the real filesystem directories marked `rw`
- **upper:** a scratch directory (writes land here)
- **merged:** what the child sees

The child reads from the real fs but writes go to the scratch layer.
After exit, the supervisor lists what was written and asks whether to
commit (copy to real fs) or discard.

This needs root for the `mount` call. The supervisor does the mount,
then drops privileges before forking.

Relevant code: `OverlayMount` class in sb-supervisor.
