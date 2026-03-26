# VULN-PROBLEMS.md — Known Vulnerabilities, Weaknesses, and Issues

Categorized by severity. This is a living document — items should be
resolved and removed, or moved to a "resolved" section, not just left
here forever.

---

## Security Vulnerabilities

### V1: sendmsg is not filtered

**Severity: Medium**
**Status: Accepted tradeoff**

`sendmsg` (syscall 46) is excluded from the seccomp BPF filter to allow
SCM_RIGHTS fd passing during supervisor setup. This means a sandboxed
program could use `sendmsg` with `msg_name` set to send UDP datagrams
(or other connectionless traffic) without the supervisor seeing it.

In practice, this is low risk: virtually all outbound network I/O goes
through `connect()` (TCP) or `sendto()` (UDP), both of which are filtered.
The `sendmsg`-with-destination pattern is mainly used for multicast, some
raw socket operations, and ancillary data — all uncommon for the typical
"untrusted pip package" threat model.

**To resolve:** Restructure the fd passing to not need sendmsg at all.
Options include: pre-fork filter installation (parent gets listener fd
before fork, but then parent is also filtered — would need to unfilter
self somehow), or a dedicated helper process that isn't under the filter.

---

### V2: seccomp-notify TOCTOU

**Severity: Low (for our threat model)**
**Status: Accepted, inherent to seccomp-notify**

When the supervisor reads the target process's memory (via `/proc/pid/mem`)
to inspect a `connect()` sockaddr, there's a time-of-check-to-time-of-use
window. A multithreaded program could change the sockaddr between when the
supervisor reads it and when the syscall actually executes (after the
supervisor allows it).

This is a known limitation of seccomp-notify, documented by the kernel
developers. It makes seccomp-notify unsuitable as a security boundary
against adversarial code that actively tries to bypass it. For our use
case (monitoring untrusted-but-not-adversarial packages, catching
telemetry, protecting against supply chain compromise where the attacker
doesn't know they're sandboxed), this is acceptable.

**To resolve:** Not fully resolvable with seccomp-notify. Would require
switching to a network namespace + nftables/NFQUEUE approach for
network enforcement, using seccomp-notify only for monitoring/logging.

---

### V3: DNS leakage

**Severity: Medium**
**Status: Known gap**

The supervisor sees raw IP addresses in `connect()` calls, not hostnames.
DNS resolution itself (UDP to port 53 or via the system resolver) goes
through `sendto()` and is technically intercepted, but the supervisor
doesn't parse DNS wire format to map queries to the IPs that appear in
subsequent `connect()` calls.

This means: (a) DNS queries are a data leak even if the subsequent
connection is blocked (the resolver learns what hostname was queried),
and (b) the supervisor can't display human-readable hostnames in prompts
(it does a best-effort reverse DNS lookup, but that's unreliable).

**To resolve (options):**
- Parse DNS query/response traffic in `sendto()` for port 53.
  Non-trivial, requires DNS wire format parsing, and doesn't catch
  DNS-over-HTTPS or DNS-over-TLS.
- Run a local DNS proxy within the sandbox's network namespace (e.g.
  `dnsproxy`) that logs and optionally filters queries. Feature flag:
  `dns_proxy = true` in profile.
- Rely on OpenSnitch at the system level for DNS visibility (current
  pragmatic recommendation).

---

### V4: Filesystem deny is silent

**Severity: Low**
**Status: Known limitation**

When Landlock denies a filesystem operation, the target process gets
`EACCES` but the supervisor has no way to know it happened. Landlock
doesn't have a notification mechanism — it's a pure enforcement LSM.

This means users can't see what's being denied in real-time (unlike
network, where we can prompt). They must either run with `strace` to
observe denials, check auditd logs (requires root), or use
trial-and-error.

**To resolve (options):**
- Use `fanotify` with `FAN_ACCESS_PERM` for directories where we want
  interactive allow/deny. Requires `CAP_SYS_ADMIN`.
- Use `audit` subsystem to log Landlock denials. Requires root.
- Accept that fs policy is configure-then-run, not interactive. Focus
  development effort on making the "first run" experience good (e.g.
  `--discover` mode that runs permissively and logs all access for
  profile generation).

---

## Non-Security Issues

### P1: No per-interpreter script granularity

**Status: By design, but worth noting**

When sandboxing `python3 myscript.py`, the seccomp filter applies to the
`python3` process, not to `myscript.py` specifically. This is actually
correct for sb's model (profiles are per-project, not per-binary), but
it means you can't have different network rules for different Python
scripts running under the same interpreter in the same sandbox session.

This is the same issue that makes OpenSnitch impractical for interpreted
languages — but sb sidesteps it by tying profiles to project
context (cwd, aliases) rather than binary path.

---

### P2: Landlock works on directory hierarchies, not individual files

**Status: Kernel limitation**

You can't say "allow write to `/tmp/foo.txt` but deny `/tmp/bar.txt`."
Landlock grants/denies at the directory level. The `deny` rules in
profiles work by simply not granting access to those subtrees, but
fine-grained file-level control isn't possible.

Workaround: use subdirectories. Instead of allowing `/tmp` and denying
specific files, create `/tmp/sb-myproject/` and only allow that.

---

### P3: Profile auto-selection needs more testing

**Status: Implemented but lightly tested**

The cwd_patterns / exe_patterns matching works in theory but edge cases
are likely: symlinks, sshfs mounts, realpath resolution across different
mount points. The `--force` flag exists to skip confirmation, but the
matching logic itself may produce surprising results.

The current recommendation is to use explicit `--profile` until the
auto-matching is proven reliable.

---

### P4: Overlay mode untested

**Status: Code exists, zero testing**

The OverlayFS integration (mount overlay → capture writes → inspect →
commit/discard) has been written but never executed. Known gaps:

- Needs root for the mount syscall. The supervisor escalates but the
  priv-drop sequence hasn't been tested.
- The overlay mount makes the merged view available but the child
  doesn't actually chroot or bind-mount into it — it just sets an
  env var. A proper implementation needs mount namespace isolation.
- Overlay commit copies files from upper to real fs, but doesn't
  handle deleted files (whiteout entries) or permission changes.

---

### P5: No signal handling during TUI prompts

**Status: Potential issue**

When the supervisor shows a TUI prompt (reading from stdin), SIGINT
(Ctrl+C) handling may be inconsistent. The supervisor forwards SIGINT
to the child, but if the user is at a prompt, they probably want to
cancel the prompt, not kill the child. The interaction between the
prompt's `input()` call, the SIGINT handler, and the child process
needs thought.

---

### P6: SECCOMP_USER_NOTIF_FLAG_CONTINUE availability

**Status: Needs verification**

The supervisor sets flag=1 (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`) in the
response to allow a syscall to proceed. This flag was added in kernel
5.5. If it's not supported, allowed syscalls would fail instead of
proceeding. We should check for this at startup and fail clearly rather
than producing mysterious EINVAL errors on every allowed call.

---

## Sacrifices and Reasoning

### S1: No sendmsg filtering (see V1)
Sacrificed to make fd passing work. Acceptable because sendmsg with
destinations is rare in practice. Will revisit once core functionality
is stable.

### S2: Python for the supervisor
The supervisor (hot path: ioctl loop, /proc/pid/mem reads, prompt
dispatch) is in Python. This adds ~30ms startup overhead and higher
memory usage vs C/Rust. Acceptable for a prototype and for monitoring
use cases. Should be ported to Rust or C for production use, especially
if people want to run sb on latency-sensitive workloads or leave it on
permanently.

### S3: cwd and command dir are always readable
The supervisor auto-grants read access to the working directory and the
command's directory. This is a convenience trade: without it, every
profile must explicitly list the script's location, and the error
message when it's missing is opaque. The downside is that the sandbox is
slightly more permissive than the profile says. Documented in
LEARNINGS.md.
