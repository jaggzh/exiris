# LEARNINGS.md — What We Learned Building `sb`

Written mid-development. Some of this is "I should have known," some is
"nobody tells you this," and some is honest regrets about time wasted.

---

## The sendmsg Trap

**The single biggest time sink.** After installing a seccomp filter with
`SECCOMP_RET_USER_NOTIF`, the filtered syscalls block until the supervisor
responds. We filtered `connect`, `sendto`, `sendmsg`, and `socket`.

The problem: we need to pass the seccomp notify fd from the child (where
the filter is installed) to the parent (the supervisor). The standard way
to pass fds between processes is SCM_RIGHTS, which uses `sendmsg()`. But
`sendmsg` was in our filter. The child's `sendmsg` would block waiting
for the supervisor to respond, but the supervisor was blocked waiting to
receive the fd. Deadlock.

We tried three approaches before finding the fix:

1. **SCM_RIGHTS on a socketpair** — deadlock. `sendmsg` is filtered.

2. **os.pipe() + pidfd_getfd()** — the child writes the fd *number* over
   a pipe (using `write()`, syscall 1, not filtered), and the parent uses
   `pidfd_getfd()` to duplicate it from the child's fd table. This
   *almost* worked, but the duplicated fd came back as something that
   wasn't a valid seccomp notify listener (ENOENT on first ioctl). Either
   `pidfd_getfd` doesn't properly duplicate seccomp notify fds, or there
   was a race with the child closing its copy.

3. **Remove sendmsg from the filter** — the actual fix. `sendmsg` with a
   destination address is rare in practice (programs use `connect` + `send`
   or `sendto`). Removing it from the BPF filter lets SCM_RIGHTS work
   normally, and we lose almost no monitoring capability.

**What I wish I'd known:** Think through the bootstrap problem *before*
writing the filter. Any syscall you filter will also affect your own setup
code that runs after the filter is installed. List every syscall your setup
sequence uses and make sure none of them are filtered.

Also: Python's `socket.sendall()` and `socket.recv()` use `sendto()` and
`recvfrom()` at the kernel level, not `write()` and `read()`. This burned
us when we thought switching from SCM_RIGHTS to writing raw bytes on a
socketpair would avoid the filter — it didn't, because the socket methods
still go through `sendto` (syscall 44).

---

## ctypes and libc.syscall Return Type

`ctypes` defaults function return types to `c_int` (32-bit). On x86_64,
`libc.syscall()` returns `long` (64-bit). Without setting
`libc.syscall.restype = ctypes.c_long`, returned fd values can get
silently truncated or sign-extended. This manifests as mysterious failures
where the fd "works" (it's a valid number) but doesn't point to what you
expect.

**Set restype on every libc function you call via ctypes.** Don't rely on
defaults.

---

## seccomp ioctl Numbers Encode Struct Sizes

The ioctl constants for seccomp-notify (`SECCOMP_IOCTL_NOTIF_RECV`,
`SECCOMP_IOCTL_NOTIF_SEND`) are not fixed values — they're computed from
the struct size using the `_IOWR` macro. If you hardcode `0xC0502100`
(which assumes `seccomp_notif` is 80 bytes), it will break on kernels
where the struct is a different size.

The fix: call `seccomp(SECCOMP_GET_NOTIF_SIZES)` at startup to get the
actual sizes, then compute the ioctl numbers dynamically with the
`_IOWR(type, nr, size)` formula:

```
ioctl_num = (3 << 30) | (size << 16) | (type << 8) | nr
```

This should be standard practice for any seccomp-notify code, but most
examples online hardcode the constants.

---

## Landlock and Non-Directory Paths

Landlock's `LANDLOCK_RULE_PATH_BENEATH` only supports certain access bits
for non-directory paths (files, devices, sockets). Specifically, files
only support: `EXECUTE`, `WRITE_FILE`, `READ_FILE`, and `TRUNCATE`.

If you pass directory-only bits like `MAKE_DIR`, `REMOVE_DIR`,
`MAKE_REG`, etc. for a file path, the kernel silently rejects the rule
(or ignores the unsupported bits — the behavior isn't well-documented).
The practical effect: `/dev/null` appeared to have a Landlock rule but
actually had none, so all access to it was denied.

**Fix:** `fstat()` the path before adding the rule. If it's not a
directory, mask the access bits to the file-applicable subset. Log a
debug message so you can see what's happening.

---

## Landlock Denies Your Own Target

When you apply Landlock with a deny-all catch-all (`path = "/",
access = "deny"`), the sandboxed process can't read *anything* not
explicitly allowed. That includes the script or binary you're trying to
exec. If your script lives in `/prj/myproject/` and that's not in
`allow_read`, `execvp` fails with EACCES on the shebang read.

The supervisor now auto-adds read access for the command's directory and
the working directory. This is pragmatic, but it means the sandbox is
slightly more permissive than the profile specifies. Users should be aware
that the cwd and command directory always get read access.

An alternative would be to require profiles to explicitly list the
command's directory. We decided against this because it makes the common
case (running a script from its own directory) needlessly fiddly, and the
error message when it fails ("Permission denied" from execvp) doesn't
obviously point at Landlock.

---

## Parent vs Child Confusion

In a seccomp-notify setup, only the **child** gets the seccomp filter.
Only the **parent** holds the notify fd and runs the supervision loop.
Landlock is also applied only in the child. The parent process is
completely unrestricted — it needs to be, because it does things like
read `/proc/<pid>/mem` to inspect sockaddr structures, write log files,
and spawn GUI dialogs.

This is worth keeping clear in your head because the fork creates two
copies of the same code, and it's easy to accidentally apply restrictions
to the wrong side. The sequence is: fork → child sets up Landlock → child
installs seccomp → child sends notify fd to parent → child execs →
parent enters notify loop.

---

## Things That Are Not Working Yet (as of this writing)

- **seccomp notify loop hasn't been tested end-to-end.** We fixed the fd
  passing (SCM_RIGHTS with sendmsg excluded from filter), but haven't yet
  confirmed that the parent receives and processes notifications. The
  `/dev/null` Landlock fix was also just applied. Next test will tell us.

- **TUI prompts** haven't been exercised. The code exists but the notify
  loop needs to actually fire first.

- **GUI prompts (yad/zenity)** — same, untested.

- **Overlay mode** — code exists, completely untested. Needs root.

- **Log file writing** — the parent writes logs, which should work since
  the parent isn't Landlock-restricted. But the log directory creation
  hasn't been verified in context.

---

## Regrets

1. **Should have started with a minimal filter.** The first BPF program
   filtered four syscalls. It should have filtered one (`connect`) and
   proven the notify loop works end-to-end before adding more. Each
   additional filtered syscall is another way to create bootstrap
   deadlocks.

2. **Should have tested on a real kernel immediately.** The development
   environment has kernel 4.4, which doesn't support seccomp-notify or
   Landlock. Every "fix" was written blind and tested by the user on
   their real system. A `Vagrantfile` or `Dockerfile` with a 6.x kernel
   would have saved hours.

3. **Underestimated the fd-passing problem.** What seemed like a one-liner
   (`send_fd()`) turned into three complete rewrites across different IPC
   mechanisms. The root issue (sendmsg in the filter) was conceptually
   simple but required understanding the interaction between multiple
   kernel subsystems (seccomp, unix sockets, BPF) to diagnose.

4. **The profile system was overdesigned early.** We built profile matching,
   aliases, cwd patterns, exe patterns, and TOML parsing before proving
   the core enforcement worked. Should have hardcoded a single config and
   gotten the sandbox functional first.

---

## What Went Well

- **Landlock + seccomp-notify as the architecture** was the right call.
  They're complementary (Landlock for fs, seccomp for network), both are
  invisible to the target process, both are thread-safe, and neither
  requires root for the basic case.

- **Ordered first-match-wins rules** for filesystem policy. Much more
  intuitive than separate allow/deny lists. You can express "deny
  /etc/shadow, allow /etc read-only" without ambiguity.

- **The overlay concept** for write capture. Even though it's not tested
  yet, the architecture (overlayfs upper layer captures writes, user can
  inspect and commit/discard) is sound and solves a real problem.

- **Debug logging at every step.** Every time we added a log line, it
  immediately helped diagnose the next problem. The temptation to keep
  things clean is wrong — in systems code, you can never have too much
  debug output.
