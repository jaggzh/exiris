#!/usr/bin/env python3
"""
Test: Does applying Landlock before seccomp-notify break notifications?
This is the only remaining difference between the passing tests and sb-supervisor.

Run: python3 test-seccomp-landlock.py
"""

import ctypes
import ctypes.util
import fcntl
import os
import signal
import socket
import struct
import sys
import time

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.prctl.restype = ctypes.c_int

SYS_seccomp = 317
SYS_landlock_create = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict = 446

SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = (1 << 3)
SECCOMP_RET_USER_NOTIF = 0x7FC00000
SECCOMP_RET_ALLOW = 0x7FFF0000
PR_SET_NO_NEW_PRIVS = 38

BPF_LD = 0x00; BPF_W = 0x00; BPF_ABS = 0x20
BPF_JMP = 0x05; BPF_JEQ = 0x10; BPF_K = 0x00
BPF_RET = 0x06

NR_SOCKET  = 41
NR_CONNECT = 42
NR_SENDTO  = 44
AUDIT_ARCH_X86_64 = 0xC000003E

# Landlock constants
LANDLOCK_ACCESS_FS_EXECUTE   = 1 << 0
LANDLOCK_ACCESS_FS_WRITE     = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR  = 1 << 3
LANDLOCK_ACCESS_FS_REFER     = 1 << 13

LANDLOCK_READ = (LANDLOCK_ACCESS_FS_EXECUTE |
                 LANDLOCK_ACCESS_FS_READ_FILE |
                 LANDLOCK_ACCESS_FS_READ_DIR)

LANDLOCK_RULE_PATH_BENEATH = 1

class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]

class LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]

def _bpf(code, k, jt=0, jf=0):
    return struct.pack("HBBI", code, jt, jf, k)

def build_filter():
    insns = b""
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 4)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 5)
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 0)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, NR_CONNECT, 3, 0)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, NR_SENDTO, 2, 0)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, NR_SOCKET, 1, 0)
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)
    return insns

class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

SECCOMP_GET_NOTIF_SIZES = 3
class SeccompNotifSizes(ctypes.Structure):
    _fields_ = [
        ("seccomp_notif", ctypes.c_uint16),
        ("seccomp_notif_resp", ctypes.c_uint16),
        ("seccomp_data", ctypes.c_uint16),
    ]

sizes = SeccompNotifSizes()
ret = libc.syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, ctypes.byref(sizes))
SIZEOF_NOTIF = sizes.seccomp_notif if ret == 0 else 80
SIZEOF_RESP = sizes.seccomp_notif_resp if ret == 0 else 24

def make_ioctl_rw(size, typ, nr):
    return (3 << 30) | (size << 16) | (typ << 8) | nr

IOCTL_RECV = make_ioctl_rw(SIZEOF_NOTIF, 0x21, 0)
IOCTL_SEND = make_ioctl_rw(SIZEOF_RESP, 0x21, 1)

def send_fd(sock, fd):
    sock.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))])

def recv_fd(sock):
    msg, anc, _, _ = sock.recvmsg(1, socket.CMSG_LEN(struct.calcsize("i")))
    for level, typ, data in anc:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            return struct.unpack("i", data)[0]
    raise RuntimeError("No fd received")


def add_landlock_rule(ruleset_fd, path, access):
    """Add a Landlock path_beneath rule."""
    import stat as stat_mod
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError as e:
        print(f"  [landlock] can't open {path}: {e}", flush=True)
        return
    try:
        st = os.fstat(fd)
        # Mask to file-only bits for non-directories
        FILE_BITS = (LANDLOCK_ACCESS_FS_EXECUTE |
                     LANDLOCK_ACCESS_FS_WRITE |
                     LANDLOCK_ACCESS_FS_READ_FILE |
                     (1 << 14))  # TRUNCATE
        if not stat_mod.S_ISDIR(st.st_mode):
            access = access & FILE_BITS
            if access == 0:
                return

        beneath = LandlockPathBeneathAttr()
        beneath.allowed_access = access
        beneath.parent_fd = fd
        ret = libc.syscall(SYS_landlock_add_rule, ruleset_fd,
                           LANDLOCK_RULE_PATH_BENEATH,
                           ctypes.byref(beneath), 0)
        if ret < 0:
            errno = ctypes.get_errno()
            print(f"  [landlock] add_rule {path} failed: errno={errno}", flush=True)
    finally:
        os.close(fd)


def apply_landlock():
    """Apply Landlock restrictions matching sb-supervisor's test profile."""
    handled = LANDLOCK_READ | LANDLOCK_ACCESS_FS_WRITE | LANDLOCK_ACCESS_FS_REFER

    attr = LandlockRulesetAttr()
    attr.handled_access_fs = handled
    attr.handled_access_net = 0

    fd = libc.syscall(SYS_landlock_create, ctypes.byref(attr),
                      ctypes.sizeof(attr), 0)
    errno = ctypes.get_errno()
    if fd < 0:
        print(f"[landlock] create_ruleset failed: errno={errno}", flush=True)
        return False

    print(f"[landlock] ruleset_fd={fd}", flush=True)

    # Allow basic system paths
    for p in ["/usr", "/lib", "/lib64", "/etc", "/proc", "/tmp", "/dev"]:
        if os.path.exists(p):
            add_landlock_rule(fd, p, LANDLOCK_READ | LANDLOCK_ACCESS_FS_WRITE)

    # Allow cwd
    cwd = os.getcwd()
    add_landlock_rule(fd, cwd, LANDLOCK_READ)

    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

    ret = libc.syscall(SYS_landlock_restrict, fd, 0)
    errno = ctypes.get_errno()
    os.close(fd)

    if ret < 0:
        print(f"[landlock] restrict_self failed: errno={errno}", flush=True)
        return False

    print("[landlock] APPLIED", flush=True)
    return True


TEST_SCRIPT = """\
#!/bin/bash
echo "[bash] PID=$$"
python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(10)
try:
    s.connect(('1.1.1.1', 443))
    print('[py] connect OK', flush=True)
    s.close()
except PermissionError as e:
    print(f'[py] PermissionError: {e}', flush=True)
except Exception as e:
    print(f'[py] {type(e).__name__}: {e}', flush=True)
"
echo "[bash] Done"
"""


def run_test(name, use_landlock):
    print(f"\n{'='*60}")
    print(f"  {name}")
    print(f"  Landlock: {'YES' if use_landlock else 'NO'}")
    print(f"{'='*60}")

    script_path = "/tmp/sb-test-ll.sh"
    with open(script_path, "w") as f:
        f.write(TEST_SCRIPT)
    os.chmod(script_path, 0o755)

    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    pid = os.fork()
    if pid == 0:
        parent_sock.close()

        # Step 1: Landlock (if enabled)
        if use_landlock:
            apply_landlock()

        # Step 2: seccomp
        # NO_NEW_PRIVS may already be set by Landlock
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

        insns = build_filter()
        insns_buf = ctypes.create_string_buffer(insns, len(insns))
        prog = SockFprog()
        prog.len = len(insns) // 8
        prog.filter = ctypes.cast(insns_buf, ctypes.c_void_p).value

        notify_fd = libc.syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                                 SECCOMP_FILTER_FLAG_NEW_LISTENER,
                                 ctypes.byref(prog))
        errno = ctypes.get_errno()
        print(f"[child] seccomp: fd={notify_fd} errno={errno}", flush=True)

        if notify_fd < 0:
            print("[child] seccomp FAILED", flush=True)
            sys.exit(1)

        # Verify
        try:
            link = os.readlink(f"/proc/self/fd/{notify_fd}")
            print(f"[child] fd {notify_fd} -> {link}", flush=True)
        except:
            print(f"[child] can't readlink fd {notify_fd}", flush=True)

        send_fd(child_sock, notify_fd)
        ack = child_sock.recv(1)
        os.close(notify_fd)
        child_sock.close()

        print(f"[child] exec bash...", flush=True)
        sys.stdout.flush()
        os.execvp("bash", ["bash", script_path])
        sys.exit(127)

    else:
        child_sock.close()
        notify_fd = recv_fd(parent_sock)
        parent_sock.sendall(b"\x01")
        parent_sock.close()

        try:
            link = os.readlink(f"/proc/self/fd/{notify_fd}")
            print(f"[parent] fd {notify_fd} -> {link}", flush=True)
        except:
            pass

        print(f"[parent] notify_fd={notify_fd}, entering loop...", flush=True)

        nr_names = {NR_SOCKET: "socket", NR_CONNECT: "connect", NR_SENDTO: "sendto"}
        count = 0
        while True:
            buf = bytearray(SIZEOF_NOTIF)
            try:
                fcntl.ioctl(notify_fd, IOCTL_RECV, buf)
            except OSError as e:
                print(f"[parent] ioctl ended: {e} (after {count} notifs)", flush=True)
                break

            nid = struct.unpack_from("Q", buf, 0)[0]
            npid = struct.unpack_from("I", buf, 8)[0]
            nr = struct.unpack_from("i", buf, 16)[0]
            count += 1
            print(f"[parent] NOTIF #{count}: pid={npid} {nr_names.get(nr, str(nr))}", flush=True)

            resp = bytearray(SIZEOF_RESP)
            struct.pack_into("Q", resp, 0, nid)
            struct.pack_into("q", resp, 8, 0)
            struct.pack_into("I", resp, 16, 0)
            struct.pack_into("I", resp, 20, 1)
            try:
                fcntl.ioctl(notify_fd, IOCTL_SEND, resp)
            except OSError as e:
                print(f"[parent] SEND failed: {e}", flush=True)

        _, status = os.waitpid(pid, 0)
        ec = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
        print(f"[result] exit={ec} notifications={count}", flush=True)

        try: os.unlink(script_path)
        except: pass

        return count


def main():
    print(f"Kernel: ", end=""); sys.stdout.flush()
    os.system("uname -r")

    n1 = run_test("Without Landlock (baseline)", False)
    n2 = run_test("With Landlock (matches sb-supervisor)", True)

    print(f"\n{'='*60}")
    print(f"  RESULT")
    print(f"{'='*60}")
    print(f"  Without Landlock: {n1} notifications {'✓' if n1 > 0 else '✗'}")
    print(f"  With Landlock:    {n2} notifications {'✓' if n2 > 0 else '✗'}")
    if n1 > 0 and n2 == 0:
        print(f"\n  *** LANDLOCK BREAKS SECCOMP-NOTIFY ***")
    elif n1 > 0 and n2 > 0:
        print(f"\n  Both work — the bug in sb-supervisor is elsewhere.")
    else:
        print(f"\n  Unexpected result — investigate further.")


if __name__ == "__main__":
    main()
