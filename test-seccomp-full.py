#!/usr/bin/env python3
"""
Test seccomp-notify with the FULL sb filter (socket+connect+sendto)
and exec to bash running a script. This replicates exactly what
sb-supervisor does.

Run: python3 test-seccomp-full.py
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

def _bpf(code, k, jt=0, jf=0):
    return struct.pack("HBBI", code, jt, jf, k)

def build_filter_connect_only():
    """Same as test-seccomp-exec: only connect."""
    insns = b""
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 4)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 2)
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 0)
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, NR_CONNECT, 1, 0)
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)
    return insns

def build_filter_full():
    """Same as sb-supervisor: socket+connect+sendto."""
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


# Create test script for bash to run
TEST_SCRIPT = """\
#!/bin/bash
echo "[bash] PID=$$"
echo "[bash] About to run python3..."
python3 -c "
import socket, sys, time
print('[py] About to socket()+connect()...', flush=True)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(10)
try:
    s.connect(('1.1.1.1', 443))
    print('[py] connect SUCCEEDED', flush=True)
    s.close()
except PermissionError as e:
    print(f'[py] connect PermissionError: {e}', flush=True)
except Exception as e:
    print(f'[py] connect {type(e).__name__}: {e}', flush=True)
"
echo "[bash] Done"
"""


def run_test(name, filter_builder, exec_cmd):
    """Run one test variant."""
    print(f"\n{'='*60}")
    print(f"  TEST: {name}")
    print(f"  Filter: {filter_builder.__name__}")
    print(f"  Exec: {exec_cmd}")
    print(f"{'='*60}")

    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    pid = os.fork()
    if pid == 0:
        parent_sock.close()

        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

        insns = filter_builder()
        insns_buf = ctypes.create_string_buffer(insns, len(insns))
        prog = SockFprog()
        prog.len = len(insns) // 8
        prog.filter = ctypes.cast(insns_buf, ctypes.c_void_p).value

        notify_fd = libc.syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                                 SECCOMP_FILTER_FLAG_NEW_LISTENER,
                                 ctypes.byref(prog))
        if notify_fd < 0:
            print(f"[child] seccomp FAILED: errno={ctypes.get_errno()}", flush=True)
            sys.exit(1)
        print(f"[child] seccomp installed, notify_fd={notify_fd}", flush=True)

        send_fd(child_sock, notify_fd)
        ack = child_sock.recv(1)

        os.close(notify_fd)
        child_sock.close()

        print(f"[child] exec: {exec_cmd}", flush=True)
        sys.stdout.flush()
        sys.stderr.flush()
        os.execvp(exec_cmd[0], exec_cmd)
        sys.exit(127)

    else:
        child_sock.close()

        notify_fd = recv_fd(parent_sock)
        parent_sock.sendall(b"\x01")
        parent_sock.close()

        print(f"[parent] notify_fd={notify_fd}, entering loop...", flush=True)

        nr_names = {NR_SOCKET: "socket", NR_CONNECT: "connect", NR_SENDTO: "sendto"}
        count = 0
        while True:
            buf = bytearray(SIZEOF_NOTIF)
            try:
                fcntl.ioctl(notify_fd, IOCTL_RECV, buf)
            except OSError as e:
                print(f"[parent] ioctl ended: {e} (after {count} notifications)", flush=True)
                break

            notif_id = struct.unpack_from("Q", buf, 0)[0]
            notif_pid = struct.unpack_from("I", buf, 8)[0]
            nr = struct.unpack_from("i", buf, 16)[0]
            count += 1

            print(f"[parent] NOTIF #{count}: pid={notif_pid} "
                  f"syscall={nr_names.get(nr, str(nr))}", flush=True)

            resp = bytearray(SIZEOF_RESP)
            struct.pack_into("Q", resp, 0, notif_id)
            struct.pack_into("q", resp, 8, 0)
            struct.pack_into("I", resp, 16, 0)
            struct.pack_into("I", resp, 20, 1)  # CONTINUE
            try:
                fcntl.ioctl(notify_fd, IOCTL_SEND, resp)
            except OSError as e:
                print(f"[parent] SEND failed: {e}", flush=True)

        _, status = os.waitpid(pid, 0)
        exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
        print(f"[result] exit={exit_code} notifications={count}", flush=True)
        return count


def main():
    print(f"Kernel: ", end=""); sys.stdout.flush()
    os.system("uname -r")

    # Write test script
    script_path = "/tmp/sb-test-script.sh"
    with open(script_path, "w") as f:
        f.write(TEST_SCRIPT)
    os.chmod(script_path, 0o755)

    helper_path = "/tmp/sb-test-connect.py"
    with open(helper_path, "w") as f:
        f.write("""\
#!/usr/bin/env python3
import socket, sys, time
print('[helper] calling connect...', flush=True)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(10)
try:
    s.connect(('1.1.1.1', 443))
    print('[helper] OK', flush=True)
    s.close()
except PermissionError as e:
    print(f'[helper] PermissionError: {e}', flush=True)
except Exception as e:
    print(f'[helper] {type(e).__name__}: {e}', flush=True)
""")
    os.chmod(helper_path, 0o755)

    # Test A: connect-only filter, exec to python3 helper (known working)
    n1 = run_test(
        "connect-only filter → exec python3 helper",
        build_filter_connect_only,
        ["python3", helper_path]
    )

    # Test B: FULL filter (socket+connect+sendto), exec to python3 helper
    n2 = run_test(
        "FULL filter (socket+connect+sendto) → exec python3 helper",
        build_filter_full,
        ["python3", helper_path]
    )

    # Test C: connect-only filter, exec to bash script
    n3 = run_test(
        "connect-only filter → exec bash script",
        build_filter_connect_only,
        ["bash", script_path]
    )

    # Test D: FULL filter, exec to bash script (same as sb-supervisor)
    n4 = run_test(
        "FULL filter → exec bash script (matches sb-supervisor)",
        build_filter_full,
        ["bash", script_path]
    )

    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  A) connect-only → python3:  {n1} notifications {'✓' if n1 > 0 else '✗'}")
    print(f"  B) full filter  → python3:  {n2} notifications {'✓' if n2 > 0 else '✗'}")
    print(f"  C) connect-only → bash:     {n3} notifications {'✓' if n3 > 0 else '✗'}")
    print(f"  D) full filter  → bash:     {n4} notifications {'✓' if n4 > 0 else '✗'}")

    # Cleanup
    for p in [script_path, helper_path]:
        try: os.unlink(p)
        except: pass


if __name__ == "__main__":
    main()
