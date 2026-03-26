#!/usr/bin/env python3
"""
Minimal seccomp-notify test. No Landlock, no profiles, no complexity.
Tests whether USER_NOTIF actually works on this kernel.

Run: python3 test-seccomp-notify.py

Expected output if working:
  [parent] Received notification! syscall=42 pid=XXXXX
  [parent] Sending ALLOW response
  [child] connect() returned: 0 (or a timeout/connection error, but NOT instant)

If broken, you'll see the child complete instantly with no parent notification.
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

# BPF opcodes
BPF_LD = 0x00; BPF_W = 0x00; BPF_ABS = 0x20
BPF_JMP = 0x05; BPF_JEQ = 0x10; BPF_K = 0x00
BPF_RET = 0x06

NR_CONNECT = 42
AUDIT_ARCH_X86_64 = 0xC000003E

def _bpf(code, k, jt=0, jf=0):
    return struct.pack("HBBI", code, jt, jf, k)

def build_filter():
    """Minimal filter: intercept ONLY connect(), allow everything else."""
    insns = b""
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 4)              # load arch
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 2)  # if x86_64 continue, else skip to allow
    insns += _bpf(BPF_LD | BPF_W | BPF_ABS, 0)              # load syscall nr
    insns += _bpf(BPF_JMP | BPF_JEQ | BPF_K, NR_CONNECT, 1, 0)  # if connect, goto notif
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)        # allow
    insns += _bpf(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)   # notify
    return insns

class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

# Query notification struct sizes
class SeccompNotifSizes(ctypes.Structure):
    _fields_ = [
        ("seccomp_notif", ctypes.c_uint16),
        ("seccomp_notif_resp", ctypes.c_uint16),
        ("seccomp_data", ctypes.c_uint16),
    ]

SECCOMP_GET_NOTIF_SIZES = 3
sizes = SeccompNotifSizes()
ret = libc.syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, ctypes.byref(sizes))
if ret == 0:
    SIZEOF_NOTIF = sizes.seccomp_notif
    SIZEOF_RESP = sizes.seccomp_notif_resp
    print(f"[info] Kernel notif sizes: notif={SIZEOF_NOTIF} resp={SIZEOF_RESP}")
else:
    SIZEOF_NOTIF = 80
    SIZEOF_RESP = 24
    print(f"[info] Using default sizes: notif={SIZEOF_NOTIF} resp={SIZEOF_RESP}")

def make_ioctl_rw(size, typ, nr):
    return (3 << 30) | (size << 16) | (typ << 8) | nr

IOCTL_RECV = make_ioctl_rw(SIZEOF_NOTIF, 0x21, 0)
IOCTL_SEND = make_ioctl_rw(SIZEOF_RESP, 0x21, 1)
print(f"[info] IOCTL_RECV=0x{IOCTL_RECV:08X} IOCTL_SEND=0x{IOCTL_SEND:08X}")

def send_fd(sock, fd):
    sock.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))])

def recv_fd(sock):
    msg, anc, _, _ = sock.recvmsg(1, socket.CMSG_LEN(struct.calcsize("i")))
    for level, typ, data in anc:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            return struct.unpack("i", data)[0]
    raise RuntimeError("No fd received")


def main():
    print(f"[info] PID={os.getpid()} UID={os.getuid()}")
    print(f"[info] Kernel: ", end="")
    sys.stdout.flush()
    os.system("uname -r")

    # Test 1: Can we even install a basic seccomp filter?
    print("\n=== Test 1: Install seccomp filter ===")

    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    pid = os.fork()
    if pid == 0:
        # CHILD
        parent_sock.close()

        # NO_NEW_PRIVS
        ret = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        print(f"[child] prctl(NO_NEW_PRIVS) = {ret}", flush=True)

        # Build and install filter
        insns = build_filter()
        print(f"[child] BPF: {len(insns)} bytes, {len(insns)//8} instructions", flush=True)

        # Hex dump of BPF for verification
        for i in range(0, len(insns), 8):
            chunk = insns[i:i+8]
            hexstr = ' '.join(f'{b:02x}' for b in chunk)
            print(f"[child]   insn[{i//8}]: {hexstr}", flush=True)

        insns_buf = ctypes.create_string_buffer(insns, len(insns))
        prog = SockFprog()
        prog.len = len(insns) // 8
        prog.filter = ctypes.cast(insns_buf, ctypes.c_void_p).value

        print(f"[child] SockFprog: len={prog.len} filter=0x{prog.filter:x}", flush=True)
        print(f"[child] sizeof(SockFprog)={ctypes.sizeof(prog)}", flush=True)

        # Install
        notify_fd = libc.syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                                 SECCOMP_FILTER_FLAG_NEW_LISTENER,
                                 ctypes.byref(prog))
        errno = ctypes.get_errno()
        print(f"[child] seccomp() returned: {notify_fd} (errno={errno})", flush=True)

        if notify_fd < 0:
            print(f"[child] FAILED to install seccomp filter!", flush=True)
            child_sock.close()
            sys.exit(1)

        # Check /proc/self/status
        with open("/proc/self/status") as f:
            for line in f:
                if "eccomp" in line:
                    print(f"[child] {line.strip()}", flush=True)

        # Check what the notify fd actually is
        try:
            fdinfo_path = f"/proc/self/fdinfo/{notify_fd}"
            with open(fdinfo_path) as f:
                fdinfo = f.read()
            print(f"[child] fdinfo for notify_fd={notify_fd}:", flush=True)
            for line in fdinfo.strip().split("\n"):
                print(f"[child]   {line}", flush=True)
        except Exception as e:
            print(f"[child] Can't read fdinfo: {e}", flush=True)

        try:
            fd_link = os.readlink(f"/proc/self/fd/{notify_fd}")
            print(f"[child] fd {notify_fd} -> {fd_link}", flush=True)
        except Exception as e:
            print(f"[child] Can't readlink: {e}", flush=True)

        # Send notify fd to parent
        print(f"[child] Sending notify_fd={notify_fd} via SCM_RIGHTS...", flush=True)
        send_fd(child_sock, notify_fd)
        print(f"[child] Sent. Waiting for parent ack...", flush=True)

        ack = child_sock.recv(1)
        print(f"[child] Got ack: {ack!r}", flush=True)

        os.close(notify_fd)
        child_sock.close()

        # Now try to connect — this should be intercepted!
        print(f"[child] About to call connect('1.1.1.1', 443)...", flush=True)
        t0 = time.monotonic()

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        try:
            s.connect(('1.1.1.1', 443))
            elapsed = time.monotonic() - t0
            print(f"[child] connect() SUCCEEDED in {elapsed:.3f}s", flush=True)
            s.close()
        except PermissionError as e:
            elapsed = time.monotonic() - t0
            print(f"[child] connect() got PermissionError in {elapsed:.3f}s: {e}", flush=True)
        except Exception as e:
            elapsed = time.monotonic() - t0
            print(f"[child] connect() got {type(e).__name__} in {elapsed:.3f}s: {e}", flush=True)

        print(f"[child] Done.", flush=True)
        os._exit(0)

    else:
        # PARENT
        child_sock.close()

        # Receive notify fd
        notify_fd = recv_fd(parent_sock)
        print(f"[parent] Received notify_fd={notify_fd}", flush=True)

        # Check what this fd actually is
        try:
            fdinfo_path = f"/proc/self/fdinfo/{notify_fd}"
            with open(fdinfo_path) as f:
                fdinfo = f.read()
            print(f"[parent] fdinfo for fd {notify_fd}:", flush=True)
            for line in fdinfo.strip().split("\n"):
                print(f"[parent]   {line}", flush=True)
        except Exception as e:
            print(f"[parent] Can't read fdinfo: {e}", flush=True)

        try:
            fd_link = os.readlink(f"/proc/self/fd/{notify_fd}")
            print(f"[parent] fd {notify_fd} -> {fd_link}", flush=True)
        except Exception as e:
            print(f"[parent] Can't readlink fd: {e}", flush=True)

        # Ack
        parent_sock.sendall(b"\x01")
        parent_sock.close()
        print(f"[parent] Sent ack. Entering notification loop...", flush=True)

        # Try to receive a notification
        buf = bytearray(SIZEOF_NOTIF)
        try:
            print(f"[parent] Calling ioctl(RECV) on fd={notify_fd}...", flush=True)
            fcntl.ioctl(notify_fd, IOCTL_RECV, buf)

            notif_id = struct.unpack_from("Q", buf, 0)[0]
            notif_pid = struct.unpack_from("I", buf, 8)[0]
            nr = struct.unpack_from("i", buf, 16)[0]

            print(f"[parent] *** RECEIVED NOTIFICATION ***", flush=True)
            print(f"[parent]   id={notif_id} pid={notif_pid} syscall_nr={nr}", flush=True)

            # Send ALLOW response
            resp = bytearray(SIZEOF_RESP)
            struct.pack_into("Q", resp, 0, notif_id)
            struct.pack_into("q", resp, 8, 0)      # val = 0
            struct.pack_into("I", resp, 16, 0)      # error = 0
            struct.pack_into("I", resp, 20, 1)      # flags = CONTINUE

            fcntl.ioctl(notify_fd, IOCTL_SEND, resp)
            print(f"[parent] Sent ALLOW response", flush=True)

            # Try to get more notifications (socket() call comes first, then connect())
            while True:
                try:
                    buf2 = bytearray(SIZEOF_NOTIF)
                    fcntl.ioctl(notify_fd, IOCTL_RECV, buf2)
                    nid = struct.unpack_from("Q", buf2, 0)[0]
                    npid = struct.unpack_from("I", buf2, 8)[0]
                    nnr = struct.unpack_from("i", buf2, 16)[0]
                    print(f"[parent] *** NOTIFICATION: id={nid} pid={npid} nr={nnr}", flush=True)

                    # Allow everything
                    resp2 = bytearray(SIZEOF_RESP)
                    struct.pack_into("Q", resp2, 0, nid)
                    struct.pack_into("q", resp2, 8, 0)
                    struct.pack_into("I", resp2, 16, 0)
                    struct.pack_into("I", resp2, 20, 1)
                    fcntl.ioctl(notify_fd, IOCTL_SEND, resp2)
                    print(f"[parent] Sent ALLOW", flush=True)
                except OSError as e:
                    print(f"[parent] ioctl ended: {e}", flush=True)
                    break

        except OSError as e:
            print(f"[parent] ioctl(RECV) FAILED: {e}", flush=True)
            print(f"[parent] errno={e.errno}", flush=True)
            if e.errno == 2:
                print(f"[parent] ENOENT — no pending notifications, filter may be dead", flush=True)
            elif e.errno == 9:
                print(f"[parent] EBADF — fd is not valid", flush=True)

        # Wait for child
        _, status = os.waitpid(pid, 0)
        exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
        print(f"[parent] Child exited: {exit_code}", flush=True)

    print("\n=== Test 2: Check /proc/PID/fdinfo ===")
    # This is informational — shows the notify fd's properties
    print("(already done, check output above)")


if __name__ == "__main__":
    main()
