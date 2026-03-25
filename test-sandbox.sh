#!/bin/bash
# test-sandbox.sh — Test sb v2 enforcement
#
# Run with different profiles to test behavior:
#
#   sb -p test-sandbox --tui ./test-sandbox.sh           # interactive prompts
#   sb -p test-sandbox --log-only ./test-sandbox.sh # deny+log, no prompts
#   sb -p test-overlay --tui ./test-sandbox.sh            # overlay write capture

set -u
pass=0; fail=0; info=0

check() {
    local label="$1" expect="$2" code="$3"
    if [[ "$expect" == "ok" && "$code" -eq 0 ]]; then
        echo "  ✓ $label"; ((pass++))
    elif [[ "$expect" == "fail" && "$code" -ne 0 ]]; then
        echo "  ✓ $label (correctly denied)"; ((pass++))
    else
        echo "  ✗ $label (expected=$expect exit=$code)"; ((fail++))
    fi
}

note() { echo "  ? $1"; ((info++)); }

echo "════════════════════════════════════════"
echo " sb sandbox test — $(date)"
echo "════════════════════════════════════════"

# ── Filesystem ──────────────────────────────
echo ""
echo "── Filesystem ──"

mkdir -p /tmp/sb-test-ok 2>/dev/null

echo "test" > /tmp/sb-test-ok/file.txt 2>/dev/null
check "Write /tmp/sb-test-ok/file.txt (rw)" "ok" $?

head -1 /etc/passwd >/dev/null 2>&1
check "Read /etc/passwd (ro)" "ok" $?

echo "x" > /etc/sb-test-nope 2>/dev/null
check "Write /etc/sb-test-nope (ro dir)" "fail" $?

cat /etc/shadow >/dev/null 2>&1
check "Read /etc/shadow (denied by rule order)" "fail" $?

echo "x" > /opt/sb-test-nope 2>/dev/null
check "Write /opt/sb-test-nope (no rule = denied)" "fail" $?

ls /usr/bin >/dev/null 2>&1
check "Read /usr/bin (ro)" "ok" $?

# ── Network ─────────────────────────────────
echo ""
echo "── Network ──"

# TCP to allowed host
python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try: s.connect(('1.1.1.1', 443)); s.close()
except PermissionError: sys.exit(1)
except Exception: sys.exit(0)  # timeout/refused is fine — not blocked by sb
" 2>/dev/null
check "TCP 1.1.1.1:443 (allowed by rule)" "ok" $?

# Loopback — always allowed
python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try: s.connect(('127.0.0.1', 1))
except PermissionError: sys.exit(1)
except: sys.exit(0)
" 2>/dev/null
check "TCP 127.0.0.1 (loopback, always ok)" "ok" $?

# UDP sendto — should be caught
python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.sendto(b'test', ('8.8.4.4', 53))
except PermissionError: sys.exit(1)
except: sys.exit(0)
" 2>/dev/null
note "UDP sendto 8.8.4.4:53 → exit=$? (prompt or deny)"

# Unknown TCP — should prompt or deny
python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try: s.connect(('93.184.216.34', 80))  # example.com
except PermissionError: sys.exit(1)
except: sys.exit(0)
" 2>/dev/null
note "TCP 93.184.216.34:80 (example.com) → exit=$? (prompt or deny)"

# ICMP / raw socket
python3 -c "
import socket, sys
try: s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)  # ICMP
except PermissionError: sys.exit(1)
except: sys.exit(0)
" 2>/dev/null
note "RAW socket (ICMP) → exit=$? (should prompt/log)"

echo ""
echo "════════════════════════════════════════"
echo " $pass passed, $fail failed, $info interactive/info"
echo "════════════════════════════════════════"

rm -f /tmp/sb-test-ok/file.txt 2>/dev/null
