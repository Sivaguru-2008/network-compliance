#!/usr/bin/env bash
# RQ9: device-in-the-loop spot check.
#
# For each control we put the device into a state, capture the device's *own*
# `show running-config`, and then probe what the device actually does. The
# auditor's verdict on the captured text is computed separately
# (analysis/device_probe.py) and joined on the scenario name, so neither half can
# see the other.
#
#   wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/nos/probe.sh
#
# Writes nos/captures/<scenario>.conf and results/rq9_behaviour.tsv.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
N="$here/nos.sh"
CAP="$here/captures"
OUT="$(cd "$here/../results" && pwd)"
PORT="${NOS_PORT:-2605}"
mkdir -p "$CAP"

TSV="$OUT/rq9_behaviour.tsv"
printf "scenario\tcontrol\tprobe\tobserved\tcompliant_behaviour\n" > "$TSV"
record() { printf "%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$4" "$5" >> "$TSV"; }

boot() {  # scenario, config body on stdin
    local scenario="$1"
    bash "$N" stop 2>/dev/null
    cat > "$HOME/nos/dev/etc/$scenario.conf"
    bash "$N" start "$HOME/nos/dev/etc/$scenario.conf" > /dev/null || { echo "boot failed: $scenario" >&2; return 1; }
    sleep 1
    bash "$N" capture "$CAP/$scenario.conf"
}

# Seconds until the *device* closes an idle session, capped at `limit`.
#
# This has to be measured at the socket: a pipe into `nc` reports when the pipe
# ends, not when the peer hangs up, which is the difference between measuring
# the device and measuring the harness. We log in, then read until the peer
# sends EOF.
idle_drop_seconds() {
    python3 - "$PORT" "$1" "${NOS_LOGIN_PASSWORD:-zebra}" <<'PY'
import socket, sys, time
port, limit, password = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
sock = socket.create_connection(("127.0.0.1", port), timeout=5)
time.sleep(0.5)
sock.recv(65536)                       # banner and telnet negotiation
sock.sendall(password.encode() + b"\n")
time.sleep(0.5)
sock.recv(65536)                       # prompt
start = time.time()
sock.settimeout(limit)
try:
    while time.time() - start < limit:
        if sock.recv(65536) == b"":    # peer closed the session
            break
except socket.timeout:
    pass
print(f"{min(time.time() - start, limit):.1f}")
PY
}

# Is a session sourced from $1 admitted to the login prompt?
admitted_from() {
    local source="$1" output
    output="$(bash "$N" connect-from "$source" 2>/dev/null)"
    if echo "$output" | grep -q "User Access Verification"; then echo admitted; else echo refused; fi
}

# ---------------------------------------------------------------- control A
# CIS-IOS-1.2.9, idle timeout on the management plane.

boot idle_timeout_5s <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
access-list vtyacl seq 5 permit 127.0.0.1/32
line vty
 access-class vtyacl
 exec-timeout 0 5
end
EOF
seconds=$(idle_drop_seconds 20)
record idle_timeout_5s CIS-IOS-1.2.9 "seconds until the device closed an idle session (cap 20)" "$seconds" \
    "a session must be closed: compliant if < 20"

boot idle_timeout_never <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
access-list vtyacl seq 5 permit 127.0.0.1/32
line vty
 access-class vtyacl
 exec-timeout 0 0
end
EOF
seconds=$(idle_drop_seconds 20)
record idle_timeout_never CIS-IOS-1.2.9 "seconds until the device closed an idle session (cap 20)" "$seconds" \
    "a session must be closed: non-compliant if it reaches the 20 s cap"

# ---------------------------------------------------------------- control B
# CIS-IOS-1.2-VTY-ACCESS-CLASS, who may reach the management plane.

boot mgmt_acl_on <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
access-list vtyacl seq 5 permit 127.0.0.1/32
line vty
 access-class vtyacl
 exec-timeout 0 30
end
EOF
record mgmt_acl_on CIS-IOS-1.2-VTY-ACCESS-CLASS "session from a permitted source (127.0.0.1)" \
    "$(admitted_from 127.0.0.1)" "must be admitted"
record mgmt_acl_on CIS-IOS-1.2-VTY-ACCESS-CLASS "session from a source outside the ACL (127.0.0.2)" \
    "$(admitted_from 127.0.0.2)" "must be refused"

boot mgmt_acl_off <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
line vty
 exec-timeout 0 30
end
EOF
record mgmt_acl_off CIS-IOS-1.2-VTY-ACCESS-CLASS "session from a source outside any ACL (127.0.0.2)" \
    "$(admitted_from 127.0.0.2)" "would be refused on a compliant device"

# ---------------------------------------------------------------- control C
# CIS-IOS-1.4.1-1.4.2, are stored credentials readable?

plaintext_in_capture() {  # scenario -> present|absent
    grep -q "lab-enable-secret" "$CAP/$1.conf" && echo "plaintext-present" || echo "plaintext-absent"
}
record mgmt_acl_on CIS-IOS-1.4.1-1.4.2 "the device's own config, credentials stored as" \
    "$(plaintext_in_capture mgmt_acl_on)" "must not be plaintext"

boot credentials_plain <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
password zebra
enable password lab-enable-secret
line vty
 exec-timeout 0 30
end
EOF
record credentials_plain CIS-IOS-1.4.1-1.4.2 "the device's own config, credentials stored as" \
    "$(plaintext_in_capture credentials_plain)" "must not be plaintext"

# ---------------------------------------------------------------- control D
# CIS-IOS-1.5.2-1.5.3 and 2.1-HTTP-SERVER: services the auditor passes or
# escalates *by absence*. What is the device actually listening on?

# ---------------------------------------------------------------- control E
# CIS-IOS-1.6-LOGIN-BANNER, the notice shown before login.

boot banner_on <<EOF
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
banner motd line AUTHORIZED-USE-ONLY-THIS-SYSTEM-IS-MONITORED
line vty
 exec-timeout 0 30
end
EOF
greeting="$(bash "$N" connect-from 127.0.0.1 2>/dev/null)"
if echo "$greeting" | grep -q "AUTHORIZED-USE-ONLY"; then shown=banner-shown; else shown=no-banner; fi
record banner_on CIS-IOS-1.6-LOGIN-BANNER "banner displayed before the login prompt" "$shown" \
    "a notice must be shown"

# The same session proves the management transport carries cleartext: we read
# the greeting off a raw TCP socket with no TLS or SSH handshake.
# "User Access Verification" is present with or without a banner; the FRR
# greeting itself is replaced when a banner is configured.
if echo "$greeting" | grep -q "User Access Verification"; then clear=plaintext-readable; else clear=not-readable; fi
record banner_on CIS-IOS-1.2.2 "management session read off a raw TCP socket" "$clear" \
    "management transport must not be cleartext"

boot banner_off <<'EOF'
frr version 10.5.1
frr defaults traditional
hostname nos-lab
service password-encryption
password zebra
enable password lab-enable-secret
line vty
 exec-timeout 0 30
end
EOF
greeting="$(bash "$N" connect-from 127.0.0.1 2>/dev/null)"
if echo "$greeting" | grep -q "AUTHORIZED-USE-ONLY"; then shown=banner-shown; else shown=no-banner; fi
record banner_off CIS-IOS-1.6-LOGIN-BANNER "banner displayed before the login prompt" "$shown" \
    "a notice must be shown"

# ---------------------------------------------------------------- control F
# CIS-IOS-2.2.2-2.2.4, a log destination -- and what the device's own export
# does not say about it.

LOGFILE="$HOME/nos/dev/log/probe-syslog.log"
rm -f "$LOGFILE"
bash "$N" vty "configure terminal" "log file $LOGFILE informational" "end" > /dev/null
before=$(wc -l < "$LOGFILE" 2>/dev/null || echo 0)
bash "$N" vty "show version" > /dev/null
after=$(wc -l < "$LOGFILE" 2>/dev/null || echo 0)
[ "$after" -gt "$before" ] && logging=grew || logging=unchanged
record banner_off CIS-IOS-2.2.2-2.2.4 "device log destination after a command" "$logging" \
    "the device must write to a log destination"

bash "$N" capture "$CAP/banner_off.conf"
if grep -qE "^\s*log (file|syslog|stdout)" "$CAP/banner_off.conf"; then export_says=present; else export_says=absent; fi
record banner_off EXPORT-COMPLETENESS "log destination in the device's own show running-config" \
    "$export_says" "not a compliance judgement: this tests assumption A5"

# ---------------------------------------------------------------- control D
# CIS-IOS-1.5.2-1.5.3 and 2.1-HTTP-SERVER: services the auditor passes or
# escalates *by absence*. What is the device actually listening on?

pid="$(cat "$HOME/nos/dev/run/bgpd.pid" 2>/dev/null)"
listeners="$(ss -ltunp 2>/dev/null | grep "pid=$pid," | awk '{print $1":"$5}' | tr '\n' ' ')"
[ -n "$listeners" ] || listeners="none"
# The auditor passes the SNMP controls *by absence* and escalates the HTTP one,
# neither of which it can see directly. Both readings are checked against the
# sockets the device process actually holds open.
record banner_off CIS-IOS-1.5.2-1.5.3 "every socket the device process listens on" "$listeners" \
    "no SNMP agent (161)"
record banner_off CIS-IOS-2.1-HTTP-SERVER "every socket the device process listens on" "$listeners" \
    "no HTTP management server (80/443)"

bash "$N" stop 2>/dev/null
column -t -s $'\t' "$TSV"
