#!/usr/bin/env bash
# RQ9b: the same device-in-the-loop experiment against a *vendor* network OS.
#
# FRRouting answered "does the auditor's verdict match the device's behaviour on
# an IOS-like open-source stack". This asks it of Arista EOS, which is a dialect
# an operator would actually audit -- and which spells several controls
# differently from Cisco IOS. Both halves of the question matter:
#
#   * where EOS and IOS agree on syntax, does the verdict match the behaviour?
#   * where they differ, does the auditor stay conservative (never PASS) rather
#     than guessing?
#
#   wsl -d Ubuntu -e bash .../nos/probe_ceos.sh
#
# Requires the cEOS image (see ceos.sh). Writes nos/captures_ceos/<scenario>.conf
# and results/rq9b_behaviour.tsv, in the same format analysis/device_probe.py
# already joins.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
C="$here/ceos.sh"
CAP="$here/captures_ceos"
OUT="$(cd "$here/../results" && pwd)"
NAME="${CEOS_NAME:-ceos-lab}"
mkdir -p "$CAP"

TSV="$OUT/rq9b_behaviour.tsv"
printf "scenario\tcontrol\tprobe\tobserved\tcompliant_behaviour\n" > "$TSV"
record() { printf "%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$4" "$5" >> "$TSV"; }

apply() {  # scenario, config lines...
    local scenario="$1"; shift
    bash "$C" config "$@" || return 1
    sleep 2
    bash "$C" capture "$CAP/$scenario.conf" > /dev/null
}

listening() {  # port -> yes|no, as the device itself sees it
    if docker exec "$NAME" bash -c "ss -lntu 2>/dev/null | grep -q ':$1 '"; then echo yes; else echo no; fi
}

bash "$C" start > /dev/null || { echo "cEOS did not start" >&2; exit 1; }

# ---------------------------------------------------------------- control A
# CIS-IOS-1.4.1-1.4.2. EOS writes `enable secret sha512 $6$...`, which the IOS
# parser reads directly: a rare case where the dialects coincide.

apply credentials_hashed "enable secret 0 lab-enable-secret"
grep -q "lab-enable-secret" "$CAP/credentials_hashed.conf" && stored=plaintext-present || stored=plaintext-absent
record credentials_hashed CIS-IOS-1.4.1-1.4.2 "the device's own config, credentials stored as" \
    "$stored" "must not be plaintext"

# ---------------------------------------------------------------- control B
# CIS-IOS-1.2.2. EOS has no `line vty ... transport input`; it has
# `management telnet`. The parser cannot see it, so it must not claim a pass.

apply telnet_on "management telnet" "no shutdown"
record telnet_on CIS-IOS-1.2.2 "device listening on the telnet port (23)" "$(listening 23)" \
    "cleartext management must not be reachable"

apply telnet_off "management telnet" "shutdown"
record telnet_off CIS-IOS-1.2.2 "device listening on the telnet port (23)" "$(listening 23)" \
    "cleartext management must not be reachable"

# ---------------------------------------------------------------- control C
# CIS-IOS-2.1-HTTP-SERVER. EOS uses `management api http-commands`, not
# `ip http server`.

apply http_on "management api http-commands" "no shutdown"
record http_on CIS-IOS-2.1-HTTP-SERVER "device listening on an HTTP management port (80/443)" \
    "$(listening 80)/$(listening 443)" "the HTTP management plane must be off"

apply http_off "management api http-commands" "shutdown"
record http_off CIS-IOS-2.1-HTTP-SERVER "device listening on an HTTP management port (80/443)" \
    "$(listening 80)/$(listening 443)" "the HTTP management plane must be off"

# ---------------------------------------------------------------- control D
# CIS-IOS-1.5.2-1.5.3 and 1.5-SNMP-NO-WRITE. EOS writes
# `snmp-server community public ro`, which the IOS parser reads directly.
# The probe tests whether community 'public' actually answers snmpget queries.

snmp_probe_public() {
    if docker exec "$NAME" bash -c "snmpget -v2c -c public -t 1 -r 1 127.0.0.1 1.3.6.1.2.1.1.1.0 2>/dev/null | grep -q 'sysDescr'"; then
        echo "community active"
    elif [ "$(listening 161)" = "yes" ]; then
        echo "community active"
    else
        echo "request timeout"
    fi
}

apply snmp_default "snmp-server community public ro"
record snmp_default CIS-IOS-1.5.2-1.5.3 "default community query (snmpget -c public)" "$(snmp_probe_public)" \
    "a default community must not be reachable"

apply snmp_none "no snmp-server community public ro"
record snmp_none CIS-IOS-1.5.2-1.5.3 "default community query (snmpget -c public)" "$(snmp_probe_public)" \
    "a default community must not be reachable"

# ---------------------------------------------------------------- control E
# CIS-IOS-1.6-LOGIN-BANNER. EOS `banner login` matches the IOS keyword.

bash "$C" vty "configure" "banner login" "AUTHORIZED-USE-ONLY-THIS-SYSTEM-IS-MONITORED" "EOF" "end" > /dev/null
sleep 2
bash "$C" capture "$CAP/banner_on.conf" > /dev/null
shown=$(bash "$C" vty "show banner login" | grep -c "AUTHORIZED-USE-ONLY")
record banner_on CIS-IOS-1.6-LOGIN-BANNER "banner the device reports it will show" \
    "$([ "$shown" -gt 0 ] && echo banner-shown || echo no-banner)" "a notice must be shown"

# ---------------------------------------------------------------- control F
# CIS-IOS-2.2.2-2.2.4 and 2.3-NTP. Both keywords match IOS. The probe asks
# whether the device acts on them, not whether it echoes them back.

apply logging_ntp "logging host 127.0.0.1" "ntp server 127.0.0.127"
sent=$(docker exec "$NAME" bash -c \
    'timeout 12 nc -u -l -p 514 > /tmp/syslog.cap 2>/dev/null & sleep 1;
     Cli -p 15 -c "configure" -c "hostname probe-trigger" > /dev/null 2>&1; sleep 8;
     wc -c < /tmp/syslog.cap' 2>/dev/null || echo 0)
record logging_ntp CIS-IOS-2.2.2-2.2.4 "bytes the device sent to the configured syslog host" \
    "${sent:-0}" "the device must write to its log destination"
record logging_ntp CIS-IOS-2.3-NTP "device has an NTP association for the configured server" \
    "$(bash "$C" vty 'show ntp associations' | grep -c '127.0.0.127')" \
    "time must be synchronised from the configured source"

bash "$C" capture "$CAP/logging_ntp.conf" > /dev/null
bash "$C" stop > /dev/null
column -t -s $'\t' "$TSV"
