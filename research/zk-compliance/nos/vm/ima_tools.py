#!/usr/bin/env python3
"""Host-side IMA tooling: the same log format and golden-policy encoding as
zk/core/src/ima.rs, so the golden-policy authority and the fixture builders
never have to trust the prover's view of either.

    ima_tools.py summary  LOG [--digest-len 20]           entries, templates, replayed PCR 10
    ima_tools.py replay   LOG [--digest-len 20]           replayed PCR 10 (hex)
    ima_tools.py extends  LOG [--digest-len 20]           one SHA-256 template hash per line, in order
    ima_tools.py golden   LOG... --out FILE               build P_golden from reference boot logs
                          --exporter NAME --mac-event NAME [--reload NAME ...] [--extra-digest HEX ...]
                          [--manifest SHA256SUMS]
    ima_tools.py hash     FILE                            H(P_golden)
    ima_tools.py tamper   LOG --mode M --out FILE         attack-test inputs (see TAMPER_MODES)
    ima_tools.py synth    [N] --out FILE                  synthetic log for host-side plumbing tests only

The golden policy is *derived from measurements of a reference image*, the way
Keylime builds runtime policies: every digest the reference boot measured is
allowed, and the roles (exporter, MAC-policy load, reload tools) are picked out
of the reference log by name. Names never enter the policy; only digests do.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

GOLDEN_MAGIC = b"zkNetAudit/golden-policy/v1\0"
TEMPLATES = {b"ima-ng", b"ima-sig", b"ima-buf"}


def parse(log: bytes, digest_len: int = 20) -> list[dict]:
    """Split a binary_runtime_measurements list into entries (ima.rs::parse_log)."""
    entries, at = [], 0
    while at < len(log):
        (pcr,) = struct.unpack_from("<I", log, at)
        logged = log[at + 4: at + 4 + digest_len]
        at += 4 + digest_len
        (name_len,) = struct.unpack_from("<I", log, at)
        name = log[at + 4: at + 4 + name_len]
        at += 4 + name_len
        if name not in TEMPLATES:
            raise ValueError(f"unsupported template {name!r} at offset {at}")
        (data_len,) = struct.unpack_from("<I", log, at)
        data = log[at + 4: at + 4 + data_len]
        if len(data) != data_len:
            raise ValueError("truncated log")
        start = at
        at += 4 + data_len
        fields, f = [], 0
        while f < len(data):
            (flen,) = struct.unpack_from("<I", data, f)
            fields.append(data[f + 4: f + 4 + flen])
            f += 4 + flen
        dng = fields[0]
        algo, _, digest = dng.partition(b":\0")
        entries.append({
            "pcr": pcr,
            "logged": logged,
            "template": name.decode(),
            "data": data,
            "algo": algo.decode(errors="replace"),
            "digest": digest,
            "name": fields[1].rstrip(b"\0").decode(errors="replace") if len(fields) > 1 else "",
            "violation": logged == bytes(digest_len),
            "offset": start,
        })
    return entries


def template_hash(entry: dict) -> bytes:
    if entry["violation"]:
        return b"\xff" * 32
    return hashlib.sha256(entry["data"]).digest()


def replay(entries: list[dict]) -> bytes:
    pcr = bytes(32)
    for e in entries:
        pcr = hashlib.sha256(pcr + template_hash(e)).digest()
    return pcr


def encode_golden(allowed, mac_policy, exporter, reload) -> bytes:
    out = bytearray(GOLDEN_MAGIC)
    for group in (allowed, mac_policy, exporter, reload):
        group = sorted(set(group))
        out += struct.pack("<I", len(group))
        for digest in group:
            assert len(digest) == 32
            out += digest
    return bytes(out)


def decode_golden(blob: bytes) -> dict:
    assert blob.startswith(GOLDEN_MAGIC), "wrong magic"
    at, sets = len(GOLDEN_MAGIC), []
    for _ in range(4):
        (n,) = struct.unpack_from("<I", blob, at)
        at += 4
        sets.append([blob[at + 32 * i: at + 32 * (i + 1)] for i in range(n)])
        at += 32 * n
    return dict(zip(("allowed", "mac_policy", "exporter", "reload"), sets))


def named(entry: dict, name: str) -> bool:
    """Match by full path or by basename: Fedora's merged /usr/sbin -> /usr/bin
    means a tool's logged path need not be the path it was invoked by."""
    return entry["name"] == name or ("/" not in name and entry["name"].rsplit("/", 1)[-1] == name)


def build_golden(logs: list[list[dict]], exporter: str, mac_event: str, reload: list[str], extra: list[bytes],
                 reload_extra: list[bytes] = ()) -> bytes:
    """The approved MAC-policy state is the *last* `mac_event` record of each
    reference boot: SELinux logs its policy hash at the initial load and again
    when zk-lockdown sets secure_mode_policyload, and only the locked state is
    the one the exporter may run under. Earlier records are merely allowed."""
    allowed, mac, exp, rel = set(extra), set(), set(), set(reload_extra)
    for entries in logs:
        policy_records = [e for e in entries if named(e, mac_event)]
        if policy_records:
            mac.add(policy_records[-1]["digest"])
        for e in entries:
            if e["violation"]:
                raise SystemExit(f"reference log contains a violation ({e['name']}); refusing to allow it")
            if e["algo"] != "sha256":
                raise SystemExit(f"reference log entry is {e['algo']}, not sha256")
            allowed.add(e["digest"])
            if named(e, exporter):
                exp.add(e["digest"])
            if any(named(e, r) for r in reload):
                rel.add(e["digest"])
    rel -= mac  # a digest cannot be both the approved state and a reload
    if not exp:
        raise SystemExit(f"exporter {exporter!r} not measured in any reference log")
    if not mac:
        raise SystemExit(f"MAC policy event {mac_event!r} not measured in any reference log")
    return encode_golden(allowed, mac, exp, rel)


# -- attack inputs ----------------------------------------------------------
def _entry_bytes(log: bytes, entries: list[dict], i: int, digest_len: int) -> tuple[int, int]:
    e = entries[i]
    start = e["offset"] - (4 + digest_len + 4 + len(e["template"]))
    return start, e["offset"] + 4 + len(e["data"])


def tamper(log: bytes, mode: str, digest_len: int, golden: dict | None) -> bytes:
    entries = parse(log, digest_len)
    if mode == "flip-file-digest":
        # Change one measured file's content hash (the last entry's), as if the
        # log were edited to hide a binary; the PCR replay then disagrees.
        e = entries[-1]
        at = e["offset"] + 4 + 4 + len(b"sha256:\0")
        return log[:at] + bytes([log[at] ^ 1]) + log[at + 1:]
    if mode == "drop-entry":
        start, end = _entry_bytes(log, entries, len(entries) - 1, digest_len)
        return log[:start] + log[end:]
    if mode == "truncate":
        return log[:-7]
    raise SystemExit(f"unknown tamper mode {mode}")


TAMPER_MODES = ("flip-file-digest", "drop-entry", "truncate")


def synth(n: int) -> bytes:
    """A synthetic ima-ng/ima-buf log shaped like the testbed's: boot_aggregate, n
    executables, the locked SELinux policy-hash record, then the exporter. For
    host-side plumbing tests only; experiments use the VM's real log."""
    def entry(template: bytes, digest: bytes, name: bytes, buf: bytes | None = None) -> bytes:
        fields = [b"sha256:\0" + digest, name + b"\0"] + ([buf] if buf is not None else [])
        data = b"".join(struct.pack("<I", len(f)) + f for f in fields)
        return (struct.pack("<I", 10) + hashlib.sha1(data).digest() + struct.pack("<I", len(template)) + template
                + struct.pack("<I", len(data)) + data)
    out = [entry(b"ima-ng", hashlib.sha256(b"boot").digest(), b"boot_aggregate")]
    for i in range(n):
        out.append(entry(b"ima-ng", hashlib.sha256(b"file%d" % i).digest(), b"/usr/bin/tool%d" % i))
    policy = hashlib.sha256(b"locked-policy").digest()
    out.append(entry(b"ima-buf", hashlib.sha256(policy).digest(), b"selinux-policy-hash", policy))
    out.append(entry(b"ima-ng", hashlib.sha256(b"exporter").digest(), b"/usr/local/bin/zk-exporter"))
    return b"".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["summary", "replay", "extends", "golden", "hash", "tamper", "synth"])
    ap.add_argument("inputs", nargs="*")
    ap.add_argument("--digest-len", type=int, default=20)
    ap.add_argument("--out")
    ap.add_argument("--exporter")
    ap.add_argument("--mac-event")
    ap.add_argument("--reload", action="append", default=[])
    ap.add_argument("--extra-digest", action="append", default=[])
    ap.add_argument("--manifest", help="sha256sum listing of the release image's executables and libraries")
    ap.add_argument("--mode", choices=TAMPER_MODES)
    a = ap.parse_args()

    if a.command == "synth":
        Path(a.out).write_bytes(synth(int(a.inputs[0]) if a.inputs else 1500))
        return
    if a.command == "hash":
        print(hashlib.sha256(Path(a.inputs[0]).read_bytes()).hexdigest())
        return
    logs = [parse(Path(p).read_bytes(), a.digest_len) for p in a.inputs]
    if a.command == "summary":
        for path, entries in zip(a.inputs, logs):
            templates: dict[str, int] = {}
            for e in entries:
                templates[e["template"]] = templates.get(e["template"], 0) + 1
            print(f"{path}: {len(entries)} entries, templates {templates}, "
                  f"violations {sum(e['violation'] for e in entries)}, "
                  f"pcrs {sorted({e['pcr'] for e in entries})}, replayed PCR10 {replay(entries).hex()}")
    elif a.command == "replay":
        print(replay(logs[0]).hex())
    elif a.command == "extends":
        for e in logs[0]:
            print(template_hash(e).hex())
    elif a.command == "golden":
        extra = [bytes.fromhex(x) for x in a.extra_digest]
        reload_extra: list[bytes] = []
        if a.manifest:
            # The release image's own file digests (sha256sum output): software the vendor
            # ships is approved whether or not the reference boot happened to run it.
            # Policy-administration tools are picked out of it by name for the reload role.
            for line in Path(a.manifest).read_text(errors="replace").splitlines():
                digest, _, path = line.partition("  ")
                if len(digest) != 64:
                    continue
                extra.append(bytes.fromhex(digest))
                if path.rsplit("/", 1)[-1] in a.reload:
                    reload_extra.append(bytes.fromhex(digest))
        blob = build_golden(logs, a.exporter, a.mac_event, a.reload, extra, reload_extra)
        Path(a.out).write_bytes(blob)
        g = decode_golden(blob)
        print(f"golden policy: {len(g['allowed'])} allowed, {len(g['mac_policy'])} MAC policy, "
              f"{len(g['exporter'])} exporter, {len(g['reload'])} reload digests; "
              f"H(P_golden) = {hashlib.sha256(blob).hexdigest()}")
    elif a.command == "tamper":
        Path(a.out).write_bytes(tamper(Path(a.inputs[0]).read_bytes(), a.mode, a.digest_len, None))


if __name__ == "__main__":
    main()
