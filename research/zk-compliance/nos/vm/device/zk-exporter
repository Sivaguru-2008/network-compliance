#!/usr/bin/python3 -I
"""zk-exporter: the measured on-device exporter (runs in SELinux domain zkexporter_t).

This is the only program on the device that can open the TPM. It is measured by
IMA when it runs, and its digest is the golden policy's `exporter` role. It
never takes a commitment from its caller: it reads the running configuration
itself, draws the salt from the TPM's RNG, computes

    com = SHA-256(Dom_c || s || SHA-256(C))
    q   = SHA-256(Dom_q || N || t || com)

and asks the TPM for a quote over PCR 10 with extraData = q, using the AK
(whose authPolicy is PolicyPCR over the boot PCRs 0-7).

    zk-exporter provision                 create EK (0x81010001) and AK (0x81010003); print the AK public key
    zk-exporter activate BLOB             TPM2_ActivateCredential for AK enrolment; print the secret
    zk-exporter export --nonce HEX --out DIR
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time

TCTI = "device:/dev/tpmrm0"
EK, AK = "0x81010001", "0x81010003"
BOOT_PCRS = "sha256:0,1,2,3,4,5,6,7"
DOM_C = b"zkNetAudit/config-commitment/v1"
DOM_Q = b"zkNetAudit/quote-qualifying-data/v1"
IMA_LOG = "/sys/kernel/security/ima/binary_runtime_measurements"
VTYSH = "/usr/bin/vtysh"
ENV = {"TPM2TOOLS_TCTI": TCTI, "PATH": "/usr/bin:/usr/sbin", "LANG": "C"}


def tpm(*args, work=None):
    return subprocess.run(["/usr/bin/" + args[0], *args[1:]], check=True, env=ENV, cwd=work,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def sec1_from_pem(path):
    import base64
    der = base64.b64decode("".join(l for l in open(path) if not l.startswith("-----")))
    point = der[-65:]
    assert point[0] == 4, "not an uncompressed P-256 point"
    return point


def policy_session(work, kind):
    """A policy session for the EK (PolicySecret(endorsement)) or the AK (PolicyPCR 0-7)."""
    ctx = os.path.join(work, f"{kind}.session")
    tpm("tpm2_startauthsession", "--policy-session", "-S", ctx)
    if kind == "ek":
        tpm("tpm2_policysecret", "-S", ctx, "-c", "e")
    else:
        tpm("tpm2_policypcr", "-S", ctx, "-l", BOOT_PCRS)
    return ctx


def provision():
    with tempfile.TemporaryDirectory() as work:
        for handle in (AK, EK):
            subprocess.run(["/usr/bin/tpm2_evictcontrol", "-C", "o", "-c", handle], env=ENV, capture_output=True)
        tpm("tpm2_createek", "-c", EK, "-G", "ecc", "-u", "/var/lib/zk/ek.pub")
        # The AK can sign a quote only while PCRs 0-7 hold today's boot values.
        tpm("tpm2_pcrread", BOOT_PCRS, "-o", "pcrs.bin", work=work)
        tpm("tpm2_createpolicy", "--policy-pcr", "-l", BOOT_PCRS, "-f", "pcrs.bin", "-L", "ak.policy", work=work)
        s = policy_session(work, "ek")
        tpm("tpm2_create", "-C", EK, "-P", f"session:{s}", "-G", "ecc256:ecdsa-sha256:null", "-g", "sha256",
            "-a", "fixedtpm|fixedparent|sensitivedataorigin|restricted|sign", "-L", "ak.policy",
            "-u", "ak.pub", "-r", "ak.priv", work=work)
        tpm("tpm2_flushcontext", s)
        s = policy_session(work, "ek")
        tpm("tpm2_load", "-C", EK, "-P", f"session:{s}", "-u", "ak.pub", "-r", "ak.priv", "-c", "ak.ctx",
            "-n", "/var/lib/zk/ak.name", work=work)
        tpm("tpm2_flushcontext", s)
        tpm("tpm2_evictcontrol", "-C", "o", "-c", "ak.ctx", AK, work=work)
        tpm("tpm2_flushcontext", "-t")  # the TPM has only a few transient object slots
        tpm("tpm2_readpublic", "-c", AK, "-f", "pem", "-o", "/var/lib/zk/ak.pem")
    print("ak_key", sec1_from_pem("/var/lib/zk/ak.pem").hex())
    print("ak_name", open("/var/lib/zk/ak.name", "rb").read().hex())
    print("ek_pub", open("/var/lib/zk/ek.pub", "rb").read().hex())


def activate(blob):
    with tempfile.TemporaryDirectory() as work:
        s = policy_session(work, "ek")
        tpm("tpm2_activatecredential", "-c", AK, "-C", EK, "-i", blob, "-o", "secret.out", "-P", f"session:{s}",
            work=work)
        tpm("tpm2_flushcontext", s)
        print("secret", open(os.path.join(work, "secret.out"), "rb").read().hex())


def ima_prefix(log, pcr_digest):
    """The prefix of the measurement list that replays to the quoted PCR 10.

    Entries appended between the quote and the read are dropped; they happened
    after the quote and are not part of the attested state.
    """
    pcr, at = bytes(32), 0
    if hashlib.sha256(pcr).digest() == pcr_digest:
        return b""
    while at < len(log):
        start = at
        at += 4 + 20
        (n,) = struct.unpack_from("<I", log, at)
        at += 4 + n
        (n,) = struct.unpack_from("<I", log, at)
        data = log[at + 4: at + 4 + n]
        at += 4 + n
        logged = log[start + 4: start + 24]
        extend = b"\xff" * 32 if logged == bytes(20) else hashlib.sha256(data).digest()
        pcr = hashlib.sha256(pcr + extend).digest()
        if hashlib.sha256(pcr).digest() == pcr_digest:
            return log[:at]
    raise SystemExit("no prefix of the IMA log replays to the quoted PCR 10")


def export(nonce_hex, out):
    nonce = bytes.fromhex(nonce_hex)
    assert len(nonce) == 32, "nonce must be 32 bytes"
    os.makedirs(out, exist_ok=True)
    config = subprocess.run([VTYSH, "-c", "show running-config"], check=True, stdout=subprocess.PIPE,
                            env=ENV).stdout
    with tempfile.TemporaryDirectory() as work:
        tpm("tpm2_getrandom", "32", "-o", "salt.bin", work=work)
        salt = open(os.path.join(work, "salt.bin"), "rb").read()
        t = int(time.time())
        com = hashlib.sha256(DOM_C + salt + hashlib.sha256(config).digest()).digest()
        q = hashlib.sha256(DOM_Q + nonce + t.to_bytes(8, "big") + com).digest()
        s = policy_session(work, "ak")
        tpm("tpm2_quote", "-c", AK, "-p", f"session:{s}", "-l", "sha256:10", "-q", q.hex(),
            "-m", "attest.bin", "-s", "sig.bin", "-g", "sha256", work=work)
        tpm("tpm2_flushcontext", s)
        attest = open(os.path.join(work, "attest.bin"), "rb").read()
        signature = open(os.path.join(work, "sig.bin"), "rb").read()
    log = ima_prefix(open(IMA_LOG, "rb").read(), attest[-32:])
    open(os.path.join(out, "ima.bin"), "wb").write(log)
    open(os.path.join(out, "running.conf"), "wb").write(config)
    evidence = {
        "ak_key": sec1_from_pem("/var/lib/zk/ak.pem").hex(),
        "nonce": nonce.hex(),
        "salt": salt.hex(),
        "timestamp": t,
        "attest": attest.hex(),
        "signature": signature.hex(),
        "ima_digest_len": 20,
        "ima_log": "ima.bin",
        "golden_policy": "golden.bin",
    }
    json.dump(evidence, open(os.path.join(out, "evidence.json"), "w"), indent=1)
    print(f"exported {len(config)} bytes of running configuration; "
          f"IMA log {len(log)} bytes; quote extraData {q.hex()}")


def main():
    args = sys.argv[1:]
    if args[:1] == ["provision"]:
        os.makedirs("/var/lib/zk", exist_ok=True)
        provision()
    elif args[:1] == ["activate"] and len(args) == 2:
        activate(args[1])
    elif args[:1] == ["export"] and "--nonce" in args and "--out" in args:
        export(args[args.index("--nonce") + 1], args[args.index("--out") + 1])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
