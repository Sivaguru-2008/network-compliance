"""Evidence from this machine's physical TPM (AMD fTPM) via Windows TBS.

WSL2 does not expose the host TPM, so this talks raw TPM 2.0 commands to the
Windows TPM Base Services (tbs.dll) with ctypes. It plays the same role as
nos/vm/bench_evidence.sh does with a host swtpm: it replays the testbed VM's
IMA log into PCR 10 and quotes PCR 10 with extraData = q over a config. The
difference is that the quote is signed by silicon.

What this is NOT (see DECISIONS.md D14): the IMA log was not produced by this
machine's boot, and the AK is a restricted P-256 signing key in the TPM's NULL
hierarchy (no EK credential activation; Windows holds the owner/endorsement
authorisation). It changes nothing persistent in the TPM: the AK is transient
and flushed, and PCR 10 (unused by Windows) returns to zero at the next reboot.

    python tbs_tpm.py info
    python tbs_tpm.py evidence CONFIG OUTDIR IMA_LOG GOLDEN [--quotes N]
"""
import ctypes, hashlib, json, os, pathlib, shutil, struct, subprocess, sys, time

TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS = 0x8001, 0x8002
TPM_RH_NULL, TPM_RS_PW = 0x40000007, 0x40000009
SHA256, NULL_ALG, ECC, ECDSA, P256 = 0x000B, 0x0010, 0x0023, 0x0018, 0x0003
PW_AUTH = struct.pack(">IHBH", TPM_RS_PW, 0, 0, 0)
PCR10_SEL = struct.pack(">IHB3B", 1, SHA256, 3, 0x00, 0x04, 0x00)


class TpmError(Exception):
    pass


class Tbs:
    def __init__(self):
        self.dll = ctypes.WinDLL("tbs.dll")
        params = (ctypes.c_uint32 * 2)(2, 4)  # TBS_CONTEXT_VERSION_TWO, includeTpm20
        self.ctx = ctypes.c_void_p()
        rc = self.dll.Tbsi_Context_Create(ctypes.byref(params), ctypes.byref(self.ctx))
        if rc:
            raise TpmError(f"Tbsi_Context_Create failed: 0x{rc & 0xffffffff:08x}")

    def close(self):
        self.dll.Tbsip_Context_Close(self.ctx)

    def submit(self, tag, cc, body):
        cmd = struct.pack(">HII", tag, 10 + len(body), cc) + body
        out = ctypes.create_string_buffer(8192)
        n = ctypes.c_uint32(len(out))
        rc = self.dll.Tbsip_Submit_Command(self.ctx, 0, 200, cmd, len(cmd), out, ctypes.byref(n))
        if rc:
            raise TpmError(f"Tbsip_Submit_Command(0x{cc:x}) failed: 0x{rc & 0xffffffff:08x}")
        resp = out.raw[: n.value]
        _, _, code = struct.unpack(">HII", resp[:10])
        if code:
            raise TpmError(f"TPM command 0x{cc:x} returned TPM_RC 0x{code:x}")
        return resp[10:]

    # -- commands ---------------------------------------------------------------
    def fixed_properties(self):
        r = self.submit(TPM_ST_NO_SESSIONS, 0x17A, struct.pack(">III", 6, 0x100, 64))
        (count,) = struct.unpack(">I", r[5:9])
        return dict(struct.unpack(">II", r[9 + 8 * i: 17 + 8 * i]) for i in range(count))

    def pcr10(self):
        r = self.submit(TPM_ST_NO_SESSIONS, 0x17E, PCR10_SEL)
        off = 4 + len(PCR10_SEL)
        (count,) = struct.unpack(">I", r[off: off + 4])
        (size,) = struct.unpack(">H", r[off + 4: off + 6])
        assert count == 1 and size == 32
        return r[off + 6: off + 38]

    def extend_pcr10(self, digest):
        self.submit(TPM_ST_SESSIONS, 0x182, struct.pack(">II", 10, len(PW_AUTH)) + PW_AUTH
                    + struct.pack(">IH", 1, SHA256) + digest)

    def create_ak(self):
        """Restricted ECDSA-P256/SHA-256 signing key, primary in the NULL hierarchy."""
        attrs = 0x2 | 0x10 | 0x20 | 0x40 | 0x10000 | 0x40000  # fixedTPM fixedParent sDO userWithAuth restricted sign
        public = (struct.pack(">HHIH", ECC, SHA256, attrs, 0)          # type, nameAlg, attributes, empty authPolicy
                  + struct.pack(">HHHHH", NULL_ALG, ECDSA, SHA256, P256, NULL_ALG)  # symmetric, scheme+hash, curve, kdf
                  + struct.pack(">HH", 0, 0))                              # empty unique x, y
        body = (struct.pack(">II", TPM_RH_NULL, len(PW_AUTH)) + PW_AUTH
                + struct.pack(">HHH", 4, 0, 0)
                + struct.pack(">H", len(public)) + public
                + struct.pack(">H", 0) + struct.pack(">I", 0))
        r = self.submit(TPM_ST_SESSIONS, 0x131, body)
        handle, _ = struct.unpack(">II", r[:8])
        (psize,) = struct.unpack(">H", r[8:10])
        pub = r[10: 10 + psize]
        off = 8
        (pol,) = struct.unpack(">H", pub[off: off + 2]); off += 2 + pol
        off += 2 + 4 + 2 + 2  # symmetric NULL, scheme+hash, curve, kdf NULL
        (xl,) = struct.unpack(">H", pub[off: off + 2]); x = pub[off + 2: off + 2 + xl]; off += 2 + xl
        (yl,) = struct.unpack(">H", pub[off: off + 2]); y = pub[off + 2: off + 2 + yl]
        assert len(x) == len(y) == 32
        return handle, b"\x04" + x + y

    def quote(self, handle, q):
        body = (struct.pack(">II", handle, len(PW_AUTH)) + PW_AUTH
                + struct.pack(">H", len(q)) + q + struct.pack(">H", NULL_ALG) + PCR10_SEL)
        r = self.submit(TPM_ST_SESSIONS, 0x158, body)
        (psize,) = struct.unpack(">I", r[:4])
        params = r[4: 4 + psize]
        (alen,) = struct.unpack(">H", params[:2])
        return params[2: 2 + alen], params[2 + alen:]

    def flush(self, handle):
        self.submit(TPM_ST_NO_SESSIONS, 0x165, struct.pack(">I", handle))


def info(tpm):
    p = tpm.fixed_properties()
    s = lambda *ks: b"".join(p.get(k, 0).to_bytes(4, "big") for k in ks).rstrip(b"\0").decode("ascii", "replace")
    return {"manufacturer": s(0x105), "vendor_string": s(0x106, 0x107, 0x108, 0x109).strip(),
            "firmware_version": f"{p.get(0x10B, 0) >> 16}.{p.get(0x10B, 0) & 0xffff}.{p.get(0x10C, 0) >> 16}.{p.get(0x10C, 0) & 0xffff}",
            "spec_revision": p.get(0x102), "pcr10_sha256": tpm.pcr10().hex()}


def replay_digests(ima_log):
    """The sha256-bank values the kernel extends, one per entry (nos/vm/ima_tools.py extends)."""
    here = pathlib.Path(__file__).resolve().parent
    out = subprocess.run([sys.executable, "-I", str(here.parent / "vm" / "ima_tools.py"), "extends", str(ima_log)],
                         check=True, capture_output=True, text=True).stdout
    return [bytes.fromhex(h) for h in out.split()]


def evidence(tpm, config, outdir, ima_log, golden, quotes):
    outdir.mkdir(parents=True, exist_ok=True)
    before = tpm.pcr10()
    if before != bytes(32):
        raise TpmError(f"PCR 10 is not zero ({before.hex()}): reboot so the replayed log starts from reset")
    digests = replay_digests(ima_log)
    t0 = time.perf_counter()
    for d in digests:
        tpm.extend_pcr10(d)
    extend_ms = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    handle, ak = tpm.create_ak()
    create_ms = (time.perf_counter() - t0) * 1000
    try:
        cfg = config.read_bytes()
        salt, nonce, ts = os.urandom(32), os.urandom(32), int(time.time())
        com = hashlib.sha256(b"zkNetAudit/config-commitment/v1" + salt + hashlib.sha256(cfg).digest()).digest()
        q = hashlib.sha256(b"zkNetAudit/quote-qualifying-data/v1" + nonce + ts.to_bytes(8, "big") + com).digest()
        lat = []
        for _ in range(quotes):
            t0 = time.perf_counter()
            attest, sig = tpm.quote(handle, q)
            lat.append((time.perf_counter() - t0) * 1000)
    finally:
        tpm.flush(handle)
    pcr = tpm.pcr10()
    ev = {"ak_key": ak.hex(), "nonce": nonce.hex(), "salt": salt.hex(), "timestamp": ts,
          "attest": attest.hex(), "signature": sig.hex(), "ima_digest_len": 20,
          "ima_log": "ima.bin", "golden_policy": "golden.bin",
          "source": "physical AMD fTPM via Windows TBS, replaying the testbed VM's IMA log (nos/hwtpm/tbs_tpm.py)"}
    (outdir / "evidence.json").write_text(json.dumps(ev, indent=1))
    shutil.copyfile(ima_log, outdir / "ima.bin")
    shutil.copyfile(golden, outdir / "golden.bin")
    shutil.copyfile(config, outdir / "running.conf")
    mean = sum(lat) / len(lat)
    sd = (sum((x - mean) ** 2 for x in lat) / (len(lat) - 1)) ** 0.5 if len(lat) > 1 else 0.0
    return {"ima_entries_extended": len(digests), "pcr_extend_total_ms": round(extend_ms, 1),
            "pcr_extend_per_entry_ms": round(extend_ms / len(digests), 2),
            "ak_create_ms": round(create_ms, 1), "quotes": len(lat),
            "quote_ms_mean": round(mean, 1), "quote_ms_sd": round(sd, 1), "quote_ms_all": [round(x, 1) for x in lat],
            "pcr10_after": pcr.hex(), "attest_bytes": len(attest)}


def main(argv):
    tpm = Tbs()
    try:
        if argv[:1] == ["info"]:
            print(json.dumps(info(tpm), indent=1))
        elif argv[:1] == ["evidence"] and len(argv) >= 5:
            quotes = int(argv[argv.index("--quotes") + 1]) if "--quotes" in argv else 10
            config, outdir, ima_log, golden = map(pathlib.Path, argv[1:5])
            res = {"tpm": info(tpm)}
            res.update(evidence(tpm, config, outdir, ima_log, golden, quotes))
            print(json.dumps(res, indent=1))
        else:
            print(__doc__)
            return 2
    finally:
        tpm.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
