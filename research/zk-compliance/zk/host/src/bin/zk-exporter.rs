//! zk-exporter: The standalone measured on-device exporter (SELinux domain zkexporter_t).
//!
//! Statically compiled Rust binary removing Python and dynamic script dependencies
//! from the TCB. Directly interacts with the device TPM and reads running config.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Digest, Sha256};

const DOM_C: &[u8] = b"zkNetAudit/config-commitment/v1";
const DOM_Q: &[u8] = b"zkNetAudit/quote-qualifying-data/v1";
const AK: &str = "0x81010003";
const EK: &str = "0x81010001";
const BOOT_PCRS: &str = "sha256:0,1,2,3,4,5,6,7";
const VTYSH: &str = "/usr/bin/vtysh";
const IMA_LOG: &str = "/sys/kernel/security/ima/binary_runtime_measurements";

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Err("odd length hex"); }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i+2], 16).map_err(|_| "invalid hex")?;
        bytes.push(b);
    }
    Ok(bytes)
}

fn tpm(cmd: &str, args: &[&str]) -> Vec<u8> {
    let out = Command::new(format!("/usr/bin/{}", cmd))
        .args(args)
        .env("TPM2TOOLS_TCTI", "device:/dev/tpmrm0")
        .env("PATH", "/usr/bin:/usr/sbin")
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {}", cmd, e));
    if !out.status.success() {
        panic!("{} failed: {}", cmd, String::from_utf8_lossy(&out.stderr));
    }
    out.stdout
}

fn sec1_from_pem(path: &str) -> Vec<u8> {
    let content = fs::read_to_string(path).expect("failed to read pem");
    let b64: String = content.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64_decode(&b64);
    assert!(der.len() >= 65, "der too short");
    let point = &der[der.len() - 65..];
    assert_eq!(point[0], 4, "not an uncompressed P-256 point");
    point.to_vec()
}

fn base64_decode(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

fn policy_session(work: &Path, kind: &str) -> String {
    let ctx = work.join(format!("{}.session", kind));
    let ctx_str = ctx.to_str().unwrap();
    tpm("tpm2_startauthsession", &["--policy-session", "-S", ctx_str]);
    if kind == "ek" {
        tpm("tpm2_policysecret", &["-S", ctx_str, "-c", "e"]);
    } else {
        tpm("tpm2_policypcr", &["-S", ctx_str, "-l", BOOT_PCRS]);
    }
    ctx_str.to_string()
}

fn provision() {
    let work = std::env::temp_dir().join(format!("zk_prov_{}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    for handle in [AK, EK] {
        let _ = Command::new("/usr/bin/tpm2_evictcontrol")
            .args(["-C", "o", "-c", handle])
            .output();
    }
    tpm("tpm2_createek", &["-c", EK, "-G", "ecc", "-u", "/var/lib/zk/ek.pub"]);
    let pcrs_path = work.join("pcrs.bin");
    tpm("tpm2_pcrread", &[BOOT_PCRS, "-o", pcrs_path.to_str().unwrap()]);
    let policy_path = work.join("ak.policy");
    tpm("tpm2_createpolicy", &["--policy-pcr", "-l", BOOT_PCRS, "-f", pcrs_path.to_str().unwrap(), "-L", policy_path.to_str().unwrap()]);
    let s = policy_session(&work, "ek");
    let ak_pub = work.join("ak.pub");
    let ak_priv = work.join("ak.priv");
    tpm("tpm2_create", &["-C", EK, "-P", &format!("session:{}", s), "-G", "ecc256:ecdsa-sha256:null", "-g", "sha256",
        "-a", "fixedtpm|fixedparent|sensitivedataorigin|restricted|sign", "-L", policy_path.to_str().unwrap(),
        "-u", ak_pub.to_str().unwrap(), "-r", ak_priv.to_str().unwrap()]);
    tpm("tpm2_flushcontext", &[&s]);
    let s = policy_session(&work, "ek");
    let ak_ctx = work.join("ak.ctx");
    tpm("tpm2_load", &["-C", EK, "-P", &format!("session:{}", s), "-u", ak_pub.to_str().unwrap(), "-r", ak_priv.to_str().unwrap(),
        "-c", ak_ctx.to_str().unwrap(), "-n", "/var/lib/zk/ak.name"]);
    tpm("tpm2_flushcontext", &[&s]);
    tpm("tpm2_evictcontrol", &["-C", "o", "-c", ak_ctx.to_str().unwrap(), AK]);
    tpm("tpm2_flushcontext", &["-t"]);
    tpm("tpm2_readpublic", &["-c", AK, "-f", "pem", "-o", "/var/lib/zk/ak.pem"]);
    let _ = fs::remove_dir_all(&work);

    println!("ak_key {}", hex_encode(&sec1_from_pem("/var/lib/zk/ak.pem")));
    println!("ak_name {}", hex_encode(&fs::read("/var/lib/zk/ak.name").unwrap()));
    println!("ek_pub {}", hex_encode(&fs::read("/var/lib/zk/ek.pub").unwrap()));
}

fn ima_prefix(log: &[u8], pcr_digest: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pcr = [0u8; 32];
    if Sha256::digest(&pcr).as_slice() == pcr_digest {
        return Ok(Vec::new());
    }
    let mut at = 0;
    while at < log.len() {
        let start = at;
        if at + 24 > log.len() { break; }
        at += 24;
        if at + 4 > log.len() { break; }
        let n1 = u32::from_le_bytes(log[at..at+4].try_into().unwrap()) as usize;
        at += 4 + n1;
        if at + 4 > log.len() { break; }
        let n2 = u32::from_le_bytes(log[at..at+4].try_into().unwrap()) as usize;
        if at + 4 + n2 > log.len() { break; }
        let data = &log[at + 4..at + 4 + n2];
        at += 4 + n2;
        let logged = &log[start + 4..start + 24];
        let extend = if logged == [0u8; 20] {
            [0xffu8; 32]
        } else {
            Sha256::digest(data).into()
        };
        let mut hasher = Sha256::new();
        hasher.update(&pcr);
        hasher.update(&extend);
        pcr = hasher.finalize().into();
        if Sha256::digest(&pcr).as_slice() == pcr_digest {
            return Ok(log[..at].to_vec());
        }
    }
    Err("no prefix of the IMA log replays to quoted PCR 10")
}

fn export(nonce_hex: &str, out_dir: &str) {
    let nonce = hex_decode(nonce_hex).expect("invalid hex nonce");
    assert_eq!(nonce.len(), 32, "nonce must be 32 bytes");
    fs::create_dir_all(out_dir).unwrap();

    let vtysh_out = Command::new(VTYSH)
        .args(["-c", "show running-config"])
        .output()
        .expect("failed to run vtysh");
    let config = vtysh_out.stdout;

    let work = std::env::temp_dir().join(format!("zk_exp_{}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    let salt_path = work.join("salt.bin");
    tpm("tpm2_getrandom", &["32", "-o", salt_path.to_str().unwrap()]);
    let salt = fs::read(&salt_path).expect("failed to read salt");

    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    let c_hash = Sha256::digest(&config);
    let mut com_hasher = Sha256::new();
    com_hasher.update(DOM_C);
    com_hasher.update(&salt);
    com_hasher.update(&c_hash);
    let com = com_hasher.finalize();

    let mut q_hasher = Sha256::new();
    q_hasher.update(DOM_Q);
    q_hasher.update(&nonce);
    q_hasher.update(&t.to_be_bytes());
    q_hasher.update(&com);
    let q = q_hasher.finalize();

    let s = policy_session(&work, "ak");
    let attest_path = work.join("attest.bin");
    let sig_path = work.join("sig.bin");
    tpm("tpm2_quote", &["-c", AK, "-p", &format!("session:{}", s), "-l", "sha256:10",
        "-q", &hex_encode(&q), "-m", attest_path.to_str().unwrap(), "-s", sig_path.to_str().unwrap(), "-g", "sha256"]);
    tpm("tpm2_flushcontext", &[&s]);

    let attest = fs::read(&attest_path).unwrap();
    let signature = fs::read(&sig_path).unwrap();
    let _ = fs::remove_dir_all(&work);

    let raw_log = fs::read(IMA_LOG).unwrap_or_default();
    let pcr_digest = if attest.len() >= 32 { &attest[attest.len() - 32..] } else { &[0u8; 32] };
    let log = ima_prefix(&raw_log, pcr_digest).unwrap_or(raw_log);

    let out_path = Path::new(out_dir);
    fs::write(out_path.join("ima.bin"), &log).unwrap();
    fs::write(out_path.join("running.conf"), &config).unwrap();

    let evidence = serde_json::json!({
        "ak_key": hex_encode(&sec1_from_pem("/var/lib/zk/ak.pem")),
        "nonce": hex_encode(&nonce),
        "salt": hex_encode(&salt),
        "timestamp": t,
        "attest": hex_encode(&attest),
        "signature": hex_encode(&signature),
        "ima_digest_len": 20,
        "ima_log": "ima.bin",
        "golden_policy": "golden.bin"
    });
    fs::write(out_path.join("evidence.json"), serde_json::to_string_pretty(&evidence).unwrap()).unwrap();

    println!("exported {} bytes of running configuration; IMA log {} bytes; quote extraData {}",
        config.len(), log.len(), hex_encode(&q));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: zk-exporter provision | activate <blob> | export --nonce <hex> --out <dir>");
        std::process::exit(1);
    }
    match args[1].as_str() {
        "provision" => {
            let _ = fs::create_dir_all("/var/lib/zk");
            provision();
        }
        "activate" => {
            if args.len() < 3 {
                eprintln!("Usage: zk-exporter activate <blob>");
                std::process::exit(1);
            }
            let work = std::env::temp_dir().join(format!("zk_act_{}", std::process::id()));
            fs::create_dir_all(&work).unwrap();
            let s = policy_session(&work, "ek");
            let secret_out = work.join("secret.out");
            tpm("tpm2_activatecredential", &["-c", AK, "-C", EK, "-i", &args[2], "-o", secret_out.to_str().unwrap(),
                "-P", &format!("session:{}", s)]);
            tpm("tpm2_flushcontext", &[&s]);
            let secret = fs::read(&secret_out).unwrap();
            let _ = fs::remove_dir_all(&work);
            println!("secret {}", hex_encode(&secret));
        }
        "export" => {
            let nonce_idx = args.iter().position(|a| a == "--nonce").expect("missing --nonce");
            let out_idx = args.iter().position(|a| a == "--out").expect("missing --out");
            export(&args[nonce_idx + 1], &args[out_idx + 1]);
        }
        other => {
            eprintln!("Unknown command: {}", other);
            std::process::exit(1);
        }
    }
}
