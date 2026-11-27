//! Prover / verifier CLI for the zero-knowledge configuration auditor.
//!
//! Protocol roles, one subcommand each:
//!
//!   prove          <config> [--evidence FILE] [--policy P] [--receipt FILE] [--kind composite|succinct] [--po2 N]
//!   verify         <receipt> [--expect-rulepack HEX] [--expect-device AK_HEX] [--expect-golden HEX]
//!                            [--expect-nonce HEX] [--max-age SECONDS] [--expect-policy full|counts|threshold:N:sev,...]
//!   execute        <config>... [--evidence FILE] [--policy P]    cycles, total and per phase; no proof (RQ1/RQ6)
//!   native         <config>... [--repeat N]                        the same statement run natively, not proved (RQ11)
//!   check          <config> --evidence FILE [--policy P]         the statement run natively once: prints ACCEPT, or
//!                                                                 REJECT (exit 1) with the failed check on stderr
//!   rulepack-hash  [<rulepack.json>]                              the H(R) a verifier pins: SHA-256 of the compiled pack
//!   golden-hash    <golden.bin>                                    the H(P_golden) a verifier pins
//!   inventory-root <AK pubkey hex>...                             the inventory root ρ a verifier publishes
//!   prove-fleet    <device receipt>... [--fleet-policy all|count] [--max-age SECONDS] [--receipt FILE]
//!   verify-fleet   <fleet receipt> [--expect-rulepack HEX] [--expect-golden HEX] [--expect-inventory HEX]
//!                                  [--expect-devices N] [--expect-policy full|counts|threshold:N:sev,...]
//!
//! Common: --rulepack FILE (default $ZKAUDIT_RULEPACK, else ../reference/rulepack_cis_cisco_ios.json)
//!         --transport serde|frames (default frames; serde is the original path, kept for the ablation)
//! Policies: full | counts | threshold:<min pass %>:<critical severity,...>
//!
//! An evidence file is what the device's measured exporter writes (nos/vm/): JSON with
//! `ak_key`, `nonce`, `salt`, `attest` and `signature` (a TPMT_SIGNATURE) in hex, the
//! integers `timestamp` and `ima_digest_len`, and `ima_log` / `golden_policy` as paths
//! relative to the JSON file. With evidence the salt is the exporter's, not a fresh
//! one: the quote binds `com`, and `com` binds the salt.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, Receipt};
use sha2::{Digest, Sha256};
use zkaudit_core::eval::RulePack;
use zkaudit_core::fleet::{self, FleetHeader, FleetJournal, FleetPolicy};
use zkaudit_core::rulepack;
use zkaudit_core::statement::{self, Crypto, DeviceEvidence, Disclosure, EvidenceHeader, GuestInput, Journal, Policy};
use zkaudit_core::{ima, tpm};
use zkaudit_methods::{ZKAUDIT_FLEET_GUEST_ELF, ZKAUDIT_FLEET_GUEST_ID, ZKAUDIT_GUEST_ELF, ZKAUDIT_GUEST_ID};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Native implementations; the guest uses the zkVM-accelerated ones.
struct HostCrypto;

impl Crypto for HostCrypto {
    fn sha256(&self, bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn verify_p256(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(key), Signature::from_slice(signature)) else {
            return false;
        };
        key.verify(message, &signature).is_ok()
    }
}

struct Args {
    all: Vec<String>,
}

impl Args {
    fn flag(&self, name: &str) -> Option<String> {
        self.all.iter().rposition(|a| a == name).and_then(|i| self.all.get(i + 1)).cloned()
    }

    /// Non-flag arguments after the subcommand.
    fn positional(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut skip = false;
        for arg in self.all.iter().skip(1) {
            if skip {
                skip = false;
            } else if arg.starts_with("--") {
                skip = true;
            } else {
                out.push(arg.clone());
            }
        }
        out
    }
}

fn main() -> Result<()> {
    let args = Args { all: std::env::args().skip(1).collect() };
    let rulepack_path = args
        .flag("--rulepack")
        .or_else(|| std::env::var("ZKAUDIT_RULEPACK").ok())
        .unwrap_or_else(|| "../reference/rulepack_cis_cisco_ios.json".into());
    let policy = parse_policy(&args.flag("--policy").unwrap_or_else(|| "full".into()))?;
    let po2: u32 = args.flag("--po2").map_or(Ok(20), |p| p.parse())?;
    let transport = match args.flag("--transport").as_deref().unwrap_or("frames") {
        "serde" => Transport::Serde,
        "frames" => Transport::Frames,
        other => return Err(format!("unknown transport {other}").into()),
    };
    let evidence: Option<(DeviceEvidence, [u8; 32])> = match args.flag("--evidence") {
        Some(path) => Some(load_evidence(&path)?),
        None => None,
    };
    let positional = args.positional();

    match args.all.first().map(String::as_str) {
        Some("rulepack-hash") => {
            let path = positional.first().cloned().unwrap_or(rulepack_path);
            println!("{}  {path}", hex(&HostCrypto.sha256(&compile_rulepack(&path)?)));
        }
        Some("golden-hash") => {
            let path = positional.first().ok_or("golden-hash needs a policy file")?;
            let bytes = fs::read(path)?;
            ima::GoldenPolicy::decode(&bytes)?;
            println!("{}  {path}", hex(&HostCrypto.sha256(&bytes)));
        }
        Some("check") => {
            let path = positional.first().ok_or("check needs a config path")?;
            let rulepack = compile_rulepack(&rulepack_path)?;
            let input = guest_input(&rulepack, path, &policy, evidence)?;
            // The statement panics on a failed check; its message (which check)
            // goes to stderr through the default hook.
            match std::panic::catch_unwind(|| statement::run(&input, &HostCrypto)) {
                Ok(journal) => {
                    println!("ACCEPT");
                    print_journal(&journal);
                }
                Err(_) => {
                    println!("REJECT");
                    std::process::exit(1);
                }
            }
        }
        Some("inventory-root") => {
            let keys = positional.iter().map(|k| unhex(k)).collect::<Result<Vec<_>>>()?;
            let mut sorted = keys.clone();
            sorted.sort();
            sorted.dedup();
            if sorted != keys {
                return Err("device keys must be given sorted and distinct (that is the committed order)".into());
            }
            println!("{}  ({} devices)", hex(&fleet::inventory_root(&sorted, &|b| HostCrypto.sha256(b))), sorted.len());
        }
        Some("prove-fleet") => {
            let receipts: Vec<Receipt> = positional
                .iter()
                .map(|path| Ok(bincode::deserialize(&fs::read(path)?)?))
                .collect::<Result<_>>()?;
            // Sort by device key: the fleet statement requires ascending order.
            let mut devices: Vec<(Vec<u8>, Journal, Receipt)> = receipts
                .into_iter()
                .map(|receipt| {
                    let journal: Journal = receipt.journal.decode()?;
                    let key = journal.device.as_ref().ok_or("a device receipt is not bound to a device")?.ak_key.clone();
                    Ok((key, journal, receipt))
                })
                .collect::<Result<_>>()?;
            devices.sort_by(|a, b| a.0.cmp(&b.0));

            let keys: Vec<Vec<u8>> = devices.iter().map(|(key, _, _)| key.clone()).collect();
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let max_age: u64 = args.flag("--max-age").map_or(Ok(86_400), |v| v.parse())?;
            let header = FleetHeader {
                device_image_id: ZKAUDIT_GUEST_ID,
                rulepack_sha256: devices[0].1.rulepack_sha256,
                // fleet::run requires every member to match; the verifier pins it.
                golden_policy_sha256: devices[0].1.device.as_ref().map(|d| d.golden_policy_sha256).unwrap_or_default(),
                inventory_root: fleet::inventory_root(&keys, &|b| HostCrypto.sha256(b)),
                window: (now.saturating_sub(max_age), now + 60),
                policy: match args.flag("--fleet-policy").as_deref().unwrap_or("all") {
                    "all" => FleetPolicy::AllSatisfied,
                    "count" => FleetPolicy::CountSatisfied,
                    other => return Err(format!("unknown fleet policy {other}").into()),
                },
                // The standard every member proof must have been held to; the
                // device receipts' own policy must equal it (see fleet::run).
                device_policy: devices[0].1.policy.clone(),
                devices: devices.len() as u32,
            };

            let mut builder = ExecutorEnv::builder();
            builder.write(&header)?;
            for (_, _, receipt) in &devices {
                builder.write_frame(receipt.journal.bytes.as_slice());
                builder.add_assumption(receipt.clone());
            }
            let env = builder.segment_limit_po2(po2).build()?;

            let started = Instant::now();
            let info = default_prover().prove_with_opts(env, ZKAUDIT_FLEET_GUEST_ELF, &ProverOpts::succinct())?;
            let prove_time = started.elapsed();
            let started = Instant::now();
            info.receipt.verify(ZKAUDIT_FLEET_GUEST_ID)?;
            let verify_time = started.elapsed();

            let journal: FleetJournal = info.receipt.journal.decode()?;
            let encoded = bincode::serialize(&info.receipt)?;
            if let Some(out) = args.flag("--receipt") {
                fs::write(&out, &encoded)?;
            }
            println!("devices           {}", journal.devices);
            println!("segments          {} (po2 {po2})", info.stats.segments);
            println!("cycles            total {}  user {}", info.stats.total_cycles, info.stats.user_cycles);
            println!("prove time        {:.2} s", prove_time.as_secs_f64());
            println!("verify time       {:.1} ms", verify_time.as_secs_f64() * 1e3);
            println!("seal size         {} bytes; receipt {} bytes", info.receipt.seal_size(), encoded.len());
            print_fleet_journal(&journal);
        }
        Some("verify-fleet") => {
            let path = positional.first().ok_or("verify-fleet needs a receipt path")?;
            let receipt: Receipt = bincode::deserialize(&fs::read(path)?)?;
            receipt.verify(ZKAUDIT_FLEET_GUEST_ID)?;
            let journal: FleetJournal = receipt.journal.decode()?;
            if journal.device_image_id != ZKAUDIT_GUEST_ID {
                return Err("REJECT: fleet proof aggregates a different per-device program".into());
            }
            for (flag, actual) in [
                ("--expect-rulepack", hex(&journal.rulepack_sha256)),
                ("--expect-golden", hex(&journal.golden_policy_sha256)),
                ("--expect-inventory", hex(&journal.inventory_root)),
                ("--expect-devices", journal.devices.to_string()),
                ("--expect-policy", policy_string(&journal.device_policy)),
            ] {
                if let Some(expected) = args.flag(flag) {
                    if expected.to_lowercase() != actual {
                        return Err(format!("REJECT: {flag} mismatch (proof says {actual})").into());
                    }
                }
            }
            println!("fleet receipt VALID for guest image {}", hex_words(&ZKAUDIT_FLEET_GUEST_ID));
            print_fleet_journal(&journal);
        }
        Some("execute") => {
            let rulepack = compile_rulepack(&rulepack_path)?;
            println!("file\tbytes\tlines\tsegments\tcycles\t{}\tdisclosure\tdetail", PHASES.join("\t"));
            for path in &positional {
                let input = guest_input(&rulepack, path, &policy, evidence.clone())?;
                let mut guest_stderr = Vec::new();
                let env = build_env(&input, transport, po2, &mut guest_stderr)?;
                let session = default_executor().execute(env, ZKAUDIT_GUEST_ELF)?;
                let journal: Journal = session.journal.decode()?;
                let cycles: u64 = session.segments.iter().map(|s| u64::from(s.cycles)).sum();
                let (main_phases, detail) = phase_cycles(&guest_stderr);
                let phases: Vec<String> = main_phases.iter().map(u64::to_string).collect();
                println!(
                    "{path}\t{}\t{}\t{}\t{cycles}\t{}\t{}\t{detail}",
                    input.config.len(),
                    input.config.iter().filter(|b| **b == b'\n').count() + 1,
                    session.segments.len(),
                    phases.join("\t"),
                    summarize(&journal.disclosure)
                );
            }
        }
        // The same statement, run natively instead of proved. This is the floor
        // for any execution-based design -- a TEE runs exactly this code inside
        // an enclave -- so it bounds from below what the confidentiality of a
        // zero-knowledge proof costs, without us having to model enclave
        // overheads we cannot measure on this hardware.
        Some("native") => {
            let rulepack = compile_rulepack(&rulepack_path)?;
            let repeats: u32 = args.flag("--repeat").map_or(Ok(100), |n| n.parse())?;
            println!("file\tbytes\trepeats\tmean_us\tmin_us\tmax_us\tdisclosure");
            for path in &positional {
                let input = guest_input(&rulepack, path, &policy, evidence.clone())?;
                let mut journal = statement::run(&input, &HostCrypto); // warm the caches
                let (mut total, mut best, mut worst) = (0u128, u128::MAX, 0u128);
                for _ in 0..repeats {
                    let started = Instant::now();
                    journal = statement::run(&input, &HostCrypto);
                    let elapsed = started.elapsed().as_nanos();
                    total += elapsed;
                    best = best.min(elapsed);
                    worst = worst.max(elapsed);
                }
                println!(
                    "{path}\t{}\t{repeats}\t{:.1}\t{:.1}\t{:.1}\t{}",
                    input.config.len(),
                    total as f64 / repeats as f64 / 1000.0,
                    best as f64 / 1000.0,
                    worst as f64 / 1000.0,
                    summarize(&journal.disclosure)
                );
            }
        }
        Some("prove") => {
            let path = positional.first().ok_or("prove needs a config path")?;
            let rulepack = compile_rulepack(&rulepack_path)?;
            let input = guest_input(&rulepack, path, &policy, evidence)?;
            let expected = statement::run(&input, &HostCrypto);
            let opts = match args.flag("--kind").as_deref().unwrap_or("composite") {
                "composite" => ProverOpts::default(),
                "succinct" => ProverOpts::succinct(),
                other => return Err(format!("unknown receipt kind {other}").into()),
            };
            let mut guest_stderr = Vec::new();
            let env = build_env(&input, transport, po2, &mut guest_stderr)?;

            let started = Instant::now();
            let info = default_prover().prove_with_opts(env, ZKAUDIT_GUEST_ELF, &opts)?;
            let prove_time = started.elapsed();

            let started = Instant::now();
            info.receipt.verify(ZKAUDIT_GUEST_ID)?;
            let verify_time = started.elapsed();

            let journal: Journal = info.receipt.journal.decode()?;
            assert_eq!(journal, expected, "guest journal differs from native execution");
            let encoded = bincode::serialize(&info.receipt)?;
            if let Some(out) = args.flag("--receipt") {
                fs::write(&out, &encoded)?;
            }
            println!("config            {path} ({} bytes)", input.config.len());
            println!("segments          {} (po2 {po2})", info.stats.segments);
            println!(
                "cycles            total {}  user {}  paging {}",
                info.stats.total_cycles, info.stats.user_cycles, info.stats.paging_cycles
            );
            println!("prove time        {:.2} s", prove_time.as_secs_f64());
            println!("verify time       {:.1} ms", verify_time.as_secs_f64() * 1e3);
            println!("seal size         {} bytes; receipt {} bytes", info.receipt.seal_size(), encoded.len());
            print_journal(&journal);
        }
        Some("verify") => {
            // Two timings (Task 5): the seal check alone, and the verifier's whole
            // job -- read and decode the receipt file, check the seal, decode the
            // journal, check every pinned public input.
            let path = positional.first().ok_or("verify needs a receipt path")?;
            let started = Instant::now();
            let receipt: Receipt = bincode::deserialize(&fs::read(path)?)?;
            let seal_started = Instant::now();
            receipt.verify(ZKAUDIT_GUEST_ID)?;
            let seal_time = seal_started.elapsed();
            let journal: Journal = receipt.journal.decode()?;
            check_expectations(&args, &journal)?;
            let total_time = started.elapsed();
            println!("receipt VALID for guest image {}", hex_words(&ZKAUDIT_GUEST_ID));
            println!("verify seal       {:.2} ms", seal_time.as_secs_f64() * 1e3);
            println!("verify end-to-end {:.2} ms", total_time.as_secs_f64() * 1e3);
            print_journal(&journal);
        }
        _ => {
            eprintln!("usage: zkaudit prove|verify|execute|check|native ... (see source header)");
            std::process::exit(2);
        }
    }
    Ok(())
}

/// The verifier's side of the protocol beyond the zkVM check: right rule pack,
/// a device it enrolled, the nonce it issued, and a recent export.
fn check_expectations(args: &Args, journal: &Journal) -> Result<()> {
    if let Some(expect) = args.flag("--expect-rulepack") {
        if hex(&journal.rulepack_sha256) != expect.to_lowercase() {
            return Err("REJECT: receipt was produced against a different rule pack".into());
        }
    }
    // A verifier that does not pin the policy learns nothing: `threshold:0:`
    // is satisfied by every configuration.
    if let Some(expected) = args.flag("--expect-policy") {
        if expected != policy_string(&journal.policy) {
            return Err(format!(
                "REJECT: proof used policy {} , not the one required",
                policy_string(&journal.policy)
            )
            .into());
        }
    }
    let wants_device =
        ["--expect-device", "--expect-golden", "--expect-nonce", "--max-age"].iter().any(|f| args.flag(f).is_some());
    if wants_device {
        let device = journal.device.as_ref().ok_or("REJECT: receipt is not bound to any device (L0)")?;
        if let Some(expect) = args.flag("--expect-device") {
            if hex(&device.ak_key) != expect.to_lowercase() {
                return Err("REJECT: config was quoted by an attestation key not in the inventory".into());
            }
        }
        if let Some(expect) = args.flag("--expect-golden") {
            if hex(&device.golden_policy_sha256) != expect.to_lowercase() {
                return Err("REJECT: device was appraised against a different golden policy".into());
            }
        }
        if let Some(expect) = args.flag("--expect-nonce") {
            if hex(&device.nonce) != expect.to_lowercase() {
                return Err("REJECT: nonce is not the one this verifier issued (replay?)".into());
            }
        }
        if let Some(max_age) = args.flag("--max-age") {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            if now.saturating_sub(device.timestamp) > max_age.parse::<u64>()? {
                return Err("REJECT: device export is older than the allowed window".into());
            }
        }
    }
    Ok(())
}

/// How the input reaches the guest; must match the guest's transport word.
#[derive(Clone, Copy)]
enum Transport {
    /// Whole `GuestInput` through the zkVM serde codec (the original, slow path).
    Serde = 0,
    /// Serde header, then the byte strings (`GuestInput::frames`) as raw length-prefixed frames.
    Frames = 1,
}

fn build_env<'a>(input: &GuestInput, transport: Transport, po2: u32, guest_stderr: &'a mut Vec<u8>) -> Result<ExecutorEnv<'a>> {
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&[transport as u32]);
    match transport {
        Transport::Serde => {
            builder.write(input)?;
        }
        Transport::Frames => {
            builder.write(&input.header())?;
            for frame in input.frames() {
                builder.write_frame(frame);
            }
        }
    }
    Ok(builder.segment_limit_po2(po2).stderr(guest_stderr).build()?)
}

/// Phase names in the order the guest marks them (see `statement::run`).
const PHASES: [&str; 8] = ["input", "commit", "quote", "ima", "rulepack", "parse", "evaluate", "commit-journal"];

/// Per-phase cycles from the guest's cumulative `zkaudit-phase <name> <cycles>`
/// marks: the main [`PHASES`] (each measured from the previous main phase), and
/// a `name=delta,...` detail string over every mark, sub-phases included.
fn phase_cycles(guest_stderr: &[u8]) -> (Vec<u64>, String) {
    let text = String::from_utf8_lossy(guest_stderr);
    let marks: Vec<(&str, u64)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("zkaudit-phase "))
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(name, cycles)| Some((name, cycles.trim().parse().ok()?)))
        .collect();
    let mut previous = 0;
    let main = PHASES
        .iter()
        .map(|phase| match marks.iter().find(|(name, _)| name == phase) {
            Some(&(_, cumulative)) => {
                let delta = cumulative.saturating_sub(previous);
                previous = cumulative;
                delta
            }
            None => 0,
        })
        .collect();
    let mut previous = 0;
    let detail = marks
        .iter()
        .map(|&(name, cumulative)| {
            let delta = cumulative.saturating_sub(previous);
            previous = cumulative;
            format!("{name}={delta}")
        })
        .collect::<Vec<_>>()
        .join(",");
    (main, detail)
}

/// Read a JSON rule pack and compile it to the form the guest decodes.
fn compile_rulepack(path: &str) -> Result<Vec<u8>> {
    let pack: RulePack = serde_json::from_slice(&fs::read(path)?)?;
    Ok(rulepack::compile(&pack).map_err(|e| e.0)?)
}

fn guest_input(
    rulepack: &[u8],
    path: &str,
    policy: &Policy,
    evidence: Option<(DeviceEvidence, [u8; 32])>,
) -> Result<GuestInput> {
    let (evidence, salt) = match evidence {
        // The exporter chose the salt: the quote binds com, and com binds it.
        Some((evidence, salt)) => (Some(evidence), salt),
        None => (None, random_bytes::<32>()?),
    };
    Ok(GuestInput { rulepack: rulepack.to_vec(), config: fs::read(path)?, salt, policy: policy.clone(), evidence })
}

/// Read an exporter's evidence file (format in the header comment) and its salt.
fn load_evidence(path: &str) -> Result<(DeviceEvidence, [u8; 32])> {
    let json: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    let dir = Path::new(path).parent().unwrap_or(Path::new("."));
    let field = |name: &str| json.get(name).ok_or_else(|| format!("evidence has no {name}"));
    let text = |name: &str| -> Result<String> { Ok(field(name)?.as_str().ok_or(format!("{name} is not a string"))?.to_owned()) };
    let int = |name: &str| -> Result<u64> { Ok(field(name)?.as_u64().ok_or(format!("{name} is not an integer"))?) };
    let header = EvidenceHeader {
        ak_key: unhex(&text("ak_key")?)?,
        nonce: unhex(&text("nonce")?)?.try_into().map_err(|_| "nonce must be 32 bytes")?,
        timestamp: int("timestamp")?,
        quote_signature: tpm::ecdsa_signature_rs(&unhex(&text("signature")?)?)?.to_vec(),
        ima_digest_len: u32::try_from(int("ima_digest_len")?)?,
    };
    let salt: [u8; 32] = unhex(&text("salt")?)?.try_into().map_err(|_| "salt must be 32 bytes")?;
    let evidence = DeviceEvidence {
        header,
        attest: unhex(&text("attest")?)?,
        ima_log: fs::read(dir.join(text("ima_log")?))?,
        golden_policy: fs::read(dir.join(text("golden_policy")?))?,
    };
    Ok((evidence, salt))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fs::File::open("/dev/urandom")?.read_exact(&mut out)?;
    Ok(out)
}

/// The canonical spelling of a policy, so a verifier can pin it with the same
/// string it would pass to `--policy`.
fn policy_string(policy: &Policy) -> String {
    match policy {
        Policy::Full => "full".into(),
        Policy::Counts => "counts".into(),
        Policy::Threshold { min_pass_percent, critical } => {
            format!("threshold:{min_pass_percent}:{}", critical.join(","))
        }
    }
}

fn parse_policy(text: &str) -> Result<Policy> {
    let parts: Vec<&str> = text.split(':').collect();
    Ok(match parts.as_slice() {
        ["full"] => Policy::Full,
        ["counts"] => Policy::Counts,
        ["threshold", pct, critical] => Policy::Threshold {
            min_pass_percent: pct.parse()?,
            critical: critical.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
        },
        _ => return Err(format!("bad policy {text:?}").into()),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..text.len()).step_by(2).map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?)).collect()
}

fn hex_words(words: &[u32; 8]) -> String {
    words.iter().flat_map(|w| w.to_le_bytes()).map(|b| format!("{b:02x}")).collect()
}

fn summarize(disclosure: &Disclosure) -> String {
    match disclosure {
        Disclosure::Unauditable => "UNAUDITABLE".into(),
        Disclosure::Full(verdicts) => {
            let pass = verdicts.iter().filter(|(_, v)| v.as_str() == "PASS").count();
            format!("full({pass}/{}_pass)", verdicts.len())
        }
        Disclosure::Counts { pass, fail, needs_review, unsupported } => {
            format!("counts(P{pass}_F{fail}_R{needs_review}_U{unsupported})")
        }
        Disclosure::Threshold { satisfied } => format!("threshold({satisfied})"),
    }
}

fn print_fleet_journal(journal: &FleetJournal) {
    println!("--- fleet journal (all the verifier learns) ---");
    println!("per-device program {}", hex_words(&journal.device_image_id));
    println!("rule pack sha256   {}", hex(&journal.rulepack_sha256));
    println!("golden policy      {}", hex(&journal.golden_policy_sha256));
    println!("inventory root     {}", hex(&journal.inventory_root));
    println!("devices covered    {}", journal.devices);
    println!("per-device policy  {}", policy_string(&journal.device_policy));
    println!("window             {} .. {} (unix)", journal.window.0, journal.window.1);
    println!("all satisfied      {}", journal.all_satisfied);
    match journal.satisfied {
        Some(count) => println!("satisfied          {count} of {}", journal.devices),
        None => println!("satisfied          <not disclosed by this policy>"),
    }
}

fn print_journal(journal: &Journal) {
    println!("--- journal (all the verifier learns) ---");
    println!("rule pack sha256  {}", hex(&journal.rulepack_sha256));
    println!("config commitment {}", hex(&journal.config_commitment));
    match &journal.device {
        Some(device) => {
            println!("golden policy     {}", hex(&device.golden_policy_sha256));
            println!("attestation key   {}", hex(&device.ak_key));
            println!("nonce             {}", hex(&device.nonce));
            println!("exported at       {} (unix)", device.timestamp);
        }
        None => println!("device            none (L0: not bound to a device)"),
    }
    println!("policy            {:?}", journal.policy);
    match &journal.disclosure {
        Disclosure::Full(verdicts) => {
            for (rule, verdict) in verdicts {
                println!("  {rule:<32} {}", verdict.as_str());
            }
        }
        other => println!("disclosure        {}", summarize(other)),
    }
}
