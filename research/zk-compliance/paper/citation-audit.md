# Citation audit

Two parts. **Part I** audits the citations that carry weight: a claim in the paper, the reference
cited for it, whether the reference exists as cited, and — the question that actually matters —
whether it supports *that exact claim*. **Part II** reports the bibliography-wide verification state
and what should be pruned.

Raw machine output: `citation-audit.tsv` (produced by `verify_refs.py`, OpenAlex, 2026-09-24).

---

## Part I — Load-bearing claims

| # | Claim in the paper | Citation | Exists as cited? | Supports the exact claim? |
|---|---|---|---|---|
| 1 | Configuration errors dominate outages | `yin2011empirical`, `xu2013blame` | Yes (OpenAlex) | **Yes** for software systems; the paper says "production systems", not "networks" |
| 2 | BGP misconfiguration is a measured global phenomenon | `mahajan2002bgp` | Yes | **Yes**, and it is the canonical citation |
| 3 | Configuration analysis assumes plaintext access | `fogel2015batfish`, `beckett2017minesweeper` | Yes | **Yes** by construction — both take configuration files as input. This is an argument from absence, stated as such |
| 4 | Practitioners keep a third verdict | `nessuscompliance` | Vendor documentation, cited as such | **Yes**, but it is documentation, not a study; the paper does not lean on it for more than existence |
| 5 | Closed-world assumption | `reiter1978cwa` | Yes | **Yes** — foundational, used only for the semantics of absence |
| 6 | Kleene's strong connectives | `kleene1952` | Yes (book) | **Yes**; page reference not confirmed |
| 7 | Three-valued model checking precedent | `bruns1999threevalued` | Yes | **Yes** for the technique; not for our setting |
| 8 | Min-entropy leakage is the standard one-try measure | `smith2009qif` | Yes | **Yes** — this is the paper that introduced it |
| 9 | Gain functions motivate an attack-weighted target | `alvim2012gleakage` | Yes | **Yes**; we use a specific gain function rather than the general framework |
| 10 | Deterministic channel ⇒ min-entropy leakage ≤ log₂(#outputs) | `braun2009capacity`, `smith2009qif` | Yes (DOI, volume, pages via OpenAlex) | **Yes** — one-try capacity; this is the bound we quote as a theorem |
| 11 | zkVM/proof machinery, claimed as not ours | `risc0`, `kothapalli2022nova`, `groth2016size`, … | Yes | **Yes**; cited for existence, never for a property we measure |
| 12 | ZK compliance over structured data (SBOM, ML, traffic, ICS) | `castiglione2026verisbom`, `sorger2026zksbom`, `nguyen2026trustbom`, `scaramuzza2025zkmlops`, `grubbs2022zkmiddleboxes`, `ramanan2025zkstar` | Yes | **Yes** for "input is structured". This is the load-bearing novelty claim and rests on reading each abstract, not on a keyword search |
| 13 | Property-based attestation is the closest ancestor | `sadeghi2004pba`, `chen2006pbaprotocol` | Yes | **Yes** — and the paper states precisely what it does *not* do (parse text, evaluate a pack, reason about absence, quantify disclosure) |
| 14 | RATS / device attestation composes with ours | `rfc9334`, `rfc9683` | Yes (IETF datatracker) | **Yes** — they attest software, we attest configuration |
| 15 | DECO-style notarization as the L2 design | `zhang2020deco` | Yes | **Yes** for the mechanism we describe but did not implement |
| 16 | Metha is the device-in-the-loop methodology we do not take | `birkner2021metha` | Yes (USENIX) | **Yes** — it tests verifiers against real routers, which is exactly the C2 direction |
| 17 | Differential / metamorphic testing method | `mckeeman1998differential`, `yang2011csmith`, `le2014emi`, `segura2016survey`, `chen2018metamorphic` | Yes | **Yes** for the techniques; none is about configuration auditors |
| 18 | TEEs offer the same service under hardware trust | `schnabl2025attestableaudits`, `castillo2025vsla` | Yes | **Partly** — they support "TEE-based attested audits exist". Our architectural comparison is our own reasoning and is labelled as not measured |
| 19 | Enclave side channels are a real literature | `costan2016sgx` | Yes | **Partly** — cited as an SGX explainer, not as a survey of attacks. A dedicated side-channel citation would be stronger |
| 20 | Configuration sharing is dangerous, hence scarce data | `wang2025netcloak` | Yes | **Yes** — a system built to anonymize configurations for sharing |
| 21 | Compliance standards themselves contain defects | `stevens2020compliance` | Yes | **Yes** |
| 22 | LLM-generated configurations sharpen the motivation | `mondal2023llm`, `lian2023ciri`, `protogeros2026repair`, `asadli2026agentic`, `wang2025arena` | Yes (arXiv API) | **Weakly** — motivational only; the paper says "orthogonal". Candidates for pruning if space is short |

**Verdict on Part I.** No claim in the paper is supported by a citation that does not exist. Three
rows are honestly weaker than the rest: #18 and #19 support the TEE discussion, which is why that
section says explicitly that we built no baseline; #22 is motivational padding.

---

## Part II — Bibliography-wide state (110 entries)

| State | Count | Meaning |
|---|---|---|
| Verified 2026-09-23 against a primary source | 54 | OpenAlex, arXiv API, USENIX, NDSS, IETF, publisher pages |
| Confirmed 2026-09-24 on title and year via OpenAlex | 48 | `verify_refs.py`; page numbers and DOIs still unconfirmed |
| Author lists completed from arXiv (were placeholders) | 7 | `hardening2025paranoia`, `xing2025qa`, `fujita2025static`, `nakamura2025extract`, `protogeros2026repair`, `asadli2026agentic`, `wang2025arena` |
| Not indexed by an OpenAlex title search | 4 | `elhassany2018netcomplete`, `kim2011evolution`, `stoeckle2022scapolite`, `garfinkel2003terra` — venue and year from the conference programme, marked in the entry |
| Matched under a different year | 1 | `beckett2016propane` (OpenAlex best match is 2019, likely a reprint) |
| Preprint-only match | 1 | `prabhu2020plankton` (OpenAlex indexes arXiv:1911.02128; NSDI 2020 from the USENIX programme) |

ACM DL, IEEE Xplore, Springer and DBLP block automated access from this machine, which is why page
numbers and DOIs are generally *not* independently confirmed. Every entry's note now says what was
checked and what was not; no entry claims a verification that did not happen.

### Prune list, if a reviewer says the bibliography is padded

Twelve entries do work only in a single list-style sentence and could go without weakening any claim:
`li2021injection`, `sun2020ctest`, `cheng2021prioritization`, `bauer2011policy`,
`bufalino2025kubernetes`, `rahman2023kubernetes`, `lira2024zerotouch`, `benhoudi2022neural`,
`wang2025arena`, `asadli2026agentic`, `xing2025qa`, `hardening2025paranoia`. That would leave 98
entries, every one of them cited for a specific claim. We would keep all of the Part I rows.

### What a reader should not conclude

A verified citation is not an endorsement that the cited work supports our interpretation of it; that
is what Part I is for. And the completeness of the sweep behind the novelty claim is bounded by the
indexes we could reach — stated in `novelty-statement.md`, not hidden in a footnote.
