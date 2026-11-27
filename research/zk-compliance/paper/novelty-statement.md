# Novelty statement

One paragraph, then the defence.

---

## The claim

> Zero-knowledge compliance systems today prove properties of **structured** artifacts: an SBOM
> document, a tensor, a packet stream, a telemetry series. Network configuration analysis, in two
> decades of work from Batfish to KATch, assumes the analyst **holds the configuration in plaintext**.
> Attestation proves **which software** a device runs, or maps a binary measurement to a property
> through a certifier. Nobody proves, in zero knowledge, that a device's **unstructured vendor
> configuration text** satisfies a **published, hash-pinned rule pack**, bound to a configuration that
> device signed, disclosing only what a declared policy permits.

That gap is the paper. The technical consequence — and the reason this is not an application of an
existing result — is that the **parser must live inside the proven statement**, which forces three
problems no prior system in this space has had to solve.

## Why the parser-inside-the-proof changes the problem

1. **The trusted computing base becomes a dialect-ridden program.** When the input is structured, a
   reviewer must trust a predicate. When it is Cisco IOS or Junos text, a reviewer must trust a parser
   — and the proof certifies its bugs as faithfully as its correctness. This forces a *fidelity
   methodology* as a first-class contribution: differential testing against our reference implementation,
   adversarial metamorphic corpora, and compliance-sensitive mutation testing. We claim this
   methodology generalizes to any zero-knowledge system whose statement contains a parser.

2. **Silence becomes load-bearing.** A configuration that does not mention a control is the normal
   case, not an error case, and the verifier cannot look at the file to notice. Three-valued verdicts
   (Kleene, 1952) and closed-world reasoning (Reiter, 1978) are old; what is new is that under zero
   knowledge the third value becomes a *security* property with a soundness theorem, because there is
   no human who can see that a control was never really checked.

3. **The answer itself is the attack surface.** A compliance report is a prioritized attack plan, and
   under a proof system the operator gets to choose how much of it to emit. That makes disclosure a
   designed, measurable quantity rather than a fixed cost — and to our knowledge nobody has measured
   what a compliance result leaks.

## What is explicitly *not* novel, and we say so in the paper

- The proof system. RISC Zero, folding-based recursion, STARK machinery: all used, none contributed.
- Three-valued logic and the closed-world assumption.
- Differential and metamorphic testing as techniques.
- Quantitative information flow measures (Shannon, min-entropy, g-leakage, one-try capacity).
- The rule content: the packs are CIS-derived.

## The nearest neighbours, and the line

| Nearest work | What it does | Why it is not this |
|---|---|---|
| Property-based attestation (Sadeghi & Stüble 2004) | Prove a platform has a property without revealing its configuration | Maps *binary measurements* to properties through a certifier; no parsing of configuration text, no rule pack, no absence semantics, no disclosure measurement |
| RFC 9683 / RATS | Prove which software a device runs | Complementary and composable; says nothing about configuration |
| ZK middleboxes, DECO, zkML, the zk-SBOM line | Prove properties of structured data or a computation | Input is structured; the three problems above do not arise |
| Batfish, Minesweeper, Config2Spec, Campion | Analyse configurations deeply | Assume plaintext access — the assumption we remove |
| Compliance scanner studies | Study the standard or the scanner | Nobody studies the *report* as a sensitive artifact |
| TEE-based attestable audits | Same service under hardware trust | A different trust base, cheaper to run; everything here except the backend transfers to it |

## Honest hedging

We say "to our knowledge" and ship the literature sweep, including its gaps, with the artifact. The
sweep covered nine areas and ~110 verified references; automated access to DBLP, ACM and IEEE was
blocked, so coverage rests on OpenAlex, arXiv, USENIX, NDSS and IETF sources plus manual reading. A
closely related system we failed to find would narrow the claim about the *combination*; it would not
change the three consequences above, which are what the paper actually contributes.
