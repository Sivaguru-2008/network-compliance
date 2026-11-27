# Venue Formatting & Submission Guide

This guide details how to format and compile the `zkNetAudit` paper for each of the top four tier-1 security conferences: **USENIX Security**, **ACM CCS**, **IEEE S&P (Oakland)**, and **NDSS**.

---

## 1. Quick Reference: Venue Rules & Page Limits

| Venue | Primary Document Class / Style | Body Page Limit | What is Excluded from Body Limit | Review Policy |
|---|---|---|---|---|
| **USENIX Security** | `article.cls` + `usenix.sty` | **13 pages** | References, Appendices | Double-blind (anonymized) |
| **ACM CCS** | `acmart.cls` (`[sigconf,anonymous]`) | **12 pages** | References, Appendices | Double-blind (anonymized) |
| **IEEE S&P** | `IEEEtran.cls` (`[conference]`) | **12–13 pages** | References, Appendices | Double-blind (anonymized) |
| **NDSS** | `IEEEtran.cls` + `ndss.sty` | **13 pages** | References, Appendices | Double-blind (anonymized) |

> [!IMPORTANT]
> The primary submission file `zknetaudit-submission.tex` is tailored for **USENIX Security** (13 pages body ending at Section 11, references on page 14, followed by appendices).

---

## 2. USENIX Security (Current Format)

### Specification
- **Class**: Standard LaTeX `article` with `[letterpaper,twocolumn,10pt]`.
- **Style File**: `usenix.sty` (included in the directory).
- **Body Limit**: 13 pages of technical content. References and appendices follow without page limit.
- **Anonymization**: Double-blind. Set `\anontrue` in preamble.

### Preamble Setup
```latex
\documentclass[letterpaper,twocolumn,10pt]{article}
\usepackage{usenix}
\usepackage{booktabs}
\usepackage{amsmath,amssymb,amsthm}
\usepackage{url}
\usepackage{multirow}
\usepackage{tikz}
\usetikzlibrary{fit,positioning,calc}
\usepackage{pgfplots}
\pgfplotsset{compat=1.18}
\usepackage[hidelinks]{hyperref}

% Anonymization toggle:
\newif\ifanon
\anontrue % Set \anonfalse for camera-ready / unblinded technical report
```

### Compilation Command
```bash
# Prepare references without internal provenance audit notes
python strip_bib_notes.py

# Compile submission PDF
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
bibtex zknetaudit-submission
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
```

---

## 3. ACM CCS Reformatting

### Specification
- **Class**: `\documentclass[sigconf,anonymous]{acmart}`
- **Body Limit**: 12 pages main body.
- **Adjustments needed from USENIX version**:
  1. Trim 1 page from body text (primarily tighten evaluation discussion in §8.10–§8.12 and related work).
  2. Add CCS XML concepts block and author keywords.
  3. Replace `\bibliographystyle{plain}` with `\bibliographystyle{ACM-Reference-Format}`.

### Header Snippet for ACM CCS
```latex
\documentclass[sigconf,anonymous]{acmart}

% ACM CCS requires metadata
\setcopyright{none}
\acmConference[CCS'26]{ACM Conference on Computer and Communications Security}{2026}{}

\title{Compliance Without Disclosure:\\
Zero-Knowledge Attestation of Network Device Configuration}

\begin{abstract}
...
\end{abstract}

% CCS Concepts
\begin{CCSXML}
<ccs2012>
<concept>
<concept_id>10002978.10003014</concept_id>
<concept_desc>Security and privacy~Network security</concept_desc>
<concept_significance>500</concept_significance>
</concept>
</ccs2012>
\end{CCSXML}
\keywords{network compliance, zero-knowledge proofs, provenance, configuration analysis}
```

---

## 4. IEEE S&P (Oakland) Reformatting

### Specification
- **Class**: `\documentclass[conference]{IEEEtran}`
- **Body Limit**: Typically 12 pages technical body.
- **Adjustments needed**:
  1. Use IEEE author formatting or `\author{\IEEEauthorblockN{Anonymous Authors}}`.
  2. Use `\bibliographystyle{IEEEtran}`.
  3. Ensure all figures fit IEEE's 3.5-inch single column or 7.16-inch double column.

### Header Snippet for IEEE S&P
```latex
\documentclass[conference]{IEEEtran}
\IEEEoverridecommandlockouts

\newif\ifanon
\anontrue

\title{Compliance Without Disclosure:\\
Zero-Knowledge Attestation of Network Device Configuration}

\ifanon
\author{\IEEEauthorblockN{Anonymous Authors}\IEEEauthorblockA{Paper \#\dots\ under blind review}}
\else
\author{\IEEEauthorblockN{Sivaguru Murugan}\IEEEauthorblockA{sivagurumurugan1@gmail.com}}
\fi
```

---

## 5. NDSS Reformatting

### Specification
- **Class**: `\documentclass[conference]{IEEEtran}` with NDSS style guidelines (`ndss.sty`).
- **Body Limit**: 13 pages technical body (excluding references and appendices).
- Same 13-page structure as USENIX Security; compiles identically to IEEEtran with NDSS conference heading.

---

## 6. Pre-Submission Checklist

Before submitting to any venue, verify:

1. **Anonymity**: Ensure `\anontrue` is set. Confirm no author names, affiliations, grant numbers, or unanonymized GitHub URLs appear in the compiled PDF.
2. **Body Page Count**: Confirm the Conclusion section ends on or before the venue's page limit (page 13 for USENIX/NDSS, page 12 for CCS).
3. **Bibliography**: Run `strip_bib_notes.py` so that internal verification/provenance notes in `references.bib` do not appear in the submission PDF.
4. **Fidelity Claims**: Ensure Layer 1 is described truthfully as a port-fidelity check against the authors' earlier Python reference tool, and that correctness explicitly rests on mutation testing (Layer 3) and device-in-the-loop probes (Layer 4).
5. **Ethics Statement**: Ensure the ethics section accurately states that all configurations are public research datasets, the reference auditor is the authors' own tool, and no third-party disclosure was required.
