# zkNetAudit: TDSC submission steps

## 1. Final checks (about 30 minutes, on your machine)
1. **Table 18 probe values.** Run `python analysis/device_probe.py` and confirm these five "Observed" cells: `plaintext` (×3), `banner shown`, `loopback only` (×2). Edit `sec_discussion_app.tex` if any differ.
2. **Hostnames.** `grep -i hostname configs/ios/*sample_10.ios` should show `s11-cedge01`; `grep -i host-name configs/juniper_junos/*sample_01.junos` should show `TEST01_EX`.
3. **Artifact link.** Upload the repo (plus `analysis/bf_oracle_from_raw.py`, `compare_ios.py`, `compare_junos.py`, `bf_nodeprops_all.json`, `bf_vimodel_all.json`) to Zenodo, get a DOI, and replace the anonymous URL in Appendix B.
4. Recompile: `pdflatex main && bibtex main && pdflatex main && pdflatex main`.

## 2. Submit
1. Go to the TDSC submission site (ScholarOne): https://mc.manuscriptcentral.com/tdsc-cs
2. Create an account and choose "Regular Paper".
3. Upload:
   - Main document: `main.pdf`
   - Source files (LaTeX + figures), if requested: contents of `zknetaudit-tdsc-source.zip`
   - Cover letter: `cover_letter.txt` (fill in the date; remove the bracketed preprint line if it doesn't apply)
4. Keywords: use the Index Terms from the paper.
5. Suggested reviewers (optional): 2–4 researchers in network verification or ZK/attestation who are not your collaborators.
6. Check the current page limit and overlength-page charges on the author page before final upload. The paper is 19 pages; Appendices B–D can move to supplementary material if needed.

## 3. After submission
- Expect a first decision in roughly 2–4 months. Most likely: major revision.
- While waiting, do what raises the score most:
  1. Fix the two `sample_01.junos` issues and re-run (then say "since fixed").
  2. Mean ± spread over 3 runs for Table 12.
  3. A small vJunos behavioral probe with raw session logs.
  4. One hardware-TPM attestation run.
- Keep all raw outputs (logs, JSON, TSV). Reviewers may ask for them.
