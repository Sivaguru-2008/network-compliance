#!/usr/bin/env bash
# Build the venue paper. Tables and macros must already be generated
# (scripts/make_tables.py); a missing result shows up as a bold "??" in the PDF.
set -euo pipefail
cd "$(dirname "$0")"
pdflatex -interaction=nonstopmode -halt-on-error zknetaudit-submission.tex > /dev/null
bibtex zknetaudit-submission > /dev/null || true
pdflatex -interaction=nonstopmode -halt-on-error zknetaudit-submission.tex > /dev/null
pdflatex -interaction=nonstopmode -halt-on-error zknetaudit-submission.tex > /dev/null
grep -E "undefined|Warning: Reference|Citation .* undefined" zknetaudit-submission.log | sort -u || true
echo "built zknetaudit-submission.pdf ($(grep -c . zknetaudit-submission.log) log lines)"
