"""Produce a submission bibliography without the provenance notes.

`references.bib` records, per entry, how it was checked and what was not
checked. That audit trail belongs in the technical report and the artifact, not
in a venue submission's reference list, where it adds a page and reads as
apparatus. This strips `note = {...}` fields only, leaving everything else
byte-identical, and writes references-submission.bib.

    python research/zk-compliance/paper/strip_bib_notes.py
"""

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
source = HERE / "references.bib"
target = HERE / "references-submission.bib"

text = source.read_text(encoding="utf-8")

# note = { ... } up to the matching brace at nesting depth zero, plus the
# trailing comma and newline if present. Entries end with "\n}" so a note that
# is the last field must not swallow the closing brace.
out, index, removed = [], 0, 0
pattern = re.compile(r"\n\s*note\s*=\s*\{", re.I)
while True:
    match = pattern.search(text, index)
    if not match:
        out.append(text[index:])
        break
    out.append(text[index:match.start()])
    depth, position = 1, match.end()
    while depth and position < len(text):
        if text[position] == "{":
            depth += 1
        elif text[position] == "}":
            depth -= 1
        position += 1
    if position < len(text) and text[position] == ",":
        position += 1
    index = position
    removed += 1

target.write_text("".join(out), encoding="utf-8", newline="")
entries = len(re.findall(r"^@", text, re.M))
print(f"{entries} entries, {removed} notes stripped -> {target.name}")
