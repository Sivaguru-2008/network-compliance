"""Citation audit: check every bibliography entry against OpenAlex.

For each entry we ask OpenAlex for the title and compare title, year and venue.
The script never edits the bibliography; it writes `citation-audit.tsv` so a
human (or the paper's citation-audit table) can act on it. Entries OpenAlex does
not index -- some ENTCS, workshop and 2026 venues -- are reported as `not-found`
rather than as wrong, because absence from one index is not evidence of a bad
citation.

    python verify_refs.py [--only-unverified]
"""

import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from difflib import SequenceMatcher
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAILTO = "sivagurumurugan1@gmail.com"


def entries(text):
    for chunk in re.split(r"\n@", "\n" + text.strip())[1:]:
        kind, rest = chunk.split("{", 1)
        key = rest.split(",", 1)[0].strip()
        fields = dict(re.findall(r"(\w+)\s*=\s*\{(.*?)\}\s*,?\s*\n", chunk, re.S))
        yield key, kind.strip(), fields, chunk


def openalex(title):
    url = ("https://api.openalex.org/works?filter=title.search:"
           + urllib.parse.quote(title) + f"&per-page=3&mailto={MAILTO}")
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response).get("results", [])


def norm(text):
    return re.sub(r"[^a-z0-9 ]", " ", text.lower()).split()


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--only-unverified", action="store_true")
    args = cli.parse_args()

    bib = (HERE / "references.bib").read_text(encoding="utf-8")
    rows = []
    for key, kind, fields, chunk in entries(bib):
        if args.only_unverified and "VERIFY" not in chunk:
            continue
        title = re.sub(r"[{}]", "", fields.get("title", "")).strip()
        year = fields.get("year", "").strip()
        try:
            hits = openalex(title)
        except Exception as error:  # network hiccup, rate limit
            rows.append((key, "error", str(error)[:60], "", ""))
            time.sleep(2)
            continue
        best, score = None, 0.0
        for hit in hits:
            ratio = SequenceMatcher(None, " ".join(norm(title)),
                                    " ".join(norm(hit.get("title") or ""))).ratio()
            if ratio > score:
                best, score = hit, ratio
        if best is None or score < 0.80:
            rows.append((key, "not-found", title[:60], year, ""))
        else:
            source = ((best.get("primary_location") or {}).get("source") or {}).get("display_name") or ""
            found_year = str(best.get("publication_year") or "")
            verdict = "match" if found_year == year else f"year {found_year} vs {year}"
            rows.append((key, verdict, (best.get("title") or "")[:60], found_year, source[:45]))
        print(f"{rows[-1][0]:32s} {rows[-1][1]}", flush=True)
        time.sleep(0.4)

    out = HERE / "citation-audit.tsv"
    with out.open("w", encoding="utf-8") as sink:
        sink.write("key\tverdict\ttitle_found\tyear\tvenue\n")
        for row in rows:
            sink.write("\t".join(row) + "\n")
    counts = {}
    for row in rows:
        counts[row[1].split()[0]] = counts.get(row[1].split()[0], 0) + 1
    print(counts, file=sys.stderr)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
