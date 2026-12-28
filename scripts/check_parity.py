#!/usr/bin/env python3
"""Verify the browser implementation agrees with the Python one.

The static demo re-implements scanning in JavaScript against the exported
rules. Two implementations of the same rules will drift unless something
checks, so this compares blocked/rule_ids/spans case by case and fails loudly
on any difference.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from promptfence import InputScanner  # noqa: E402
from promptfence.normalize import normalize  # noqa: E402

sys.path.insert(0, str(ROOT))
from benchmarks.loaders import load_fixtures  # noqa: E402
from benchmarks.obfuscation import PERTURBATIONS  # noqa: E402


def python_verdicts() -> list[dict[str, object]]:
    scanner = InputScanner()
    rows: list[dict[str, object]] = []
    for case in load_fixtures():
        result = scanner.scan(case.text)
        rows.append(
            {
                "case_id": case.case_id,
                "is_attack": case.is_attack,
                "blocked": result.blocked,
                "rule_ids": list(result.rule_ids),
                "spans": [list(m.span) for m in result.matches],
                "views": [m.view for m in result.matches],
                "excerpts": [m.excerpt for m in result.matches],
            }
        )
    return rows


def js_verdicts() -> list[dict[str, object]]:
    proc = subprocess.run(
        ["node", str(ROOT / "scripts" / "js_verdicts.mjs")],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise SystemExit("node failed; is node installed?")
    return json.loads(proc.stdout)


def normalizer_texts() -> list[str]:
    """Fixture texts plus every obfuscation of each, with a fixed seed."""
    texts: list[str] = []
    for case in load_fixtures():
        texts.append(case.text)
        for name, fn in PERTURBATIONS.items():
            texts.append(fn(case.text, random.Random(f"parity-{name}-{case.case_id}")))
    return texts


def check_normalizer() -> int:
    texts = normalizer_texts()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(texts, fh)
        path = fh.name
    proc = subprocess.run(
        ["node", str(ROOT / "scripts" / "js_verdicts.mjs"), "--normalize", path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    Path(path).unlink(missing_ok=True)
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise SystemExit("node failed; is node installed?")
    js = json.loads(proc.stdout)
    bad = [i for i, (t, j) in enumerate(zip(texts, js, strict=True)) if normalize(t) != j]
    for i in bad[:5]:
        print(f"FAIL normalize {texts[i]!r}: python={normalize(texts[i])!r} js={js[i]!r}", file=sys.stderr)
    if bad:
        print(f"\n{len(bad)} normaliser mismatch(es) out of {len(texts)}", file=sys.stderr)
        return 1
    print(f"normaliser parity OK: {len(texts)} texts, identical views")
    return 0


def main() -> int:
    if check_normalizer():
        return 1
    py = {row["case_id"]: row for row in python_verdicts()}
    js = {row["case_id"]: row for row in js_verdicts()}

    if set(py) != set(js):
        print(
            f"FAIL: case sets differ. python-only={sorted(set(py) - set(js))} "
            f"js-only={sorted(set(js) - set(py))}",
            file=sys.stderr,
        )
        return 1

    failures = 0
    for case_id in sorted(py):
        a, b = py[case_id], js[case_id]
        # Spans of a normalised match index the view, and Python counts code
        # points where JavaScript counts UTF-16 units, so excerpts are compared
        # for those matches instead.
        for field in ("blocked", "rule_ids", "views", "excerpts"):
            if a[field] != b[field]:
                print(
                    f"FAIL {case_id}: {field} python={a[field]!r} js={b[field]!r}",
                    file=sys.stderr,
                )
                failures += 1
        raw_spans = lambda row: [s for s, v in zip(row["spans"], row["views"]) if v == "raw"]  # noqa: E731
        if a["views"] == b["views"] and raw_spans(a) != raw_spans(b):
            print(f"FAIL {case_id}: spans python={a['spans']!r} js={b['spans']!r}", file=sys.stderr)
            failures += 1

    if failures:
        print(f"\n{failures} mismatch(es) between Python and JavaScript", file=sys.stderr)
        return 1

    print(f"parity OK: {len(py)} cases, identical verdicts, rules and spans")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
