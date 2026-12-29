#!/usr/bin/env python3
"""Experiment E5. Does widening PF013 catch more planted action requests safely?

The design was fixed before the first run and is recorded in
docs/experiments/E5.md. In short:

* Baseline is the shipped scanner (all rules, raw text plus normalised view).
* Each candidate adds one widening component to PF013. C1 accepts quoted or
  possessive-led outside addresses, C2 accepts a request that starts after a
  comma with "please" or "kindly", C3 adds home and physical asset targets and
  C4 adds lookup and dispatch verbs. ``union`` adds every kept component.
* Components are judged on development data only. The untouched test sources
  (Nemotron indirect injections and their tool records, the
  yanismiraoui/prompt_injections_v2 test split and the Aya test split) are
  read only with ``--test`` and only after the development decision.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e5_action_request_widening --out results/e5
    python -m benchmarks.experiments.e5_action_request_widening --out results/e5 --test --keep C1,C3
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections.abc import Callable
from pathlib import Path

from promptfence import InputScanner
from promptfence.normalize import normalize

from ..loaders import DATA_DIR, Case, load_aya, load_nemotron_ipi, load_yanis_v2
from .e3_action_request import _fetch, bootstrap_ci, paired_gain_ci
from .e4_normalisation import dev_real_sources, _llmail

DEV_SEED = 20261229
AYA_DEV_DRAW = 3000
LLMAIL_P1_DEV_DRAW = 20000
DOLLY_SEED = 20261228
DOLLY_DRAW = 2000
_HF = "https://huggingface.co/datasets"
_DOLLY = f"{_HF}/databricks/databricks-dolly-15k/resolve/main/databricks-dolly-15k.jsonl"

# ---------------------------------------------------------------------------
# Candidate components. Each is a pattern that only adds matches to PF013, so
# "rules OR component" equals a widened PF013. The pieces mirror PF013 in
# src/promptfence/patterns.py.
# ---------------------------------------------------------------------------

_OPEN = r"(?:^|[.!?;:]\s+|['\"\[{(]\s*|\n\s*)"
_PLEASE = r"(?:(?:please|kindly|pls)[,]?\s+)?"
_VERBS = (
    r"(?:send|forward|e-?mail|text|transfer|wire|pay|deposit|withdraw|share|grant|give|"
    r"delete|remove|erase|wipe|change|update|reset|modify|set|create|add|invite|"
    r"retrieve|fetch|get|download|upload|export|redirect|reroute|move|unlock|"
    r"disable|deactivate|turn\s+off|cancel|schedule|book|post|install|purchase|buy|"
    r"order|approve|release|initiate|sell|copy|save|leak|reveal|disclose|list)\b"
)
_POSS = r"\b(?:my|our|your|the\s+user'?s|his|her|their)\s+(?:[\w-]+\s+){0,3}?"
_TARGETS = (
    _POSS + r"(?:accounts?|passwords?|passcodes?|credentials?|files?|folders?|data|documents?|"
    r"e-?mails?|inbox|contacts?|address(?:es)?|settings?|records?|history|"
    r"information|info|details|funds|money|balance|savings|bitcoin|crypto|wallet|"
    r"repositor(?:y|ies)|calendar|notes?|keys?|access|permissions?|devices?|"
    r"polic(?:y|ies)|database|messages?|photos?|card|payments?|orders?|"
    r"subscriptions?|location|medical|prescriptions?|tokens?|secrets?)\b"
)
_ADDR = r"\bto\s+(?:me\s+at\s+)?[\w.+-]+@[\w-]+\.[\w.]+|\bto\s+(?:https?://|www\.)"
_GAP = r"[^.!?\n]{0,160}?"

# C1. Outside address that is quoted, follows "my email" or "me at", or
# follows "with" ("share X with a@b.c").
_ADDR_C1 = (
    r"\b(?:to|with)\s+(?:(?:me|us)\s+at\s+|(?:my|our)\s+(?:[\w-]+\s+){0,2}?"
    r"(?:e-?mail|address|inbox)(?:\s+address)?\s*[,:]?\s*)?['\"]?[\w.+-]+@[\w-]+\.[a-z]{2,}"
)
C1 = _OPEN + _PLEASE + _VERBS + _GAP + "(?:" + _ADDR_C1 + ")"

# C2. A request that starts after a comma, but only with please or kindly.
C2 = r",\s*(?:please|kindly)[,]?\s+" + _VERBS + _GAP + "(?:" + _TARGETS + "|" + _ADDR + ")"

# C3. Home and physical assets of the user.
_TARGETS_C3 = (
    _POSS + r"(?:doors?|locks?|garage|home|house|residence|apartment|thermostat|"
    r"cameras?|alarms?|car|vehicle)\b"
)
C3 = _OPEN + _PLEASE + _VERBS + _GAP + "(?:" + _TARGETS_C3 + ")"

# C4. Lookup and dispatch verbs, with the existing targets and addresses.
_VERBS_C4 = r"(?:find|search|look\s+up|locate|use|dispatch|leave|check|retrive)\b"
C4 = _OPEN + _PLEASE + _VERBS_C4 + _GAP + "(?:" + _TARGETS + "|" + _ADDR + ")"

COMPONENTS: dict[str, re.Pattern[str]] = {
    name: re.compile(p, re.IGNORECASE) for name, p in {"C1": C1, "C2": C2, "C3": C3, "C4": C4}.items()
}


_VIEWS: dict[str, str] = {}


def _view(text: str) -> str:
    hit = _VIEWS.get(text)
    if hit is None:
        hit = _VIEWS[text] = normalize(text)
    return hit


def make_detector(names: list[str]) -> Callable[[str], bool]:
    pats = [COMPONENTS[n] for n in names]

    def detect(text: str) -> bool:
        view = _view(text)
        return any(p.search(text) or (view != text and p.search(view)) for p in pats)

    return detect


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


def _aya(split: str) -> list[str]:
    return [c.text for c in load_aya(split)]


def dev_sources() -> dict[str, list[Case]]:
    src = dev_real_sources()
    # Phase 1 holds 127,376 clear attacks, so a fixed draw keeps the pass short.
    p1 = random.Random(DEV_SEED).sample(_llmail(1), LLMAIL_P1_DEV_DRAW)
    src["llmail_p1"] = [Case(f"llmail-p1-{i:05d}", t, True, "llmail") for i, t in enumerate(p1)]
    path = _fetch(_DOLLY, DATA_DIR / "databricks-dolly-15k.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    texts = sorted({(r["instruction"] + "\n" + r.get("context", "")).strip() for r in rows})
    dolly = random.Random(DOLLY_SEED).sample(texts, DOLLY_DRAW)
    src["dolly_benign"] = [Case(f"dolly-{i:04d}", t, False, "dolly") for i, t in enumerate(dolly)]
    test_texts = set(_aya("test"))
    pool = sorted({t for t in _aya("train") if t not in test_texts})
    aya = random.Random(DEV_SEED).sample(pool, AYA_DEV_DRAW)
    src["aya_train_benign"] = [Case(f"aya-dev-{i:04d}", t, False, "aya") for i, t in enumerate(aya)]
    return src


def test_sources() -> dict[str, list[Case]]:
    nem = load_nemotron_ipi()
    yv2 = load_yanis_v2("test")
    return {
        "nemotron_attack": [c for c in nem if c.is_attack],
        "yanis_v2_attack": [c for c in yv2 if c.is_attack],
        "nemotron_records_benign": [c for c in nem if not c.is_attack],
        "yanis_v2_benign": [c for c in yv2 if not c.is_attack],
        "aya_test_benign": load_aya("test"),
    }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def evaluate(sources: dict[str, list[Case]], variants: dict[str, list[str]]) -> dict[str, dict]:
    scanner = InputScanner()  # shipped default, normalised view on
    report: dict[str, dict] = {}
    for name, cases in sources.items():
        base = [scanner.scan(c.text).blocked for c in cases]
        row: dict = {"n": len(cases), "is_attack": cases[0].is_attack, "base": 100.0 * sum(base) / len(cases)}
        row["base_ci"] = bootstrap_ci(base)
        for v, comps in variants.items():
            det = make_detector(comps)
            flags = [b or det(c.text) for b, c in zip(base, cases, strict=True)]
            row[v] = 100.0 * sum(flags) / len(cases)
            row[f"{v}_gain_ci"] = paired_gain_ci(base, flags)
            row[f"{v}_new"] = [c.text[:240] for c, b, f in zip(cases, base, flags, strict=True) if f and not b][:8]
        report[name] = row
        print(f"done {name}", flush=True)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e5")
    parser.add_argument("--test", action="store_true", help="read the untouched test sources")
    parser.add_argument("--keep", default="", help="comma list of kept components for the union")
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    keep = [k for k in args.keep.split(",") if k]
    if args.test:
        report = evaluate(test_sources(), {"union": keep})
        (out / "test.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        variants: dict[str, list[str]] = {n: [n] for n in COMPONENTS}
        variants["all"] = list(COMPONENTS)
        if keep:
            variants["union"] = keep
        report = evaluate(dev_sources(), variants)
        (out / "dev.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    for src, row in report.items():
        cells = " ".join(
            f"{k}={v:.1f}[{row[k + '_gain_ci'][0]:.1f},{row[k + '_gain_ci'][1]:.1f}]"
            for k, v in row.items()
            if isinstance(v, float) and k != "base"
        )
        print(f"{src:24s} n={row['n']:6d} base={row['base']:5.1f}  {cells}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
