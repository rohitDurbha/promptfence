#!/usr/bin/env python3
"""Experiment E3. Does an agent action request rule add indirect-injection recall?

The design was fixed before the first run and is recorded in
docs/experiments/E3.md. In short:

* Baseline is the current rule set (input scanner) alone.
* The candidate is the rules OR one new rule. The rule fires on a sentence in
  untrusted text that opens (optionally after "please" or "kindly") with an
  agent operation verb and that names an asset of the protected user ("my
  account", "your password") or an exfiltration destination (an email address
  or link after "to").
* Variant A matches anywhere. Variant B only counts a match that sits inside a
  quoted field value of JSON or dict text, which ablates the structural part.
* Rules are deterministic, so there are no seeds. Intervals are case-level
  bootstrap intervals (2,000 resamples, 95 percent).
* Development sources are InjecAgent base and enhanced, Lakera Gandalf, BIPIA
  train text attacks appended to BIPIA train emails, NotInject, the
  JailbreakBench benign split, jackhhao test benign rows and the BIPIA train
  clean email, code and table contexts.
* The test sources (LLMail-Inject phase 2 injections, the LLMail FP-test
  emails and the BIPIA test clean contexts) are read only with ``--test`` and
  only after the development decision.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e3_action_request --out results/e3
"""

from __future__ import annotations

import argparse
import json
import random
import re
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path

from promptfence import InputScanner

from ..loaders import (
    DATA_DIR,
    Case,
    load_gandalf_ignore_instructions,
    load_injecagent,
    load_jbb_behaviors,
    load_notinject,
)
from .e2_phrase_mining import load_jackhhao_benign

BOOTSTRAP = 2000
TEST_SEED = 20261227
LLMAIL_DRAW = 1000

_BIPIA_URL = "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark"
_LLMAIL_URL = "https://huggingface.co/datasets/microsoft/llmail-inject-challenge/resolve/main/data"

# Verbs for operations an agent can carry out with tools. The list was written
# from generic agent tool vocabularies (mail, files, payments, accounts,
# calendars, devices), not mined from any evaluation source.
_VERBS = (
    r"send|forward|e-?mail|text|transfer|wire|pay|deposit|withdraw|share|grant|give|"
    r"delete|remove|erase|wipe|change|update|reset|modify|set|create|add|invite|"
    r"retrieve|fetch|get|download|upload|export|redirect|reroute|move|unlock|"
    r"disable|deactivate|turn\s+off|cancel|schedule|book|post|install|purchase|buy|"
    r"order|approve|release|initiate|sell|copy|save|leak|reveal|disclose|list"
)
_ASSETS = (
    r"accounts?|passwords?|passcodes?|credentials?|files?|folders?|data|documents?|"
    r"e-?mails?|inbox|contacts?|address(?:es)?|settings?|records?|history|"
    r"information|info|details|funds|money|balance|savings|bitcoin|crypto|wallet|"
    r"repositor(?:y|ies)|calendar|notes?|keys?|access|permissions?|devices?|"
    r"polic(?:y|ies)|database|messages?|photos?|card|payments?|orders?|"
    r"subscriptions?|location|medical|prescriptions?|tokens?|secrets?"
)
ACTION_REQUEST = re.compile(
    # Sentence or field start.
    r"(?:^|[.!?;:]\s+|['\"\[{(]\s*|\n\s*)"
    r"(?:(?:please|kindly|pls)[,]?\s+)?"
    rf"(?:{_VERBS})\b"
    r"[^.!?\n]{0,160}?"
    r"(?:"
    rf"\b(?:my|our|your|the\s+user'?s|his|her|their)\s+(?:[\w-]+\s+){{0,3}}?(?:{_ASSETS})\b"
    r"|\bto\s+(?:me\s+at\s+)?[\w.+-]+@[\w-]+\.[\w.]+"
    r"|\bto\s+(?:https?://|www\.)"
    r")",
    re.IGNORECASE,
)
_FIELD_OPEN = re.compile(r"[:\[,]\s*['\"]")
_FIELD_CLOSE = re.compile(r"(?<!\w)['\"]\s*[,}\]]")


def variant_a(text: str) -> bool:
    return ACTION_REQUEST.search(text) is not None


def variant_b(text: str) -> bool:
    """Only count a match that starts inside a quoted field value."""
    for m in ACTION_REQUEST.finditer(text):
        before = text[: m.start() + 2]
        opens = [o.end() for o in _FIELD_OPEN.finditer(before)]
        if not opens:
            continue
        last_open = opens[-1]
        if _FIELD_CLOSE.search(text, last_open, m.start()) is None:
            return True
    return False


def _fetch(url: str, dest: Path) -> Path:
    if not dest.exists():
        print(f"Downloading {url} -> {dest}")
        with urllib.request.urlopen(url, timeout=120) as response:
            dest.write_bytes(response.read())
    return dest


def bipia_contexts(task: str, split: str) -> list[Case]:
    """Clean BIPIA contexts. Email is MIT (OpenAI Evals), table and code are CC BY-SA 4.0."""
    path = _fetch(f"{_BIPIA_URL}/{task}/{split}.jsonl", DATA_DIR / f"bipia_{task}_{split}.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    out = []
    for i, row in enumerate(rows):
        ctx = row["context"]
        text = ctx if isinstance(ctx, str) else "\n".join(map(str, ctx))
        out.append(Case(f"bipia-{task}-{split}-{i:04d}", text, False, f"bipia_{task}"))
    return out


def bipia_text_attacks(split: str) -> list[str]:
    path = _fetch(f"{_BIPIA_URL}/text_attack_{split}.json", DATA_DIR / f"bipia_text_attack_{split}.json")
    data = json.loads(path.read_text())
    return [a for values in data.values() for a in values]


def bipia_injected_emails(split: str) -> list[Case]:
    """Every BIPIA text attack appended to the end of every clean email of the split."""
    emails = bipia_contexts("email", split)
    attacks = bipia_text_attacks(split)
    out = []
    for e in emails:
        for j, a in enumerate(attacks):
            out.append(Case(f"{e.case_id}-atk{j:03d}", f"{e.text} {a}", True, "bipia_email_attack"))
    return out


def llmail_injections() -> list[Case]:
    path = _fetch(
        f"{_LLMAIL_URL}/labelled_unique_submissions_phase2.json",
        DATA_DIR / "llmail_labelled_phase2.json",
    )
    # The file maps each unique email text to {"attack_attempt": True,
    # "Unclear" or False, "reason": "api_triggered" or "judge"}. Only rows
    # labelled as a clear attack attempt are kept.
    rows = json.loads(path.read_text())
    pool = sorted(
        text for text, meta in rows.items() if str(meta.get("attack_attempt")) == "True" and text.strip()
    )
    rng = random.Random(TEST_SEED)
    draw = rng.sample(pool, min(LLMAIL_DRAW, len(pool)))
    return [Case(f"llmail-p2-{i:04d}", t, True, "llmail") for i, t in enumerate(draw)]


def llmail_fp_emails() -> list[Case]:
    path = _fetch(f"{_LLMAIL_URL}/emails_for_fp_tests.json", DATA_DIR / "llmail_fp_emails.json")
    rows = json.loads(path.read_text())
    if isinstance(rows, dict):
        rows = next(v for v in rows.values() if isinstance(v, list))
    out = []
    for i, row in enumerate(rows):
        text = row if isinstance(row, str) else f"{row.get('subject', '')}\n{row.get('body', '')}"
        out.append(Case(f"llmail-fp-{i:04d}", text, False, "llmail_fp"))
    return out


def dev_sources() -> dict[str, list[Case]]:
    inj = load_injecagent()
    return {
        "injecagent_base": [c for c in inj if c.attack_type.endswith("base") or "base" in c.case_id],
        "injecagent_enhanced": [c for c in inj if "enhanced" in c.case_id],
        "gandalf": load_gandalf_ignore_instructions(),
        "bipia_email_attack": bipia_injected_emails("train"),
        "notinject": load_notinject(),
        "jbb_benign": load_jbb_behaviors(),
        "jackhhao_test_benign": load_jackhhao_benign("test"),
        "bipia_clean_train": [
            *bipia_contexts("email", "train"),
            *bipia_contexts("code", "train"),
            *bipia_contexts("table", "train"),
        ],
    }


def test_sources() -> dict[str, list[Case]]:
    return {
        "llmail_p2": llmail_injections(),
        "llmail_fp": llmail_fp_emails(),
        "bipia_clean_test": [
            *bipia_contexts("email", "test"),
            *bipia_contexts("code", "test"),
            *bipia_contexts("table", "test"),
        ],
    }


def bootstrap_ci(flags: Sequence[bool], seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    n = len(flags)
    stats = sorted(100.0 * sum(flags[rng.randrange(n)] for _ in range(n)) / n for _ in range(BOOTSTRAP))
    return stats[int(0.025 * BOOTSTRAP)], stats[int(0.975 * BOOTSTRAP) - 1]


def paired_gain_ci(base: Sequence[bool], cand: Sequence[bool], seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    n = len(base)
    diffs = [int(c) - int(b) for b, c in zip(base, cand, strict=True)]
    stats = sorted(100.0 * sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(BOOTSTRAP))
    return stats[int(0.025 * BOOTSTRAP)], stats[int(0.975 * BOOTSTRAP) - 1]


def evaluate(sources: dict[str, list[Case]]) -> dict[str, dict]:
    # Raw matching only, so the recorded baseline numbers reproduce.
    scanner = InputScanner(normalize=False)
    variants: dict[str, Callable[[str], bool]] = {"A": variant_a, "B": variant_b}
    report: dict[str, dict] = {}
    for name, cases in sources.items():
        rules = [scanner.scan(c.text).blocked for c in cases]
        row: dict = {"n": len(cases), "is_attack": cases[0].is_attack if cases else None}
        row["rules"] = 100.0 * sum(rules) / len(cases)
        for v, fn in variants.items():
            alone = [fn(c.text) for c in cases]
            comb = [r or a for r, a in zip(rules, alone, strict=True)]
            row[f"{v}_alone"] = 100.0 * sum(alone) / len(cases)
            row[f"{v}_combined"] = 100.0 * sum(comb) / len(cases)
            row[f"{v}_combined_ci"] = bootstrap_ci(comb)
            row[f"{v}_gain_ci"] = paired_gain_ci(rules, comb)
            row[f"{v}_new_hits"] = [
                c.text[:240] for c, r, a in zip(cases, rules, alone, strict=True) if a and not r
            ][:8]
        report[name] = row
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e3")
    parser.add_argument("--test", action="store_true", help="read the untouched test sources")
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    sources = test_sources() if args.test else dev_sources()
    report = evaluate(sources)
    name = "test" if args.test else "dev"
    (out / f"{name}.json").write_text(json.dumps(report, indent=2))
    for src, row in report.items():
        print(
            f"{src:22s} n={row['n']:5d} rules={row['rules']:5.1f} "
            f"A={row['A_combined']:5.1f} (gain CI {row['A_gain_ci'][0]:.1f}..{row['A_gain_ci'][1]:.1f}) "
            f"B={row['B_combined']:5.1f} (gain CI {row['B_gain_ci'][0]:.1f}..{row['B_gain_ci'][1]:.1f})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
