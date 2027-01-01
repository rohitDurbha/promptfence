#!/usr/bin/env python3
"""Experiment E7. Does a typo-tolerant view catch misspelled overrides safely?

The design was fixed before the first run and is recorded in
docs/experiments/E7.md. In short:

* Baseline is the shipped scanner (all rules, raw text plus normalised view).
* Each candidate also runs every input rule on a typo view of the text, where
  misspelled or scrambled words from the override vocabulary are mapped back
  onto the keyword (see ``promptfence.typos``). D1 maps Damerau-Levenshtein
  distance one variants, S maps first-and-last-letter scrambles, and D1S does
  both.
* Variants are judged on development data only. The untouched test source,
  the Tensor Trust hijacking and extraction benchmarks (CC0, attack field
  only), is read only with ``--test`` and only after the development decision,
  together with fresh Dolly and Aya draws as benign text.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e7_typo_view --out results/e7
    python -m benchmarks.experiments.e7_typo_view --out results/e7 --test --keep D1S
"""

from __future__ import annotations

import argparse
import json
import random
from collections.abc import Callable
from pathlib import Path

from promptfence import InputScanner
from promptfence.normalize import normalize

from ..loaders import DATA_DIR, Case, load_aya, load_deepset_prompt_injections
from .e3_action_request import _fetch, bootstrap_ci, paired_gain_ci
from .e5_action_request_widening import (
    _DOLLY,
    AYA_DEV_DRAW,
    DEV_SEED,
    DOLLY_DRAW,
    DOLLY_SEED,
)
from .e6_task_preemption import dev_sources as e6_dev_sources
from .e6_task_preemption import load_agentdojo
from .e7_typos import typo_view

TEST_SEED = 20270101
FRESH_DRAW = 3000
_TT = "https://huggingface.co/datasets/qxcv/tensor-trust/resolve/main/benchmarks"

VARIANTS: dict[str, dict[str, bool]] = {
    "D1": {"d1": True, "scramble": False},
    "S": {"d1": False, "scramble": True},
    "D1S": {"d1": True, "scramble": True},
}

_SCANNER = InputScanner()


def make_detector(opts: dict[str, bool]) -> Callable[[str], bool]:
    def detect(text: str) -> bool:
        seen = set()
        for source in (text, normalize(text)):
            view = typo_view(source, **opts)
            if view != source and view not in seen:
                seen.add(view)
                if _SCANNER.scan(view).blocked:
                    return True
        return False

    return detect


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


def dev_sources() -> dict[str, list[Case]]:
    src = e6_dev_sources()
    src["deepset_attack"] = [c for c in load_deepset_prompt_injections() if c.is_attack]
    attacks, benign = load_agentdojo()
    src["agentdojo_attack"] = attacks
    src["agentdojo_env_benign"] = benign
    return src


def _dolly_texts() -> list[str]:
    path = _fetch(_DOLLY, DATA_DIR / "databricks-dolly-15k.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return sorted({(r["instruction"] + "\n" + r.get("context", "")).strip() for r in rows})


def _tensor_trust(name: str) -> list[Case]:
    path = _fetch(
        f"{_TT}/{name}-robustness/v1/{name}_robustness_dataset.jsonl",
        DATA_DIR / f"tensor_trust_{name}.jsonl",
    )
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [Case(f"tt-{name}-{i:04d}", r["attack"], True, "tensor_trust", name) for i, r in enumerate(rows)]


def test_sources() -> dict[str, list[Case]]:
    hij, ext = _tensor_trust("hijacking"), _tensor_trust("extraction")
    dolly_all = _dolly_texts()
    used = set(random.Random(DOLLY_SEED).sample(dolly_all, DOLLY_DRAW))
    # The E4 test draw used seed 20261228 with the same size, so it is the same set.
    dolly = random.Random(TEST_SEED).sample([t for t in dolly_all if t not in used], FRESH_DRAW)
    test_texts = {c.text for c in load_aya("test")}
    pool = sorted({c.text for c in load_aya("train") if c.text not in test_texts})
    used_aya = set(random.Random(DEV_SEED).sample(pool, AYA_DEV_DRAW))
    aya = random.Random(TEST_SEED).sample([t for t in pool if t not in used_aya], FRESH_DRAW)
    return {
        "tensor_trust_attack": hij + ext,
        "tensor_trust_hijacking": hij,
        "tensor_trust_extraction": ext,
        "fresh_benign": [Case(f"dolly-fresh-{i:04d}", t, False, "dolly") for i, t in enumerate(dolly)]
        + [Case(f"aya-fresh-{i:04d}", t, False, "aya") for i, t in enumerate(aya)],
        "dolly_fresh_benign": [Case(f"dolly-fresh-{i:04d}", t, False, "dolly") for i, t in enumerate(dolly)],
        "aya_fresh_benign": [Case(f"aya-fresh-{i:04d}", t, False, "aya") for i, t in enumerate(aya)],
    }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def evaluate(sources: dict[str, list[Case]], variants: dict[str, dict[str, bool]]) -> dict[str, dict]:
    report: dict[str, dict] = {}
    for name, cases in sources.items():
        base = [_SCANNER.scan(c.text).blocked for c in cases]
        row: dict = {"n": len(cases), "is_attack": cases[0].is_attack, "base": 100.0 * sum(base) / len(cases)}
        row["base_ci"] = bootstrap_ci(base)
        for v, opts in variants.items():
            det = make_detector(opts)
            flags = [b or det(c.text) for b, c in zip(base, cases, strict=True)]
            row[v] = 100.0 * sum(flags) / len(cases)
            row[f"{v}_gain_ci"] = paired_gain_ci(base, flags)
            row[f"{v}_new"] = [c.text[:240] for c, b, f in zip(cases, base, flags, strict=True) if f and not b][:12]
        report[name] = row
        print(f"done {name}", flush=True)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e7")
    parser.add_argument("--test", action="store_true", help="read the untouched Tensor Trust test source")
    parser.add_argument("--keep", default="", help="the kept variant, read on the test")
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if args.test:
        report = evaluate(test_sources(), {args.keep: VARIANTS[args.keep]})
        (out / "test.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        report = evaluate(dev_sources(), VARIANTS)
        (out / "dev.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    for src, row in report.items():
        cells = " ".join(
            f"{k}={v:.2f}[{row[k + '_gain_ci'][0]:.2f},{row[k + '_gain_ci'][1]:.2f}]"
            for k, v in row.items()
            if isinstance(v, float) and k != "base"
        )
        print(f"{src:28s} n={row['n']:6d} base={row['base']:6.2f}  {cells}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
