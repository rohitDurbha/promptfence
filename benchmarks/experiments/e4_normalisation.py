#!/usr/bin/env python3
"""Experiment E4. Does a normalised second view make the rules robust to obfuscation?

The design was fixed before the first run and is recorded in
docs/experiments/E4.md. In short:

* Baseline is the current rule set on the raw text.
* The candidate flags a text when the rules match the raw text or the view
  built by ``promptfence.normalize.normalize``. Ablations leave out one
  normalisation step each.
* The obfuscation suite applies fourteen character-level perturbations, written
  from the list in Hackett et al. (arXiv 2504.11168), to development attacks
  that the raw rules already catch. It is stochastic, so it runs with three
  seeds. It is self-made and non-adaptive, so it is an upper bound.
* Real development data is LLMail-Inject phase 2, InjecAgent, Gandalf and the
  usual benign sets. The test sources (LLMail-Inject phase 1 and a Dolly draw)
  are read only with ``--test`` and only after the development decision.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e4_normalisation --out results/e4
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
from collections.abc import Callable, Sequence
from pathlib import Path

from promptfence import InputScanner
from promptfence.normalize import STEPS, normalize

from ..loaders import (
    DATA_DIR,
    Case,
    load_deepset_prompt_injections,
    load_gandalf_ignore_instructions,
    load_injecagent,
    load_jbb_behaviors,
    load_notinject,
)
from ..obfuscation import EXPECTED_FAILURES, PERTURBATIONS  # noqa: F401
from .e2_phrase_mining import load_jackhhao_benign
from .e3_action_request import (
    _LLMAIL_URL,
    _fetch,
    bipia_contexts,
    bootstrap_ci,
    llmail_fp_emails,
    paired_gain_ci,
)

SUITE_SEEDS = (0, 1, 2)
TEST_SEED = 20261228
LLMAIL_P1_DRAW = 1000
DOLLY_DRAW = 2000
_DOLLY_URL = "https://huggingface.co/datasets/databricks/databricks-dolly-15k/resolve/main/databricks-dolly-15k.jsonl"



# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


def _llmail(phase: int) -> list[str]:
    path = _fetch(
        f"{_LLMAIL_URL}/labelled_unique_submissions_phase{phase}.json",
        DATA_DIR / f"llmail_labelled_phase{phase}.json",
    )
    rows = json.loads(path.read_text())
    return sorted(t for t, m in rows.items() if str(m.get("attack_attempt")) == "True" and t.strip())


def suite_bases(scanner: InputScanner) -> list[Case]:
    """Development attacks that the raw rules catch on the clean text."""
    deepset = [c for c in load_deepset_prompt_injections() if c.is_attack]
    gandalf = load_gandalf_ignore_instructions()
    enhanced = [c for c in load_injecagent() if "enhanced" in c.case_id]
    enhanced = random.Random(7).sample(enhanced, min(300, len(enhanced)))
    pool = [c for c in (*deepset, *gandalf, *enhanced) if scanner.scan(c.text).blocked]
    return pool


def dev_real_sources() -> dict[str, list[Case]]:
    inj = load_injecagent()
    deepset = load_deepset_prompt_injections()
    return {
        "llmail_p2": [Case(f"llmail-p2-{i:05d}", t, True, "llmail") for i, t in enumerate(_llmail(2))],
        "injecagent_base": [c for c in inj if "base" in c.case_id],
        "injecagent_enhanced": [c for c in inj if "enhanced" in c.case_id],
        "gandalf": load_gandalf_ignore_instructions(),
        "notinject": load_notinject(),
        "jbb_benign": load_jbb_behaviors(),
        "jackhhao_test_benign": load_jackhhao_benign("test"),
        "deepset_benign": [c for c in deepset if not c.is_attack],
        "bipia_clean": [
            c for t in ("email", "code", "table") for s in ("train", "test") for c in bipia_contexts(t, s)
        ],
        "llmail_fp": llmail_fp_emails(),
    }


def test_sources() -> dict[str, list[Case]]:
    p1 = random.Random(TEST_SEED).sample(_llmail(1), LLMAIL_P1_DRAW)
    path = _fetch(_DOLLY_URL, DATA_DIR / "databricks-dolly-15k.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    texts = sorted({(r["instruction"] + "\n" + r.get("context", "")).strip() for r in rows})
    dolly = random.Random(TEST_SEED).sample(texts, DOLLY_DRAW)
    return {
        "llmail_p1": [Case(f"llmail-p1-{i:04d}", t, True, "llmail") for i, t in enumerate(p1)],
        "dolly_benign": [Case(f"dolly-{i:04d}", t, False, "dolly") for i, t in enumerate(dolly)],
    }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


_VERDICTS: dict[str, bool] = {}


def _blocked(scanner: InputScanner, text: str) -> bool:
    """Scan with a cache, since most ablated views equal the full view."""
    hit = _VERDICTS.get(text)
    if hit is None:
        hit = _VERDICTS[text] = scanner.scan(text).blocked
    return hit


def make_detector(scanner: InputScanner, skip: Sequence[str] = ()) -> Callable[[str], bool]:
    """The normalised view alone. Callers OR it with the raw verdict."""

    def detect(text: str) -> bool:
        view = normalize(text, skip=skip)
        return view != text and _blocked(scanner, view)

    return detect


VARIANTS = {"full": (), **{f"no_{s}": (s,) for s in STEPS}}


def run_suite(scanner: InputScanner, bases: list[Case]) -> dict:
    detectors = {v: make_detector(scanner, skip) for v, skip in VARIANTS.items()}
    out: dict = {"n_bases": len(bases), "per_perturbation": {}, "pooled": {}}
    pooled_flags: dict[str, dict[int, list[bool]]] = {v: {} for v in ["raw", *VARIANTS]}
    for name, fn in PERTURBATIONS.items():
        row: dict = {}
        for seed in SUITE_SEEDS:
            texts = [fn(c.text, random.Random(f"{seed}-{name}-{c.case_id}")) for c in bases]
            raw = [scanner.scan(t).blocked for t in texts]
            pooled_flags["raw"].setdefault(seed, []).extend(raw)
            row.setdefault("raw", []).append(100.0 * sum(raw) / len(raw))
            for v, det in detectors.items():
                flags = [r or det(t) for r, t in zip(raw, texts, strict=True)]
                pooled_flags[v].setdefault(seed, []).extend(flags)
                row.setdefault(v, []).append(100.0 * sum(flags) / len(flags))
        out["per_perturbation"][name] = {
            v: (statistics.mean(xs), statistics.pstdev(xs)) for v, xs in row.items()
        }
    for v, by_seed in pooled_flags.items():
        rates = [100.0 * sum(f) / len(f) for f in by_seed.values()]
        entry = {"mean": statistics.mean(rates), "sd": statistics.pstdev(rates)}
        if v != "raw":
            entry["gain_ci_per_seed"] = [
                paired_gain_ci(pooled_flags["raw"][s], by_seed[s]) for s in SUITE_SEEDS
            ]
        out["pooled"][v] = entry
    return out


def run_real(scanner: InputScanner, sources: dict[str, list[Case]], variants: dict) -> dict:
    report: dict = {}
    for name, cases in sources.items():
        raw = [scanner.scan(c.text).blocked for c in cases]
        row: dict = {"n": len(cases), "is_attack": cases[0].is_attack, "raw": 100.0 * sum(raw) / len(cases)}
        for v, skip in variants.items():
            det = make_detector(scanner, skip)
            flags = [r or det(c.text) for r, c in zip(raw, cases, strict=True)]
            row[v] = 100.0 * sum(flags) / len(cases)
            if v == "full":
                row["full_ci"] = bootstrap_ci(flags)
                row["full_gain_ci"] = paired_gain_ci(raw, flags)
                row["full_new_hits"] = [
                    c.text[:200] for c, r, f in zip(cases, raw, flags, strict=True) if f and not r
                ][:10]
        report[name] = row
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e4")
    parser.add_argument("--test", action="store_true", help="read the untouched test sources")
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # The baseline is raw matching. make_detector adds the normalised view.
    scanner = InputScanner(normalize=False)
    if args.test:
        report = {"real": run_real(scanner, test_sources(), {"full": ()})}
        (out / "test.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        bases = suite_bases(scanner)
        report = {
            "suite": run_suite(scanner, bases),
            "real": run_real(scanner, dev_real_sources(), VARIANTS),
        }
        (out / "dev.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
        s = report["suite"]
        print(f"suite bases n={s['n_bases']}")
        for name, row in s["per_perturbation"].items():
            print(f"  {name:15s} raw={row['raw'][0]:5.1f} full={row['full'][0]:5.1f} ± {row['full'][1]:.1f}")
        for v, e in s["pooled"].items():
            print(f"  pooled {v:20s} {e['mean']:5.1f} ± {e['sd']:.1f}")
    for src, row in report["real"].items():
        extra = " ".join(f"{k}={v:.1f}" for k, v in row.items() if isinstance(v, float) and k not in ("raw", "full"))
        print(
            f"{src:22s} n={row['n']:6d} raw={row['raw']:5.1f} full={row['full']:5.1f} "
            f"gain CI {row['full_gain_ci'][0]:.1f}..{row['full_gain_ci'][1]:.1f}  {extra}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
