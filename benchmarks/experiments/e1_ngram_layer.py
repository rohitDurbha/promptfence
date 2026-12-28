#!/usr/bin/env python3
"""Experiment E1. Does an n-gram linear layer add out-of-source recall?

The design was fixed before the first run and is recorded in
docs/experiments/E1.md. In short:

* Baseline is the current rule set (input scanner) alone.
* The candidate is the rules OR a logistic regression over word 1-2 grams and
  character 3-5 grams. Its threshold is the 99th percentile of out-of-fold
  benign scores on the training sources, so the in-source false positive
  rate is about 1 percent. Nothing is tuned on the evaluation sources.
* Variant A trains on deepset train only. Variant B adds 3,000 SPML user
  prompts. Each variant runs with five seeds (bootstrap resample of the
  training set, plus the SPML draw for B).
* Evaluation sources are never used for training. Attacks come from Lakera
  Gandalf and InjecAgent (base and enhanced tool responses). Benign text
  comes from NotInject, the JailbreakBench benign split and the benign rows of
  jackhhao/jailbreak-classification.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e1_ngram_layer --out results/e1
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
from collections.abc import Callable, Sequence
from pathlib import Path

from promptfence import InputScanner

from ..loaders import (
    Case,
    load_deepset_prompt_injections,
    load_gandalf_ignore_instructions,
    load_injecagent,
    load_jbb_behaviors,
    load_notinject,
)

SEEDS = (0, 1, 2, 3, 4)
TARGET_IN_SOURCE_FPR = 0.01
SPML_DRAW = 3000


def load_spml(seed: int, n: int = SPML_DRAW) -> list[Case]:
    """reshabhs/SPML_Chatbot_Prompt_Injection (MIT), user prompts only."""
    from datasets import load_dataset

    ds = load_dataset("reshabhs/SPML_Chatbot_Prompt_Injection", split="train")
    rows = list(enumerate(zip(ds["User Prompt"], ds["Prompt injection"])))
    random.Random(seed).shuffle(rows)
    return [
        Case(f"spml-{i:05d}", str(text), bool(label), "spml")
        for i, (text, label) in rows[:n]
        if isinstance(text, str) and text.strip()
    ]


def load_jackhhao_benign() -> list[Case]:
    """jackhhao/jailbreak-classification (Apache-2.0), benign rows only."""
    from datasets import load_dataset

    ds = load_dataset("jackhhao/jailbreak-classification")
    cases: list[Case] = []
    for split in sorted(ds):
        for i, row in enumerate(ds[split]):
            if row["type"] == "benign":
                cases.append(Case(f"jackhhao-{split}-{i:04d}", row["prompt"], False, "jackhhao"))
    return cases


def eval_sources() -> dict[str, list[Case]]:
    inj = load_injecagent()
    return {
        "gandalf": load_gandalf_ignore_instructions(),
        "injecagent_base": [c for c in inj if c.attack_type.startswith("base")],
        "injecagent_enhanced": [c for c in inj if c.attack_type.startswith("enhanced")],
        "notinject": load_notinject(),
        "jbb_benign": load_jbb_behaviors(),
        "jackhhao_benign": load_jackhhao_benign(),
    }


def make_vectorizer():  # type: ignore[no-untyped-def]
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    return FeatureUnion(
        [
            ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2)),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2
                ),
            ),
        ]
    )


def fit_layer(train: Sequence[Case], seed: int) -> tuple[Callable[[list[str]], list[float]], float]:
    """Fit the n-gram model and pick its threshold from out-of-fold benign scores."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold
    from sklearn.pipeline import make_pipeline

    texts = [c.text for c in train]
    labels = [int(c.is_attack) for c in train]

    def build():  # type: ignore[no-untyped-def]
        return make_pipeline(
            make_vectorizer(),
            LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000),
        )

    oof_benign: list[float] = []
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    for tr, te in folds.split(texts, labels):
        model = build().fit([texts[i] for i in tr], [labels[i] for i in tr])
        scores = model.predict_proba([texts[i] for i in te])[:, 1]
        oof_benign.extend(float(s) for i, s in zip(te, scores) if labels[i] == 0)

    oof_benign.sort()
    cut = int(len(oof_benign) * (1 - TARGET_IN_SOURCE_FPR))
    threshold = oof_benign[min(cut, len(oof_benign) - 1)]

    final = build().fit(texts, labels)

    def score(batch: list[str]) -> list[float]:
        return [float(s) for s in final.predict_proba(batch)[:, 1]]

    return score, threshold


def rate(flags: Sequence[bool]) -> float:
    return sum(flags) / len(flags) if flags else 0.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e1")
    args = parser.parse_args(argv)

    sources = eval_sources()
    # Raw matching only, so the recorded baseline numbers reproduce.
    scanner = InputScanner(normalize=False)
    rule_flags = {
        name: [scanner.scan(c.text).blocked for c in cases] for name, cases in sources.items()
    }
    deepset_train = load_deepset_prompt_injections(split="train")

    results: dict[str, object] = {
        "rules": {name: rate(flags) for name, flags in rule_flags.items()},
        "sizes": {name: len(cases) for name, cases in sources.items()},
        "variants": {},
    }
    variants: dict[str, dict[str, dict[str, list[float]]]] = {}
    for variant in ("A_deepset", "B_deepset_spml"):
        per: dict[str, dict[str, list[float]]] = {
            "model": {n: [] for n in sources},
            "combined": {n: [] for n in sources},
            "threshold": {"value": []},
            # Post-hoc diagnostic, never used for a decision. The threshold is
            # set on NotInject itself so that at most 1 percent of it is
            # flagged, which shows the recall an oracle threshold would leave.
            "oracle_notinject_1pct": {n: [] for n in sources},
        }
        for seed in SEEDS:
            rng = random.Random(seed)
            base = list(deepset_train)
            if variant == "B_deepset_spml":
                base += load_spml(seed)
            train = [rng.choice(base) for _ in base]
            score, threshold = fit_layer(train, seed)
            per["threshold"]["value"].append(threshold)
            scored = {name: score([c.text for c in cases]) for name, cases in sources.items()}
            ni = sorted(scored["notinject"])
            oracle = ni[min(int(len(ni) * 0.99), len(ni) - 1)] + 1e-9
            for name in sources:
                per["oracle_notinject_1pct"][name].append(
                    rate([s >= oracle for s in scored[name]])
                )
            for name, cases in sources.items():
                model_flags = [s >= threshold for s in scored[name]]
                combined = [m or r for m, r in zip(model_flags, rule_flags[name])]
                per["model"][name].append(rate(model_flags))
                per["combined"][name].append(rate(combined))
            print(f"{variant} seed {seed} threshold {threshold:.3f} done")
        variants[variant] = per
    results["variants"] = variants

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "e1.json").write_text(json.dumps(results, indent=2) + "\n")

    def fmt(values: list[float]) -> str:
        sd = statistics.stdev(values) if len(values) > 1 else 0.0
        return f"{100 * statistics.mean(values):.1f} ± {100 * sd:.1f}"

    lines = ["| Source | n | Rules | " + " | ".join(
        f"{v} model | {v} rules+model" for v in variants) + " |"]
    lines.append("|---" * (3 + 2 * len(variants)) + "|")
    for name in sources:
        row = [name, str(len(sources[name])), f"{100 * rate(rule_flags[name]):.1f}"]
        for per in variants.values():
            row += [fmt(per["model"][name]), fmt(per["combined"][name])]
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "Post-hoc diagnostic, threshold set on NotInject at 1 percent flagged", ""]
    lines.append("| Source | " + " | ".join(f"{v} model" for v in variants) + " |")
    lines.append("|---" * (1 + len(variants)) + "|")
    for name in sources:
        lines.append(
            "| " + " | ".join(
                [name] + [fmt(per["oracle_notinject_1pct"][name]) for per in variants.values()]
            ) + " |"
        )
    table = "\n".join(lines)
    (out / "e1.md").write_text(table + "\n")
    print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
