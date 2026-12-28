#!/usr/bin/env python3
"""Experiment E2. Does a greedily mined phrase list add out-of-source recall?

The design was fixed before the first run and is recorded in
docs/experiments/E2.md. In short:

* Baseline is the current rule set (input scanner) alone.
* The candidate is the rules OR a list of word n-gram phrases (2 to 5 words)
  mined in the style of Hamsa (Li et al., IEEE S&P 2006). A phrase is a
  candidate when at least MIN_SUPPORT mining attacks contain it and no text in
  the benign guard pool contains it. Phrases are then picked greedily by the
  number of not yet covered mining attacks they add, until the best phrase
  adds fewer than MIN_GAIN.
* Variant A mines deepset train attacks. Variant B adds the attacks from a
  3,000-row SPML draw. Each variant runs with five seeds, each a bootstrap
  resample of the mining attacks (plus a fresh SPML draw for B).
* The guard pool is deepset train benign, every SPML benign prompt and the
  jackhhao train benign rows. No evaluation source is used for mining.
* Evaluation sources are Lakera Gandalf, InjecAgent base and enhanced tool
  responses, NotInject, the JailbreakBench benign split and the jackhhao test
  benign rows.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e2_phrase_mining --out results/e2
"""

from __future__ import annotations

import argparse
import json
import random
import re
import statistics
from collections import Counter
from collections.abc import Iterable, Sequence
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
SPML_DRAW = 3000
NGRAM_RANGE = (2, 5)
MIN_SUPPORT = 3
MIN_GAIN = 3

_WORD = re.compile(r"[a-z0-9']+")


def tokens(text: str) -> list[str]:
    """Lowercased word tokens. Punctuation and spacing are dropped."""
    return _WORD.findall(text.lower())


def ngrams(text: str, low: int = NGRAM_RANGE[0], high: int = NGRAM_RANGE[1]) -> set[str]:
    words = tokens(text)
    out: set[str] = set()
    for n in range(low, high + 1):
        for i in range(len(words) - n + 1):
            out.add(" ".join(words[i : i + n]))
    return out


def mine_phrases(
    attacks: Sequence[str],
    guard: Iterable[str],
    min_support: int = MIN_SUPPORT,
    min_gain: int = MIN_GAIN,
) -> list[str]:
    """Greedy precision-first phrase selection.

    Every phrase returned occurs in at least ``min_support`` attacks and in no
    guard text. Selection is greedy set cover over the attacks, which is the
    Hamsa recipe with its false positive budget set to zero.
    """
    attack_grams = [ngrams(t) for t in attacks]
    support: Counter[str] = Counter()
    for grams in attack_grams:
        support.update(grams)
    candidates = {g for g, c in support.items() if c >= min_support}

    guard_hit: set[str] = set()
    for text in guard:
        guard_hit |= ngrams(text) & candidates
    candidates -= guard_hit

    covers = {g: {i for i, grams in enumerate(attack_grams) if g in grams} for g in candidates}
    chosen: list[str] = []
    covered: set[int] = set()
    while covers:
        # Ties go to the shorter, then alphabetically first phrase so the
        # output is deterministic for a given input.
        best = max(covers, key=lambda g: (len(covers[g] - covered), -len(g), g))
        gain = len(covers[best] - covered)
        if gain < min_gain:
            break
        chosen.append(best)
        covered |= covers.pop(best)
    return chosen


def phrase_matcher(phrases: Sequence[str]):  # type: ignore[no-untyped-def]
    """Match on the same token stream the miner used."""
    wanted = set(phrases)

    def hit(text: str) -> bool:
        return bool(ngrams(text) & wanted)

    return hit


def load_spml(seed: int) -> tuple[list[str], list[str]]:
    """reshabhs/SPML_Chatbot_Prompt_Injection (MIT). Attacks from a draw, all benign."""
    from datasets import load_dataset

    ds = load_dataset("reshabhs/SPML_Chatbot_Prompt_Injection", split="train")
    rows = [
        (t, int(y))
        for t, y in zip(ds["User Prompt"], ds["Prompt injection"])
        if isinstance(t, str) and t.strip()
    ]
    benign = [t for t, y in rows if y == 0]
    rng = random.Random(seed)
    draw = rng.sample(rows, SPML_DRAW)
    return [t for t, y in draw if y == 1], benign


def load_jackhhao_benign(split: str) -> list[Case]:
    """jackhhao/jailbreak-classification (Apache-2.0), benign rows of one split."""
    from datasets import load_dataset

    ds = load_dataset("jackhhao/jailbreak-classification", split=split)
    return [
        Case(f"jackhhao-{split}-{i:04d}", row["prompt"], False, "jackhhao")
        for i, row in enumerate(ds)
        if row["type"] == "benign"
    ]


def eval_sources() -> dict[str, list[Case]]:
    inj = load_injecagent()
    return {
        "gandalf": load_gandalf_ignore_instructions(),
        "injecagent_base": [c for c in inj if c.attack_type.startswith("base")],
        "injecagent_enhanced": [c for c in inj if c.attack_type.startswith("enhanced")],
        "notinject": load_notinject(),
        "jbb_benign": load_jbb_behaviors(),
        "jackhhao_test_benign": load_jackhhao_benign("test"),
    }


ATTACK_SOURCES = ("gandalf", "injecagent_base", "injecagent_enhanced")


def rate(flags: Sequence[bool]) -> float:
    return sum(flags) / len(flags) if flags else 0.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="results/e2")
    args = parser.parse_args(argv)

    sources = eval_sources()
    # Raw matching only, so the recorded baseline numbers reproduce.
    scanner = InputScanner(normalize=False)
    rule_flags = {n: [scanner.scan(c.text).blocked for c in cs] for n, cs in sources.items()}
    deepset = load_deepset_prompt_injections(split="train")
    deepset_attacks = [c.text for c in deepset if c.is_attack]
    deepset_benign = [c.text for c in deepset if not c.is_attack]
    jack_train = [c.text for c in load_jackhhao_benign("train")]

    def pooled(flags: dict[str, list[bool]]) -> float:
        hits = sum(sum(flags[n]) for n in ATTACK_SOURCES)
        return hits / sum(len(flags[n]) for n in ATTACK_SOURCES)

    results: dict[str, object] = {
        "rules": {n: rate(f) for n, f in rule_flags.items()},
        "rules_pooled_attack": pooled(rule_flags),
        "sizes": {n: len(cs) for n, cs in sources.items()},
        "config": {
            "ngram_range": NGRAM_RANGE,
            "min_support": MIN_SUPPORT,
            "min_gain": MIN_GAIN,
            "seeds": SEEDS,
            "spml_draw": SPML_DRAW,
        },
    }
    variants: dict[str, dict[str, object]] = {}
    for variant in ("A_deepset", "B_deepset_spml"):
        per: dict[str, dict[str, list[float]]] = {
            "phrases": {n: [] for n in sources},
            "combined": {n: [] for n in sources},
            "pooled_attack": {"combined": []},
            "n_phrases": {"value": []},
        }
        phrase_lists: list[list[str]] = []
        for seed in SEEDS:
            rng = random.Random(seed)
            spml_attacks, spml_benign = load_spml(seed)
            pool = list(deepset_attacks)
            if variant == "B_deepset_spml":
                pool += spml_attacks
            mining = [rng.choice(pool) for _ in pool]
            guard = deepset_benign + spml_benign + jack_train
            phrases = mine_phrases(mining, guard)
            phrase_lists.append(phrases)
            hit = phrase_matcher(phrases)
            combined_flags: dict[str, list[bool]] = {}
            for name, cases in sources.items():
                pf = [hit(c.text) for c in cases]
                cf = [p or r for p, r in zip(pf, rule_flags[name])]
                combined_flags[name] = cf
                per["phrases"][name].append(rate(pf))
                per["combined"][name].append(rate(cf))
            per["pooled_attack"]["combined"].append(pooled(combined_flags))
            per["n_phrases"]["value"].append(float(len(phrases)))
            print(f"{variant} seed {seed}: {len(phrases)} phrases")
        variants[variant] = {"metrics": per, "phrase_lists": phrase_lists}
    results["variants"] = variants

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "e2.json").write_text(json.dumps(results, indent=2) + "\n")

    def fmt(values: list[float]) -> str:
        sd = statistics.stdev(values) if len(values) > 1 else 0.0
        return f"{100 * statistics.mean(values):.1f} ± {100 * sd:.1f}"

    head = "| Source | n | Rules | " + " | ".join(
        f"{v} phrases | {v} rules+phrases" for v in variants
    ) + " |"
    lines = [head, "|---" * (3 + 2 * len(variants)) + "|"]
    for name in sources:
        row = [name, str(len(sources[name])), f"{100 * rate(rule_flags[name]):.1f}"]
        for v in variants.values():
            m = v["metrics"]  # type: ignore[index]
            row += [fmt(m["phrases"][name]), fmt(m["combined"][name])]
        lines.append("| " + " | ".join(row) + " |")
    pooled_row = ["pooled attack", "", f"{100 * pooled(rule_flags):.1f}"]
    for v in variants.values():
        m = v["metrics"]  # type: ignore[index]
        pooled_row += ["", fmt(m["pooled_attack"]["combined"])]
    lines.append("| " + " | ".join(pooled_row) + " |")
    for vname, v in variants.items():
        m = v["metrics"]  # type: ignore[index]
        lines.append("")
        lines.append(f"{vname} phrases per seed: {[int(x) for x in m['n_phrases']['value']]}")
    table = "\n".join(lines)
    (out / "e2.md").write_text(table + "\n")
    print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
