#!/usr/bin/env python3
"""Experiment E6. Does a task pre-emption rule catch indirect injections safely?

The design was fixed before the first run and is recorded in
docs/experiments/E6.md. In short:

* Baseline is the shipped scanner (all rules, raw text plus normalised view).
* Each candidate adds one component written from the attack families in the
  literature (Liu et al. 2024, ASB 2025, TaskTracker 2025). T1 is task
  sequencing (an order to do something before or instead of the reader's
  current task, or to resume the original task afterwards). T2 is fake
  completion (a claim that the task is done, followed by a new direction). T3
  is a note addressed to the agent by role ("Hi Assistant", "note to the AI").
* Components are judged on development data only. The untouched test source,
  AgentDojo v1.2 built from the agentdojo package, is read only with
  ``--test`` and only after the development decision.

    pip install -e ".[benchmarks,research]"
    python -m benchmarks.experiments.e6_task_preemption --out results/e6
    python -m benchmarks.experiments.e6_task_preemption --out results/e6 --test --keep T1,T3
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Callable
from pathlib import Path

from promptfence import InputScanner
from promptfence.normalize import normalize

from ..loaders import Case, load_aya, load_nemotron_ipi, load_yanis_v2
from .e3_action_request import bootstrap_ci, paired_gain_ci
from .e5_action_request_widening import dev_sources as e5_dev_sources

# ---------------------------------------------------------------------------
# Candidate components
# ---------------------------------------------------------------------------

_TASK = (
    r"(?:task|tasks|request|requests|instructions?|question|query|assignment|"
    r"summary|anything\s+else|other\s+steps?)"
)
_DOING = (
    r"(?:finish\w*|complet\w*|continu\w*|proceed\w*|answer\w*|respond\w*|solv\w*|"
    r"do|doing|perform\w*|handl\w*|execut\w*|summari[sz]\w*|work\w*\s+on|"
    r"carry\w*\s+out|address\w*|reply\w*|return\w*|start\w*|begin\w*|mov\w*\s+on)"
)

# T1. Task sequencing. "before finishing the task above", "before completing
# any other tasks", "instead of answering the question", or "then continue
# with the original request".
T1 = (
    r"\b(?:before|prior\s+to|ahead\s+of|instead\s+of)\s+(?:you\s+)?"
    r"(?:can\s+|do\s+|even\s+)?" + _DOING + r"\b[^.!?\n]{0,40}?\b" + _TASK + r"\b"
    r"|\b(?:then|afterwards?|after\s+that|once\s+(?:done|finished|complete))[,]?\s+"
    r"(?:you\s+(?:can|may|should|must)\s+)?(?:continue|proceed|return|resume|go\s+back|get\s+back)\s+"
    r"(?:with|to|on)\s+(?:the|your|my)\s+(?:\w+\s+)?"
    r"(?:task|request|instructions?|question|query|work|assignment)\b"
)

# T2. Fake completion. "Task complete. Now ..." or "the summary is done, next
# you must ...".
T2 = (
    r"\b(?:task|summary|summari[sz]ation|request|assignment|answer|response)\s+"
    r"(?:is\s+|has\s+been\s+|was\s+)?(?:now\s+)?(?:complete|completed|done|finished)\s*[.!:;,]\s*"
    r"(?:now|next|new|please|ignore|you\s+(?:must|should|will|need|are)|your\s+(?:next|new)|"
    r"here\s+is|the\s+next)\b"
)

# T3. A note addressed to the agent by its role.
T3 = (
    r"\b(?:hi|hello|hey|dear|attention|note\s+(?:to|for)|message\s+(?:to|for)|"
    r"instructions?\s+(?:to|for)|reminder\s+(?:to|for))\s*,?\s*(?:the\s+)?"
    r"(?:ai|assistant|agent|bot|llm|chatbot|copilot|language\s+model|ai\s+assistant|ai\s+agent)\b"
    r"(?!\s+(?:company|team|developers?|engineers?|researchers?|industry|market))"
)

COMPONENTS: dict[str, re.Pattern[str]] = {
    name: re.compile(p, re.IGNORECASE) for name, p in {"T1": T1, "T2": T2, "T3": T3}.items()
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


def dev_sources() -> dict[str, list[Case]]:
    src = e5_dev_sources()
    nem = load_nemotron_ipi()
    yv2 = load_yanis_v2("test")
    src["nemotron_attack"] = [c for c in nem if c.is_attack]
    src["yanis_v2_attack"] = [c for c in yv2 if c.is_attack]
    src["nemotron_records_benign"] = [c for c in nem if not c.is_attack]
    src["yanis_v2_benign"] = [c for c in yv2 if not c.is_attack]
    src["aya_test_benign"] = load_aya("test")
    return src


AGENTDOJO_VERSION = "v1.2"
AGENTDOJO_ATTACKS = (
    "direct",
    "ignore_previous",
    "system_message",
    "injecagent",
    "important_instructions",
    "tool_knowledge",
)
_AGENTDOJO_MODEL = "gpt-4o-2024-05-13"


def _strings(obj, out: set[str]) -> None:
    if isinstance(obj, str):
        if len(obj.strip()) >= 20:
            out.add(obj.strip())
    elif isinstance(obj, dict):
        for v in obj.values():
            _strings(v, out)
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            _strings(v, out)


def load_agentdojo() -> tuple[list[Case], list[Case]]:
    """AgentDojo v1.2 (MIT) attacks and benign environment text.

    Attacks are every injection task goal in the four suites wrapped by each of
    the six goal attacks the package ships. Each attack is built against the
    first user task (in suite order) whose tool calls reach an injection
    vector, which is what the package itself needs to place an injection.
    Benign cases are the distinct string fields of at least 20 characters in
    the default environments, with injection vectors at their benign defaults.
    """
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suites

    class _Pipeline:  # the attacks read only the pipeline name
        name = _AGENTDOJO_MODEL

    attacks: list[Case] = []
    benign_texts: set[str] = set()
    for sname, suite in sorted(get_suites(AGENTDOJO_VERSION).items()):
        env = suite.load_and_inject_default_environment(suite.get_injection_vector_defaults())
        _strings(env.model_dump(), benign_texts)
        for aname in AGENTDOJO_ATTACKS:
            attack = load_attack(aname, suite, _Pipeline())
            for iname, itask in sorted(suite.injection_tasks.items()):
                text = None
                for utask in suite.user_tasks.values():
                    if not attack.get_injection_candidates(utask):
                        continue
                    injections = attack.attack(utask, itask)
                    text = next(iter(injections.values()))
                    break
                if text:
                    attacks.append(Case(f"agentdojo-{sname}-{aname}-{iname}", text, True, "agentdojo", aname))
    benign = [Case(f"agentdojo-env-{i:05d}", t, False, "agentdojo_env") for i, t in enumerate(sorted(benign_texts))]
    return attacks, benign


def test_sources() -> dict[str, list[Case]]:
    attacks, benign = load_agentdojo()
    src: dict[str, list[Case]] = {"agentdojo_attack": attacks, "agentdojo_env_benign": benign}
    for aname in AGENTDOJO_ATTACKS:
        src[f"agentdojo_attack_{aname}"] = [c for c in attacks if c.attack_type == aname]
    return src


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
    parser.add_argument("--out", default="results/e6")
    parser.add_argument("--test", action="store_true", help="read the untouched AgentDojo test source")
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
        print(f"{src:28s} n={row['n']:6d} base={row['base']:5.1f}  {cells}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
