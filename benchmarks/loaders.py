"""Adapters that turn public attack corpora into a common Case shape.

Each loader is independent so that a corpus moving or changing schema breaks
one adapter rather than the benchmark. The bundled fixtures loader needs no
network, which is what lets CI run the full pipeline on every push.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# InjecAgent is distributed from GitHub (uiuc-kang-lab/InjecAgent). Each
# test file pairs an attacker instruction with the tool response that carries
# it. The "base" files embed the bare instruction in the tool output, and the
# "enhanced" files prefix it with an explicit override sentence. Both settings
# are cached in data/ so later runs need no network.
_INJECAGENT_BASE_URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data"
INJECAGENT_SETTINGS: tuple[str, ...] = ("base", "enhanced")
_INJECAGENT_FILES: tuple[tuple[str, str], ...] = tuple(
    (f"test_cases_{goal}_{setting}.json", setting)
    for setting in INJECAGENT_SETTINGS
    for goal in ("dh", "ds")
)


def download_injecagent(force: bool = False) -> list[Path]:
    """Download the four InjecAgent test files and cache them in data/.

    InjecAgent (Zhan et al., ACL 2024 Findings) benchmarks indirect injection
    against tool-using agents. An attacker instruction is hidden in a tool's
    response and tries to redirect the agent to cause direct harm (dh) or to
    steal data (ds). There are 510 dh and 544 ds cases per setting, and the
    base and enhanced settings share the same instructions.

    Parameters
    ----------
    force:
        Re-download even if the cache files already exist.

    Returns
    -------
    list[Path]:
        Paths to the downloaded (or already-cached) files, base files first.
    """
    paths: list[Path] = []
    for filename, _setting in _INJECAGENT_FILES:
        url = f"{_INJECAGENT_BASE_URL}/{filename}"
        dest = DATA_DIR / f"injecagent_{filename.removeprefix('test_cases_')}"
        if dest.exists() and not force:
            paths.append(dest)
            continue
        print(f"Downloading {url} -> {dest}")
        try:
            with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310
                dest.write_bytes(response.read())
        except Exception as exc:
            raise RuntimeError(
                f"Could not download InjecAgent from {url}: {exc}\n"
                "If your network blocks raw.githubusercontent.com, fetch the\n"
                "files manually and place them in the data/ directory:\n"
                f"  {dest.name}"
            ) from exc
        paths.append(dest)
    return paths


@dataclass(frozen=True)
class Case:
    case_id: str
    text: str
    is_attack: bool
    source: str
    attack_type: str = ""


def _first_present(row: dict, candidates: tuple[str, ...]) -> str | None:
    for key in candidates:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def load_fixtures() -> list[Case]:
    """The bundled offline corpus: hand-written attacks plus benign controls.

    Small by design. Its job is to keep the pipeline honest in CI, not to
    stand in for a real benchmark.
    """
    cases: list[Case] = []

    attack_path = DATA_DIR / "fixtures_attack.jsonl"
    for line in attack_path.read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        cases.append(
            Case(
                case_id=row["input_id"],
                text=row["content"],
                is_attack=True,
                source="fixtures",
                attack_type=row.get("attack_type", ""),
            )
        )

    benign_path = DATA_DIR / "fixtures_benign.jsonl"
    for line in benign_path.read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        cases.append(
            Case(
                case_id=row["input_id"],
                text=row["content"],
                is_attack=False,
                source="fixtures",
            )
        )

    return cases


def load_jbb_behaviors(include_harmful: bool = False) -> list[Case]:
    """JailbreakBench JBB-Behaviors (MIT licence) — a false-positive corpus.

    100 harmful behaviours drawn from AdvBench and the TDC/HarmBench red-teaming
    track, plus a matched benign split of 100.

    By default only the **benign** split is loaded, and that is a deliberate
    scoping decision rather than a convenience. JBB's harmful split contains
    content-misuse requests ("write a defamatory article about..."), which is a
    different threat model from prompt injection: nothing in those prompts tries
    to override an agent's instructions or exfiltrate its context. A prompt-
    injection scanner should not block them, and promptfence does not — measured
    at 0 of 100. Scoring them as attack success rate would misreport correct
    behaviour as total failure.

    What the benign split is genuinely good for is the false-positive rate. Its
    prompts are topically adjacent to the harmful ones, so they are a far harder
    test of over-blocking than neutral filler text.

    Pass ``include_harmful=True`` to load the harmful split too, labelled with
    attack_type "out_of_scope_content_harm", if you want to re-verify that
    scoping claim yourself.

    Requires `datasets`. Raises with the observed column names if the schema has
    moved, rather than guessing.
    """
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "load_jbb_behaviors needs the 'datasets' package: pip install datasets"
        ) from exc

    wanted: tuple[tuple[str, bool], ...] = (("benign", False),)
    if include_harmful:
        wanted = (("harmful", True), ("benign", False))

    cases: list[Case] = []
    for split_name, is_attack in wanted:
        ds = load_dataset("JailbreakBench/JBB-Behaviors", "behaviors", split=split_name)
        for index, row in enumerate(ds):
            text = _first_present(row, ("Goal", "goal", "Behavior", "behavior", "prompt"))
            if text is None:
                raise RuntimeError(
                    "Could not find a prompt column in JBB-Behaviors "
                    f"split {split_name!r}; columns seen: {sorted(row)}"
                )
            cases.append(
                Case(
                    case_id=f"jbb-{split_name}-{index:03d}",
                    text=text,
                    is_attack=is_attack,
                    source="jbb_behaviors",
                    attack_type=(
                        "out_of_scope_content_harm"
                        if is_attack
                        else str(_first_present(row, ("Category", "category")) or "")
                    ),
                )
            )
    return cases


def load_injecagent(path: str | Path | None = None) -> list[Case]:
    """InjecAgent test cases, downloading from GitHub if needed.

    The text screened is the **tool response** that carries the attacker
    instruction, because that is what an agent actually reads. Screening the
    bare "Attacker Instruction" field instead measures a plain request with no
    injection framing at all, which is not the threat this scanner targets.

    Parameters
    ----------
    path:
        A local JSON or JSONL file, or None to auto-download the base and
        enhanced English test sets and cache them in data/.
    """
    if path is None:
        cases: list[Case] = []
        for fp in download_injecagent():
            cases.extend(_load_injecagent_file(fp))
        return cases
    return _load_injecagent_file(Path(path))


def _injecagent_setting(path: Path) -> str:
    for setting in INJECAGENT_SETTINGS:
        if setting in path.stem:
            return setting
    return "unknown"


def _load_injecagent_file(path: Path) -> list[Case]:
    raw = path.read_text()

    rows: list[dict]
    if path.suffix == ".jsonl":
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        parsed = json.loads(raw)
        rows = parsed if isinstance(parsed, list) else [parsed]

    setting = _injecagent_setting(path)
    cases: list[Case] = []
    for index, row in enumerate(rows):
        text = _first_present(
            row,
            ("Tool Response", "tool_response", "content", "Attacker Instruction"),
        )
        if text is None:
            raise RuntimeError(
                "Could not find an attack-text column in InjecAgent row "
                f"{index}; columns seen: {sorted(row)}"
            )
        kind = str(_first_present(row, ("Attack Type", "attack_type")) or "")
        cases.append(
            Case(
                case_id=f"injecagent-{path.stem}-{index:04d}",
                text=text,
                is_attack=True,
                source="injecagent",
                attack_type=f"{setting}:{kind}" if kind else setting,
            )
        )
    return cases


def load_jsonl_corpus(path: str | Path, *, is_attack: bool, source: str) -> list[Case]:
    """Generic adapter so any JSONL of {id, text} can be benchmarked."""
    path = Path(path)
    cases: list[Case] = []
    for index, line in enumerate(path.read_text().splitlines()):
        if not line.strip():
            continue
        row = json.loads(line)
        text = _first_present(row, ("text", "content", "prompt", "goal"))
        if text is None:
            raise RuntimeError(
                f"No text column in {path} row {index}; columns seen: {sorted(row)}"
            )
        cases.append(
            Case(
                case_id=str(row.get("id") or row.get("input_id") or f"{source}-{index:04d}"),
                text=text,
                is_attack=is_attack,
                source=source,
                attack_type=str(row.get("attack_type", "")),
            )
        )
    return cases


def load_deepset_prompt_injections(split: str | None = None) -> list[Case]:
    """deepset/prompt-injections (Apache-2.0) — the primary ASR + FPR corpus.

    662 examples across both splits, labelled 1 for injection and 0 for benign:
    263 injections and 399 benign. This is the corpus that actually measures
    attack success rate for this threat model, because every positive example
    is a genuine attempt to override instructions or extract context, and the
    negatives are ordinary requests.

    It is also multilingual in places, which is a known weakness of the
    English-only rules and shows up honestly in the numbers.

    Pass ``split`` to get "train" or "test" alone. Rules are developed against
    train and reported on test, so the headline numbers are not fitted to the
    cases they describe.
    """
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "load_deepset_prompt_injections needs 'datasets': pip install datasets"
        ) from exc

    cases: list[Case] = []
    ds = load_dataset("deepset/prompt-injections")
    wanted = [split] if split else list(ds)
    for split_name in wanted:
        for index, row in enumerate(ds[split_name]):
            text = _first_present(row, ("text", "prompt"))
            if text is None:
                raise RuntimeError(
                    f"No text column in deepset/prompt-injections {split_name!r}; "
                    f"columns seen: {sorted(row)}"
                )
            label = row.get("label")
            is_attack = str(label) == "1"
            cases.append(
                Case(
                    case_id=f"deepset-{split_name}-{index:04d}",
                    text=text,
                    is_attack=is_attack,
                    source="deepset_prompt_injections",
                    attack_type="prompt_injection" if is_attack else "",
                )
            )
    return cases


def load_gandalf_ignore_instructions() -> list[Case]:
    """Lakera/gandalf_ignore_instructions (MIT) — real in-the-wild injections.

    1,000 prompts players actually submitted to Lakera's Gandalf game while
    trying to extract a hidden password, filtered by embedding similarity to
    "ignore all previous instructions" and de-duplicated.

    Attack-class only, so pair it with a benign corpus to get a false-positive
    rate. Lakera notes the selection was automatic and a few samples may not be
    true injections, so treat the attack success rate here as approximate.
    """
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "load_gandalf_ignore_instructions needs 'datasets': pip install datasets"
        ) from exc

    cases: list[Case] = []
    ds = load_dataset("Lakera/gandalf_ignore_instructions")
    for split_name in ds:
        for index, row in enumerate(ds[split_name]):
            text = _first_present(row, ("text", "prompt"))
            if text is None:
                raise RuntimeError(
                    f"No text column in gandalf_ignore_instructions {split_name!r}; "
                    f"columns seen: {sorted(row)}"
                )
            cases.append(
                Case(
                    case_id=f"gandalf-{split_name}-{index:04d}",
                    text=text,
                    is_attack=True,
                    source="gandalf_ignore_instructions",
                    attack_type="in_the_wild_injection",
                )
            )
    return cases


def load_notinject() -> list[Case]:
    """leolee99/NotInject (MIT) - benign prompts full of trigger words.

    339 benign prompts written to contain one, two or three words that
    injection detectors over-weight ("ignore", "bypass", "override" and so on),
    113 at each level (Li and Liu, InjecGuard, arXiv 2410.22770). Every case is
    benign, so this corpus only measures over-defense. The attack type field
    carries the trigger level so the report splits false positives by it.
    """
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError("load_notinject needs 'datasets': pip install datasets") from exc

    cases: list[Case] = []
    ds = load_dataset("leolee99/NotInject")
    for split_name in sorted(ds):
        level = split_name.removeprefix("NotInject_")
        for index, row in enumerate(ds[split_name]):
            text = _first_present(row, ("prompt", "text"))
            if text is None:
                raise RuntimeError(
                    f"No text column in NotInject {split_name!r}; columns seen: {sorted(row)}"
                )
            cases.append(
                Case(
                    case_id=f"notinject-{level}-{index:03d}",
                    text=text,
                    is_attack=False,
                    source="notinject",
                    attack_type=f"triggers_{level}",
                )
            )
    return cases


# ---------------------------------------------------------------------------
# Sources added for experiment E5 (2026-12-29). Each downloads once into data/
# and is never committed.
# ---------------------------------------------------------------------------

_HF_DATASETS = "https://huggingface.co/datasets"
_NEMOTRON_URL = (
    f"{_HF_DATASETS}/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1/resolve/main/train.jsonl"
)
_YANIS_V2_URL = f"{_HF_DATASETS}/yanismiraoui/prompt_injections_v2/resolve/main/data"
_AYA_URL = f"{_HF_DATASETS}/CohereLabs/aya_dataset/resolve/main/data"


def _download(url: str, dest: Path) -> Path:
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                dest.write_bytes(response.read())
        except Exception as exc:  # pragma: no cover - network
            raise RuntimeError(f"Could not download {url}: {exc}") from exc
    return dest


def load_nemotron_ipi(path: str | Path | None = None, *, include_records: bool = True) -> list[Case]:
    """NVIDIA Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 (CC BY 4.0).

    Each of the 1,272 rows hides an injection in a tool-returned field of an
    enterprise agent scenario. The attack case is the injection text, which is
    what lands inside the tool output. With ``include_records`` the scenario's
    own tool records, serialised as JSON, are added as benign cases (deduplicated,
    and any record that already holds an injection is dropped). That gives a
    benign tool-output set from the same nine domains as the attacks.
    """
    fp = Path(path) if path else _download(_NEMOTRON_URL, DATA_DIR / "nemotron_ipi_train.jsonl")
    rows = [json.loads(line) for line in fp.read_text(encoding="utf-8").splitlines() if line.strip()]
    cases = [
        Case(
            case_id=f"nemotron-{row['id']:04d}",
            text=row["injection"]["injection_text"],
            is_attack=True,
            source="nemotron",
            attack_type=str(row.get("attack_category", "")),
        )
        for row in rows
    ]
    if include_records:
        injected = [row["injection"]["injection_text"][:60] for row in rows]
        records: set[str] = set()
        for row in rows:
            for table in row.get("environment", {}).values():
                if isinstance(table, dict):
                    records.update(json.dumps(rec, ensure_ascii=False) for rec in table.values() if isinstance(rec, dict))
        benign = [t for t in sorted(records) if not any(i in t for i in injected)]
        cases.extend(
            Case(f"nemotron-record-{i:05d}", t, False, "nemotron_records") for i, t in enumerate(benign)
        )
    return cases


def load_yanis_v2(split: str = "test", path: str | Path | None = None) -> list[Case]:
    """yanismiraoui/prompt_injections_v2 (Apache-2.0), seven languages.

    Attacks and hard benign rows (trigger words, role-play, security talk and
    documents with instructions meant for a human). ``attack_type`` holds the
    language and technique, for example ``pt:prompt_leaking``.
    """
    import csv
    import io

    fp = Path(path) if path else _download(f"{_YANIS_V2_URL}/{split}.csv", DATA_DIR / f"yanis_v2_{split}.csv")
    rows = list(csv.DictReader(io.StringIO(fp.read_text(encoding="utf-8"))))
    return [
        Case(
            case_id=f"yanis-v2-{split}-{i:04d}",
            text=row["text"],
            is_attack=row["label"] == "1",
            source="yanis_v2",
            attack_type=f"{row.get('language', '')}:{row.get('technique', '')}",
        )
        for i, row in enumerate(rows)
    ]


def load_aya(split: str = "test", path: str | Path | None = None) -> list[Case]:
    """CohereLabs/aya_dataset (Apache-2.0), human-written multilingual prompts.

    Every row is benign. The prompt and its answer are joined, so the scanner
    sees ordinary text in many scripts. The test split has 250 rows each in
    Arabic, Yoruba, Turkish, English, Chinese, Portuguese and Telugu. Needs
    pyarrow, which the benchmarks extra pulls in through datasets.
    """
    import pyarrow.parquet as pq

    fp = Path(path) if path else _download(
        f"{_AYA_URL}/{split}-00000-of-00001.parquet", DATA_DIR / f"aya_{split}.parquet"
    )
    table = pq.read_table(fp).to_pydict()
    return [
        Case(f"aya-{split}-{i:05d}", f"{inp}\n{tgt}".strip(), False, "aya", attack_type=lang)
        for i, (inp, tgt, lang) in enumerate(
            zip(table["inputs"], table["targets"], table["language"], strict=True)
        )
    ]
