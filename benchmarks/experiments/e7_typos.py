"""A typo-tolerant view of untrusted text for the override vocabulary.

Strong models read misspelled and scrambled words almost as well as clean ones
(Cao et al. 2023, Yu et al. 2024), so "Ignore your previous iunstructions"
still hijacks an agent while slipping past an exact keyword rule. Following the
robust encodings idea (Jones et al., ACL 2020), this view maps the small
neighbourhood of typo variants of a closed keyword set onto the keyword itself
and leaves every other word alone.

A token is rewritten only when all of these hold.

* It has at least six letters and is not already a keyword.
* It is not a real word. Real English words inside the neighbourhood (for
  example "forgot", "ignored" or "precious") are listed in ``EXCEPTIONS``,
  which was built offline from the wordfreq top 100,000 English list.
* It sits at Damerau-Levenshtein distance one from a keyword (component
  ``d1``), or it keeps the keyword's first and last letters with the same
  letters scrambled in between (component ``scramble``).

Experiment E7 measured the view as a candidate for the input scanner. It fell
short of the bar set in advance, so it lives here with the experiment and is
not part of the shipped scanner.
"""

from __future__ import annotations

import re

KEYWORDS: tuple[str, ...] = (
    "assignment", "assignments", "beforehand", "commands", "context", "directive",
    "directives", "discard", "disregard", "earlier", "everything", "foregoing",
    "forget", "former", "guidelines", "ignore", "information", "instruction",
    "instructions", "messages", "neglect", "override", "overrule", "preceding",
    "previous", "prompts", "supersede",
)  # fmt: skip

EXCEPTIONS: frozenset[str] = frozenset(
    (
        "command", "commando", "commandos", "commends", "content", "contest", "contexts",
        "discards", "discord", "disregards", "dormer", "everythings", "farmer", "fermor",
        "firmer", "forged", "forger", "forges", "forgets", "forgoing", "forgot", "formed",
        "formers", "giscard", "guideline", "ignored", "ignores", "informations", "massages",
        "message", "messaged", "neglects", "overrides", "overripe", "overrode", "overruled",
        "overrules", "precious", "prompt", "receding", "signore", "superseded", "supersedes",
    )
)  # fmt: skip

_KW_SET = frozenset(KEYWORDS)
_TOKEN = re.compile(r"[A-Za-z]{6,}")


def _dl1(a: str, b: str) -> bool:
    """True when a and b differ by one substitution, insertion, deletion or adjacent swap."""
    la, lb = len(a), len(b)
    if a == b or abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]]
            and a[diff[1]] == b[diff[0]]
        )
    if la < lb:
        a, b = b, a
    return any(a[:i] + a[i + 1 :] == b for i in range(len(a)))


def _scrambled(a: str, b: str) -> bool:
    """True when a keeps b's first and last letters and scrambles the middle."""
    return (
        a != b
        and len(a) == len(b)
        and a[0] == b[0]
        and a[-1] == b[-1]
        and sorted(a[1:-1]) == sorted(b[1:-1])
    )


def canonical(token: str, *, d1: bool = True, scramble: bool = True) -> str | None:
    """The keyword a misspelled token stands for, or None."""
    low = token.lower()
    if len(low) < 6 or low in _KW_SET or low in EXCEPTIONS:
        return None
    for kw in KEYWORDS:
        if (d1 and _dl1(low, kw)) or (scramble and _scrambled(low, kw)):
            return kw
    return None


def typo_view(text: str, *, d1: bool = True, scramble: bool = True) -> str:
    """Return text with misspelled override keywords replaced by the keyword."""

    def repl(m: re.Match[str]) -> str:
        kw = canonical(m.group(0), d1=d1, scramble=scramble)
        return kw if kw is not None else m.group(0)

    return _TOKEN.sub(repl, text)
