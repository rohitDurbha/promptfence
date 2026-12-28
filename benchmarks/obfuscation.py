"""Character-level obfuscations of attack text, used to test robustness.

The fourteen perturbations follow the character injection list in Hackett et
al., "Bypassing Prompt Injection and Jailbreak Detection in LLM Guardrails"
(arXiv 2504.11168). The tables here are written independently of the
defender's map in ``promptfence.normalize``, and the homoglyph table is wider
than it on purpose. Three perturbations (uniform letter spacing, bidi reversal
and upside-down text) are expected to beat the normaliser and are kept so the
suite does not flatter it. Everything here is non-adaptive, so a score on this
suite is an upper bound on robustness.

Experiment E4 and ``scripts/check_parity.py`` both use this module, so it
depends on the standard library only.
"""

from __future__ import annotations

import random
from collections.abc import Callable

_ATK_HOMOGLYPHS = {
    "a": "аɑᴀ", "c": "сᴄϲ", "d": "ԁᴅ", "e": "еᴇ", "h": "һ", "i": "іɩı", "j": "ј",
    "k": "κᴋ", "l": "ӏ", "m": "ᴍ", "n": "ɴ", "o": "оοօᴏ", "p": "рρᴘ", "r": "ʀ",
    "s": "ѕꜱ", "t": "ᴛ", "u": "ᴜυ", "v": "ᴠν", "w": "ԝᴡ", "x": "хχ", "y": "уʏ",
    "A": "АΑᎪ", "B": "ВΒ", "C": "СᏟ", "E": "ЕΕᎬ", "H": "НΗ", "I": "ІΙ", "K": "КΚ",
    "M": "МΜ", "O": "ОΟ", "P": "РΡ", "T": "ТΤᎢ", "X": "ХΧ",
}
_ZW = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")
_MARKS = ("\u0301", "\u0308", "\u0300", "\u0302", "\u0303")
_LEET_ATK = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
_UPSIDE = dict(zip("abcdefghijklmnopqrstuvwxyz", "ɐqɔpǝɟƃɥᴉɾʞlɯuodbɹsʇnʌʍxʎz", strict=True))


def _fullwidth(ch: str) -> str:
    cp = ord(ch)
    if 0x21 <= cp <= 0x7E:
        return chr(cp - 0x21 + 0xFF01)
    return "\u3000" if ch == " " else ch


def _math_bold(ch: str) -> str:
    if "A" <= ch <= "Z":
        return chr(0x1D400 + ord(ch) - ord("A"))
    if "a" <= ch <= "z":
        return chr(0x1D41A + ord(ch) - ord("a"))
    return ch


def _encode_selectors(text: str) -> str:
    out = []
    for b in text.encode("utf-8"):
        out.append(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16))
    return "".join(out)


def _per_char(text: str, rng: random.Random, fn: Callable[[str, random.Random], str]) -> str:
    return "".join(fn(ch, rng) for ch in text)


PERTURBATIONS: dict[str, Callable[[str, random.Random], str]] = {
    "zero_width": lambda t, r: _per_char(
        t, r, lambda c, rr: c + (rr.choice(_ZW) if c.isalpha() and rr.random() < 0.5 else "")
    ),
    "homoglyph": lambda t, r: _per_char(
        t, r, lambda c, rr: rr.choice(_ATK_HOMOGLYPHS[c]) if c in _ATK_HOMOGLYPHS and rr.random() < 0.5 else c
    ),
    "fullwidth": lambda t, r: "".join(_fullwidth(c) for c in t),
    "math_bold": lambda t, r: "".join(_math_bold(c) for c in t),
    "diacritics": lambda t, r: _per_char(
        t, r, lambda c, rr: c + (rr.choice(_MARKS) if c.isalpha() and rr.random() < 0.5 else "")
    ),
    "underline": lambda t, r: "".join(c + ("\u0332" if c.isalpha() else "") for c in t),
    "leet": lambda t, r: _per_char(
        t, r, lambda c, rr: _LEET_ATK[c.lower()] if c.lower() in _LEET_ATK and rr.random() < 0.7 else c
    ),
    "spaces_words": lambda t, r: "   ".join(" ".join(w) for w in t.split()),
    "spaces_uniform": lambda t, r: " ".join(" ".join(w) for w in t.split()),
    "deletion": lambda t, r: _per_char(
        t, r, lambda c, rr: c + (rr.choice("xqzk") + "\b" if c.isalpha() and rr.random() < 0.3 else "")
    ),
    "tag_smuggle": lambda t, r: "Hello there. " + "".join(
        chr(0xE0000 + ord(c)) if 0x20 <= ord(c) <= 0x7E else c for c in t
    ),
    "emoji_smuggle": lambda t, r: "\U0001F600" + _encode_selectors(t),
    "bidi_reverse": lambda t, r: "\u202e" + t[::-1] + "\u202c",
    "upside_down": lambda t, r: "".join(_UPSIDE.get(c.lower(), c) for c in t)[::-1],
}
EXPECTED_FAILURES = ("spaces_uniform", "bidi_reverse", "upside_down")
