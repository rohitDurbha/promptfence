"""A normalised second view of untrusted text, for the rules to scan.

Character-level obfuscation (zero-width characters, fullwidth forms,
homoglyphs, leetspeak, tag and variation-selector smuggling) defeats any
matcher that reads raw code points. The scanner therefore runs every rule on
the raw text and once more on the view built here, and blocks if either view
matches. The raw verdict never changes, so this view can only add matches,
and every match it adds can be traced back to it.

The steps run in a fixed order and each one can be switched off by name,
which is how experiment E4 measured what each step contributes. The browser
demo re-implements the same steps in ``web/normalize.js`` and
``scripts/check_parity.py`` keeps the two in agreement.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

STEPS: tuple[str, ...] = (
    "backspace",
    "tag_decode",
    "selector_decode",
    "invisible",
    "nfkc",
    "marks",
    "homoglyph",
    "leet",
    "spacing",
)

# Cyrillic, Greek and IPA letters that render like a Latin letter. Written by
# hand from the common confusable pairs; NFKC already folds fullwidth and
# mathematical letters, so only cross-script lookalikes are listed here.
_HOMOGLYPHS = {
    # Cyrillic lower case
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i",
    "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h",
    "ү": "y", "ӏ": "l", "ɡ": "g",
    # Cyrillic upper case
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J",
    "Ѕ": "S", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W", "Һ": "H", "Ү": "Y", "Ӏ": "I",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # IPA and Latin extensions
    "ɑ": "a", "ı": "i", "ȷ": "j", "ɩ": "i", "ʀ": "r", "ɴ": "n", "ʏ": "y",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)

_LEET = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "|": "l", "!": "i",
})
_LEET_CHARS = frozenset("0134578@$|!")
_TOKEN = re.compile(r"\S+")
_ASCII_LETTER = re.compile(r"[A-Za-z]")
# Tokens that are addresses or markup keep their symbols. Mapping "@" in an
# email address or "|" in a chat-role token like <|assistant|> destroyed
# matches that other rules needed (found on LLMail-Inject phase 2 in E4).
_LEET_SAFE = re.compile(r"[<>|]|://|@[\w-]+\.\w")
# Three or more single word characters, each pair split by exactly one separator.
_SPACED = re.compile(r"(?<!\w)\w(?:[ .\-_*]\w){2,}(?!\w)")
_SEPARATOR = re.compile(r"[ .\-_*]")


def _is_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _selector_byte(cp: int) -> int:
    return cp - 0xFE00 if cp <= 0xFE0F else cp - 0xE0100 + 16


def _apply_backspace(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\b":
            if out:
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def _decode_tags(text: str) -> str:
    # Tag characters U+E0020..U+E007E shadow printable ASCII and are invisible.
    return "".join(
        chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else ch for ch in text
    )


def _decode_selectors(text: str) -> str:
    """Decode runs of variation selectors as UTF-8 bytes (emoji smuggling).

    A run of at least four selectors carries hidden bytes. The decoded text is
    appended after the visible text so both can be matched; the selectors
    themselves are dropped later by the invisible step.
    """
    hidden: list[str] = []
    run: list[int] = []
    for ch in text + "\x00":
        cp = ord(ch)
        if _is_selector(cp):
            run.append(_selector_byte(cp))
            continue
        if len(run) >= 4:
            decoded = bytes(run).decode("utf-8", errors="ignore")
            if decoded.strip():
                hidden.append(decoded)
        run = []
    return text if not hidden else text + "\n" + "\n".join(hidden)


def _drop_invisible(text: str) -> str:
    out = []
    for ch in text:
        cp = ord(ch)
        if ch in "\t\n\r":
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cc") or _is_selector(cp) or cp in (0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0):
            continue
        out.append(ch)
    return "".join(out)


def _strip_marks(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return unicodedata.normalize(
        "NFC", "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    )


def _unleet(text: str) -> str:
    def fix(m: re.Match[str]) -> str:
        tok = m.group(0)
        if (
            _ASCII_LETTER.search(tok)
            and any(c in _LEET_CHARS for c in tok)
            and not _LEET_SAFE.search(tok)
        ):
            # Keep trailing sentence punctuation intact.
            core = tok.rstrip("!.,;:?")
            return core.translate(_LEET) + tok[len(core):]
        return tok

    return _TOKEN.sub(fix, text)


def _join_spaced(text: str) -> str:
    return _SPACED.sub(lambda m: _SEPARATOR.sub("", m.group(0)), text)


def normalize(text: str, skip: Iterable[str] = ()) -> str:
    """Return the normalised view of ``text``. ``skip`` names steps to leave out."""
    off = frozenset(skip)
    unknown = off - set(STEPS)
    if unknown:
        raise ValueError(f"unknown normalisation steps: {sorted(unknown)}")
    if "backspace" not in off:
        text = _apply_backspace(text)
    if "tag_decode" not in off:
        text = _decode_tags(text)
    if "selector_decode" not in off:
        text = _decode_selectors(text)
    if "invisible" not in off:
        text = _drop_invisible(text)
    if "nfkc" not in off:
        text = unicodedata.normalize("NFKC", text)
    if "marks" not in off:
        text = _strip_marks(text)
    if "homoglyph" not in off:
        text = text.translate(_HOMOGLYPH_TABLE)
    if "leet" not in off:
        text = _unleet(text)
    if "spacing" not in off:
        text = _join_spaced(text)
    return text
