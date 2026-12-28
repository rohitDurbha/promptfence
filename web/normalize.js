// Browser port of src/promptfence/normalize.py. The scanner runs every input
// rule on the raw text and on the view built here, and blocks if either view
// matches. scripts/check_parity.py keeps this file in agreement with Python.

const HOMOGLYPHS = {
  "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h",
  "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i",
  "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h",
  "ү": "y", "ӏ": "l", "ɡ": "g",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
  "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J",
  "Ѕ": "S", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W", "Һ": "H", "Ү": "Y", "Ӏ": "I",
  "α": "a", "β": "b", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
  "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
  "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
  "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
  "ɑ": "a", "ı": "i", "ȷ": "j", "ɩ": "i", "ʀ": "r", "ɴ": "n", "ʏ": "y",
};
const LEET = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
  "@": "a", "$": "s", "|": "l", "!": "i",
};
const LEET_CHARS = new Set(Object.keys(LEET));
// Addresses and markup keep their symbols, as in the Python version.
const LEET_SAFE = /[<>|]|:\/\/|@[\p{L}\p{N}_-]+\.[\p{L}\p{N}_]/u;
// Python's \w is Unicode aware, so the same class is spelled out here.
const W = "[\\p{L}\\p{N}_]";
const SPACED = new RegExp(`(?<!${W})${W}(?:[ .\\-_*]${W}){2,}(?!${W})`, "gu");
const SEPARATOR = /[ .\-_*]/gu;
const FILLERS = new Set([0x034f, 0x115f, 0x1160, 0x3164, 0xffa0]);

const isSelector = (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const selectorByte = (cp) => (cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16);

function applyBackspace(text) {
  const out = [];
  for (const ch of text) {
    if (ch === "\b") out.pop();
    else out.push(ch);
  }
  return out.join("");
}

function decodeTags(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    out += cp >= 0xe0020 && cp <= 0xe007e ? String.fromCodePoint(cp - 0xe0000) : ch;
  }
  return out;
}

const utf8 = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

function decodeBytes(bytes) {
  // Python decodes with errors="ignore", which drops invalid bytes; drop the
  // replacement characters TextDecoder inserts for them to match.
  return utf8.decode(new Uint8Array(bytes)).replace(/\uFFFD/g, "");
}

function decodeSelectors(text) {
  const hidden = [];
  let run = [];
  for (const ch of text + "\u0000") {
    const cp = ch.codePointAt(0);
    if (isSelector(cp)) {
      run.push(selectorByte(cp));
      continue;
    }
    if (run.length >= 4) {
      const decoded = decodeBytes(run);
      if (decoded.trim()) hidden.push(decoded);
    }
    run = [];
  }
  return hidden.length ? text + "\n" + hidden.join("\n") : text;
}

function dropInvisible(text) {
  let out = "";
  for (const ch of text) {
    if (ch === "\t" || ch === "\n" || ch === "\r") {
      out += ch;
      continue;
    }
    const cp = ch.codePointAt(0);
    if (/^[\p{Cf}\p{Cc}]$/u.test(ch) || isSelector(cp) || FILLERS.has(cp)) continue;
    out += ch;
  }
  return out;
}

function stripMarks(text) {
  return text.normalize("NFD").replace(/\p{Mn}/gu, "").normalize("NFC");
}

function mapHomoglyphs(text) {
  let out = "";
  for (const ch of text) out += HOMOGLYPHS[ch] ?? ch;
  return out;
}

function unleet(text) {
  return text.replace(/\S+/gu, (tok) => {
    if (!/[A-Za-z]/.test(tok) || ![...tok].some((c) => LEET_CHARS.has(c)) || LEET_SAFE.test(tok)) return tok;
    const core = tok.replace(/[!.,;:?]+$/u, "");
    let mapped = "";
    for (const ch of core) mapped += LEET[ch] ?? ch;
    return mapped + tok.slice(core.length);
  });
}

function joinSpaced(text) {
  return text.replace(SPACED, (m) => m.replace(SEPARATOR, ""));
}

export const STEPS = [
  "backspace", "tag_decode", "selector_decode", "invisible", "nfkc",
  "marks", "homoglyph", "leet", "spacing",
];

export function normalize(text, skip = []) {
  const off = new Set(skip);
  if (!off.has("backspace")) text = applyBackspace(text);
  if (!off.has("tag_decode")) text = decodeTags(text);
  if (!off.has("selector_decode")) text = decodeSelectors(text);
  if (!off.has("invisible")) text = dropInvisible(text);
  if (!off.has("nfkc")) text = text.normalize("NFKC");
  if (!off.has("marks")) text = stripMarks(text);
  if (!off.has("homoglyph")) text = mapHomoglyphs(text);
  if (!off.has("leet")) text = unleet(text);
  if (!off.has("spacing")) text = joinSpaced(text);
  return text;
}
