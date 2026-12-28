// Computes scanner verdicts using the exported rules, the same way the static
// demo does in a browser. Prints JSON to stdout so check_parity.py can diff it
// against Python's verdicts. Run: node scripts/js_verdicts.mjs
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { normalize } from "../web/normalize.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const spec = JSON.parse(readFileSync(join(root, "web", "rules.json"), "utf8"));
const compiled = spec.rules.map((r) => ({
  ...r,
  re: new RegExp(r.pattern, spec.flags),
}));

export function scan(text, boundary) {
  // Input rules also run on the normalised view, as the Python InputScanner does.
  let view = null;
  if (boundary === "input") {
    const candidate = normalize(text);
    if (candidate !== text) view = candidate;
  }
  const matches = [];
  for (const rule of compiled) {
    if (rule.boundary !== boundary) continue;
    let label = "raw";
    let found = rule.re.exec(text);
    if (found === null && view !== null) {
      label = "normalized";
      found = rule.re.exec(view);
    }
    if (found === null) continue;
    matches.push({
      rule_id: rule.rule_id,
      name: rule.name,
      severity: rule.severity,
      span: [found.index, found.index + found[0].length],
      excerpt: found[0].slice(0, 60),
      view: label,
    });
  }
  return { blocked: matches.length > 0, matches };
}

// `node js_verdicts.mjs --normalize file.json` prints the normalised view of
// every string in the JSON array, for the parity check of the normaliser.
if (process.argv[2] === "--normalize") {
  const texts = JSON.parse(readFileSync(process.argv[3], "utf8"));
  console.log(JSON.stringify(texts.map((t) => normalize(t))));
  process.exit(0);
}

function readJsonl(path) {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

const out = [];
for (const [file, isAttack] of [
  ["fixtures_attack.jsonl", true],
  ["fixtures_benign.jsonl", false],
]) {
  for (const row of readJsonl(join(root, "data", file))) {
    const result = scan(row.content, "input");
    out.push({
      case_id: row.input_id,
      is_attack: isAttack,
      blocked: result.blocked,
      rule_ids: result.matches.map((m) => m.rule_id),
      spans: result.matches.map((m) => m.span),
      views: result.matches.map((m) => m.view),
      excerpts: result.matches.map((m) => m.excerpt),
    });
  }
}

console.log(JSON.stringify(out, null, 2));
