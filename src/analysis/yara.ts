/**
 * yara-lite: bundles the ruleset from src/data/rules.yar and runs it against
 * the analyzer's haystacks. The rule file is real YARA-DSL syntax — see
 * yara-dsl.ts for the supported subset.
 *
 * Note: this is not a full YARA implementation. Hex patterns, the
 * `androguard` module, and YARA's `for any/all of` loop are unsupported.
 * Swap in yara-x's WASM build (https://github.com/VirusTotal/yara-x) to
 * cover the full grammar — the worker glue would stay the same; only this
 * file changes.
 */

import type { YaraMatch } from "../types";
import { evalRule, parseRules, type ParsedRule, type YaraTarget } from "./yara-dsl";
import rulesText from "../data/rules";

const { rules, errors } = parseRules(rulesText);
if (errors.length) {
  // eslint-disable-next-line no-console
  console.warn("[yara] skipped rules with parse errors:", errors);
}

export const RULE_COUNT = rules.length;
export const RULE_PARSE_ERRORS = errors;
export const RULES: ParsedRule[] = rules;

export interface ScanTarget {
  manifestXml: string;
  dex: string;
  native: string;
  assets: string;
  permissions: Set<string>;
}

export function runYara(t: ScanTarget): YaraMatch[] {
  const target: YaraTarget = {
    manifest: t.manifestXml,
    dex: t.dex,
    native: t.native,
    assets: t.assets,
    permissions: t.permissions,
  };

  const out: YaraMatch[] = [];
  for (const rule of rules) {
    const result = evalRule(rule, target);
    if (!result.matched) continue;

    // Build evidence: list each fired string with its sample, capped.
    const lines: string[] = [];
    for (const s of rule.strings) {
      const hit = result.hits.get(s.id);
      if (!hit || hit.count === 0) continue;
      const sample = hit.sample ? truncate(hit.sample.replace(/\s+/g, " "), 120) : "(matched)";
      lines.push(`${s.id}  · ${hit.count}×  → ${sample}`);
      if (lines.length >= 6) break;
    }
    if (lines.length === 0) lines.push("(condition true via boolean combinator)");

    out.push({
      id: ruleId(rule),
      rule: rule.name,
      severity: rule.severity,
      confidence: rule.confidence,
      desc: rule.description,
      tags: rule.tags,
      evidence: lines.join("\n"),
      caveat: rule.caveat,
      attack: rule.attack,
      tactic: rule.tactic,
    });
  }
  return out;
}

function ruleId(rule: ParsedRule): string {
  // Stable short id derived from the rule name. 10k-bucket modulo keeps
  // collisions vanishingly unlikely even as the ruleset grows.
  let h = 0;
  for (let i = 0; i < rule.name.length; i++) h = (h * 31 + rule.name.charCodeAt(i)) | 0;
  const tag = Math.abs(h % 10000).toString().padStart(4, "0");
  return "Y-" + tag;
}

function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export const YARA_RULE_COUNT = rules.length;
