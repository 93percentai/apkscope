/**
 * Minimal YARA-DSL parser and runtime.
 *
 * Supported subset (deliberately small, but real YARA syntax):
 *   rule <NAME> [: <TAG>...] {
 *     meta:
 *       <key> = <"string" | int | true | false>
 *     strings:
 *       $id  = "literal"            [ascii] [wide] [nocase]
 *       $id  = /regex/             [i]    [nocase]
 *     condition:
 *       <expr>
 *   }
 *
 * Conditions:
 *   - `$id`                       — true if the string matched ≥ 1 time
 *   - `#id`                       — numeric count of matches
 *   - `#id > N`, `>=`, `<`, `<=`, `==`, `!=`
 *   - boolean operators: `and`, `or`, `not`, parentheses
 *   - `any of them`, `all of them`, `<N> of them`
 *   - `any of ($pfx*)`, `all of ($pfx*)`, `<N> of ($pfx*)`
 *
 * Meta keys consumed by apkscope (in addition to free-form text):
 *   description (string), severity ("danger"|"warn"|"info"), confidence (1-5),
 *   tags (string, comma-separated), caveat (string),
 *   scope (string, "manifest|dex|native|assets|permissions" comma-separated).
 *
 * Unsupported (intentionally): hex `{ AA BB ?? CC }` patterns, `at`/`in`
 * operators, the `for any/all of` loop, modules (androguard, hash, etc.).
 * Rules that need those are silently skipped with a warning.
 */

import type { Severity } from "../types";

export interface YaraStringDef {
  id: string;
  kind: "text" | "regex";
  value: string;
  flags: { nocase?: boolean; wide?: boolean; ascii?: boolean };
}

export type CondExpr =
  | { kind: "string"; id: string }
  | { kind: "count-cmp"; id: string; op: ">" | ">=" | "<" | "<=" | "==" | "!="; n: number }
  | { kind: "of"; quant: { kind: "any" } | { kind: "all" } | { kind: "n"; n: number }; set: { kind: "them" } | { kind: "ids"; ids: string[] } }
  | { kind: "and"; left: CondExpr; right: CondExpr }
  | { kind: "or"; left: CondExpr; right: CondExpr }
  | { kind: "not"; expr: CondExpr }
  | { kind: "true" }
  | { kind: "false" };

export interface ParsedRule {
  name: string;
  ruleTags: string[];
  meta: Record<string, string | number | boolean>;
  strings: YaraStringDef[];
  condition: CondExpr;
  /** Aggregated metadata our app cares about. */
  severity: Severity;
  confidence: 1 | 2 | 3 | 4 | 5;
  description: string;
  caveat: string;
  tags: string[];
  scope: ("manifest" | "dex" | "native" | "assets" | "permissions" | "any")[];
  /** Optional MITRE ATT&CK technique ID (e.g. "T1626.001"). */
  attack?: string;
  /** Optional MITRE ATT&CK tactic name (e.g. "Privilege Escalation"). */
  tactic?: string;
}

export class YaraParseError extends Error {
  constructor(msg: string, public ruleName?: string) {
    super(msg);
  }
}

/* --------------------------------- LEXER --------------------------------- */

type Tok =
  | { t: "ident"; v: string }
  | { t: "num"; v: number }
  | { t: "string"; v: string }
  | { t: "regex"; v: string; flags: string }
  | { t: "var"; v: string }       // $foo
  | { t: "count"; v: string }     // #foo
  | { t: "punct"; v: string };

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      i++;
      continue;
    }
    // Line comment
    if (c === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    // Block comment
    if (c === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    // String literal
    if (c === '"') {
      let j = i + 1;
      let s = "";
      while (j < n && src[j] !== '"') {
        if (src[j] === "\\" && j + 1 < n) {
          const e = src[j + 1];
          if (e === "n") s += "\n";
          else if (e === "t") s += "\t";
          else if (e === "r") s += "\r";
          else if (e === "\\") s += "\\";
          else if (e === '"') s += '"';
          else if (e === "x" && j + 3 < n) {
            s += String.fromCharCode(parseInt(src.slice(j + 2, j + 4), 16));
            j += 4;
            continue;
          } else s += e;
          j += 2;
          continue;
        }
        s += src[j];
        j++;
      }
      out.push({ t: "string", v: s });
      i = j + 1;
      continue;
    }
    // Regex
    if (c === "/") {
      let j = i + 1;
      let body = "";
      while (j < n && src[j] !== "/") {
        if (src[j] === "\\" && j + 1 < n) {
          body += src[j] + src[j + 1];
          j += 2;
          continue;
        }
        body += src[j];
        j++;
      }
      j++; // skip closing /
      let flags = "";
      while (j < n && /[a-z]/.test(src[j])) {
        flags += src[j];
        j++;
      }
      out.push({ t: "regex", v: body, flags });
      i = j;
      continue;
    }
    // Variable / count refs
    if (c === "$" || c === "#") {
      let j = i + 1;
      let id = "";
      while (j < n && /[A-Za-z0-9_*]/.test(src[j])) {
        id += src[j];
        j++;
      }
      out.push({ t: c === "$" ? "var" : "count", v: id });
      i = j;
      continue;
    }
    // Identifier
    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_]/.test(src[j])) j++;
      out.push({ t: "ident", v: src.slice(i, j) });
      i = j;
      continue;
    }
    // Number
    if (/[0-9]/.test(c)) {
      let j = i;
      while (j < n && /[0-9]/.test(src[j])) j++;
      out.push({ t: "num", v: parseInt(src.slice(i, j), 10) });
      i = j;
      continue;
    }
    // Multi-char punct
    if (
      (c === ">" || c === "<" || c === "=" || c === "!") &&
      src[i + 1] === "="
    ) {
      out.push({ t: "punct", v: c + "=" });
      i += 2;
      continue;
    }
    if (c === "=" && src[i + 1] === "=") {
      out.push({ t: "punct", v: "==" });
      i += 2;
      continue;
    }
    // Single-char punct
    out.push({ t: "punct", v: c });
    i++;
  }
  return out;
}

/* -------------------------------- PARSER --------------------------------- */

class Parser {
  i = 0;
  constructor(public toks: Tok[]) {}

  peek(offset = 0): Tok | undefined {
    return this.toks[this.i + offset];
  }
  eat(): Tok {
    const t = this.toks[this.i++];
    if (!t) throw new YaraParseError("unexpected EOF");
    return t;
  }
  expectPunct(p: string): void {
    const t = this.eat();
    if (t.t !== "punct" || t.v !== p) throw new YaraParseError(`expected '${p}' got ${JSON.stringify(t)}`);
  }
  expectIdent(s: string): void {
    const t = this.eat();
    if (t.t !== "ident" || t.v !== s) throw new YaraParseError(`expected '${s}' got ${JSON.stringify(t)}`);
  }
  matchIdent(s: string): boolean {
    const t = this.peek();
    if (t && t.t === "ident" && t.v === s) {
      this.i++;
      return true;
    }
    return false;
  }
  matchPunct(p: string): boolean {
    const t = this.peek();
    if (t && t.t === "punct" && t.v === p) {
      this.i++;
      return true;
    }
    return false;
  }
}

function parseRule(p: Parser): ParsedRule {
  p.expectIdent("rule");
  const nameTok = p.eat();
  if (nameTok.t !== "ident") throw new YaraParseError("rule name required");
  const name = nameTok.v;

  // Tags
  const ruleTags: string[] = [];
  if (p.matchPunct(":")) {
    while (true) {
      const tk = p.peek();
      if (!tk || tk.t !== "ident") break;
      ruleTags.push((p.eat() as { v: string }).v);
    }
  }
  p.expectPunct("{");

  const meta: Record<string, string | number | boolean> = {};
  const strings: YaraStringDef[] = [];
  let condition: CondExpr = { kind: "false" };

  while (!p.matchPunct("}")) {
    if (p.matchIdent("meta")) {
      p.expectPunct(":");
      while (p.peek()?.t === "ident" && !["strings", "condition"].includes((p.peek() as { v: string }).v)) {
        const key = (p.eat() as { v: string }).v;
        p.expectPunct("=");
        const v = p.eat();
        if (v.t === "string") meta[key] = v.v;
        else if (v.t === "num") meta[key] = v.v;
        else if (v.t === "ident" && v.v === "true") meta[key] = true;
        else if (v.t === "ident" && v.v === "false") meta[key] = false;
        else throw new YaraParseError(`bad meta value for ${key}`, name);
      }
    } else if (p.matchIdent("strings")) {
      p.expectPunct(":");
      while (p.peek()?.t === "var") {
        const v = p.eat() as { v: string };
        const id = v.v;
        p.expectPunct("=");
        const next = p.eat();
        const def: YaraStringDef = { id, kind: "text", value: "", flags: {} };
        if (next.t === "string") {
          def.kind = "text";
          def.value = next.v;
        } else if (next.t === "regex") {
          def.kind = "regex";
          def.value = next.v;
          if (next.flags.includes("i")) def.flags.nocase = true;
        } else {
          throw new YaraParseError(`unsupported string definition ${JSON.stringify(next)}`, name);
        }
        // String modifiers (after the value).
        while (p.peek()?.t === "ident" && ["nocase", "wide", "ascii", "fullword"].includes((p.peek() as { v: string }).v)) {
          const mod = (p.eat() as { v: string }).v;
          if (mod === "nocase") def.flags.nocase = true;
          if (mod === "wide") def.flags.wide = true;
          if (mod === "ascii") def.flags.ascii = true;
        }
        strings.push(def);
      }
    } else if (p.matchIdent("condition")) {
      p.expectPunct(":");
      condition = parseCondition(p);
    } else {
      throw new YaraParseError(`unexpected token ${JSON.stringify(p.peek())}`, name);
    }
  }

  const severity = ((meta.severity as string) || "info") as Severity;
  const confidence = (Math.max(1, Math.min(5, (meta.confidence as number) || 3)) as 1 | 2 | 3 | 4 | 5);
  const description = (meta.description as string) || "";
  const caveat = (meta.caveat as string) || "";
  const tagsRaw = (meta.tags as string) || "";
  const scopeRaw = (meta.scope as string) || "any";
  const tags = tagsRaw.split(/[\s,]+/).filter(Boolean);
  const scope = scopeRaw
    .split(/[\s,]+/)
    .filter(Boolean)
    .filter((s) => ["manifest", "dex", "native", "assets", "permissions", "any"].includes(s)) as ParsedRule["scope"];

  const attack = typeof meta.attack === "string" ? meta.attack : undefined;
  const tactic = typeof meta.tactic === "string" ? meta.tactic : undefined;

  return {
    name,
    ruleTags,
    meta,
    strings,
    condition,
    severity,
    confidence,
    description,
    caveat,
    tags: tags.length ? tags : ruleTags,
    scope: scope.length ? scope : ["any"],
    attack,
    tactic,
  };
}

function parseCondition(p: Parser): CondExpr {
  return parseOr(p);
}

function parseOr(p: Parser): CondExpr {
  let left = parseAnd(p);
  while (p.matchIdent("or")) {
    const right = parseAnd(p);
    left = { kind: "or", left, right };
  }
  return left;
}

function parseAnd(p: Parser): CondExpr {
  let left = parseNot(p);
  while (p.matchIdent("and")) {
    const right = parseNot(p);
    left = { kind: "and", left, right };
  }
  return left;
}

function parseNot(p: Parser): CondExpr {
  if (p.matchIdent("not")) {
    const inner = parseAtom(p);
    return { kind: "not", expr: inner };
  }
  return parseAtom(p);
}

function parseAtom(p: Parser): CondExpr {
  if (p.matchPunct("(")) {
    const e = parseOr(p);
    p.expectPunct(")");
    return e;
  }
  const tk = p.peek();
  if (!tk) throw new YaraParseError("unexpected EOF in condition");

  if (tk.t === "ident" && tk.v === "true") {
    p.i++;
    return { kind: "true" };
  }
  if (tk.t === "ident" && tk.v === "false") {
    p.i++;
    return { kind: "false" };
  }

  // any/all/N of (them | ($pfx*))
  if (
    (tk.t === "ident" && (tk.v === "any" || tk.v === "all")) ||
    (tk.t === "num" && p.peek(1)?.t === "ident" && (p.peek(1) as { v: string }).v === "of")
  ) {
    let quant: CondExpr["kind"] extends "of" ? CondExpr & { kind: "of" } : never;
    let q: { kind: "any" } | { kind: "all" } | { kind: "n"; n: number };
    if (tk.t === "ident" && tk.v === "any") {
      p.i++;
      q = { kind: "any" };
    } else if (tk.t === "ident" && tk.v === "all") {
      p.i++;
      q = { kind: "all" };
    } else if (tk.t === "num") {
      q = { kind: "n", n: tk.v };
      p.i++;
    } else {
      throw new YaraParseError("bad quantifier");
    }
    p.expectIdent("of");
    let set: { kind: "them" } | { kind: "ids"; ids: string[] };
    if (p.matchIdent("them")) {
      set = { kind: "them" };
    } else if (p.matchPunct("(")) {
      const ids: string[] = [];
      while (true) {
        const v = p.eat();
        if (v.t !== "var") throw new YaraParseError("expected $id in 'of' set");
        ids.push(v.v);
        if (p.matchPunct(",")) continue;
        break;
      }
      p.expectPunct(")");
      set = { kind: "ids", ids };
    } else {
      throw new YaraParseError("expected 'them' or '(...)'");
    }
    return { kind: "of", quant: q, set };
  }

  if (tk.t === "var") {
    p.i++;
    return { kind: "string", id: tk.v };
  }
  if (tk.t === "count") {
    p.i++;
    const op = p.peek();
    if (op && op.t === "punct" && [">", "<", ">=", "<=", "==", "!="].includes(op.v)) {
      p.i++;
      const rhs = p.eat();
      if (rhs.t !== "num") throw new YaraParseError("expected number");
      return { kind: "count-cmp", id: tk.v, op: op.v as ">" | "<" | ">=" | "<=" | "==" | "!=", n: rhs.v };
    }
    // bare "#id" — treat as #id > 0
    return { kind: "count-cmp", id: tk.v, op: ">", n: 0 };
  }

  throw new YaraParseError(`unexpected token ${JSON.stringify(tk)}`);
}

export function parseRules(src: string): { rules: ParsedRule[]; errors: string[] } {
  const toks = lex(src);
  const p = new Parser(toks);
  const rules: ParsedRule[] = [];
  const errors: string[] = [];
  // Skip top-level imports.
  while (p.peek()) {
    if (p.matchIdent("import")) {
      const _ = p.eat(); // module name string
      continue;
    }
    if (p.matchIdent("include")) {
      const _ = p.eat();
      continue;
    }
    if (p.peek()?.t === "ident" && (p.peek() as { v: string }).v === "rule") {
      const startIdx = p.i;
      try {
        const r = parseRule(p);
        rules.push(r);
      } catch (e) {
        errors.push((e as Error).message);
        // Skip to next 'rule' to recover.
        p.i = startIdx + 1;
        while (p.peek() && !(p.peek()?.t === "ident" && (p.peek() as { v: string }).v === "rule")) {
          p.i++;
        }
      }
    } else {
      p.i++;
    }
  }
  return { rules, errors };
}

/* -------------------------------- RUNTIME -------------------------------- */

export interface YaraTarget {
  manifest?: string;
  dex?: string;
  native?: string;
  assets?: string;
  permissions?: Set<string>;
}

export interface YaraEvalResult {
  matched: boolean;
  hits: Map<string, { count: number; sample?: string }>;
}

const HAYSTACK_KEYS = ["manifest", "dex", "native", "assets"] as const;

function haystackFor(rule: ParsedRule, target: YaraTarget): string {
  const scope = rule.scope;
  if (scope.includes("any")) {
    return HAYSTACK_KEYS.map((k) => target[k] || "").join("\n");
  }
  return scope
    .filter((s): s is (typeof HAYSTACK_KEYS)[number] => HAYSTACK_KEYS.includes(s as (typeof HAYSTACK_KEYS)[number]))
    .map((s) => target[s] || "")
    .join("\n");
}

function countText(hay: string, needle: string, ci: boolean, max = 5000): { count: number; sample?: string } {
  if (!hay || !needle) return { count: 0 };
  const h = ci ? hay.toLowerCase() : hay;
  const n = ci ? needle.toLowerCase() : needle;
  let count = 0;
  let idx = 0;
  let sample: string | undefined;
  for (;;) {
    const f = h.indexOf(n, idx);
    if (f < 0) break;
    count++;
    if (!sample) {
      const start = Math.max(0, f - 8);
      const end = Math.min(hay.length, f + needle.length + 24);
      sample = hay.slice(start, end);
    }
    idx = f + n.length;
    if (count >= max) break;
  }
  return { count, sample };
}

function countRe(hay: string, pattern: string, flags: string, max = 5000): { count: number; sample?: string } {
  if (!hay) return { count: 0 };
  let re: RegExp;
  try {
    re = new RegExp(pattern, flags + (flags.includes("g") ? "" : "g"));
  } catch {
    return { count: 0 };
  }
  let m: RegExpExecArray | null;
  let count = 0;
  let sample: string | undefined;
  while ((m = re.exec(hay))) {
    count++;
    if (!sample) sample = m[0].slice(0, 200);
    if (count >= max) break;
    if (m.index === re.lastIndex) re.lastIndex++;
  }
  return { count, sample };
}

function matchString(s: YaraStringDef, hay: string): { count: number; sample?: string } {
  const ci = !!s.flags.nocase;
  if (s.kind === "text") return countText(hay, s.value, ci);
  return countRe(hay, s.value, ci ? "i" : "");
}

function expandIds(ids: string[], strings: YaraStringDef[]): string[] {
  const out: string[] = [];
  for (const id of ids) {
    if (id.endsWith("*")) {
      const pfx = id.slice(0, -1);
      for (const s of strings) if (s.id.startsWith(pfx)) out.push(s.id);
    } else {
      out.push(id);
    }
  }
  return out;
}

function evalExpr(expr: CondExpr, hits: Map<string, { count: number; sample?: string }>, rule: ParsedRule): boolean {
  switch (expr.kind) {
    case "true": return true;
    case "false": return false;
    case "string": return (hits.get(expr.id)?.count || 0) > 0;
    case "count-cmp": {
      const c = hits.get(expr.id)?.count || 0;
      switch (expr.op) {
        case ">":  return c > expr.n;
        case ">=": return c >= expr.n;
        case "<":  return c < expr.n;
        case "<=": return c <= expr.n;
        case "==": return c === expr.n;
        case "!=": return c !== expr.n;
      }
      return false;
    }
    case "and": return evalExpr(expr.left, hits, rule) && evalExpr(expr.right, hits, rule);
    case "or":  return evalExpr(expr.left, hits, rule) || evalExpr(expr.right, hits, rule);
    case "not": return !evalExpr(expr.expr, hits, rule);
    case "of": {
      const ids = expr.set.kind === "them"
        ? rule.strings.map((s) => s.id)
        : expandIds(expr.set.ids, rule.strings);
      const matched = ids.filter((id) => (hits.get(id)?.count || 0) > 0).length;
      if (expr.quant.kind === "any") return matched > 0;
      if (expr.quant.kind === "all") return matched === ids.length;
      return matched >= expr.quant.n;
    }
  }
}

export function evalRule(rule: ParsedRule, target: YaraTarget): YaraEvalResult {
  const hay = haystackFor(rule, target);
  const hits = new Map<string, { count: number; sample?: string }>();
  for (const s of rule.strings) {
    hits.set(s.id, matchString(s, hay));
  }
  // Permissions are part of the haystack as plain text too, but for explicit checks we
  // append the permissions set to the manifest scope.
  if (rule.scope.includes("permissions") && target.permissions) {
    const permHay = Array.from(target.permissions).join("\n");
    for (const s of rule.strings) {
      const sub = matchString(s, permHay);
      if (sub.count) {
        const cur = hits.get(s.id) || { count: 0 };
        hits.set(s.id, { count: cur.count + sub.count, sample: cur.sample || sub.sample });
      }
    }
  }
  const matched = evalExpr(rule.condition, hits, rule);
  return { matched, hits };
}
