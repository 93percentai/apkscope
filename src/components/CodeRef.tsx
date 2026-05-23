import { useMemo, useState } from "react";
import type { ApkData, CodeClassRef } from "../types";
import { Badge, CopyChip, Icon } from "./atoms";

export type CodeTarget =
  | { kind: "activity"; name: string }
  | { kind: "permission"; name: string }
  | { kind: "library"; name: string; indicator?: string };

interface StringHit {
  dex: string;
  off: string;
  v: string;
}

function classHeaderText(c: CodeClassRef): string {
  const flags: string[] = [];
  if (c.accessFlags & 0x0001) flags.push("public");
  if (c.accessFlags & 0x0002) flags.push("private");
  if (c.accessFlags & 0x0004) flags.push("protected");
  if (c.accessFlags & 0x0008) flags.push("static");
  if (c.accessFlags & 0x0010) flags.push("final");
  if (c.accessFlags & 0x0200) flags.push("interface");
  if (c.accessFlags & 0x0400) flags.push("abstract");
  if (c.accessFlags & 0x2000) flags.push("annotation");
  if (c.accessFlags & 0x4000) flags.push("enum");
  const lines = [
    `.class ${flags.join(" ")} ${c.type}`,
    `.super ${c.superType ?? "Ljava/lang/Object;"}`,
  ];
  if (c.interfaces.length) lines.push(`.implements ${c.interfaces.join(", ")}`);
  lines.push("");
  lines.push(`# in ${c.dex}`);
  lines.push(`# ${c.methodCount} method(s), ${c.fieldCount} field(s)`);
  return lines.join("\n");
}

export const CodeRef = ({
  data,
  target,
  onClear,
}: {
  data: ApkData;
  target: CodeTarget | null;
  onClear: () => void;
}) => {
  const [q, setQ] = useState("");

  const result = useMemo(() => {
    const idx = data.codeIndex;
    if (!idx) return null;
    if (!target) return null;
    const needles: string[] = [];
    let classMatch: CodeClassRef | null = null;
    let descrLine = "";

    if (target.kind === "activity") {
      descrLine = `Looking up activity class — ${target.name}`;
      needles.push(target.name);
      classMatch = idx.classes[target.name] || null;
    } else if (target.kind === "permission") {
      descrLine = `Looking for references to permission string — ${target.name}`;
      needles.push(target.name);
      // Plus the short form ("FOO_BAR" without the android.permission. prefix).
      const last = target.name.split(".").pop();
      if (last && last !== target.name) needles.push(last);
    } else if (target.kind === "library") {
      descrLine = `Looking for references to library — ${target.name}`;
      if (target.indicator) needles.push(target.indicator);
      needles.push(target.name);
    }

    // Class-prefix matches: any class whose dotted name starts with the
    // target name (catches subclasses / inner classes / package matches).
    const prefix = target.kind === "activity" ? target.name + "." : null;
    const classFamily: CodeClassRef[] = [];
    if (prefix) {
      for (const c of idx.classList) {
        if (c.dotted.startsWith(prefix)) classFamily.push(c);
      }
    }

    // String hits — substring scan over the sampled dex strings.
    const lower = needles.map((n) => n.toLowerCase()).filter(Boolean);
    const hits: StringHit[] = [];
    if (lower.length) {
      for (const ds of idx.dexStrings) {
        for (const s of ds.strings) {
          const sl = s.v.toLowerCase();
          if (lower.some((n) => sl.includes(n))) {
            hits.push({ dex: ds.dex, off: s.off, v: s.v });
            if (hits.length >= 200) break;
          }
        }
        if (hits.length >= 200) break;
      }
    }

    return { classMatch, classFamily, hits, descrLine, needles };
  }, [data, target]);

  // String-search free-form mode (when no target).
  const freeHits = useMemo(() => {
    if (target || !data.codeIndex || !q || q.length < 3) return null;
    const idx = data.codeIndex;
    const lower = q.toLowerCase();
    const out: StringHit[] = [];
    for (const ds of idx.dexStrings) {
      for (const s of ds.strings) {
        if (s.v.toLowerCase().includes(lower)) {
          out.push({ dex: ds.dex, off: s.off, v: s.v });
          if (out.length >= 200) break;
        }
      }
      if (out.length >= 200) break;
    }
    const classMatches = idx.classList
      .filter((c) => c.dotted.toLowerCase().includes(lower))
      .slice(0, 50);
    return { strings: out, classes: classMatches };
  }, [data, target, q]);

  if (!data.codeIndex) {
    return (
      <div>
        <div className="section-head">
          <div className="section-eyebrow">/ code</div>
          <h1 className="section-title">Code references</h1>
          <div className="section-sub">No dex code index available. Re-run analysis on a non-packed APK.</div>
        </div>
      </div>
    );
  }

  const idx = data.codeIndex;

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ code</div>
        <h1 className="section-title">Code references</h1>
        <div className="section-sub">
          Smali-style class headers and dex string hits from the parsed{" "}
          <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>classes*.dex</code>.
          Click the "code" button on any permission, activity, or library to jump here.
          Indexed: <b>{idx.classList.length}</b> classes across <b>{idx.dexStrings.length}</b> dex file(s).
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              className="search-input"
              placeholder="search class names / dex strings (min 3 chars)…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          {target && (
            <button className="iconbtn" onClick={onClear}>
              clear target
            </button>
          )}
        </div>

        {target && result && (
          <div className="code-body">
            <div className="code-target">
              <Badge kind="info">{target.kind}</Badge>
              <code style={{ fontFamily: "var(--mono)", color: "var(--text)" }}>{target.name}</code>
              <CopyChip value={target.name} />
            </div>
            <div className="code-descr">{result.descrLine}</div>

            {target.kind === "activity" && result.classMatch && (
              <div className="code-block">
                <div className="code-block-head">Class definition</div>
                <pre className="code-pre">{classHeaderText(result.classMatch)}</pre>
              </div>
            )}

            {target.kind === "activity" && !result.classMatch && (
              <div className="code-empty">
                Class <code>{target.name}</code> not found in the dex. This usually means the
                activity is declared in the manifest but its class was stripped (R8 unused-code
                removal) or it lives in a split feature dex that wasn't merged.
              </div>
            )}

            {result.classFamily.length > 0 && (
              <div className="code-block">
                <div className="code-block-head">
                  Related classes ({result.classFamily.length})
                </div>
                <div className="code-list">
                  {result.classFamily.slice(0, 50).map((c) => (
                    <div key={c.dotted} className="code-list-row">
                      <code>{c.dotted}</code>
                      <span style={{ color: "var(--muted)", marginLeft: 8 }}>
                        {c.methodCount} methods · {c.dex}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="code-block">
              <div className="code-block-head">
                Dex string matches ({result.hits.length}
                {result.hits.length >= 200 ? "+" : ""})
              </div>
              {result.hits.length === 0 ? (
                <div className="code-empty">
                  No occurrences of{" "}
                  {result.needles.map((n, i) => (
                    <span key={i}>
                      <code>{n}</code>
                      {i < result.needles.length - 1 ? ", " : ""}
                    </span>
                  ))}{" "}
                  in dex strings. Many system permissions are referenced only by the manifest
                  itself and never appear as a literal in code.
                </div>
              ) : (
                <div className="code-list">
                  {result.hits.map((h, i) => (
                    <div key={i} className="code-list-row">
                      <span style={{ color: "var(--faint)", fontFamily: "var(--mono)", marginRight: 8 }}>
                        {h.dex}:{h.off}
                      </span>
                      <code>{h.v}</code>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {!target && freeHits && (
          <div className="code-body">
            <div className="code-block">
              <div className="code-block-head">
                Classes matching "{q}" ({freeHits.classes.length})
              </div>
              {freeHits.classes.length === 0 ? (
                <div className="code-empty">— no class names contain that substring —</div>
              ) : (
                <div className="code-list">
                  {freeHits.classes.map((c) => (
                    <div key={c.dotted} className="code-list-row">
                      <code>{c.dotted}</code>
                      <span style={{ color: "var(--muted)", marginLeft: 8 }}>
                        {c.methodCount} methods · {c.dex}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="code-block">
              <div className="code-block-head">
                Dex strings matching "{q}" ({freeHits.strings.length}
                {freeHits.strings.length >= 200 ? "+" : ""})
              </div>
              {freeHits.strings.length === 0 ? (
                <div className="code-empty">— no string hits —</div>
              ) : (
                <div className="code-list">
                  {freeHits.strings.map((h, i) => (
                    <div key={i} className="code-list-row">
                      <span style={{ color: "var(--faint)", fontFamily: "var(--mono)", marginRight: 8 }}>
                        {h.dex}:{h.off}
                      </span>
                      <code>{h.v}</code>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {!target && !freeHits && (
          <div className="code-empty" style={{ padding: 28 }}>
            Pick an activity, permission, or library and click its <code>code</code> button — or
            type a class / string fragment above to search the dex.
          </div>
        )}
      </div>
    </div>
  );
};
