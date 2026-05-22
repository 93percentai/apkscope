import { useState } from "react";
import type { ApkData, Severity } from "../types";
import { Badge, Icon, SEVERITY_LABEL } from "./atoms";

type Filter = "all" | "danger" | "warn" | "info";

export const Yara = ({ data }: { data: ApkData }) => {
  const [filter, setFilter] = useState<Filter>("all");

  const counts = {
    all: data.yara.length,
    danger: data.yara.filter((y) => y.severity === "danger").length,
    warn: data.yara.filter((y) => y.severity === "warn").length,
    info: data.yara.filter((y) => y.severity === "info").length,
  };
  const rows = data.yara.filter((y) => filter === "all" || y.severity === filter);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(data.yara, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `yara-matches.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ yara</div>
        <h1 className="section-title">YARA matches</h1>
        <div className="section-sub">
          Pattern-matching results from the bundled Android-malware ruleset.
          Each match is a <em>signal</em>, not a verdict. Many of these rules also trigger on benign apps; we never compute a single &ldquo;maliciousness score.&rdquo;
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          {(["all", "danger", "warn", "info"] as Filter[]).map((k) => (
            <div key={k} className={`chip ${filter === k ? "active" : ""}`} onClick={() => setFilter(k)}>
              {k === "all" ? "all matches" : SEVERITY_LABEL[k as Severity].toLowerCase()}
              <span className="ct">{counts[k]}</span>
            </div>
          ))}
          <div style={{ marginLeft: "auto" }} className="chip" onClick={exportJson}>
            <Icon name="download" size={10} /> export json
          </div>
        </div>
        <div>
          {rows.length === 0 && (
            <div style={{ padding: 32, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
              — no rules fired —
            </div>
          )}
          {rows.map((y) => (
            <div key={y.id} className="yara-row">
              <div className="yara-head">
                <div
                  style={{
                    width: 6,
                    alignSelf: "stretch",
                    background: `var(--${y.severity === "danger" ? "danger" : y.severity === "warn" ? "warning" : "info"})`,
                  }}
                />
                <div className="yara-main">
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="yara-name">{y.rule}</span>
                    <Badge kind={y.severity}>{SEVERITY_LABEL[y.severity]}</Badge>
                    {y.tags?.map((t) => (
                      <span key={t} className="yara-tag">#{t}</span>
                    ))}
                  </div>
                  <div className="yara-rule-id">
                    {y.id} · matched against classes.dex + strings + libs
                    {y.attack && (
                      <>
                        {" · "}
                        <a
                          href={`https://attack.mitre.org/techniques/${y.attack.replace(".", "/")}/`}
                          target="_blank"
                          rel="noreferrer"
                          style={{ color: "var(--accent)", textDecoration: "none", borderBottom: "1px dashed var(--accent-dim)" }}
                          title={`MITRE ATT&CK Mobile — ${y.attack}${y.tactic ? " (" + y.tactic + ")" : ""}`}
                        >
                          ATT&CK {y.attack}
                        </a>
                        {y.tactic && <span style={{ color: "var(--dim)" }}> · {y.tactic}</span>}
                      </>
                    )}
                  </div>
                  <div className="yara-desc">{y.desc}</div>
                  <pre className="yara-evidence">{y.evidence}</pre>
                  <div className="yara-caveat">{y.caveat}</div>
                </div>
                <div className="yara-side">
                  <span className="yara-confidence">confidence {y.confidence}/5</span>
                  <div className="conf-bar">
                    {[0, 1, 2, 3, 4].map((i) => (
                      <span key={i} className={`conf-cell ${i < y.confidence ? "f" : ""}`} />
                    ))}
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
