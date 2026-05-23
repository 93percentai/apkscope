import { useState } from "react";
import type { ApkData } from "../types";
import { Badge, Icon, SEVERITY_LABEL, SevDot } from "./atoms";

export const Libraries = ({
  data,
  onShowCode,
}: {
  data: ApkData;
  onShowCode?: (target: { kind: "library"; name: string; indicator?: string }) => void;
}) => {
  const [open, setOpen] = useState<Set<string>>(new Set(["jiagu"]));
  const [q, setQ] = useState("");

  const toggle = (id: string) => {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const filtered = data.libraries.filter(
    (l) =>
      !q ||
      l.name.toLowerCase().includes(q.toLowerCase()) ||
      l.friendly.toLowerCase().includes(q.toLowerCase()) ||
      (l.category || "").toLowerCase().includes(q.toLowerCase()),
  );

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ libraries</div>
        <h1 className="section-title">Libraries &amp; SDKs</h1>
        <div className="section-sub">
          Detected via package-name fingerprinting, native symbol matching, and resource-string signatures. Friendly names are best-effort and may misattribute look-alikes.
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              className="search-input"
              placeholder="filter libraries…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          <div className="chip"><span className="ct">{data.libraries.length}</span> total</div>
          <div className="chip active">
            <SevDot sev="danger" />
            <span>{data.libraries.filter((l) => l.severity === "danger").length}</span>
          </div>
          <div className="chip active">
            <SevDot sev="warn" />
            <span>{data.libraries.filter((l) => l.severity === "warn").length}</span>
          </div>
        </div>
        <div>
          {filtered.length === 0 && (
            <div style={{ padding: 24, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
              — no libraries detected —
            </div>
          )}
          {filtered.map((l) => (
            <div key={l.id} className={`lib-row ${open.has(l.id) ? "open" : ""}`}>
              <div className="lib-head" onClick={() => toggle(l.id)}>
                <span className="lib-chev"><Icon name="chev" size={11} stroke={2} /></span>
                <div className="lib-main">
                  <div className="lib-name">
                    {l.name}{" "}
                    <span style={{ color: "var(--faint)" }}>
                      {l.version && l.version !== "—" ? `· ${l.version}` : ""}
                    </span>
                  </div>
                  <div className="lib-friendly">
                    {l.friendly} <span style={{ color: "var(--faint)" }}>· {l.category}</span>
                  </div>
                </div>
                <div className="lib-meta">
                  {l.splitSource && (
                    <span title={`from ${l.splitSource}`}>
                      <Badge kind="info">split</Badge>
                    </span>
                  )}
                  <Badge kind={l.severity}>{SEVERITY_LABEL[l.severity]}</Badge>
                  {onShowCode && (
                    <button
                      className="iconbtn"
                      onClick={(e) => {
                        e.stopPropagation();
                        onShowCode({ kind: "library", name: l.name, indicator: l.indicator });
                      }}
                      title="Find references in dex code"
                    >
                      <Icon name="code" size={10} /> code
                    </button>
                  )}
                </div>
              </div>
              {open.has(l.id) && (
                <div className="lib-body">
                  {l.note && <p>{l.note}</p>}
                  {l.indicator && (
                    <p style={{ color: "var(--dim)" }}>
                      <span style={{ color: "var(--faint)", fontFamily: "var(--mono)", fontSize: 10.5, textTransform: "uppercase" }}>
                        detected via{" "}
                      </span>
                      <code>{l.indicator}</code>
                    </p>
                  )}
                  <div className="links">
                    {l.url && (
                      <a className="iconbtn" href={l.url} target="_blank" rel="noreferrer">
                        <Icon name="external" size={10} /> upstream
                      </a>
                    )}
                    <a
                      className="iconbtn"
                      href={`https://github.com/search?q=${encodeURIComponent(l.name)}&type=code`}
                      target="_blank"
                      rel="noreferrer"
                      title={l.indicator || "Open GitHub code search for this library"}
                    >
                      <Icon name="search" size={10} /> matching code
                    </a>
                    <a
                      className="iconbtn"
                      href={`https://nvd.nist.gov/vuln/search/results?form_type=Basic&search_type=all&query=${encodeURIComponent(l.id)}`}
                      target="_blank"
                      rel="noreferrer"
                      title={`NVD search for "${l.id}"`}
                    >
                      <Icon name="external" size={10} /> CVE lookup
                    </a>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
