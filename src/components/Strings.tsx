import { useState, type ReactNode } from "react";
import type { ApkData, StringEntry } from "../types";
import { Icon } from "./atoms";

type Src = "all" | "dex" | "res" | "lib" | "asset";

export const Strings = ({ data }: { data: ApkData }) => {
  const [q, setQ] = useState("");
  const [src, setSrc] = useState<Src>("all");
  const [min, setMin] = useState(0);

  const counts = {
    all: data.strings.length,
    dex: data.strings.filter((s) => s.src === "dex").length,
    res: data.strings.filter((s) => s.src === "res").length,
    lib: data.strings.filter((s) => s.src === "lib").length,
    asset: data.strings.filter((s) => s.src === "asset").length,
  };

  const rows = data.strings.filter((s) => {
    if (src !== "all" && s.src !== src) return false;
    if (q && !s.v.toLowerCase().includes(q.toLowerCase())) return false;
    if (s.v.length < min) return false;
    return true;
  });

  const highlight = (text: string): ReactNode => {
    if (!q) return text;
    const idx = text.toLowerCase().indexOf(q.toLowerCase());
    if (idx === -1) return text;
    return (
      <>
        {text.slice(0, idx)}
        <span className="hl">{text.slice(idx, idx + q.length)}</span>
        {text.slice(idx + q.length)}
      </>
    );
  };

  const exportTxt = () => {
    const text = rows.map((s: StringEntry) => `${s.off}\t${s.src.padEnd(5)}\t${s.v}`).join("\n");
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "strings_dump.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ strings</div>
        <h1 className="section-title">Strings</h1>
        <div className="section-sub">
          Printable strings recovered from dex, resources, native libraries, and assets. The dex string table is decoded in full;
          native libs are scanned for ASCII runs ≥ 6 characters.
        </div>
      </div>

      <div className="card">
        <div className="toolbar sticky-tb">
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              className="search-input"
              placeholder='try: "http", "permission", "su", "imei"…'
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          {(
            [
              ["all", "all"],
              ["dex", "dex"],
              ["res", "res"],
              ["lib", "lib"],
              ["asset", "asset"],
            ] as const
          ).map(([k, lbl]) => (
            <div key={k} className={`chip ${src === k ? "active" : ""}`} onClick={() => setSrc(k as Src)}>
              {lbl}<span className="ct">{counts[k as Src]}</span>
            </div>
          ))}
          <div className="chip" title="Minimum string length filter">
            min len
            <input
              type="number"
              value={min}
              min={0}
              max={64}
              onChange={(e) => setMin(parseInt(e.target.value) || 0)}
              style={{
                width: 32,
                height: 16,
                background: "var(--bg)",
                color: "var(--text)",
                border: "1px solid var(--border)",
                fontFamily: "var(--mono)",
                fontSize: 10,
                padding: "0 4px",
                marginLeft: 4,
              }}
            />
          </div>
          <div className="chip" onClick={exportTxt}>
            <Icon name="download" size={10} /> export txt
          </div>
        </div>
        <div className="strings-area">
          <div
            className="str-row"
            style={{
              background: "var(--bg-2)",
              position: "sticky",
              top: 0,
              color: "var(--faint)",
              textTransform: "uppercase",
              letterSpacing: "0.08em",
              fontSize: 10,
            }}
          >
            <span>offset</span><span>source</span><span>value</span>
          </div>
          {rows.length === 0 && (
            <div style={{ padding: 32, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)" }}>
              — no strings match —
            </div>
          )}
          {rows.slice(0, 2000).map((s, i) => (
            <div key={i} className="str-row">
              <span className="str-off">{s.off}</span>
              <span className="str-src">{s.src.padEnd(5)}</span>
              <span className="str-val" title={s.v}>{highlight(s.v)}</span>
            </div>
          ))}
        </div>
        <div style={{ padding: "8px 14px", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 10.5, borderTop: "1px solid var(--border)" }}>
          showing {Math.min(rows.length, 2000).toLocaleString()} of {data.strings.length.toLocaleString()} ·
          dex tables decoded in full; native &amp; resource strings sampled. Use <span style={{ color: "var(--accent)" }}>export txt</span> for the full filtered list.
        </div>
      </div>
    </div>
  );
};
