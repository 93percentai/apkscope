import { useState } from "react";
import type { ApkData, Severity } from "../types";
import { Badge, Icon, SEVERITY_LABEL } from "./atoms";

type SevFilter = "all" | "danger" | "warn" | "info";

export const Permissions = ({ data }: { data: ApkData }) => {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<SevFilter>("all");

  const counts = {
    all: data.permissions.length,
    danger: data.permissions.filter((p) => p.severity === "danger").length,
    warn: data.permissions.filter((p) => p.severity === "warn").length,
    info: data.permissions.filter((p) => p.severity === "info").length,
  };

  const filtered = data.permissions.filter((p) => {
    if (filter !== "all" && p.severity !== filter) return false;
    if (
      q &&
      !p.name.toLowerCase().includes(q.toLowerCase()) &&
      !p.desc.toLowerCase().includes(q.toLowerCase())
    )
      return false;
    return true;
  });

  const sevColor = (s: Severity): string =>
    s === "danger" ? "danger" : s === "warn" ? "warning" : s === "info" ? "info" : "faint";

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ permissions</div>
        <h1 className="section-title">Permissions</h1>
        <div className="section-sub">
          The {data.permissions.length} permissions declared in <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>AndroidManifest.xml</code>.
          Severity is informational — "high" permissions have legitimate uses, but each one expands what this app can read about you, your messages, or your device.
        </div>
      </div>

      <div className="card">
        <div className="toolbar sticky-tb">
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              className="search-input"
              placeholder="filter by permission name or description…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          {(["all", "danger", "warn", "info"] as SevFilter[]).map((k) => (
            <div
              key={k}
              className={`chip ${filter === k ? "active" : ""}`}
              onClick={() => setFilter(k)}
            >
              {k === "all" ? "all" : SEVERITY_LABEL[k as Severity].toLowerCase()}
              <span className="ct">{counts[k]}</span>
            </div>
          ))}
        </div>
        <div>
          {filtered.length === 0 && (
            <div style={{ padding: 24, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
              — no permissions match —
            </div>
          )}
          {filtered.map((p) => (
            <div key={p.name} className="perm-row">
              <div className="perm-sev" style={{ background: `var(--${sevColor(p.severity)})` }} />
              <div className="perm-main">
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span className="perm-name">{p.name}</span>
                  <Badge kind={p.severity}>{SEVERITY_LABEL[p.severity]}</Badge>
                  <Badge kind="neutral">{p.protection}</Badge>
                  {p.tags?.map((t) => (
                    <Badge key={t} kind={p.severity === "danger" ? "danger" : "warn"}>
                      {t}
                    </Badge>
                  ))}
                </div>
                <div className="perm-desc">{p.desc}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
