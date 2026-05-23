import { useState } from "react";
import type { ApkData } from "../types";
import { Badge, CopyChip, Icon, SEVERITY_LABEL } from "./atoms";

type Filter = "all" | "exported" | "deeplink" | "library" | "danger" | "obfuscated";

export const Activities = ({
  data,
  onShowCode,
}: {
  data: ApkData;
  onShowCode?: (target: { kind: "activity"; name: string }) => void;
}) => {
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());

  const acts = data.activities;
  const counts = {
    all: acts.length,
    exported: acts.filter((a) => a.exported).length,
    deeplink: acts.filter((a) => a.intentFilters?.some((f) => f.data)).length,
    library: acts.filter((a) => a.flags?.includes("LIBRARY")).length,
    danger: acts.filter((a) => a.severity === "danger").length,
    obfuscated: acts.filter((a) => a.obfuscated).length,
  };

  const rows = acts.filter((a) => {
    if (filter === "exported" && !a.exported) return false;
    if (filter === "deeplink" && !a.intentFilters?.some((f) => f.data)) return false;
    if (filter === "library" && !a.flags?.includes("LIBRARY")) return false;
    if (filter === "danger" && a.severity !== "danger") return false;
    if (filter === "obfuscated" && !a.obfuscated) return false;
    if (
      q &&
      !a.name.toLowerCase().includes(q.toLowerCase()) &&
      !(a.note || "").toLowerCase().includes(q.toLowerCase())
    )
      return false;
    return true;
  });

  const toggle = (name: string) => {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ activities</div>
        <h1 className="section-title">Activities</h1>
        <div className="section-sub">
          The {acts.length} <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>&lt;activity&gt;</code> declarations in the manifest, including
          <code style={{ color: "var(--accent)", fontFamily: "var(--mono)", margin: "0 4px" }}>activity-alias</code>
          and entries contributed by linked libraries. Exported activities can be launched by other apps.
        </div>
      </div>

      {counts.obfuscated > 0 && (
        <div className="banner banner-info" style={{ marginBottom: 12 }}>
          <Icon name="info" size={12} />
          <span>
            <b>This APK is obfuscated (ProGuard / R8).</b>{" "}
            {counts.obfuscated} class name{counts.obfuscated > 1 ? "s" : ""} like <code style={{ fontFamily: "var(--mono)" }}>kj.Jte</code>{" "}
            are the <em>real</em> names after R8 renamed them — the original names are gone unless a <code>mapping.txt</code> is provided. Look for "obfuscated" badges below.
          </span>
        </div>
      )}

      <div className="card">
        <div className="toolbar sticky-tb">
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              className="search-input"
              placeholder="filter by class name or note…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          {(
            [
              ["all", "all"],
              ["exported", "exported"],
              ["deeplink", "deep links"],
              ["danger", "high-risk"],
              ["library", "from libraries"],
              ["obfuscated", "obfuscated"],
            ] as const
          ).map(([k, lbl]) => (
            <div key={k} className={`chip ${filter === k ? "active" : ""}`} onClick={() => setFilter(k as Filter)}>
              {lbl}<span className="ct">{counts[k as Filter]}</span>
            </div>
          ))}
        </div>
        <div>
          {rows.length === 0 && (
            <div style={{ padding: 32, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
              — no activities match —
            </div>
          )}
          {rows.map((a) => {
            const isOpen = open.has(a.name);
            const pkgPrefix = data.manifest.package;
            const display = pkgPrefix && a.name.startsWith(pkgPrefix + ".") ? a.name.slice(pkgPrefix.length + 1) : a.name;
            return (
              <div key={a.name} className={`lib-row ${isOpen ? "open" : ""}`}>
                <div className="lib-head" onClick={() => toggle(a.name)} style={{ gridTemplateColumns: "24px 1fr auto" }}>
                  <span className="lib-chev"><Icon name="chev" size={11} stroke={2} /></span>
                  <div className="lib-main">
                    <div className="lib-name">
                      {a.launcher && <span style={{ color: "var(--accent)", marginRight: 6 }}>▸</span>}
                      <span style={{ color: pkgPrefix && a.name.startsWith(pkgPrefix) ? "var(--text)" : "var(--muted)" }}>
                        {pkgPrefix && a.name.startsWith(pkgPrefix) ? (
                          <>
                            <span style={{ color: "var(--faint)" }}>{pkgPrefix}.</span>
                            {display}
                          </>
                        ) : (
                          a.name
                        )}
                      </span>
                    </div>
                    <div className="lib-friendly">
                      {a.shortName}{" "}
                      <span style={{ color: "var(--faint)" }}>
                        · {a.launchMode}
                        {a.theme ? ` · ${a.theme}` : ""}
                      </span>
                    </div>
                  </div>
                  <div className="lib-meta">
                    {a.exported ? <Badge kind="warn">exported</Badge> : <Badge kind="neutral">internal</Badge>}
                    {a.launcher && <Badge kind="info">launcher</Badge>}
                    {a.isAlias && <Badge kind="warn">alias</Badge>}
                    {a.intentFilters?.some((f) => f.data) && <Badge kind="info">deep link</Badge>}
                    {a.flags?.includes("LIBRARY") && <Badge kind="neutral">library</Badge>}
                    {a.obfuscated && <Badge kind="warn">obfuscated</Badge>}
                    <Badge kind={a.severity}>{SEVERITY_LABEL[a.severity]}</Badge>
                    {onShowCode && (
                      <button
                        className="iconbtn"
                        onClick={(e) => {
                          e.stopPropagation();
                          onShowCode({ kind: "activity", name: a.name });
                        }}
                        title="Find this class in dex"
                      >
                        <Icon name="code" size={10} /> code
                      </button>
                    )}
                  </div>
                </div>
                {isOpen && (
                  <div className="lib-body">
                    <div className="kv-grid" style={{ marginBottom: 12 }}>
                      <div className="kv">
                        <div className="kv-k">Class</div>
                        <div className="kv-v">{a.name}<CopyChip value={a.name} /></div>
                      </div>
                      <div className="kv">
                        <div className="kv-k">Launch mode</div>
                        <div className="kv-v">{a.launchMode}</div>
                      </div>
                      {a.theme && (
                        <div className="kv">
                          <div className="kv-k">Theme</div>
                          <div className="kv-v">{a.theme}</div>
                        </div>
                      )}
                      {a.configChanges && (
                        <div className="kv">
                          <div className="kv-k">configChanges</div>
                          <div className="kv-v" style={{ fontSize: 11 }}>{a.configChanges}</div>
                        </div>
                      )}
                      {a.aliasTarget && (
                        <div className="kv">
                          <div className="kv-k">Alias of</div>
                          <div className="kv-v">{a.aliasTarget}</div>
                        </div>
                      )}
                      <div className="kv">
                        <div className="kv-k">Exported</div>
                        <div className="kv-v flex">
                          {a.exported ? <Badge kind="warn">true · reachable from other apps</Badge> : <Badge kind="ok">false</Badge>}
                        </div>
                      </div>
                    </div>
                    {a.note && <p>{a.note}</p>}
                    {a.intentFilters && a.intentFilters.length > 0 && (
                      <div>
                        <div style={{ fontFamily: "var(--mono)", fontSize: 10.5, color: "var(--faint)", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6, marginTop: 10 }}>
                          intent filters · {a.intentFilters.length}
                        </div>
                        {a.intentFilters.map((f, i) => (
                          <pre key={i} className="yara-evidence" style={{ marginTop: 4 }}>
{`<intent-filter>
  <action android:name="${f.action}" />
${(f.categories || []).map((c) => `  <category android:name="${c}" />`).join("\n")}${
                            f.data
                              ? "\n" +
                                f.data
                                  .map(
                                    (d) =>
                                      `  <data android:scheme="${d.scheme}"${d.host ? ` android:host="${d.host}"` : ""}${d.path ? ` android:path="${d.path}"` : ""} />`,
                                  )
                                  .join("\n")
                              : ""
                          }
</intent-filter>`}
                          </pre>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
