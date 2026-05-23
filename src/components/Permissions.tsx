import { useState } from "react";
import type { ApkData, PermissionItem, PermissionOrigin, Severity } from "../types";
import { Badge, Icon, SEVERITY_LABEL } from "./atoms";

type SevFilter = "all" | "danger" | "warn" | "info";

const ORIGIN_LABEL: Record<PermissionOrigin, string> = {
  android: "Android system permissions",
  own: "Declared by this app",
  thirdParty: "From other apps / SDKs",
};

const ORIGIN_BLURB: Record<PermissionOrigin, string> = {
  android:
    "Standard android.permission.* entries gated by the platform. The catalog below describes what each grants.",
  own:
    "Permissions this app defines via <permission> in its manifest, or whose name matches the app's package prefix. Apps use these to gate access to their own ContentProviders, Services, or BroadcastReceivers — meaning OTHER apps would have to request them to call into this one.",
  thirdParty:
    "Permissions defined by a different app or SDK (push services, OEM features, etc.). The defining app controls when they're granted; this app is requesting them.",
};

export const Permissions = ({
  data,
  onShowCode,
}: {
  data: ApkData;
  onShowCode?: (target: { kind: "permission"; name: string }) => void;
}) => {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<SevFilter>("all");
  const [collapsed, setCollapsed] = useState<Set<PermissionOrigin>>(new Set());

  const counts = {
    all: data.permissions.length,
    danger: data.permissions.filter((p) => p.severity === "danger").length,
    warn: data.permissions.filter((p) => p.severity === "warn").length,
    info: data.permissions.filter((p) => p.severity === "info").length,
  };

  const matches = (p: PermissionItem): boolean => {
    if (filter !== "all" && p.severity !== filter) return false;
    if (
      q &&
      !p.name.toLowerCase().includes(q.toLowerCase()) &&
      !p.desc.toLowerCase().includes(q.toLowerCase())
    )
      return false;
    return true;
  };

  const groups: PermissionOrigin[] = ["android", "own", "thirdParty"];
  const byOrigin: Record<PermissionOrigin, PermissionItem[]> = {
    android: data.permissions.filter((p) => p.origin === "android"),
    own: data.permissions.filter((p) => p.origin === "own"),
    thirdParty: data.permissions.filter((p) => p.origin === "thirdParty"),
  };

  const sevColor = (s: Severity): string =>
    s === "danger" ? "danger" : s === "warn" ? "warning" : s === "info" ? "info" : "faint";

  const toggleGroup = (g: PermissionOrigin) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(g)) next.delete(g);
      else next.add(g);
      return next;
    });
  };

  const totalMatching = data.permissions.filter(matches).length;

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ permissions</div>
        <h1 className="section-title">Permissions</h1>
        <div className="section-sub">
          The {data.permissions.length} permissions declared in <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>AndroidManifest.xml</code>,
          grouped by who defines them. Severity is informational — "high" permissions have legitimate uses, but each one expands what this app can read about you, your messages, or your device.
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
          {totalMatching === 0 && (
            <div style={{ padding: 24, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
              — no permissions match —
            </div>
          )}
          {groups.map((g) => {
            const list = byOrigin[g].filter(matches);
            if (list.length === 0) return null;
            const isCollapsed = collapsed.has(g);
            return (
              <div key={g} className="perm-group">
                <div className="perm-group-head" onClick={() => toggleGroup(g)}>
                  <Icon
                    name="chev"
                    size={11}
                    stroke={2}
                    style={{
                      transform: isCollapsed ? "" : "rotate(90deg)",
                      transition: "transform 0.1s",
                    }}
                  />
                  <span className="perm-group-title">{ORIGIN_LABEL[g]}</span>
                  <span className="perm-group-count">{list.length}</span>
                </div>
                {!isCollapsed && (
                  <>
                    <div className="perm-group-blurb">{ORIGIN_BLURB[g]}</div>
                    {list.map((p) => (
                      <div key={p.name} className="perm-row">
                        <div className="perm-sev" style={{ background: `var(--${sevColor(p.severity)})` }} />
                        <div className="perm-main">
                          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                            <span className="perm-name">{p.name}</span>
                            <Badge kind={p.severity}>{SEVERITY_LABEL[p.severity]}</Badge>
                            <Badge kind="neutral">{p.protection}</Badge>
                            {p.declaredHere && <Badge kind="info">declared here</Badge>}
                            {p.tags?.map((t) => (
                              <Badge key={t} kind={p.severity === "danger" ? "danger" : "warn"}>
                                {t}
                              </Badge>
                            ))}
                          </div>
                          <div className="perm-desc">{p.desc}</div>
                        </div>
                        {onShowCode && (
                          <button
                            className="iconbtn perm-code"
                            onClick={() => onShowCode({ kind: "permission", name: p.name })}
                            title="Find references in dex code"
                          >
                            <Icon name="code" size={10} /> code
                          </button>
                        )}
                      </div>
                    ))}
                  </>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
