import type { ApkData, AssetNode } from "../types";
import { androidVersionFor } from "../analysis/sdk";
import { Icon, type IconName } from "./atoms";

interface Section {
  id: string;
  label: string;
  icon: IconName;
}

const SECTIONS: Section[] = [
  { id: "overview",   label: "Overview",       icon: "package" },
  { id: "signing",    label: "Signing",        icon: "shield"  },
  { id: "perms",      label: "Permissions",    icon: "key"     },
  { id: "activities", label: "Activities",     icon: "layers"  },
  { id: "libs",       label: "Libraries",      icon: "cube"    },
  { id: "yara",       label: "YARA matches",   icon: "flag"    },
  { id: "strings",    label: "Strings",        icon: "list"    },
  { id: "code",       label: "Code",           icon: "code"    },
  { id: "assets",     label: "Files & assets", icon: "folder"  },
  { id: "errors",     label: "Issues",         icon: "alert"   },
];

function countAssets(tree: AssetNode[]): number {
  let c = 0;
  const walk = (nodes: AssetNode[]) => {
    nodes.forEach((n) => {
      c++;
      if (n.children) walk(n.children);
    });
  };
  walk(tree);
  return c;
}

export const Sidebar = ({
  active,
  onChange,
  data,
}: {
  active: string;
  onChange: (id: string) => void;
  data: ApkData;
}) => {
  const dangerPerms = data.permissions.filter((p) => p.severity === "danger").length;
  const yaraDanger = data.yara.filter((y) => y.severity === "danger").length;
  const yaraWarn = data.yara.filter((y) => y.severity === "warn").length;
  const issues = data.errors.length;
  const libs = data.libraries.length;

  return (
    <div className="sidebar">
      <div className="side-label">Sections</div>
      {SECTIONS.map((s) => {
        let count: number | null = null;
        let cls = "";
        if (s.id === "perms") {
          count = data.permissions.length;
          if (dangerPerms) cls = "danger";
        }
        if (s.id === "activities") count = data.activities.length;
        if (s.id === "libs") count = libs;
        if (s.id === "yara") {
          count = data.yara.length;
          if (yaraDanger) cls = "danger";
          else if (yaraWarn) cls = "warn";
        }
        if (s.id === "strings") count = data.strings.length;
        if (s.id === "code") count = data.codeIndex?.classList.length ?? 0;
        if (s.id === "errors") {
          count = issues;
          if (issues) cls = "warn";
        }
        if (s.id === "assets") count = countAssets(data.assets.tree);
        return (
          <div
            key={s.id}
            className={`side-item ${active === s.id ? "active" : ""} ${cls}`}
            onClick={() => onChange(s.id)}
          >
            <span className="side-icon"><Icon name={s.icon} size={13} /></span>
            <span>{s.label}</span>
            {count != null && <span className="side-count">{count}</span>}
          </div>
        );
      })}
      <div className="side-divider" />
      <div className="side-info">
        <div><span className="k">pkg</span> <span className="v">{data.manifest.package || "—"}</span></div>
        <div><span className="k">vname</span> <span className="v">{data.manifest.versionName || "—"} ({data.manifest.versionCode})</span></div>
        <div>
          <span className="k">target</span>{" "}
          <span className="v">
            API {data.manifest.targetSdk}
            {androidVersionFor(data.manifest.targetSdk) && (
              <span style={{ color: "var(--faint)" }}> ({androidVersionFor(data.manifest.targetSdk)})</span>
            )}
            {" / min "}{data.manifest.minSdk}
            {androidVersionFor(data.manifest.minSdk) && (
              <span style={{ color: "var(--faint)" }}> ({androidVersionFor(data.manifest.minSdk)})</span>
            )}
          </span>
        </div>
        <div><span className="k">abis</span> <span className="v">{data.architecture.abis.length} · {data.architecture.primary || "—"}</span></div>
        <div><span className="k">sha256</span> <span className="v">{data.hashes.sha256.slice(0, 12)}…</span></div>
        <div><span className="k">parsed</span> <span className="v">{new Date(data.file.uploadedAt).toLocaleString()}</span></div>
      </div>
    </div>
  );
};
