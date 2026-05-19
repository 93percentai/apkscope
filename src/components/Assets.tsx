import { useMemo, useState } from "react";
import type { ApkData, AssetNode } from "../types";
import { Icon, formatBytes } from "./atoms";

interface FlatNode extends AssetNode {
  path: string;
  depth: number;
}

const flattenTree = (nodes: AssetNode[], prefix = ""): FlatNode[] => {
  const out: FlatNode[] = [];
  nodes.forEach((n) => {
    const path = prefix + n.p;
    out.push({ ...n, path, depth: prefix.split("/").filter(Boolean).length });
    if (n.children) {
      out.push(...flattenTree(n.children, path));
    }
  });
  return out;
};

export const Assets = ({ data }: { data: ApkData }) => {
  const flat = useMemo(() => flattenTree(data.assets.tree), [data]);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string>(
    flat.find((n) => n.path === "AndroidManifest.xml")?.path || flat.find((n) => n.kind !== "folder")?.path || "",
  );

  const visible = flat.filter((n) => {
    const parts = n.path.split("/").filter(Boolean);
    for (let i = 1; i < parts.length; i++) {
      const anc = parts.slice(0, i).join("/") + "/";
      if (collapsed.has(anc)) return false;
    }
    return true;
  });

  const selectedNode = flat.find((n) => n.path === selected) || flat[0];

  const toggleFolder = (p: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(p)) next.delete(p);
      else next.add(p);
      return next;
    });
  };

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ assets</div>
        <h1 className="section-title">Files &amp; extracted assets</h1>
        <div className="section-sub">
          Browse the unpacked APK contents. Click any file to preview it inline. Highlighted files were
          flagged by the heuristics during scan.
        </div>
      </div>

      <div className="assets-grid">
        <div className="assets-tree">
          {visible.map((n) => {
            const isFolder = n.kind === "folder";
            const isCollapsed = collapsed.has(n.path);
            const isSelected = n.path === selected;
            return (
              <div
                key={n.path}
                className={`tree-row ${isSelected && !isFolder ? "selected" : ""}`}
                style={{ paddingLeft: 12 + n.depth * 14 }}
                onClick={() => (isFolder ? toggleFolder(n.path) : setSelected(n.path))}
              >
                <span className="tree-chev">
                  {isFolder ? (
                    <Icon
                      name="chev"
                      size={10}
                      stroke={2}
                      style={{ transform: isCollapsed ? "" : "rotate(90deg)", transition: "transform 0.1s" }}
                    />
                  ) : null}
                </span>
                <span className={`tree-icon ${isFolder ? "folder" : ""}`}>
                  <Icon name={isFolder ? "folder" : "file"} size={11} />
                </span>
                <span style={{ color: n.suspicious ? "var(--warning)" : "" }}>
                  {n.p.replace(/\/$/, "")}
                  {n.suspicious && <span style={{ marginLeft: 6, color: "var(--warning)", fontSize: 9 }}>●</span>}
                </span>
                {!isFolder && <span className="tree-size">{formatBytes(n.size)}</span>}
              </div>
            );
          })}
        </div>
        <div className="asset-preview">
          <div className="asset-toolbar">
            <div className="asset-path">
              <span style={{ color: "var(--faint)" }}>./</span>
              {selectedNode?.path}
              {selectedNode?.size != null && (
                <span style={{ color: "var(--faint)", marginLeft: 10, fontSize: 11 }}>
                  · {formatBytes(selectedNode.size)} · {selectedNode.kind}
                </span>
              )}
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="iconbtn"><Icon name="eye" size={10} /> hex</button>
              <button className="iconbtn"><Icon name="download" size={10} /> download</button>
            </div>
          </div>
          <div className="asset-content">
            <AssetPreview node={selectedNode} apk={data} />
          </div>
        </div>
      </div>
    </div>
  );
};

const AssetPreview = ({ node, apk }: { node: FlatNode | undefined; apk: ApkData }) => {
  if (!node) return null;
  if (node.path === "AndroidManifest.xml") {
    return <pre>{apk.decodedManifestXml || "(could not decode AXML)"}</pre>;
  }
  if (node.kind === "image") {
    return (
      <div className="asset-image-preview" style={{ minHeight: 240 }}>
        <div style={{ textAlign: "center", fontFamily: "var(--mono)", color: "var(--faint)", fontSize: 11 }}>
          <Icon name="file" size={28} />
          <div style={{ marginTop: 8 }}>{node.path}</div>
          <div style={{ color: "var(--dim)", marginTop: 4 }}>image preview · {formatBytes(node.size)}</div>
        </div>
      </div>
    );
  }
  if (
    node.kind === "dex" ||
    node.kind === "so" ||
    node.kind === "binary" ||
    node.kind === "arsc" ||
    node.kind === "cert"
  ) {
    return <HexDump path={node.path} kind={node.kind} suspicious={node.suspicious} size={node.size || 0} />;
  }
  if (node.kind === "folder") {
    return (
      <div style={{ color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
        — directory · {node.children?.length || 0} entries —
      </div>
    );
  }
  return <pre style={{ color: "var(--dim)" }}>— no preview for {node.kind} —</pre>;
};

const HexDump = ({
  kind,
  suspicious,
  size,
}: {
  path: string;
  kind: string;
  suspicious?: boolean;
  size: number;
}) => {
  // Synthetic hex lines based on the DEX header constants for *.dex, generic placeholder otherwise.
  const lines =
    kind === "dex"
      ? [
          ["00000000", "64 65 78 0A 30 33 35 00 ?? ?? ?? ?? ?? ?? ?? ??", "dex.035........."],
          ["00000010", "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??", "................"],
          ["00000020", "70 00 00 00 78 56 34 12 00 00 00 00 00 00 00 00", "p...xV4........."],
        ]
      : [
          ["00000000", "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??", "................"],
          ["00000010", "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??", "................"],
        ];
  return (
    <div>
      {suspicious && (
        <div className="banner">
          <Icon name="alert" size={12} /> flagged: high-entropy / matches malware-related pattern · review carefully
        </div>
      )}
      <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--dim)", marginBottom: 8 }}>
        kind: {kind} · size: {formatBytes(size)} · contents not buffered to UI thread — request a full hex dump in the toolbar
      </div>
      {lines.map(([off, bytes, ascii], i) => (
        <div key={i} className="hex-line">
          <span className="off">{off}</span>
          <span className="bytes">{bytes}</span>
          <span className="ascii">{ascii}</span>
        </div>
      ))}
      <div className="hex-line">
        <span className="off">…</span>
        <span className="bytes" style={{ color: "var(--faint)" }}>
          (truncated · {(size / 16).toLocaleString(undefined, { maximumFractionDigits: 0 })} more rows)
        </span>
        <span></span>
      </div>
    </div>
  );
};
