import { useEffect, useMemo, useState } from "react";
import { unzipSync } from "fflate";
import type { ApkData, AssetKind, AssetNode } from "../types";
import { bufferLooksLikeText } from "../analysis/text-detect";
import { Icon, formatBytes } from "./atoms";

/** Render kinds that default to a hex dump. */
const HEX_KINDS = new Set<AssetKind>(["dex", "so", "binary", "arsc", "cert"]);
/** Render kinds that default to text. */
const TEXT_KINDS = new Set<AssetKind>(["text", "xml", "manifest"]);

interface RenderDecision {
  /** What the natural (un-toggled) preview would be. */
  natural: "hex" | "text" | "image" | "folder" | "manifest" | "none";
  /** The button toggles to this view. */
  toggleTo: "hex" | "text" | null;
}

function decideRender(node: FlatNode | undefined, bytes: Uint8Array | undefined): RenderDecision {
  if (!node) return { natural: "none", toggleTo: null };
  if (node.kind === "folder") return { natural: "folder", toggleTo: null };
  if (node.kind === "image") return { natural: "image", toggleTo: null };
  if (node.path === "AndroidManifest.xml") return { natural: "manifest", toggleTo: bytes ? "hex" : null };
  if (TEXT_KINDS.has(node.kind)) return { natural: "text", toggleTo: bytes ? "hex" : null };
  if (HEX_KINDS.has(node.kind)) {
    // Heuristic: if the file is classified as generic binary but actually
    // looks like text, default to text and let the user toggle to hex.
    if (node.kind === "binary" && bytes && bufferLooksLikeText(bytes)) {
      return { natural: "text", toggleTo: "hex" };
    }
    return { natural: "hex", toggleTo: bytes ? "text" : null };
  }
  return { natural: "none", toggleTo: bytes ? "hex" : null };
}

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

const imageMime = (path: string): string | null => {
  const lower = path.toLowerCase();
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".gif")) return "image/gif";
  if (lower.endsWith(".webp")) return "image/webp";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".ico")) return "image/x-icon";
  return null;
};

export const Assets = ({ data, sourceFiles = [] }: { data: ApkData; sourceFiles?: File[] }) => {
  const flat = useMemo(() => flattenTree(data.assets.tree), [data]);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string>(() => {
    // Prefer AndroidManifest.xml — the canonical landing file for any APK.
    const manifest = flat.find((n) => n.path === "AndroidManifest.xml" && n.kind !== "folder");
    if (manifest) return manifest.path;
    // Fall back to the first buffered, previewable file.
    const buffered = flat.find((n) => n.kind !== "folder" && n.bufferedInPreview);
    if (buffered) return buffered.path;
    // Last resort: the first non-folder entry.
    return flat.find((n) => n.kind !== "folder")?.path || "";
  });
  // forceMode: when set, override the natural render with hex or text.
  const [forceMode, setForceMode] = useState<"hex" | "text" | null>(null);

  const visible = flat.filter((n) => {
    const parts = n.path.split("/").filter(Boolean);
    for (let i = 1; i < parts.length; i++) {
      const anc = parts.slice(0, i).join("/") + "/";
      if (collapsed.has(anc)) return false;
    }
    return true;
  });

  const selectedNode = flat.find((n) => n.path === selected) || flat[0];
  const selectedBytes =
    selectedNode && data.rawFiles ? data.rawFiles[selectedNode.path] : undefined;

  // Reset the toggle whenever the selection changes — keeps the default
  // friendly view (decoded manifest XML, image bitmap, etc.) per file.
  useEffect(() => {
    setForceMode(null);
  }, [selected]);

  const decision = decideRender(selectedNode, selectedBytes);
  // The mode we're rendering in right now (force overrides natural).
  const activeMode: RenderDecision["natural"] =
    forceMode === "hex" ? "hex" : forceMode === "text" ? "text" : decision.natural;
  // The button label flips: if we're currently showing hex, the button takes you to text, and vice versa.
  const buttonTarget: "hex" | "text" | null =
    activeMode === "hex" ? "text" : activeMode === "text" || activeMode === "manifest" ? "hex" : decision.toggleTo;

  const toggleFolder = (p: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(p)) next.delete(p);
      else next.add(p);
      return next;
    });
  };

  const onDownload = async () => {
    if (!selectedNode || selectedNode.kind === "folder") return;
    let bytes: Uint8Array | undefined = selectedBytes;
    if (!bytes) {
      for (const file of sourceFiles) {
        try {
          const buf = await file.arrayBuffer();
          const result = unzipSync(new Uint8Array(buf), {
            filter: (info) => info.name === selectedNode.path,
          });
          if (result[selectedNode.path]) {
            bytes = result[selectedNode.path];
            break;
          }
        } catch {
          // try next source file
        }
      }
    }
    if (!bytes) return;
    // Sanitize the suggested filename: strip directories and any path-
    // traversal segments so a malicious entry name like "../../poison.txt"
    // can't suggest writing outside the browser's chosen download dir.
    const safeName =
      (selectedNode.path.split("/").pop() || "file").replace(/[^A-Za-z0-9._-]+/g, "_") || "file";
    const blob = new Blob([bytes as unknown as BlobPart]);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = safeName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ assets</div>
        <h1 className="section-title">Files &amp; extracted assets</h1>
        <div className="section-sub">
          Browse the unpacked APK contents. Click any file to preview it inline. Highlighted files were
          flagged by the heuristics during scan. Toggle <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>hex</code> in the toolbar to force a raw byte dump for any buffered file.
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
                  {selectedNode.bufferedInPreview === false && (
                    <span style={{ marginLeft: 6, color: "var(--dim)" }}>· too large to inline</span>
                  )}
                </span>
              )}
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              {buttonTarget && (
                <button
                  className={`iconbtn ${forceMode ? "primary" : ""}`}
                  onClick={() => {
                    // Toggle: if we're not forcing, force the opposite of natural.
                    // If we ARE forcing and clicking returns to natural, clear the override.
                    if (forceMode === buttonTarget) {
                      setForceMode(null);
                    } else if (buttonTarget === decision.natural) {
                      setForceMode(null);
                    } else {
                      setForceMode(buttonTarget);
                    }
                  }}
                  disabled={!selectedBytes}
                  title={
                    !selectedBytes
                      ? "File not buffered for preview"
                      : buttonTarget === "hex"
                        ? "Show raw hex dump"
                        : "Decode as UTF-8 text"
                  }
                >
                  <Icon name="eye" size={10} /> {buttonTarget}
                </button>
              )}
              <button
                className="iconbtn"
                onClick={onDownload}
                disabled={selectedNode?.kind === "folder" || (!selectedBytes && sourceFiles.length === 0)}
                title={selectedBytes || sourceFiles.length > 0 ? "Save raw bytes" : "File not buffered for preview"}
              >
                <Icon name="download" size={10} /> download
              </button>
            </div>
          </div>
          <div className="asset-content">
            <AssetPreview
              node={selectedNode}
              apk={data}
              bytes={selectedBytes}
              mode={activeMode}
            />
          </div>
        </div>
      </div>
    </div>
  );
};

const AssetPreview = ({
  node,
  apk,
  bytes,
  mode,
}: {
  node: FlatNode | undefined;
  apk: ApkData;
  bytes: Uint8Array | undefined;
  mode: RenderDecision["natural"];
}) => {
  if (!node) return null;

  if (mode === "folder") {
    return (
      <div style={{ color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
        — directory · {node.children?.length || 0} entries —
      </div>
    );
  }
  if (mode === "image") {
    return <ImagePreview node={node} bytes={bytes} />;
  }
  if (mode === "manifest") {
    return <pre>{apk.decodedManifestXml || "(could not decode AXML)"}</pre>;
  }
  if (mode === "hex") {
    if (!bytes) {
      return (
        <div style={{ color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
          {node.suspicious && (
            <div className="banner">
              <Icon name="alert" size={12} /> flagged: high-entropy / matches malware-related pattern · review carefully
            </div>
          )}
          kind: {node.kind} · size: {formatBytes(node.size)} · contents not buffered to the UI thread (over the preview cap).
          Use <code style={{ color: "var(--accent)" }}>download</code> after re-running the analyzer with a smaller cap, or open the APK with a dedicated reverser (jadx / radare2).
        </div>
      );
    }
    return <HexDump path={node.path} kind={node.kind} suspicious={node.suspicious} bytes={bytes} totalSize={node.size || bytes.length} />;
  }
  if (mode === "text") {
    if (!bytes) {
      return <pre style={{ color: "var(--dim)" }}>— bytes not buffered —</pre>;
    }
    return <TextPreview bytes={bytes} />;
  }

  return <pre style={{ color: "var(--dim)" }}>— no preview for {node.kind} —</pre>;
};

const ImagePreview = ({
  node,
  bytes,
}: {
  node: FlatNode;
  bytes: Uint8Array | undefined;
}) => {
  const mime = imageMime(node.path);

  const url = useMemo(() => {
    if (!bytes || !mime) return null;
    return URL.createObjectURL(new Blob([bytes as BlobPart], { type: mime }));
  }, [bytes, mime]);

  useEffect(() => {
    return () => {
      if (url) URL.revokeObjectURL(url);
    };
  }, [url]);

  if (!url) {
    return (
      <div className="asset-image-preview" style={{ minHeight: 240 }}>
        <div style={{ textAlign: "center", fontFamily: "var(--mono)", color: "var(--faint)", fontSize: 11 }}>
          <Icon name="file" size={28} />
          <div style={{ marginTop: 8 }}>{node.path}</div>
          <div style={{ color: "var(--dim)", marginTop: 4 }}>
            image preview · {formatBytes(node.size)} ·{" "}
            {bytes ? "unsupported format" : "not buffered (over the preview cap)"}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="asset-image-preview" style={{ minHeight: 240, padding: 16 }}>
      <img
        src={url}
        alt={node.path}
        style={{
          maxWidth: "100%",
          maxHeight: 480,
          imageRendering: "pixelated",
          display: "block",
          margin: "0 auto",
        }}
      />
      <div style={{ marginTop: 10, textAlign: "center", fontFamily: "var(--mono)", color: "var(--faint)", fontSize: 11 }}>
        {node.path} · {formatBytes(node.size)} · {mime}
      </div>
    </div>
  );
};

const TextPreview = ({ bytes }: { bytes: Uint8Array }) => {
  const text = useMemo(() => {
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return "(could not decode as UTF-8)";
    }
  }, [bytes]);
  return <pre style={{ color: "var(--text)", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{text}</pre>;
};

const HEX_BYTES_PER_PAGE = 1024;

const HexDump = ({
  kind,
  suspicious,
  bytes,
  totalSize,
}: {
  path: string;
  kind: string;
  suspicious?: boolean;
  bytes: Uint8Array;
  totalSize: number;
}) => {
  const [page, setPage] = useState(0);
  const start = page * HEX_BYTES_PER_PAGE;
  const end = Math.min(bytes.length, start + HEX_BYTES_PER_PAGE);
  const maxPage = Math.max(0, Math.ceil(bytes.length / HEX_BYTES_PER_PAGE) - 1);

  const lines = useMemo(() => {
    const rows: { off: string; hex: string; ascii: string }[] = [];
    for (let i = start; i < end; i += 16) {
      const rowLen = Math.min(16, end - i);
      const hexParts: string[] = [];
      let ascii = "";
      for (let j = 0; j < 16; j++) {
        if (j < rowLen) {
          const b = bytes[i + j];
          hexParts.push(b.toString(16).padStart(2, "0").toUpperCase());
          ascii += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".";
        } else {
          hexParts.push("  ");
          ascii += " ";
        }
      }
      rows.push({
        off: i.toString(16).padStart(8, "0").toUpperCase(),
        hex: hexParts.join(" "),
        ascii,
      });
    }
    return rows;
  }, [bytes, start, end]);

  return (
    <div>
      {suspicious && (
        <div className="banner">
          <Icon name="alert" size={12} /> flagged: high-entropy / matches malware-related pattern · review carefully
        </div>
      )}
      <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--dim)", marginBottom: 8, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span>
          kind: {kind} · size: {formatBytes(totalSize)} · showing bytes {start.toLocaleString()}–{end.toLocaleString()} of {bytes.length.toLocaleString()}
          {bytes.length < totalSize && (
            <span style={{ color: "var(--warning)", marginLeft: 6 }}>
              (truncated to preview cap)
            </span>
          )}
        </span>
        {maxPage > 0 && (
          <span style={{ display: "inline-flex", gap: 4 }}>
            <button
              className="iconbtn"
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              disabled={page === 0}
            >
              ← prev
            </button>
            <button
              className="iconbtn"
              onClick={() => setPage((p) => Math.min(maxPage, p + 1))}
              disabled={page >= maxPage}
            >
              next →
            </button>
          </span>
        )}
      </div>
      {lines.map((r, i) => (
        <div key={i} className="hex-line">
          <span className="off">{r.off}</span>
          <span className="bytes">{r.hex}</span>
          <span className="ascii">{r.ascii}</span>
        </div>
      ))}
    </div>
  );
};
