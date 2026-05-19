import { useState, type CSSProperties, type ReactNode } from "react";
import type { Severity } from "../types";

export type IconName =
  | "package"
  | "shield"
  | "cpu"
  | "layers"
  | "list"
  | "code"
  | "file"
  | "folder"
  | "alert"
  | "info"
  | "search"
  | "download"
  | "external"
  | "copy"
  | "check"
  | "chev"
  | "upload"
  | "plus"
  | "eye"
  | "key"
  | "flag"
  | "bug"
  | "cube";

const ICON_PATHS: Record<IconName, ReactNode> = {
  package: <><path d="M3 7l9 5 9-5" /><path d="M3 7l9-5 9 5v10l-9 5-9-5V7z" /><path d="M12 12v10" /></>,
  shield: <><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-4z" /></>,
  cpu: <><rect x="5" y="5" width="14" height="14" rx="1" /><path d="M9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4" /><rect x="9" y="9" width="6" height="6" /></>,
  layers: <><path d="M12 2l10 6-10 6L2 8l10-6z" /><path d="M2 14l10 6 10-6" /></>,
  list: <><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01" /></>,
  code: <><path d="M16 18l6-6-6-6M8 6l-6 6 6 6" /></>,
  file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><path d="M14 2v6h6" /></>,
  folder: <><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" /></>,
  alert: <><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></>,
  info: <><circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" /></>,
  search: <><circle cx="11" cy="11" r="7" /><path d="M21 21l-4.35-4.35" /></>,
  download: <><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="7 10 12 15 17 10" /><line x1="12" y1="15" x2="12" y2="3" /></>,
  external: <><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" /><polyline points="15 3 21 3 21 9" /><line x1="10" y1="14" x2="21" y2="3" /></>,
  copy: <><rect x="9" y="9" width="13" height="13" rx="1" /><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" /></>,
  check: <><polyline points="20 6 9 17 4 12" /></>,
  chev: <><polyline points="9 18 15 12 9 6" /></>,
  upload: <><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="17 8 12 3 7 8" /><line x1="12" y1="3" x2="12" y2="15" /></>,
  plus: <><line x1="12" y1="5" x2="12" y2="19" /><line x1="5" y1="12" x2="19" y2="12" /></>,
  eye: <><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" /><circle cx="12" cy="12" r="3" /></>,
  key: <><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" /></>,
  flag: <><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z" /><line x1="4" y1="22" x2="4" y2="15" /></>,
  bug: <><rect x="8" y="6" width="8" height="14" rx="4" /><path d="M9 2l2 3M15 2l-2 3M3 13h5M3 9h2M3 17h2M16 13h5M19 9h2M19 17h2" /></>,
  cube: <><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" /><polyline points="3.27 6.96 12 12.01 20.73 6.96" /><line x1="12" y1="22.08" x2="12" y2="12" /></>,
};

export const Icon = ({
  name,
  size = 14,
  stroke = 1.5,
  className,
  style,
}: {
  name: IconName;
  size?: number;
  stroke?: number;
  className?: string;
  style?: CSSProperties;
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth={stroke}
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
    style={style}
  >
    {ICON_PATHS[name]}
  </svg>
);

export const Badge = ({
  kind = "neutral",
  children,
}: {
  kind?: Severity | "solid-danger";
  children: ReactNode;
}) => <span className={`badge ${kind}`}>{children}</span>;

export const SevDot = ({ sev }: { sev: Severity }) => <span className={`dot-sev ${sev}`} />;

export const SEVERITY_LABEL: Record<Severity, string> = {
  danger: "HIGH",
  warn: "MED",
  info: "INFO",
  ok: "OK",
  neutral: "—",
};

export const CopyChip = ({ value, label = "COPY" }: { value: string; label?: string }) => {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className={`copy ${copied ? "ok" : ""}`}
      onClick={(e) => {
        e.stopPropagation();
        navigator.clipboard?.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }}
      title={`Copy: ${value}`}
    >
      <Icon name={copied ? "check" : "copy"} size={10} stroke={2} />
      {copied ? "COPIED" : label}
    </button>
  );
};

export function formatBytes(n: number | undefined | null): string {
  if (n == null) return "—";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}
