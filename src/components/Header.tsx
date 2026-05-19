import type { ApkData } from "../types";
import { Icon } from "./atoms";

export const Header = ({
  data,
  hasFile,
  onNewScan,
}: {
  data: ApkData | null;
  hasFile: boolean;
  onNewScan: () => void;
}) => (
  <div className="header">
    <div className="brand">
      <div className="brand-mark">A</div>
      <div>
        <span className="brand-name">apkscope</span>
        <span className="brand-version">  v0.4 · local</span>
      </div>
    </div>
    <div className="crumbs">
      {hasFile && data ? (
        <>
          <span className="crumb-sep">/</span>
          <span className="crumb file">{data.file.name}</span>
          <span className="crumb-meta">
            <span>{data.file.sizeLabel}</span>
            <span style={{ color: "var(--faint)" }}>·</span>
            <span>parsed in {data.file.parsedIn}s</span>
            <span style={{ color: "var(--faint)" }}>·</span>
            <span style={{ color: "var(--ok)" }}>● ready</span>
          </span>
        </>
      ) : (
        <>
          <span className="crumb-sep">/</span>
          <span className="crumb" style={{ color: "var(--dim)" }}>no file loaded</span>
        </>
      )}
    </div>
    <div className="header-actions">
      <button type="button" className="iconbtn" onClick={onNewScan} title="Drop a new APK">
        <Icon name="upload" size={11} /> new scan
      </button>
      <button type="button" className="iconbtn" title="Browser-only; no upload to any server">
        <Icon name="shield" size={11} /> 100% local
      </button>
    </div>
  </div>
);
