import type { ApkData, Severity } from "../types";
import { androidVersionFor } from "../analysis/sdk";
import { Badge, CopyChip, Icon, SevDot, formatBytes } from "./atoms";

const formatSdk = (api: number): { api: string; name: string | null } => {
  if (!api || api < 1) return { api: "?", name: null };
  return { api: String(api), name: androidVersionFor(api) };
};

const formatBuildTime = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  } catch {
    return iso;
  }
};

const VerdictTile = ({
  label,
  value,
  sub,
  sev,
}: {
  label: string;
  value: string;
  sub?: string | null;
  sev: Severity;
}) => (
  <div className="kv">
    <div className="kv-k" style={{ display: "flex", alignItems: "center", gap: 6 }}>
      <SevDot sev={sev} />
      <span>{label}</span>
    </div>
    <div className="kv-v" style={{ fontFamily: "var(--sans)", fontSize: 14, fontWeight: 500 }}>{value}</div>
    {sub && (
      <div style={{ fontFamily: "var(--mono)", fontSize: 10.5, color: "var(--dim)" }}>{sub}</div>
    )}
  </div>
);

export const Overview = ({ data }: { data: ApkData }) => {
  const { manifest, hashes, architecture, googlePlayServices, integrity, obfuscation, splits, signing } = data;
  const playUrl = `https://play.google.com/store/apps/details?id=${encodeURIComponent(manifest.package)}`;
  const vtUrl = `https://www.virustotal.com/gui/file/${hashes.sha256}`;
  const apkmirrorUrl = `https://www.apkmirror.com/?s=${encodeURIComponent(manifest.package)}`;
  const observatoryUrl = `https://androidobservatory.org/?q=${hashes.sha256}`;

  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ overview</div>
        <h1 className="section-title">{manifest.applicationLabel || manifest.package || "—"}</h1>
        <div className="section-sub" style={{ fontFamily: "var(--mono)", color: "var(--muted)" }}>
          {manifest.package || "(no package)"} · {manifest.versionName || "?"} ({manifest.versionCode})
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span className="dot" /> Package identity</div>
        <div className="kv-grid">
          <div className="kv">
            <div className="kv-k">Package name</div>
            <div className="kv-v">
              {manifest.package || "—"}
              {manifest.package && <CopyChip value={manifest.package} />}
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Version</div>
            <div className="kv-v">{manifest.versionName || "—"} <span style={{ color: "var(--faint)" }}>·</span> code {manifest.versionCode}</div>
          </div>
          <div className="kv">
            <div className="kv-k">Application label</div>
            <div className="kv-v">{manifest.applicationLabel || "—"}</div>
          </div>
          <div className="kv">
            <div className="kv-k">Main activity</div>
            <div className="kv-v">{manifest.mainActivity || "(none)"}</div>
          </div>
          <div className="kv">
            <div className="kv-k">SDK target / min / compile</div>
            <div className="kv-v" style={{ display: "block" }}>
              <div className="kv-v flex" style={{ marginBottom: 4 }}>
                <span>
                  target {formatSdk(manifest.targetSdk).api}
                  {formatSdk(manifest.targetSdk).name && (
                    <span style={{ color: "var(--muted)" }}> · {formatSdk(manifest.targetSdk).name}</span>
                  )}
                </span>
                {manifest.targetSdk > 0 && manifest.targetSdk < 33 && (
                  <Badge kind="warn">target&lt;33 · play minimum</Badge>
                )}
              </div>
              <div style={{ color: "var(--muted)", fontSize: 11.5 }}>
                min {formatSdk(manifest.minSdk).api}
                {formatSdk(manifest.minSdk).name && ` · ${formatSdk(manifest.minSdk).name}`}
                {" · "}compile {formatSdk(manifest.compileSdk).api}
                {formatSdk(manifest.compileSdk).name && ` · ${formatSdk(manifest.compileSdk).name}`}
              </div>
            </div>
          </div>
          {manifest.buildTime && (
            <div className="kv">
              <div className="kv-k">Build time</div>
              <div className="kv-v" style={{ display: "block" }}>
                <div>{formatBuildTime(manifest.buildTime.zipMtime)}</div>
                <div style={{ color: "var(--muted)", fontSize: 11 }}>
                  {manifest.buildTime.zipMtime
                    ? "from newest ZIP entry mtime"
                    : "no ZIP timestamp"}
                  {manifest.buildTime.manifestBuildDate && (
                    <> · MANIFEST.MF Build-Date: {manifest.buildTime.manifestBuildDate}</>
                  )}
                  {manifest.buildTime.manifestCreatedBy && (
                    <> · {manifest.buildTime.manifestCreatedBy}</>
                  )}
                </div>
              </div>
            </div>
          )}
          <div className="kv">
            <div className="kv-k">Architecture (abis)</div>
            <div className="kv-v flex">
              {architecture.abis.length === 0 && <span style={{ color: "var(--faint)" }}>none</span>}
              {architecture.abis.map((a) => (
                <Badge key={a} kind={a === architecture.primary ? "info" : "neutral"}>{a}</Badge>
              ))}
              <span style={{ color: "var(--faint)" }}>· {architecture.nativeLibCount} .so</span>
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Debuggable</div>
            <div className="kv-v flex">
              <Badge kind={manifest.debuggable ? "danger" : "ok"}>
                {manifest.debuggable ? "true" : "false"}
              </Badge>
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Cleartext traffic</div>
            <div className="kv-v flex">
              <Badge kind={manifest.usesCleartextTraffic ? "warn" : "ok"}>
                {manifest.usesCleartextTraffic ? "allowed" : "blocked"}
              </Badge>
              {manifest.networkSecurityConfig && (
                <span style={{ color: "var(--dim)", fontSize: 11 }}>from {manifest.networkSecurityConfig}</span>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span className="dot" /> Hashes &amp; references</div>
        <div className="kv-grid">
          <div className="kv">
            <div className="kv-k">SHA-256</div>
            <div className="kv-v">{hashes.sha256}<CopyChip value={hashes.sha256} /></div>
          </div>
          <div className="kv">
            <div className="kv-k">SHA-1</div>
            <div className="kv-v">{hashes.sha1}<CopyChip value={hashes.sha1} /></div>
          </div>
          <div className="kv">
            <div className="kv-k">MD5</div>
            <div className="kv-v">{hashes.md5}<CopyChip value={hashes.md5} /></div>
          </div>
          <div className="kv">
            <div className="kv-k">Size on disk</div>
            <div className="kv-v">
              {formatBytes(hashes.fileSize)}{" "}
              <span style={{ color: "var(--faint)" }}>· {hashes.fileSize.toLocaleString()} bytes</span>
            </div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, padding: 14, borderTop: "1px solid var(--border)", flexWrap: "wrap" }}>
          <a className="iconbtn" href={playUrl} target="_blank" rel="noreferrer">
            <Icon name="external" size={11} /> open in google play
          </a>
          <a className="iconbtn" href={vtUrl} target="_blank" rel="noreferrer">
            <Icon name="external" size={11} /> lookup on virustotal
          </a>
          <a className="iconbtn" href={apkmirrorUrl} target="_blank" rel="noreferrer">
            <Icon name="external" size={11} /> search apkmirror
          </a>
          <a className="iconbtn" href={observatoryUrl} target="_blank" rel="noreferrer">
            <Icon name="external" size={11} /> android observatory
          </a>
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span className="dot" /> Quick read</div>
        <div className="kv-grid">
          <VerdictTile
            label="Signed"
            value={signing.signed ? "yes · " + (signing.schemes.join("+") || "v1") : "no"}
            sub={signing.googlePlaySigned ? "signed via Play App Signing" : signing.signed ? "self-signed · not play app signing" : "no signature block found"}
            sev={signing.signed ? (signing.googlePlaySigned ? "ok" : "warn") : "danger"}
          />
          <VerdictTile
            label="Splits"
            value={splits.isBase && splits.missingSplits.length ? "base only" : "complete"}
            sub={splits.missingSplits.length ? `${splits.missingSplits.length} split(s) missing` : "all required splits present"}
            sev={splits.missingSplits.length ? "warn" : "ok"}
          />
          <VerdictTile
            label="Google Play Services"
            value={googlePlayServices.detected ? "required" : "not used"}
            sub={`${googlePlayServices.components.length} GMS components linked`}
            sev={googlePlayServices.detected ? "info" : "neutral"}
          />
          <VerdictTile
            label="Play Integrity / SafetyNet"
            value={
              integrity.playIntegrity.detected
                ? "Play Integrity"
                : integrity.safetynet.detected
                  ? "SafetyNet (deprecated)"
                  : "none"
            }
            sub={
              integrity.safetynet.detected && !integrity.playIntegrity.detected
                ? "still on deprecated SafetyNet API"
                : "—"
            }
            sev={integrity.playIntegrity.detected ? "ok" : integrity.safetynet.detected ? "warn" : "neutral"}
          />
          <VerdictTile
            label="Obfuscation"
            value={obfuscation.detected ? `detected · ${obfuscation.confidence}` : "none detected"}
            sub={obfuscation.packer || "—"}
            sev={obfuscation.detected ? "warn" : "ok"}
          />
          <VerdictTile
            label="Packer"
            value={obfuscation.packer ? "yes" : "no"}
            sub={obfuscation.packer ? "static analysis will be partial until unpacked" : "—"}
            sev={obfuscation.packer ? "danger" : "ok"}
          />
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span className="dot" /> Build &amp; format</div>
        <div className="kv-grid">
          <div className="kv">
            <div className="kv-k">Container format</div>
            <div className="kv-v">
              {data.file.name?.toLowerCase().endsWith(".apks") ? "APKS bundle"
                : data.file.name?.toLowerCase().endsWith(".xapk") ? "XAPK bundle"
                : data.file.name?.toLowerCase().endsWith(".apkm") ? "APKM bundle"
                : data.file.name?.toLowerCase().endsWith(".aab") ? "AAB (Android App Bundle)"
                : "APK"}
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Splits</div>
            <div className="kv-v" style={{ display: "block" }}>
              <div>
                {splits.presentSplits.length} present
                {splits.missingSplits.length > 0 && (
                  <> · <span style={{ color: "var(--warning)" }}>{splits.missingSplits.length} missing</span></>
                )}
              </div>
              {splits.presentSplits.length > 0 && (
                <div style={{ color: "var(--muted)", fontSize: 11, marginTop: 2 }}>
                  {splits.presentSplits.join(", ")}
                </div>
              )}
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Native code</div>
            <div className="kv-v">
              {architecture.hasNativeCode
                ? `${architecture.nativeLibCount} .so across ${architecture.abis.length} ABI${architecture.abis.length === 1 ? "" : "s"}`
                : "none"}
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Parsed in</div>
            <div className="kv-v">{data.file.parsedIn}s</div>
          </div>
          <div className="kv">
            <div className="kv-k">Build time</div>
            <div className="kv-v">
              {manifest.buildTime?.zipMtime
                ? formatBuildTime(manifest.buildTime.zipMtime)
                : <span style={{ color: "var(--faint)" }}>not available</span>}
            </div>
          </div>
          <div className="kv">
            <div className="kv-k">Application class</div>
            <div className="kv-v">
              {manifest.applicationName || <span style={{ color: "var(--faint)" }}>default android.app.Application</span>}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
