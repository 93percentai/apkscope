import type { ApkData } from "../types";
import { CopyChip, SevDot } from "./atoms";

export const Signing = ({ data }: { data: ApkData }) => {
  const s = data.signing;
  return (
    <div>
      <div className="section-head">
        <div className="section-eyebrow">/ signing</div>
        <h1 className="section-title">Signing &amp; certificates</h1>
        <div className="section-sub">
          APK Signature Scheme verification and signer certificate inspection.
          A Google-Play-signed package is one whose signing key is held by Google's Play App Signing service — that is different from being merely <em>distributed</em> on Play.
        </div>
      </div>

      <div className="sig-strip" style={{ marginBottom: 16 }}>
        <div className="sig-card">
          <span className="l">Signed</span>
          <span className="v">
            <SevDot sev={s.signed ? "ok" : "danger"} /> {s.signed ? "Yes" : "No"}
          </span>
          <span className="sub">schemes: {s.schemes.join(" · ") || "—"}</span>
        </div>
        <div className="sig-card">
          <span className="l">Play App Signing</span>
          <span className="v">
            <SevDot sev={s.googlePlaySigned ? "ok" : "warn"} /> {s.googlePlaySigned ? "Yes" : "No"}
          </span>
          <span className="sub">{s.googlePlaySigned ? "cert held by Google's Play key store" : "cert was not rotated through Google's Play key"}</span>
        </div>
        <div className="sig-card">
          <span className="l">Key algorithm</span>
          <span className="v">{s.signer.keyAlgorithm || "—"}</span>
          <span className="sub">{s.signer.sigAlgorithm || "—"}</span>
        </div>
        <div className="sig-card">
          <span className="l">Validity</span>
          <span className="v">
            {(s.signer.validFrom || "—").split("-")[0]} → {(s.signer.validUntil || "—").split("-")[0]}
          </span>
          <span className="sub">{s.signer.validFrom || "—"} → {s.signer.validUntil || "—"}</span>
        </div>
      </div>

      {!s.signed ? (
        <div className="banner danger" style={{ marginBottom: 16 }}>
          No signature block was found in the APK. The package is unsigned and cannot be installed on a real Android device.
        </div>
      ) : null}

      <div className="card">
        <div className="card-head"><span className="dot" /> Certificate subject</div>
        <div className="kv-grid">
          <div className="kv"><div className="kv-k">CN — common name</div><div className="kv-v">{s.signer.cn || "—"}</div></div>
          <div className="kv"><div className="kv-k">O — organization</div><div className="kv-v">{s.signer.o || "—"}</div></div>
          <div className="kv"><div className="kv-k">OU — unit</div><div className="kv-v">{s.signer.ou || "—"}</div></div>
          <div className="kv"><div className="kv-k">L · ST · C</div><div className="kv-v">{s.signer.l || "—"} · {s.signer.st || "—"} · {s.signer.c || "—"}</div></div>
          <div className="kv"><div className="kv-k">Serial</div><div className="kv-v">{s.signer.serialNumber || "—"}</div></div>
          <div className="kv">
            <div className="kv-k">Cert SHA-256</div>
            <div className="kv-v">{s.signer.certSha256 || "—"}{s.signer.certSha256 && <CopyChip value={s.signer.certSha256} />}</div>
          </div>
          <div className="kv">
            <div className="kv-k">Fingerprint (SHA-1 short)</div>
            <div className="kv-v">{s.signer.certFingerprint || "—"}{s.signer.certFingerprint && <CopyChip value={s.signer.certFingerprint} />}</div>
          </div>
          <div className="kv"><div className="kv-k">Valid from / until</div><div className="kv-v">{s.signer.validFrom || "—"} → {s.signer.validUntil || "—"}</div></div>
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span className="dot" /> Auto notes</div>
        <div className="card-body" style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--muted)", lineHeight: 1.7 }}>
          {s.notes.length === 0 && <span style={{ color: "var(--dim)" }}>— no notes —</span>}
          {s.notes.map((n, i) => (
            <div key={i}>— {n}</div>
          ))}
        </div>
      </div>
    </div>
  );
};
