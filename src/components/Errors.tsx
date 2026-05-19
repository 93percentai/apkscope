import type { ApkData } from "../types";
import { Badge, Icon } from "./atoms";

export const Errors = ({ data }: { data: ApkData }) => (
  <div>
    <div className="section-head">
      <div className="section-eyebrow">/ issues</div>
      <h1 className="section-title">Issues &amp; warnings</h1>
      <div className="section-sub">
        Problems encountered during parsing or notes about the input. These are about <em>the analysis</em>,
        not the app's behavior — for behavioral findings see YARA matches.
      </div>
    </div>

    <div className="card">
      <div className="card-head"><span className="dot" /> {data.errors.length} item(s)</div>
      <div>
        {data.errors.length === 0 && (
          <div style={{ padding: 32, textAlign: "center", color: "var(--dim)", fontFamily: "var(--mono)", fontSize: 12 }}>
            — no issues recorded —
          </div>
        )}
        {data.errors.map((e, i) => (
          <div key={i} className="error-row">
            <div className={`error-icon ${e.icon}`}>
              <Icon name={e.icon === "info" ? "info" : "alert"} size={18} />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <span className="error-title">{e.title}</span>
                <Badge kind={e.severity === "warn" ? "warn" : e.severity === "danger" ? "danger" : "info"}>
                  {e.severity}
                </Badge>
              </div>
              <div className="error-detail" style={{ whiteSpace: "pre-wrap" }}>{e.detail}</div>
            </div>
            <div>
              <button className="iconbtn">dismiss</button>
            </div>
          </div>
        ))}
      </div>
    </div>

    <div className="card">
      <div className="card-head"><span className="dot" /> What's next</div>
      <div className="card-body" style={{ color: "var(--muted)", fontSize: 13, lineHeight: 1.65 }}>
        <ul style={{ margin: 0, paddingLeft: 22 }}>
          <li>Re-run with all split APKs together to resolve any configuration-splits warning.</li>
          <li>If a packer was detected, pipe the unpacked dex through <code style={{ color: "var(--accent)", fontFamily: "var(--mono)" }}>FART</code> or a memory-dump tool to bypass it and re-run static analysis on the real classes.</li>
          <li>Cross-check the SHA-256 against VirusTotal and Koodous before drawing conclusions — many YARA matches are ambiguous on their own.</li>
        </ul>
      </div>
    </div>
  </div>
);
