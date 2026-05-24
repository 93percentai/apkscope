import { useEffect, useRef, useState } from "react";
import type { ApkData, WorkerProgress } from "../types";
import { ANALYSIS_STEPS } from "../analysis/apk";
import { Icon } from "./atoms";

interface DropZoneProps {
  canClose: boolean;
  onClose: () => void;
  onDone: (data: ApkData, sourceFiles: File[]) => void;
}

interface LogLine {
  ts: string;
  label: string;
  done: boolean;
}

const now = (): string => {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
};

export const DropZone = ({ canClose, onClose, onDone }: DropZoneProps) => {
  const [dragging, setDragging] = useState(false);
  const [parsing, setParsing] = useState(false);
  const [progress, setProgress] = useState(0);
  const [step, setStep] = useState(-1);
  const [log, setLog] = useState<LogLine[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const workerRef = useRef<Worker | null>(null);

  useEffect(() => () => workerRef.current?.terminate(), []);

  const start = async (files: File[]) => {
    if (files.length === 0) return;
    setParsing(true);
    setErrorMsg(null);
    setProgress(0);
    setStep(-1);
    setLog([]);

    // Read every file in parallel.
    const payloads = await Promise.all(
      files.map(async (f) => ({ name: f.name, bytes: await f.arrayBuffer() })),
    );

    const worker = new Worker(new URL("../analysis/worker.ts", import.meta.url), {
      type: "module",
    });
    workerRef.current = worker;

    worker.onmessage = (event: MessageEvent<WorkerProgress>) => {
      const msg = event.data;
      if (msg.kind === "step") {
        setStep(msg.idx);
        setProgress(Math.min(100, Math.round(((msg.idx + 1) / msg.total) * 100)));
        setLog((prev) => {
          const next = prev.map((l) => ({ ...l, done: true }));
          next.push({ ts: now(), label: msg.label, done: false });
          return next;
        });
      } else if (msg.kind === "done") {
        setProgress(100);
        setLog((prev) => prev.map((l) => ({ ...l, done: true })));
        setTimeout(() => {
          worker.terminate();
          workerRef.current = null;
          onDone(msg.data, files);
        }, 250);
      } else if (msg.kind === "error") {
        setErrorMsg(msg.message);
        worker.terminate();
        workerRef.current = null;
      }
    };

    worker.onerror = (e) => {
      setErrorMsg(e.message || "Worker crashed");
      worker.terminate();
      workerRef.current = null;
    };

    // Single-file: send the legacy message shape (keeps the worker code path
    // identical to what it used to be). Multiple files: send the array form so
    // the orchestrator packs them into a synthetic .apks container.
    if (payloads.length === 1) {
      const { name, bytes } = payloads[0];
      worker.postMessage({ type: "analyze", fileName: name, bytes }, [bytes]);
    } else {
      const transfer = payloads.map((p) => p.bytes);
      worker.postMessage(
        {
          type: "analyze",
          fileName: `${payloads.length}-file-split-set`,
          files: payloads,
        },
        transfer,
      );
    }
  };

  const onPickFiles = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    await start(Array.from(list));
  };

  if (parsing) {
    return (
      <div className="drop-overlay">
        <div className="progress-card">
          <div className="progress-row">
            <span className="l">
              <span className="spinner" style={{ marginRight: 8, verticalAlign: -1 }} />
              {errorMsg ? "analysis failed" : "analyzing apk"}
            </span>
            <span className="r">{progress}%</span>
          </div>
          <div className="progress-bar">
            <div className="progress-fill" style={{ width: progress + "%" }} />
          </div>
          <div className="progress-log">
            {[...log].reverse().map((l, i) => (
              <div key={log.length - i} className={`ln ${l.done ? "done" : "active"}`}>
                <span className="ts">{l.ts}</span>
                <span className="msg">[{l.done ? "OK " : "···"}] {l.label}</span>
              </div>
            ))}
            {errorMsg && (
              <div className="ln" style={{ color: "var(--danger)" }}>
                <span className="ts">{now()}</span>
                <span className="msg">[ERR] {errorMsg}</span>
              </div>
            )}
            {step < 0 && log.length === 0 && !errorMsg && (
              <div className="ln active">
                <span className="ts">{now()}</span>
                <span className="msg">[···] spinning up analyzer worker…</span>
              </div>
            )}
          </div>
          {errorMsg && (
            <div style={{ marginTop: 14, display: "flex", gap: 8 }}>
              <button
                className="iconbtn"
                onClick={() => {
                  setParsing(false);
                  setErrorMsg(null);
                  workerRef.current?.terminate();
                  workerRef.current = null;
                }}
              >
                back
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="drop-overlay">
      <div
        className={`drop-card ${dragging ? "dragging" : ""}`}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const files = Array.from(e.dataTransfer.files || []);
          if (files.length > 0) start(files);
        }}
      >
        <span className="drop-corner tl" />
        <span className="drop-corner tr" />
        <span className="drop-corner bl" />
        <span className="drop-corner br" />

        <div className="drop-icon">
          <Icon name="cube" size={42} stroke={1.2} />
        </div>
        <div className="drop-title">Drop an APK to inspect</div>
        <div className="drop-sub">
          Everything runs in your browser. The file never leaves this tab — parsing, YARA scan,
          hash computation, and unpacking happen locally in a Web Worker.
        </div>
        <div className="drop-btn-row">
          <button className="iconbtn primary" onClick={() => fileInput.current?.click()}>
            <Icon name="upload" size={11} /> Choose file
          </button>
          {canClose && (
            <button className="iconbtn" onClick={onClose}>
              cancel
            </button>
          )}
        </div>
        <input
          ref={fileInput}
          type="file"
          multiple
          accept=".apk,.apks,.apkm,.aab,.xapk,application/vnd.android.package-archive"
          style={{ display: "none" }}
          onChange={(e) => onPickFiles(e.target.files)}
        />

        <div className="drop-help">
          <div><span className="k">Supported:</span> .apk · .apks · .apkm · .xapk · .aab (detected, not parsed)</div>
          <div><span className="k">Multi-split:</span> drop or pick base.apk + split_config.*.apk together for a combined report</div>
          <div><span className="k">Engines:</span> fflate (unzip) · axml (manifest) · dex (strings/types/methods) · yara-lite · subtle-crypto</div>
          <div><span className="k">Build:</span> {`${new Date().getFullYear()}.${String(new Date().getMonth() + 1).padStart(2, "0")}.${String(new Date().getDate()).padStart(2, "0")}`} · pipeline steps {ANALYSIS_STEPS.length}</div>
        </div>
      </div>
    </div>
  );
};
