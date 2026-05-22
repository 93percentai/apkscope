/// <reference lib="webworker" />

import { analyzeApk, ANALYSIS_STEPS, type NamedBytes } from "./apk";
import type { WorkerProgress } from "../types";

interface AnalyzeMessageSingle {
  type: "analyze";
  fileName: string;
  bytes: ArrayBuffer;
}

interface AnalyzeMessageMulti {
  type: "analyze";
  fileName: string;
  files: { name: string; bytes: ArrayBuffer }[];
}

type AnalyzeMessage = AnalyzeMessageSingle | AnalyzeMessageMulti;

const post = (m: WorkerProgress) => (self as DedicatedWorkerGlobalScope).postMessage(m);

(self as DedicatedWorkerGlobalScope).addEventListener(
  "message",
  async (event: MessageEvent<AnalyzeMessage>) => {
    const msg = event.data;
    if (msg.type !== "analyze") return;
    try {
      let input: Uint8Array | NamedBytes[];
      if ("files" in msg) {
        input = msg.files.map((f) => ({ name: f.name, bytes: new Uint8Array(f.bytes) }));
      } else {
        input = new Uint8Array(msg.bytes);
      }
      const data = await analyzeApk(msg.fileName, input, (idx, label) => {
        post({ kind: "step", idx, total: ANALYSIS_STEPS.length, label });
      });
      post({ kind: "done", data });
    } catch (e) {
      post({ kind: "error", message: (e as Error).message || String(e) });
    }
  },
);
