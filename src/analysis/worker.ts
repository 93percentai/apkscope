/// <reference lib="webworker" />

import { analyzeApk, ANALYSIS_STEPS } from "./apk";
import type { WorkerProgress } from "../types";

interface AnalyzeMessage {
  type: "analyze";
  fileName: string;
  bytes: ArrayBuffer;
}

const post = (m: WorkerProgress) => (self as DedicatedWorkerGlobalScope).postMessage(m);

(self as DedicatedWorkerGlobalScope).addEventListener("message", async (event: MessageEvent<AnalyzeMessage>) => {
  const msg = event.data;
  if (msg.type !== "analyze") return;
  try {
    const bytes = new Uint8Array(msg.bytes);
    const data = await analyzeApk(msg.fileName, bytes, (idx, label) => {
      post({ kind: "step", idx, total: ANALYSIS_STEPS.length, label });
    });
    post({ kind: "done", data });
  } catch (e) {
    post({ kind: "error", message: (e as Error).message || String(e) });
  }
});
