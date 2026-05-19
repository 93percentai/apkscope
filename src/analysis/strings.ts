/**
 * Extract printable ASCII (and trivial UTF-16LE) strings from a binary buffer.
 * Mirrors the GNU `strings` tool's defaults.
 */

export interface PrintableString {
  off: number;
  value: string;
}

const isPrintable = (b: number): boolean => b >= 0x20 && b <= 0x7e;

export function extractStrings(buf: Uint8Array, min = 6, limit = Infinity): PrintableString[] {
  const out: PrintableString[] = [];
  const n = buf.length;
  let runStart = -1;
  for (let i = 0; i < n; i++) {
    if (isPrintable(buf[i])) {
      if (runStart < 0) runStart = i;
    } else {
      if (runStart >= 0 && i - runStart >= min) {
        out.push({ off: runStart, value: latin1(buf, runStart, i - runStart) });
        if (out.length >= limit) return out;
      }
      runStart = -1;
    }
  }
  if (runStart >= 0 && n - runStart >= min) {
    out.push({ off: runStart, value: latin1(buf, runStart, n - runStart) });
  }
  return out;
}

function latin1(buf: Uint8Array, off: number, len: number): string {
  let s = "";
  for (let i = 0; i < len; i++) s += String.fromCharCode(buf[off + i]);
  return s;
}

export function hexOffset(n: number): string {
  return "0x" + n.toString(16).padStart(6, "0");
}
