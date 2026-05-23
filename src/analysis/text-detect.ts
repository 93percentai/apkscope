/** Heuristic: does a buffer look like printable text (UTF-8/ASCII)?
 *  Used by the asset preview to decide whether a `binary`-classified file
 *  with no recognised extension is actually plain text. */
export function bufferLooksLikeText(bytes: Uint8Array): boolean {
  if (!bytes || bytes.length === 0) return false;
  const n = Math.min(bytes.length, 1024);
  let printable = 0;
  for (let i = 0; i < n; i++) {
    const c = bytes[i];
    if (c === 0) return false; // any null byte → binary
    if (c >= 0x20 && c < 0x7f) printable++;
    else if (c === 0x09 || c === 0x0a || c === 0x0d) printable++;
  }
  return printable / n >= 0.85;
}
