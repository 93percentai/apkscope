/** Hashes: SHA-1, SHA-256 (via SubtleCrypto), MD5 (small pure-TS impl). */

const HEX = "0123456789abcdef";

export function toHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    s += HEX[(b >> 4) & 0xf] + HEX[b & 0xf];
  }
  return s;
}

export function toColonHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    parts.push((HEX[(b >> 4) & 0xf] + HEX[b & 0xf]).toUpperCase());
  }
  return parts.join(":");
}

export async function sha256(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return toHex(buf);
}

export async function sha1(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-1", data as BufferSource);
  return toHex(buf);
}

/* ---------- MD5 (RFC 1321), small pure-JS impl operating on Uint8Array ---------- */
/* Output: lowercase hex string. Based on a public-domain implementation. */

function md5cycle(x: Int32Array, k: Int32Array) {
  let a = x[0], b = x[1], c = x[2], d = x[3];

  a = ff(a, b, c, d, k[0], 7, -680876936);
  d = ff(d, a, b, c, k[1], 12, -389564586);
  c = ff(c, d, a, b, k[2], 17, 606105819);
  b = ff(b, c, d, a, k[3], 22, -1044525330);
  a = ff(a, b, c, d, k[4], 7, -176418897);
  d = ff(d, a, b, c, k[5], 12, 1200080426);
  c = ff(c, d, a, b, k[6], 17, -1473231341);
  b = ff(b, c, d, a, k[7], 22, -45705983);
  a = ff(a, b, c, d, k[8], 7, 1770035416);
  d = ff(d, a, b, c, k[9], 12, -1958414417);
  c = ff(c, d, a, b, k[10], 17, -42063);
  b = ff(b, c, d, a, k[11], 22, -1990404162);
  a = ff(a, b, c, d, k[12], 7, 1804603682);
  d = ff(d, a, b, c, k[13], 12, -40341101);
  c = ff(c, d, a, b, k[14], 17, -1502002290);
  b = ff(b, c, d, a, k[15], 22, 1236535329);

  a = gg(a, b, c, d, k[1], 5, -165796510);
  d = gg(d, a, b, c, k[6], 9, -1069501632);
  c = gg(c, d, a, b, k[11], 14, 643717713);
  b = gg(b, c, d, a, k[0], 20, -373897302);
  a = gg(a, b, c, d, k[5], 5, -701558691);
  d = gg(d, a, b, c, k[10], 9, 38016083);
  c = gg(c, d, a, b, k[15], 14, -660478335);
  b = gg(b, c, d, a, k[4], 20, -405537848);
  a = gg(a, b, c, d, k[9], 5, 568446438);
  d = gg(d, a, b, c, k[14], 9, -1019803690);
  c = gg(c, d, a, b, k[3], 14, -187363961);
  b = gg(b, c, d, a, k[8], 20, 1163531501);
  a = gg(a, b, c, d, k[13], 5, -1444681467);
  d = gg(d, a, b, c, k[2], 9, -51403784);
  c = gg(c, d, a, b, k[7], 14, 1735328473);
  b = gg(b, c, d, a, k[12], 20, -1926607734);

  a = hh(a, b, c, d, k[5], 4, -378558);
  d = hh(d, a, b, c, k[8], 11, -2022574463);
  c = hh(c, d, a, b, k[11], 16, 1839030562);
  b = hh(b, c, d, a, k[14], 23, -35309556);
  a = hh(a, b, c, d, k[1], 4, -1530992060);
  d = hh(d, a, b, c, k[4], 11, 1272893353);
  c = hh(c, d, a, b, k[7], 16, -155497632);
  b = hh(b, c, d, a, k[10], 23, -1094730640);
  a = hh(a, b, c, d, k[13], 4, 681279174);
  d = hh(d, a, b, c, k[0], 11, -358537222);
  c = hh(c, d, a, b, k[3], 16, -722521979);
  b = hh(b, c, d, a, k[6], 23, 76029189);
  a = hh(a, b, c, d, k[9], 4, -640364487);
  d = hh(d, a, b, c, k[12], 11, -421815835);
  c = hh(c, d, a, b, k[15], 16, 530742520);
  b = hh(b, c, d, a, k[2], 23, -995338651);

  a = ii(a, b, c, d, k[0], 6, -198630844);
  d = ii(d, a, b, c, k[7], 10, 1126891415);
  c = ii(c, d, a, b, k[14], 15, -1416354905);
  b = ii(b, c, d, a, k[5], 21, -57434055);
  a = ii(a, b, c, d, k[12], 6, 1700485571);
  d = ii(d, a, b, c, k[3], 10, -1894986606);
  c = ii(c, d, a, b, k[10], 15, -1051523);
  b = ii(b, c, d, a, k[1], 21, -2054922799);
  a = ii(a, b, c, d, k[8], 6, 1873313359);
  d = ii(d, a, b, c, k[15], 10, -30611744);
  c = ii(c, d, a, b, k[6], 15, -1560198380);
  b = ii(b, c, d, a, k[13], 21, 1309151649);
  a = ii(a, b, c, d, k[4], 6, -145523070);
  d = ii(d, a, b, c, k[11], 10, -1120210379);
  c = ii(c, d, a, b, k[2], 15, 718787259);
  b = ii(b, c, d, a, k[9], 21, -343485551);

  x[0] = (x[0] + a) | 0;
  x[1] = (x[1] + b) | 0;
  x[2] = (x[2] + c) | 0;
  x[3] = (x[3] + d) | 0;
}

function cmn(q: number, a: number, b: number, x: number, s: number, t: number) {
  a = ((a + q) | 0) + ((x + t) | 0);
  return (((a << s) | (a >>> (32 - s))) + b) | 0;
}
function ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return cmn((b & c) | (~b & d), a, b, x, s, t);
}
function gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return cmn((b & d) | (c & ~d), a, b, x, s, t);
}
function hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return cmn(b ^ c ^ d, a, b, x, s, t);
}
function ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return cmn(c ^ (b | ~d), a, b, x, s, t);
}

function md5blk(bytes: Uint8Array, offset: number): Int32Array {
  const md5blks = new Int32Array(16);
  for (let i = 0; i < 64; i += 4) {
    md5blks[i >> 2] =
      bytes[offset + i] |
      (bytes[offset + i + 1] << 8) |
      (bytes[offset + i + 2] << 16) |
      (bytes[offset + i + 3] << 24);
  }
  return md5blks;
}

export function md5(input: Uint8Array): string {
  const state = new Int32Array([1732584193, -271733879, -1732584194, 271733878]);
  const len = input.length;
  let i = 0;
  for (; i + 64 <= len; i += 64) {
    md5cycle(state, md5blk(input, i));
  }
  // Tail
  const tail = new Uint8Array(64);
  const rem = len - i;
  tail.set(input.subarray(i, len));
  tail[rem] = 0x80;
  if (rem >= 56) {
    md5cycle(state, md5blk(tail, 0));
    tail.fill(0);
  }
  // Length in bits, little-endian, low 32 then high 32.
  const bitsLow = (len << 3) >>> 0;
  const bitsHigh = Math.floor(len / 0x20000000) >>> 0;
  tail[56] = bitsLow & 0xff;
  tail[57] = (bitsLow >>> 8) & 0xff;
  tail[58] = (bitsLow >>> 16) & 0xff;
  tail[59] = (bitsLow >>> 24) & 0xff;
  tail[60] = bitsHigh & 0xff;
  tail[61] = (bitsHigh >>> 8) & 0xff;
  tail[62] = (bitsHigh >>> 16) & 0xff;
  tail[63] = (bitsHigh >>> 24) & 0xff;
  md5cycle(state, md5blk(tail, 0));

  const out = new Uint8Array(16);
  for (let j = 0; j < 4; j++) {
    const v = state[j];
    out[j * 4] = v & 0xff;
    out[j * 4 + 1] = (v >>> 8) & 0xff;
    out[j * 4 + 2] = (v >>> 16) & 0xff;
    out[j * 4 + 3] = (v >>> 24) & 0xff;
  }
  return toHex(out);
}
