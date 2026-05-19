/**
 * DEX file parser — extracts the string_ids string table.
 *
 * The DEX header is a fixed 0x70-byte block at offset 0 (header_item).
 *   magic[8] checksum[4] signature[20] file_size[4] header_size[4] endian_tag[4]
 *   link_size[4] link_off[4]
 *   map_off[4]
 *   string_ids_size[4]  // at offset 0x38
 *   string_ids_off[4]   // at offset 0x3C
 *   type_ids_size[4]    // 0x40
 *   ...
 *
 * Each string_id_item is a u32 string_data_off pointing to a string_data_item:
 *   uleb128 utf16_size
 *   ubyte[]  MUTF-8 string data (null-terminated)
 */

export interface DexStrings {
  strings: string[];
  /** Map index → byte offset (for "off" display). */
  offsets: number[];
}

function readULEB128(buf: Uint8Array, off: number): { value: number; next: number } {
  let value = 0;
  let shift = 0;
  let p = off;
  for (;;) {
    const b = buf[p++];
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
    if (shift > 28) break;
  }
  return { value, next: p };
}

function decodeMutf8(buf: Uint8Array, off: number): string {
  // Read bytes until null terminator, then decode MUTF-8.
  let end = off;
  while (end < buf.length && buf[end] !== 0) end++;
  const slice = buf.subarray(off, end);

  // MUTF-8 differs from standard UTF-8: it encodes the supplementary
  // characters as surrogate pairs in CESU-8, and encodes U+0000 as
  // C0 80. For our purposes (printable strings), TextDecoder works
  // for the common case; we fall back to a manual loop for any 0xC0 0x80 sequences.
  // We'll do a single-pass manual decode.
  let s = "";
  for (let i = 0; i < slice.length; ) {
    const b = slice[i];
    if (b < 0x80) {
      s += String.fromCharCode(b);
      i++;
    } else if ((b & 0xe0) === 0xc0) {
      const b2 = slice[i + 1] || 0;
      const code = ((b & 0x1f) << 6) | (b2 & 0x3f);
      s += String.fromCharCode(code);
      i += 2;
    } else if ((b & 0xf0) === 0xe0) {
      const b2 = slice[i + 1] || 0;
      const b3 = slice[i + 2] || 0;
      const code = ((b & 0x0f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      s += String.fromCharCode(code);
      i += 3;
    } else {
      // Skip malformed.
      i++;
    }
  }
  return s;
}

export function isDexMagic(buf: Uint8Array): boolean {
  if (buf.length < 8) return false;
  // "dex\n" then a 3-digit version then NUL.
  return (
    buf[0] === 0x64 &&
    buf[1] === 0x65 &&
    buf[2] === 0x78 &&
    buf[3] === 0x0a
  );
}

export function parseDexStrings(buf: Uint8Array, max = 50000): DexStrings {
  if (!isDexMagic(buf) || buf.length < 0x70) {
    return { strings: [], offsets: [] };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const stringIdsSize = dv.getUint32(0x38, true);
  const stringIdsOff = dv.getUint32(0x3c, true);

  const n = Math.min(stringIdsSize, max);
  const strings: string[] = new Array(n);
  const offsets: number[] = new Array(n);

  for (let i = 0; i < n; i++) {
    const idOff = stringIdsOff + i * 4;
    if (idOff + 4 > buf.length) break;
    const dataOff = dv.getUint32(idOff, true);
    if (dataOff >= buf.length) {
      strings[i] = "";
      offsets[i] = 0;
      continue;
    }
    const { next } = readULEB128(buf, dataOff);
    strings[i] = decodeMutf8(buf, next);
    offsets[i] = next;
  }

  return { strings, offsets };
}
