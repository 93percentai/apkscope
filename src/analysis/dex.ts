/**
 * DEX file parser. Implements enough of the format to give a
 * disassembly-style view of an APK without a smali decompiler.
 *
 * Implemented sections (Android Open Source Project, libdex/DexFile.h):
 *   header_item            (0x70 bytes, fixed)
 *   string_id_item[]       → string_data_item (ULEB128 utf16-size + MUTF-8)
 *   type_id_item[]         → string index
 *   proto_id_item[]        → (shorty_idx, return_type_idx, parameters_off)
 *   field_id_item[]        → (class_idx, type_idx, name_idx)
 *   method_id_item[]       → (class_idx, proto_idx, name_idx)
 *   class_def_item[]       → (class_idx, access_flags, superclass_idx, ...)
 *
 * Not implemented: code_item disassembly (smali). That requires a full
 * baksmali-equivalent decoder and is out of scope for this lite parser.
 */

export interface DexStrings {
  strings: string[];
  offsets: number[];
}

export interface DexMethod {
  className: string;   // L com/foo/Bar ;
  name: string;
  proto: string;       // "(Ljava/lang/String;)V"
}

export interface DexField {
  className: string;
  name: string;
  type: string;
}

export interface DexClass {
  type: string;             // "Lcom/foo/Bar;"
  superType: string | null; // "Ljava/lang/Object;"
  accessFlags: number;
  interfaces: string[];
}

export interface DexDisassembly {
  strings: string[];
  types: string[];
  classes: DexClass[];
  methods: DexMethod[];
  fields: DexField[];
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
  let end = off;
  while (end < buf.length && buf[end] !== 0) end++;
  const slice = buf.subarray(off, end);
  let s = "";
  for (let i = 0; i < slice.length; ) {
    const b = slice[i];
    if (b < 0x80) {
      s += String.fromCharCode(b);
      i++;
    } else if ((b & 0xe0) === 0xc0) {
      const b2 = slice[i + 1] || 0;
      s += String.fromCharCode(((b & 0x1f) << 6) | (b2 & 0x3f));
      i += 2;
    } else if ((b & 0xf0) === 0xe0) {
      const b2 = slice[i + 1] || 0;
      const b3 = slice[i + 2] || 0;
      s += String.fromCharCode(((b & 0x0f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f));
      i += 3;
    } else {
      i++;
    }
  }
  return s;
}

export function isDexMagic(buf: Uint8Array): boolean {
  if (buf.length < 8) return false;
  return buf[0] === 0x64 && buf[1] === 0x65 && buf[2] === 0x78 && buf[3] === 0x0a;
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

export function parseDex(buf: Uint8Array, max = 80000): DexDisassembly {
  if (!isDexMagic(buf) || buf.length < 0x70) {
    return { strings: [], types: [], classes: [], methods: [], fields: [] };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  const stringIdsSize = dv.getUint32(0x38, true);
  const stringIdsOff = dv.getUint32(0x3c, true);
  const typeIdsSize = dv.getUint32(0x40, true);
  const typeIdsOff = dv.getUint32(0x44, true);
  const protoIdsSize = dv.getUint32(0x48, true);
  const protoIdsOff = dv.getUint32(0x4c, true);
  const fieldIdsSize = dv.getUint32(0x50, true);
  const fieldIdsOff = dv.getUint32(0x54, true);
  const methodIdsSize = dv.getUint32(0x58, true);
  const methodIdsOff = dv.getUint32(0x5c, true);
  const classDefsSize = dv.getUint32(0x60, true);
  const classDefsOff = dv.getUint32(0x64, true);

  /* Strings */
  const stringCount = Math.min(stringIdsSize, max);
  const strings: string[] = new Array(stringCount);
  for (let i = 0; i < stringCount; i++) {
    const dataOff = dv.getUint32(stringIdsOff + i * 4, true);
    if (dataOff >= buf.length) { strings[i] = ""; continue; }
    const { next } = readULEB128(buf, dataOff);
    strings[i] = decodeMutf8(buf, next);
  }

  /* Types */
  const typeCount = Math.min(typeIdsSize, max);
  const types: string[] = new Array(typeCount);
  for (let i = 0; i < typeCount; i++) {
    const sIdx = dv.getUint32(typeIdsOff + i * 4, true);
    types[i] = strings[sIdx] || "";
  }

  /* Proto strings (return type + params) */
  const protoCount = Math.min(protoIdsSize, max);
  const protos: string[] = new Array(protoCount);
  for (let i = 0; i < protoCount; i++) {
    const base = protoIdsOff + i * 12;
    const returnTypeIdx = dv.getUint32(base + 4, true);
    const parametersOff = dv.getUint32(base + 8, true);
    let params = "";
    if (parametersOff !== 0 && parametersOff + 4 <= buf.length) {
      const size = dv.getUint32(parametersOff, true);
      for (let j = 0; j < size && j < 32; j++) {
        const tIdx = dv.getUint16(parametersOff + 4 + j * 2, true);
        params += types[tIdx] || "";
      }
    }
    protos[i] = `(${params})${types[returnTypeIdx] || ""}`;
  }

  /* Fields */
  const fieldCount = Math.min(fieldIdsSize, max);
  const fields: DexField[] = new Array(fieldCount);
  for (let i = 0; i < fieldCount; i++) {
    const base = fieldIdsOff + i * 8;
    const classIdx = dv.getUint16(base, true);
    const typeIdx = dv.getUint16(base + 2, true);
    const nameIdx = dv.getUint32(base + 4, true);
    fields[i] = {
      className: types[classIdx] || "",
      type: types[typeIdx] || "",
      name: strings[nameIdx] || "",
    };
  }

  /* Methods */
  const methodCount = Math.min(methodIdsSize, max);
  const methods: DexMethod[] = new Array(methodCount);
  for (let i = 0; i < methodCount; i++) {
    const base = methodIdsOff + i * 8;
    const classIdx = dv.getUint16(base, true);
    const protoIdx = dv.getUint16(base + 2, true);
    const nameIdx = dv.getUint32(base + 4, true);
    methods[i] = {
      className: types[classIdx] || "",
      name: strings[nameIdx] || "",
      proto: protos[protoIdx] || "()V",
    };
  }

  /* Class defs */
  const classCount = Math.min(classDefsSize, max);
  const classes: DexClass[] = new Array(classCount);
  for (let i = 0; i < classCount; i++) {
    const base = classDefsOff + i * 32;
    const classIdx = dv.getUint32(base, true);
    const accessFlags = dv.getUint32(base + 4, true);
    const superclassIdx = dv.getUint32(base + 8, true);
    const interfacesOff = dv.getUint32(base + 12, true);
    const interfaces: string[] = [];
    if (interfacesOff !== 0 && interfacesOff + 4 <= buf.length) {
      const size = dv.getUint32(interfacesOff, true);
      for (let j = 0; j < size && j < 32; j++) {
        const tIdx = dv.getUint16(interfacesOff + 4 + j * 2, true);
        interfaces.push(types[tIdx] || "");
      }
    }
    classes[i] = {
      type: types[classIdx] || "",
      superType: superclassIdx === 0xffffffff ? null : types[superclassIdx] || null,
      accessFlags,
      interfaces,
    };
  }

  return { strings, types, classes, methods, fields };
}

/** Pretty-print a class definition header in a smali-flavoured form. */
export function classHeader(c: DexClass): string {
  const flags: string[] = [];
  if (c.accessFlags & 0x0001) flags.push("public");
  if (c.accessFlags & 0x0002) flags.push("private");
  if (c.accessFlags & 0x0004) flags.push("protected");
  if (c.accessFlags & 0x0008) flags.push("static");
  if (c.accessFlags & 0x0010) flags.push("final");
  if (c.accessFlags & 0x0200) flags.push("interface");
  if (c.accessFlags & 0x0400) flags.push("abstract");
  if (c.accessFlags & 0x2000) flags.push("annotation");
  if (c.accessFlags & 0x4000) flags.push("enum");
  return `.class ${flags.join(" ")} ${c.type}\n.super ${c.superType ?? "Ljava/lang/Object;"}${
    c.interfaces.length ? "\n.implements " + c.interfaces.join(", ") : ""
  }`;
}
