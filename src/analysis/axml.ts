/**
 * Android binary XML (AXML) decoder.
 *
 * Spec references (Android Open Source Project, ResourceTypes.h):
 *  - RES_STRING_POOL_TYPE = 0x0001
 *  - RES_XML_TYPE         = 0x0003
 *  - RES_XML_START_NAMESPACE_TYPE = 0x0100
 *  - RES_XML_END_NAMESPACE_TYPE   = 0x0101
 *  - RES_XML_START_ELEMENT_TYPE   = 0x0102
 *  - RES_XML_END_ELEMENT_TYPE     = 0x0103
 *  - RES_XML_CDATA_TYPE           = 0x0104
 *  - RES_XML_RESOURCE_MAP_TYPE    = 0x0180
 *
 * Strings are either UTF-16LE or UTF-8 depending on a flag in the string pool header.
 */

export interface AxmlAttribute {
  ns: string | null;
  name: string;
  rawValue: string | null;
  type: number;
  data: number;
  resourceId: number; // 0 if not bound to a resource id
}

export interface AxmlElement {
  tag: "element";
  name: string;
  ns: string | null;
  attributes: AxmlAttribute[];
  children: AxmlNode[];
}

export interface AxmlText {
  tag: "text";
  text: string;
}

export type AxmlNode = AxmlElement | AxmlText;

export interface AxmlDocument {
  root: AxmlElement | null;
  /** Pretty-printed best-effort XML reconstruction. */
  xml: string;
}

const NS_ANDROID = "http://schemas.android.com/apk/res/android";

// Common attribute resource ids → names (subset that matters for APK manifests).
// Source: frameworks/base/core/res/res/values/public.xml
const ATTR_NAMES: Record<number, string> = {
  0x01010000: "theme",
  0x01010001: "label",
  0x01010002: "icon",
  0x01010003: "name",
  0x01010004: "manageSpaceActivity",
  0x01010005: "allowClearUserData",
  0x01010006: "permission",
  0x0101000a: "allowBackup",
  0x0101000d: "debuggable",
  0x0101000e: "enabled",
  0x0101000f: "persistent",
  0x01010010: "process",
  0x01010013: "taskAffinity",
  0x01010014: "multiprocess",
  0x01010016: "launchMode",
  0x01010017: "screenOrientation",
  0x01010018: "configChanges",
  0x01010019: "description",
  0x0101001d: "exported",
  0x0101001e: "authorities",
  0x0101001f: "syncable",
  0x01010020: "initOrder",
  0x01010024: "grantUriPermissions",
  0x01010025: "priority",
  0x01010026: "id",
  0x01010027: "tag",
  0x01010201: "scheme",
  0x01010202: "host",
  0x01010203: "port",
  0x01010204: "path",
  0x01010205: "pathPrefix",
  0x01010206: "pathPattern",
  0x0101020a: "minSdkVersion",
  0x0101020b: "maxSdkVersion",
  0x0101020c: "targetSdkVersion",
  0x0101021b: "versionCode",
  0x0101021c: "versionName",
  0x01010237: "extractNativeLibs",
  0x0101023d: "value",
  0x01010272: "supportsRtl",
  0x01010273: "isolatedProcess",
  0x010102b2: "banner",
  0x010102b3: "usesCleartextTraffic",
  0x010102d4: "compileSdkVersion",
  0x010102d5: "compileSdkVersionCodename",
  0x010102e6: "networkSecurityConfig",
  0x01010366: "fullBackupContent",
  0x01010375: "fullBackupOnly",
  0x010103a5: "alwaysRetainTaskState",
  0x010103e1: "appComponentFactory",
  0x010104d6: "resizeableActivity",
  0x010104eb: "directBootAware",
  0x010104ee: "roundIcon",
  0x01010532: "appCategory",
  0x0101055b: "targetSandboxVersion",
  0x01010573: "splitName",
  0x01010271: "targetActivity",
};

type Decoder = (b: Uint8Array, off: number, len: number) => string;

const utf16le: Decoder = (b, off, len) => {
  // Decode len UTF-16 code units.
  const dv = new DataView(b.buffer, b.byteOffset + off, len * 2);
  let s = "";
  for (let i = 0; i < len; i++) {
    s += String.fromCharCode(dv.getUint16(i * 2, true));
  }
  return s;
};

const utf8: Decoder = (b, off, len) => {
  return new TextDecoder("utf-8", { fatal: false }).decode(b.subarray(off, off + len));
};

interface StringPool {
  strings: string[];
  styles: number[];
  flags: number;
  isUtf8: boolean;
}

function parseStringPool(buf: Uint8Array, chunkOff: number, chunkSize: number): StringPool {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  const stringCount = dv.getUint32(chunkOff + 8, true);
  const styleCount = dv.getUint32(chunkOff + 12, true);
  const flags = dv.getUint32(chunkOff + 16, true);
  const stringsStart = dv.getUint32(chunkOff + 20, true);
  const stylesStart = dv.getUint32(chunkOff + 24, true);
  const isUtf8 = (flags & 0x0100) !== 0;

  const strings: string[] = new Array(stringCount);
  // Offsets table.
  const offTable = chunkOff + 28;
  for (let i = 0; i < stringCount; i++) {
    const strOff = chunkOff + stringsStart + dv.getUint32(offTable + i * 4, true);
    if (isUtf8) {
      // UTF-8 pool: two ULEB-ish length fields — first is u16 length (chars),
      // second is u16 byte length, followed by bytes + null terminator.
      // Each "length" is variable: high bit set → 2 bytes (big-endian-ish in low/high).
      let p = strOff;
      // chars length (skip)
      if ((buf[p] & 0x80) !== 0) p += 2;
      else p += 1;
      // byte length
      let byteLen: number;
      if ((buf[p] & 0x80) !== 0) {
        byteLen = ((buf[p] & 0x7f) << 8) | buf[p + 1];
        p += 2;
      } else {
        byteLen = buf[p];
        p += 1;
      }
      strings[i] = utf8(buf, p, byteLen);
    } else {
      // UTF-16LE pool: u16 length (chars). If high bit, then 4 bytes total (extended).
      let p = strOff;
      let charLen: number;
      const first = dv.getUint16(p, true);
      if ((first & 0x8000) !== 0) {
        charLen = ((first & 0x7fff) << 16) | dv.getUint16(p + 2, true);
        p += 4;
      } else {
        charLen = first;
        p += 2;
      }
      strings[i] = utf16le(buf, p, charLen);
    }
  }

  const styles: number[] = [];
  return { strings, styles, flags, isUtf8 };
}

function nsOf(uri: string | null): string | null {
  if (uri === NS_ANDROID) return "android";
  return uri;
}

function attrTypedValue(type: number, data: number, pool: string[]): string {
  // Subset of Res_value::dataType
  // 0x00 NULL, 0x01 REFERENCE, 0x02 ATTRIBUTE, 0x03 STRING,
  // 0x04 FLOAT, 0x10 INT_DEC, 0x11 INT_HEX, 0x12 INT_BOOLEAN
  switch (type) {
    case 0x03:
      return pool[data] ?? "";
    case 0x12:
      return data !== 0 ? "true" : "false";
    case 0x10:
      return String(data | 0);
    case 0x11:
      return "0x" + (data >>> 0).toString(16);
    case 0x01:
      return "@" + (data >>> 0).toString(16);
    case 0x02:
      return "?" + (data >>> 0).toString(16);
    case 0x04:
      return String(new DataView(new ArrayBuffer(4)).getFloat32(0, true));
    default:
      return String(data);
  }
}

function attrName(strings: string[], resMap: Uint32Array, idx: number): string {
  const fromPool = strings[idx] || "";
  if (fromPool) return fromPool;
  if (idx < resMap.length) {
    const rid = resMap[idx];
    const known = ATTR_NAMES[rid];
    if (known) return known;
    return "attr_" + rid.toString(16);
  }
  return "attr_" + idx;
}

export function decodeAxml(buf: Uint8Array): AxmlDocument {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  if (buf.length < 8) return { root: null, xml: "" };
  const type = dv.getUint16(0, true);
  // header size, total size
  const totalSize = dv.getUint32(4, true);
  if (type !== 0x0003 || totalSize > buf.length + 8) {
    // Not an axml chunk. Try as raw UTF-8 text.
    try {
      return { root: null, xml: new TextDecoder().decode(buf) };
    } catch {
      return { root: null, xml: "" };
    }
  }

  // First chunk after header should be a string pool (type 0x0001).
  let off = 8;
  let pool: StringPool = { strings: [], styles: [], flags: 0, isUtf8: false };
  let resMap = new Uint32Array(0);

  // Element stack: build a tree.
  const stack: AxmlElement[] = [];
  let root: AxmlElement | null = null;

  while (off + 8 <= buf.length) {
    const chunkType = dv.getUint16(off, true);
    const headerSize = dv.getUint16(off + 2, true);
    const chunkSize = dv.getUint32(off + 4, true);
    if (chunkSize === 0 || chunkSize > buf.length - off + 1) break;

    if (chunkType === 0x0001) {
      pool = parseStringPool(buf, off, chunkSize);
    } else if (chunkType === 0x0180) {
      // resource map: u32 ids
      const count = (chunkSize - headerSize) / 4;
      resMap = new Uint32Array(count);
      for (let i = 0; i < count; i++) {
        resMap[i] = dv.getUint32(off + headerSize + i * 4, true);
      }
    } else if (chunkType === 0x0102) {
      // start element
      const nsIdx = dv.getInt32(off + headerSize, true);
      const nameIdx = dv.getInt32(off + headerSize + 4, true);
      // attribute count at +14 (u16 attrCount), idIndex u16, classIndex u16, styleIndex u16
      // ... but layout is: u32 attrStart, u16 attrSize, u16 attrCount, u16 idIdx, u16 classIdx, u16 styleIdx
      // headerSize for start element chunk is typically 16; then body begins at off + headerSize + 0
      // Body layout (per ResXMLTree_attrExt):
      //   int32 ns
      //   int32 name
      //   uint16 attributeStart
      //   uint16 attributeSize
      //   uint16 attributeCount
      //   uint16 idIndex
      //   uint16 classIndex
      //   uint16 styleIndex
      const attrStart = dv.getUint16(off + headerSize + 8, true);
      const attrSize = dv.getUint16(off + headerSize + 10, true);
      const attrCount = dv.getUint16(off + headerSize + 12, true);
      const attrsBase = off + headerSize + attrStart;

      const attributes: AxmlAttribute[] = [];
      for (let i = 0; i < attrCount; i++) {
        const ab = attrsBase + i * attrSize;
        const aNs = dv.getInt32(ab, true);
        const aName = dv.getInt32(ab + 4, true);
        const aRawValue = dv.getInt32(ab + 8, true);
        // Res_value: u16 size, u8 res0, u8 dataType, u32 data
        // The Res_value embedded begins at ab+12
        const valDataType = buf[ab + 12 + 3];
        const valData = dv.getUint32(ab + 12 + 4, true);
        const ns = aNs >= 0 ? pool.strings[aNs] || null : null;
        const name = aName >= 0 ? attrName(pool.strings, resMap, aName) : "";
        const raw = aRawValue >= 0 ? pool.strings[aRawValue] || null : null;
        const rid = aName >= 0 && aName < resMap.length ? resMap[aName] : 0;
        attributes.push({
          ns,
          name,
          rawValue: raw,
          type: valDataType,
          data: valData,
          resourceId: rid,
        });
      }

      const name = nameIdx >= 0 ? pool.strings[nameIdx] || "" : "";
      const ns = nsIdx >= 0 ? pool.strings[nsIdx] || null : null;
      const el: AxmlElement = { tag: "element", name, ns, attributes, children: [] };
      if (stack.length === 0) {
        root = el;
      } else {
        stack[stack.length - 1].children.push(el);
      }
      stack.push(el);
    } else if (chunkType === 0x0103) {
      // end element
      stack.pop();
    } else if (chunkType === 0x0104) {
      // CDATA
      const dataIdx = dv.getInt32(off + headerSize, true);
      const text = dataIdx >= 0 ? pool.strings[dataIdx] || "" : "";
      if (stack.length) {
        stack[stack.length - 1].children.push({ tag: "text", text });
      }
    }
    // start/end namespace ignored — we don't need to track them precisely.

    off += chunkSize;
  }

  return { root, xml: prettyXml(root, pool.strings) };
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function prettyXml(root: AxmlElement | null, pool: string[]): string {
  if (!root) return "";
  const lines: string[] = ['<?xml version="1.0" encoding="utf-8"?>'];
  const walk = (el: AxmlElement, depth: number) => {
    const indent = "    ".repeat(depth);
    let attrStr = "";
    if (depth === 0) attrStr += '\n' + indent + '    xmlns:android="' + NS_ANDROID + '"';
    for (const a of el.attributes) {
      const ns = nsOf(a.ns);
      const prefix = ns ? ns + ":" : "";
      const value = attrTypedValue(a.type, a.data, pool);
      attrStr += "\n" + indent + "    " + prefix + a.name + '="' + escapeXml(value) + '"';
    }
    if (el.children.length === 0) {
      lines.push(indent + "<" + el.name + attrStr + " />");
      return;
    }
    lines.push(indent + "<" + el.name + attrStr + ">");
    for (const c of el.children) {
      if (c.tag === "element") walk(c, depth + 1);
      else lines.push("    ".repeat(depth + 1) + escapeXml(c.text));
    }
    lines.push(indent + "</" + el.name + ">");
  };
  walk(root, 0);
  return lines.join("\n");
}

/** Walk the AXML tree, yielding every element in document order. */
export function* walkElements(root: AxmlElement | null): Generator<AxmlElement> {
  if (!root) return;
  const stack: AxmlElement[] = [root];
  while (stack.length) {
    const top = stack.pop()!;
    yield top;
    for (let i = top.children.length - 1; i >= 0; i--) {
      const c = top.children[i];
      if (c.tag === "element") stack.push(c);
    }
  }
}

/** Get the resolved value of a named attribute on an element (android:name first). */
export function getAttr(el: AxmlElement, name: string, pool?: string[]): string | null {
  for (const a of el.attributes) {
    if (a.name === name) {
      if (a.rawValue) return a.rawValue;
      if (pool) return attrTypedValue(a.type, a.data, pool);
      // raw int/bool when no pool available
      if (a.type === 0x12) return a.data !== 0 ? "true" : "false";
      if (a.type === 0x10 || a.type === 0x11) return String(a.data | 0);
      return null;
    }
  }
  return null;
}

/** Same as getAttr but also returns the typed integer when applicable. */
export function getAttrInt(el: AxmlElement, name: string): number | null {
  for (const a of el.attributes) {
    if (a.name === name) {
      if (a.type === 0x10 || a.type === 0x11 || a.type === 0x12) return a.data | 0;
      if (a.rawValue && /^-?\d+$/.test(a.rawValue)) return parseInt(a.rawValue, 10);
      return null;
    }
  }
  return null;
}

export function getAttrBool(el: AxmlElement, name: string): boolean | null {
  for (const a of el.attributes) {
    if (a.name === name) {
      if (a.type === 0x12) return a.data !== 0;
      if (a.rawValue) return a.rawValue === "true";
      return null;
    }
  }
  return null;
}
