/** APK analysis orchestrator. Pulls together unzip, axml, dex, hashes, libs, yara. */

import { unzipSync, strFromU8, zipSync } from "fflate";
import type {
  ApkData,
  ActivityItem,
  AssetNode,
  BuildTimeInfo,
  CodeClassRef,
  CodeIndex,
  ErrorEntry,
  IntentFilter,
  LibraryItem,
  ManifestInfo,
  StringEntry,
} from "../types";
import { md5, sha1, sha256 } from "./hashes";
import {
  AxmlDocument,
  AxmlElement,
  decodeAxml,
  getAttr,
  getAttrBool,
  getAttrInt,
  walkElements,
} from "./axml";
import { isDexMagic, parseDex } from "./dex";
import { extractStrings, hexOffset } from "./strings";
import { buildPermissions, DeclaredPermission } from "./permissions";
import { fingerprintLibraries } from "./libraries";
import { runYara, YARA_RULE_COUNT } from "./yara";
import { parseSignatureBlock } from "./cert";

export type ProgressFn = (idx: number, label: string) => void;

export const ANALYSIS_STEPS = [
  "verifying zip integrity",
  "parsing AndroidManifest.xml (axml decoder)",
  "inflating resources & decoding dex string tables",
  "scanning native libraries (lib/*.so)",
  "extracting strings (dex · resources · native)",
  "fingerprinting libraries against signature db",
  `running YARA ruleset (${YARA_RULE_COUNT} rules)`,
  "parsing signing certificate",
  "computing file + cert hashes",
  "rendering report",
];

const SUSPICIOUS_FILES = new Set([
  "encrypted.dat",
  "payload.dex",
  "payload_v2.dex.gz",
  "endpoints.enc",
  "libjiagu.so",
  "libjiagu_64.so",
  "libjiagu_a64.so",
]);

function classifyFile(path: string): AssetNode["kind"] {
  if (path === "AndroidManifest.xml") return "manifest";
  if (path.endsWith(".dex")) return "dex";
  if (path.endsWith(".arsc")) return "arsc";
  if (path.endsWith(".so")) return "so";
  if (path.endsWith(".xml")) return "xml";
  if (path.endsWith(".png") || path.endsWith(".jpg") || path.endsWith(".jpeg") || path.endsWith(".webp") || path.endsWith(".gif")) return "image";
  if (/META-INF\/[^/]+\.(RSA|DSA|EC)$/.test(path)) return "cert";
  if (path.endsWith(".MF") || path.endsWith(".SF") || path.endsWith(".txt") || path.endsWith(".json") || path.endsWith(".properties")) return "text";
  return "binary";
}

function buildTree(
  paths: { name: string; size: number; suspicious?: boolean; bufferedInPreview?: boolean }[],
): AssetNode[] {
  const root: AssetNode = { p: "", kind: "folder", children: [] };
  for (const entry of paths) {
    const parts = entry.name.split("/").filter(Boolean);
    let node = root;
    let last = "";
    for (let i = 0; i < parts.length; i++) {
      const isLast = i === parts.length - 1;
      const segment = parts[i];
      last = isLast ? segment : segment + "/";
      let child = node.children!.find((c) => c.p === last);
      if (!child) {
        if (isLast) {
          child = {
            p: segment,
            kind: classifyFile(entry.name),
            size: entry.size,
            suspicious: entry.suspicious,
            bufferedInPreview: entry.bufferedInPreview,
          };
        } else {
          child = { p: segment + "/", kind: "folder", children: [] };
        }
        node.children!.push(child);
      }
      if (!isLast) {
        if (!child.children) child.children = [];
        node = child;
      }
    }
  }
  // Sort: folders first then files, both alphabetic.
  const sortRec = (n: AssetNode) => {
    if (!n.children) return;
    n.children.sort((a, b) => {
      if (a.kind === "folder" && b.kind !== "folder") return -1;
      if (a.kind !== "folder" && b.kind === "folder") return 1;
      return a.p.localeCompare(b.p);
    });
    n.children.forEach(sortRec);
  };
  sortRec(root);
  return root.children!;
}

/** Convert a DOS date/time pair (each u16, FAT format) to a JS Date.
 *  dosTime: bits 0-4 second/2, 5-10 minute, 11-15 hour.
 *  dosDate: bits 0-4 day, 5-8 month, 9-15 year-1980. */
function dosTimeToDate(dosTime: number, dosDate: number): Date | null {
  if (dosTime === 0 && dosDate === 0) return null;
  const sec = (dosTime & 0x1f) * 2;
  const min = (dosTime >> 5) & 0x3f;
  const hour = (dosTime >> 11) & 0x1f;
  const day = dosDate & 0x1f;
  const month = (dosDate >> 5) & 0x0f;
  const year = ((dosDate >> 9) & 0x7f) + 1980;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  return new Date(Date.UTC(year, month - 1, day, hour, min, sec));
}

/** Walk the ZIP central directory looking for the newest entry mtime. */
function newestZipEntryMtime(zipBytes: Uint8Array): Date | null {
  const SIG = 0x02014b50;
  const dv = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  let newest: Date | null = null;
  // Scan from a reasonable cutoff; central directory lives near the end.
  // For safety, scan the whole buffer in chunks looking for the signature.
  const len = zipBytes.length;
  for (let i = 0; i + 46 <= len; i++) {
    if (dv.getUint32(i, true) !== SIG) continue;
    const dosTime = dv.getUint16(i + 12, true);
    const dosDate = dv.getUint16(i + 14, true);
    const d = dosTimeToDate(dosTime, dosDate);
    if (d && (!newest || d.getTime() > newest.getTime())) newest = d;
    // Skip past this record to the next: header (46) + n + m + k.
    const nameLen = dv.getUint16(i + 28, true);
    const extraLen = dv.getUint16(i + 30, true);
    const commentLen = dv.getUint16(i + 32, true);
    i += 46 + nameLen + extraLen + commentLen - 1;
  }
  return newest;
}

/** Parse META-INF/MANIFEST.MF for Build-Date and Created-By. */
function parseManifestMf(bytes: Uint8Array): { buildDate?: string; createdBy?: string } {
  try {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const out: { buildDate?: string; createdBy?: string } = {};
    for (const line of text.split(/\r?\n/)) {
      const idx = line.indexOf(":");
      if (idx < 0) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (!val) continue;
      if (key === "build-date" || key === "build-time" || key === "builddate") {
        out.buildDate = val;
      } else if (key === "created-by") {
        out.createdBy = val;
      }
    }
    return out;
  } catch {
    return {};
  }
}

/** Extract native libs (lib/*.so) from any APK byte blob. Returns paths and ABIs. */
function extractSoEntriesFrom(
  apkBytes: Uint8Array,
): { entries: [string, Uint8Array][]; abis: string[] } | null {
  try {
    const inner = unzipSync(apkBytes);
    const entries = Object.entries(inner).filter(
      ([n]) => n.startsWith("lib/") && n.endsWith(".so"),
    );
    const abis = new Set<string>();
    for (const [n] of entries) {
      const parts = n.split("/");
      if (parts.length >= 3) abis.add(parts[1]);
    }
    return { entries, abis: Array.from(abis) };
  } catch {
    return null;
  }
}

/** Show only strings that look like printable text (no high-volume of control chars). */
function isDisplayable(s: string): boolean {
  let printable = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x20 && c < 0x7f) printable++;
    else if (c === 0x09 || c === 0x0a || c === 0x0d) printable++;
    else if (c >= 0xa0 && c < 0xff) printable++;
  }
  return printable / s.length > 0.75;
}

function formatBytes(n: number): string {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}

interface RawManifestExtract {
  manifest: ManifestInfo;
  permissions: string[];
  declaredPermissions: DeclaredPermission[];
  activities: ActivityItem[];
  splits: ApkData["splits"];
}

/** R8/ProGuard-style class name mangling heuristic.
 *  Matches names where dotted segments are 1–2 lowercase chars and the final
 *  segment is short (1–4 chars mixed case). E.g. "kj.Jte", "a.b.Cd". */
function looksObfuscatedClassName(name: string): boolean {
  if (!name) return false;
  const parts = name.split(".");
  if (parts.length < 2) return false;
  // Walk all but the last segment — every package segment must be ≤2 lowercase chars.
  for (let i = 0; i < parts.length - 1; i++) {
    if (!/^[a-z$]{1,2}$/.test(parts[i])) return false;
  }
  const last = parts[parts.length - 1];
  // Final class name: short, mixed-case alphanumerics.
  return /^[A-Za-z$][A-Za-z0-9$]{0,4}$/.test(last);
}

function readManifest(doc: AxmlDocument): RawManifestExtract {
  const root = doc.root;
  const pkg = (root && getAttr(root, "package")) || "";
  let versionName = "";
  let versionCode = 0;
  let minSdk = 1;
  let targetSdk = 1;
  let compileSdk = 0;
  let applicationLabel = pkg;
  let applicationName: string | null = null;
  let mainActivity = "";
  let debuggable = false;
  let allowBackup = true;
  let networkSecurityConfig: string | null = null;
  let usesCleartextTraffic = false;

  const permissions: string[] = [];
  const declaredPermissions: DeclaredPermission[] = [];
  const activities: ActivityItem[] = [];
  const requiredSplits: string[] = [];

  if (!root) {
    return {
      manifest: {
        package: "",
        versionName: "",
        versionCode: 0,
        minSdk: 1,
        targetSdk: 1,
        compileSdk: 0,
        applicationLabel: "",
        applicationName: null,
        mainActivity: "",
        debuggable: false,
        allowBackup: true,
        networkSecurityConfig: null,
        usesCleartextTraffic: false,
      },
      permissions,
      declaredPermissions,
      activities,
      splits: { isBase: true, requiredSplits: [], presentSplits: [], missingSplits: [] },
    };
  }

  versionName = getAttr(root, "versionName") || "";
  versionCode = getAttrInt(root, "versionCode") ?? 0;
  compileSdk = getAttrInt(root, "compileSdkVersion") ?? 0;

  const resolveName = (name: string): string => {
    if (!name) return "";
    if (name.startsWith(".")) return pkg + name;
    if (!name.includes(".")) return pkg + "." + name;
    return name;
  };

  for (const el of walkElements(root)) {
    switch (el.name) {
      case "uses-sdk": {
        minSdk = getAttrInt(el, "minSdkVersion") ?? minSdk;
        targetSdk = getAttrInt(el, "targetSdkVersion") ?? targetSdk;
        break;
      }
      case "uses-permission":
      case "uses-permission-sdk-23": {
        const n = getAttr(el, "name");
        if (n) permissions.push(n);
        break;
      }
      case "permission": {
        const n = getAttr(el, "name");
        if (n) {
          declaredPermissions.push({
            name: n,
            protectionLevel: getAttr(el, "protectionLevel") || undefined,
            description: getAttr(el, "description") || undefined,
          });
        }
        break;
      }
      case "application": {
        debuggable = !!getAttrBool(el, "debuggable");
        allowBackup = getAttrBool(el, "allowBackup") ?? true;
        usesCleartextTraffic = !!getAttrBool(el, "usesCleartextTraffic");
        networkSecurityConfig = getAttr(el, "networkSecurityConfig");
        applicationName = getAttr(el, "name");
        const label = getAttr(el, "label");
        if (label && !label.startsWith("@")) applicationLabel = label;
        break;
      }
      case "activity":
      case "activity-alias": {
        const name = resolveName(getAttr(el, "name") || "");
        const exported = !!getAttrBool(el, "exported");
        const isAlias = el.name === "activity-alias";
        const aliasTarget = isAlias ? resolveName(getAttr(el, "targetActivity") || "") : undefined;
        const launchMode = getAttr(el, "launchMode") || "standard";
        const theme = getAttr(el, "theme") || undefined;
        const configChanges = getAttr(el, "configChanges") || undefined;

        const intentFilters: IntentFilter[] = [];
        let launcher = false;
        for (const child of el.children) {
          if (child.tag !== "element" || child.name !== "intent-filter") continue;
          let action = "";
          const categories: string[] = [];
          const data: IntentFilter["data"] = [];
          for (const sub of child.children) {
            if (sub.tag !== "element") continue;
            if (sub.name === "action") action = getAttr(sub, "name") || action;
            if (sub.name === "category") {
              const c = getAttr(sub, "name");
              if (c) categories.push(c);
              if (c === "android.intent.category.LAUNCHER") launcher = true;
            }
            if (sub.name === "data") {
              const scheme = getAttr(sub, "scheme");
              if (scheme) {
                data.push({
                  scheme,
                  host: getAttr(sub, "host") || undefined,
                  path: getAttr(sub, "path") || getAttr(sub, "pathPrefix") || undefined,
                });
              }
            }
          }
          intentFilters.push({
            action,
            categories: categories.length ? categories : undefined,
            data: data.length ? data : undefined,
          });
        }

        const flags: string[] = [];
        if (exported) flags.push("EXPORTED");
        if (launcher) flags.push("LAUNCHER");
        if (isAlias) flags.push("ALIAS");
        if (intentFilters.some((f) => f.data?.length)) flags.push("DEEP_LINK");
        if (name.startsWith("com.google.") || name.startsWith("com.facebook.") || name.startsWith("com.ironsource.")) flags.push("LIBRARY");

        // Severity heuristics.
        let severity: ActivityItem["severity"] = "info";
        if (exported && intentFilters.some((f) => f.data)) severity = "warn";
        if (
          /Installer|Dropper|SmsCapture|Overlay/i.test(name) ||
          name.endsWith(".OverlayActivity")
        ) severity = "danger";
        if (exported && /PermissionRequest/i.test(name)) severity = "warn";

        const shortName = name.split(".").pop() + (isAlias ? " (activity-alias)" : "");
        if (launcher && !mainActivity) mainActivity = name;

        const obfuscated = looksObfuscatedClassName(name) ||
          (aliasTarget ? looksObfuscatedClassName(aliasTarget) : false);
        if (obfuscated) flags.push("OBFUSCATED");

        activities.push({
          name,
          shortName,
          exported,
          launcher,
          launchMode,
          theme,
          configChanges,
          isAlias: isAlias || undefined,
          aliasTarget,
          severity,
          intentFilters,
          flags,
          obfuscated: obfuscated || undefined,
        });
        break;
      }
      case "uses-split":
      case "uses-static-library": {
        const sn = getAttr(el, "name");
        if (sn) requiredSplits.push(sn);
        break;
      }
    }
  }

  const splits: ApkData["splits"] = {
    isBase: true,
    requiredSplits: ["base", ...requiredSplits],
    presentSplits: ["base"],
    missingSplits: requiredSplits,
  };

  return {
    manifest: {
      package: pkg,
      versionName,
      versionCode,
      minSdk,
      targetSdk,
      compileSdk,
      applicationLabel: applicationLabel || pkg,
      applicationName,
      mainActivity,
      debuggable,
      allowBackup,
      networkSecurityConfig,
      usesCleartextTraffic,
    },
    permissions,
    declaredPermissions,
    activities,
    splits,
  };
}

export interface NamedBytes {
  name: string;
  bytes: Uint8Array;
}

export async function analyzeApk(
  fileName: string,
  input: Uint8Array | NamedBytes[],
  onProgress: ProgressFn,
): Promise<ApkData> {
  const t0 = performance.now();

  // Normalize input — if the caller passed a list of files (e.g. user dropped
  // base.apk + split_config.*.apk together), pack them into a synthetic
  // .apks container so the rest of the pipeline can treat them as one.
  let bytes: Uint8Array;
  let multiFileLabel: string | null = null;
  if (Array.isArray(input)) {
    if (input.length === 0) throw new Error("no files provided");
    if (input.length === 1) {
      bytes = input[0].bytes;
      // Use the actual filename from the single dropped file.
      fileName = input[0].name || fileName;
    } else {
      const synthetic: Record<string, Uint8Array> = {};
      for (const f of input) {
        synthetic[f.name.split("/").pop() || f.name] = f.bytes;
      }
      bytes = zipSync(synthetic);
      multiFileLabel = input.map((f) => f.name).join(" + ");
      if (!fileName) fileName = "multi-file-split-set.apks";
    }
  } else {
    bytes = input;
  }
  const totalSize = bytes.length;

  /* 1. Verify zip + list contents. */
  onProgress(0, ANALYSIS_STEPS[0]);
  let unzipped: Record<string, Uint8Array>;
  try {
    unzipped = unzipSync(bytes);
  } catch (e) {
    throw new Error("Invalid or corrupt APK (zip): " + (e as Error).message);
  }

  /* 1b. Container detection (.apkm / .xapk / .apks / .aab).
   *
   * APK-bundle formats are themselves zip files wrapping one or more inner
   * .apk files. We pick the base apk (file named `base.apk`, or the largest
   * `.apk` if there's no obvious base) and analyze its contents. The other
   * inner .apks are surfaced as `presentSplits`. AAB (Android App Bundle)
   * is detected and bailed out with a clear error since its inner manifest
   * is proto-encoded, not AXML — out of scope for this lite parser. */
  const containerInfo = detectContainer(unzipped, fileName, multiFileLabel != null);
  let containerNotes: ErrorEntry[] = [];
  if (multiFileLabel != null) {
    containerNotes.push({
      severity: "info",
      icon: "info",
      title: `Multi-file split set — analyzed ${containerInfo.baseApkName ?? "base APK"} alongside its splits.`,
      detail:
        `Files provided:\n  ${multiFileLabel}\n\n` +
        `Treated as a virtual .apks container. The base APK is detected as the inner file whose AndroidManifest.xml has no split= attribute; the others are recorded as present splits.`,
    });
  }
  if (containerInfo.kind !== "apk") {
    if (containerInfo.kind === "aab") {
      throw new Error(
        "Android App Bundles (.aab) aren't supported yet — the inner manifest is proto-encoded, not AXML. Convert to APKs first with bundletool.",
      );
    }
    if (!containerInfo.baseApkBytes) {
      throw new Error(
        `${containerInfo.kind.toUpperCase()} container has no identifiable base APK.`,
      );
    }
    try {
      unzipped = unzipSync(containerInfo.baseApkBytes);
    } catch (e) {
      throw new Error(`base APK inside ${containerInfo.kind.toUpperCase()} container is corrupt: ` + (e as Error).message);
    }
    containerNotes.push({
      severity: "info",
      icon: "info",
      title: `${containerInfo.kind.toUpperCase()} container detected — analyzed base APK.`,
      detail:
        `Container layout:\n` +
        `  base:   ${containerInfo.baseApkName}\n` +
        (containerInfo.splitApks.length
          ? `  splits: ${containerInfo.splitApks.join(", ")}\n`
          : "  splits: (none)\n") +
        (containerInfo.metaFiles.length
          ? `  meta:   ${containerInfo.metaFiles.join(", ")}\n`
          : "") +
        `\nHashes shown below are the hashes of the outer ${containerInfo.kind.toUpperCase()} file. Manifest, signing, dex, libraries, YARA — all run against the inner base APK. Split APKs would normally contribute extra resources / per-DPI assets / per-ABI native libs at install time; their manifests are merged.`,
    });
  }

  /* 2. AndroidManifest.xml */
  onProgress(1, ANALYSIS_STEPS[1]);
  const manifestBytes = unzipped["AndroidManifest.xml"];
  let manifestDoc: AxmlDocument = { root: null, xml: "" };
  if (manifestBytes) {
    manifestDoc = decodeAxml(manifestBytes);
  }
  const {
    manifest,
    permissions: permNames,
    declaredPermissions,
    activities,
    splits,
  } = readManifest(manifestDoc);
  const permissionsCatalog = buildPermissions(permNames, manifest.package, declaredPermissions);

  /* 3. DEX disassembly (strings + types + methods + fields + classes) */
  onProgress(2, ANALYSIS_STEPS[2]);

  // Pull dex files from base AND from any split APKs (feature splits, etc.).
  const dexFiles: [string, Uint8Array][] = Object.entries(unzipped)
    .filter(([n, b]) => /^classes\d*\.dex$/.test(n) && isDexMagic(b));
  for (const [splitName, splitBytes] of Object.entries(containerInfo.splitApkBytes)) {
    try {
      const inner = unzipSync(splitBytes);
      for (const [n, b] of Object.entries(inner)) {
        if (/^classes\d*\.dex$/.test(n) && isDexMagic(b)) {
          dexFiles.push([`${splitName}!${n}`, b]);
        }
      }
    } catch {
      /* surfaced below in the libs step */
    }
  }

  const dexStringEntries: StringEntry[] = [];
  const allDexStrings: string[] = [];
  let dexClassesUnion = "";
  // Build a slim code index so the Code tab can render class headers + offer
  // string-based "where in code" lookups for permissions/libraries.
  const codeClasses: CodeClassRef[] = [];
  const codeClassMap: Record<string, CodeClassRef> = {};
  const codeDexStrings: CodeIndex["dexStrings"] = [];
  for (const [dexName, bytes] of dexFiles) {
    const dis = parseDex(bytes);
    // Strings go to the strings tab + the YARA dex haystack.
    const sampledForIndex: { off: string; v: string }[] = [];
    for (let i = 0; i < dis.strings.length; i++) {
      const v = dis.strings[i];
      if (!v || v.length < 4) continue;
      allDexStrings.push(v);
      dexClassesUnion += v + "\n";
      if (dexStringEntries.length < 1500 && isDisplayable(v)) {
        dexStringEntries.push({
          off: hexOffset(i),
          src: "dex",
          v,
        });
      }
      if (sampledForIndex.length < 4000 && isDisplayable(v)) {
        sampledForIndex.push({ off: hexOffset(i), v });
      }
    }
    codeDexStrings.push({ dex: dexName, strings: sampledForIndex });
    // Method / field counts per class for the code index.
    const mCount: Record<string, number> = {};
    const fCount: Record<string, number> = {};
    for (const m of dis.methods) {
      if (m.className) mCount[m.className] = (mCount[m.className] || 0) + 1;
    }
    for (const f of dis.fields) {
      if (f.className) fCount[f.className] = (fCount[f.className] || 0) + 1;
    }
    for (const c of dis.classes) {
      if (!c.type) continue;
      const dotted = c.type.startsWith("L") && c.type.endsWith(";")
        ? c.type.slice(1, -1).replace(/\//g, ".")
        : c.type;
      if (codeClassMap[dotted]) continue;
      const ref: CodeClassRef = {
        type: c.type,
        dotted,
        dex: dexName,
        superType: c.superType,
        accessFlags: c.accessFlags,
        interfaces: c.interfaces,
        methodCount: mCount[c.type] || 0,
        fieldCount: fCount[c.type] || 0,
      };
      codeClassMap[dotted] = ref;
      codeClasses.push(ref);
    }
    // Append type names + method/field signatures to the dex haystack so that
    // YARA rules looking for class paths (e.g. "Lcom/stub/StubApp;",
    // "com/google/firebase/messaging") fire even when those exact strings
    // never appeared in the string_id table.
    for (const t of dis.types) {
      if (t) dexClassesUnion += t + "\n";
    }
    for (const m of dis.methods) {
      if (m.className && m.name) dexClassesUnion += m.className + "->" + m.name + m.proto + "\n";
    }
    for (const f of dis.fields) {
      if (f.className && f.name) dexClassesUnion += f.className + "->" + f.name + ":" + f.type + "\n";
    }
  }

  const codeIndex: CodeIndex = {
    classes: codeClassMap,
    classList: codeClasses,
    dexStrings: codeDexStrings,
  };

  /* 4. Native libs (base + every split) */
  onProgress(3, ANALYSIS_STEPS[3]);
  const soEntries: [string, Uint8Array][] = Object.entries(unzipped)
    .filter(([n]) => n.startsWith("lib/") && n.endsWith(".so"));
  /** Map "lib/<abi>/libfoo.so" → split source name, if any. */
  const soSplitSource: Record<string, string> = {};
  const splitParseFailures: string[] = [];
  for (const [splitName, splitBytes] of Object.entries(containerInfo.splitApkBytes)) {
    const ex = extractSoEntriesFrom(splitBytes);
    if (!ex) {
      splitParseFailures.push(splitName);
      continue;
    }
    for (const [n, b] of ex.entries) {
      // Avoid duplicates when the same lib path is present in base + split.
      if (soEntries.some(([existing]) => existing === n)) continue;
      soEntries.push([n, b]);
      soSplitSource[n] = splitName;
    }
  }
  const soNames = soEntries.map(([n]) => n);
  const abis = new Set<string>();
  for (const n of soNames) {
    const parts = n.split("/");
    if (parts.length >= 3) abis.add(parts[1]);
  }
  const abiList = Array.from(abis);
  const primaryAbi = abiList.find((a) => a === "arm64-v8a") || abiList.find((a) => a === "armeabi-v7a") || abiList[0] || "";

  /* 5. Strings (dex + native + res) */
  onProgress(4, ANALYSIS_STEPS[4]);
  const nativeStringsBlob: string[] = [];
  const stringsEntries: StringEntry[] = [...dexStringEntries];
  for (const [name, bytes] of soEntries.slice(0, 6)) {
    // Cap per-file to keep things snappy on huge libs.
    const strs = extractStrings(bytes, 6, 4000);
    nativeStringsBlob.push(name);
    for (const s of strs) {
      nativeStringsBlob.push(s.value);
      if (stringsEntries.length < 3000) {
        stringsEntries.push({ off: hexOffset(s.off), src: "lib", v: s.value });
      }
    }
  }

  // resources.arsc / xml strings (best-effort: just extract printable runs).
  const arscBytes = unzipped["resources.arsc"];
  if (arscBytes) {
    const strs = extractStrings(arscBytes, 6, 800);
    for (const s of strs) {
      if (stringsEntries.length < 3500) {
        stringsEntries.push({ off: hexOffset(s.off), src: "res", v: s.value });
      }
    }
  }

  // Asset files: try to enumerate but only inspect a few small ones.
  const assetEntries = Object.entries(unzipped).filter(([n]) => n.startsWith("assets/"));
  let assetsBlob = assetEntries.map(([n]) => n).join("\n");
  for (const [name, bytes] of assetEntries) {
    if (bytes.length > 64 * 1024) continue;
    try {
      const text = strFromU8(bytes);
      if (text.length && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text.slice(0, 256))) {
        assetsBlob += "\n" + text;
        if (stringsEntries.length < 4000) {
          stringsEntries.push({ off: hexOffset(0), src: "asset", v: text.slice(0, 200) });
        }
      }
    } catch {
      /* binary */
    }
  }

  /* 6. Libraries */
  onProgress(5, ANALYSIS_STEPS[5]);
  const detection = fingerprintLibraries(allDexStrings, soNames);

  // Tag native-detected libraries with the split source they came from
  // (best-effort: match by .so path containing the lib identifier).
  for (const lib of detection.libraries) {
    if (!lib.indicator) continue;
    for (const [path, split] of Object.entries(soSplitSource)) {
      if (lib.indicator.includes(path) || path.includes(lib.indicator)) {
        (lib as LibraryItem).splitSource = split;
        break;
      }
    }
  }

  /* 7. YARA */
  onProgress(6, ANALYSIS_STEPS[6]);
  const permSet = new Set(permNames);
  const nativeBlob = nativeStringsBlob.join("\n");
  const yaraMatches = runYara({
    manifestXml: manifestDoc.xml,
    dex: dexClassesUnion,
    native: nativeBlob,
    assets: assetsBlob,
    permissions: permSet,
  });

  /* 8. Signing */
  onProgress(7, ANALYSIS_STEPS[7]);
  const certEntry = Object.entries(unzipped).find(([n]) =>
    /^META-INF\/[^/]+\.(RSA|DSA|EC)$/.test(n),
  );
  let signing: ApkData["signing"];
  if (certEntry) {
    const parsed = await parseSignatureBlock(certEntry[1]);
    if (parsed) {
      signing = {
        signed: true,
        schemes: detectSchemes(unzipped, bytes),
        googlePlaySigned: isLikelyPlaySigned(parsed.subject),
        signer: {
          cn: parsed.subject.cn || "",
          ou: parsed.subject.ou || "",
          o: parsed.subject.o || "",
          l: parsed.subject.l || "Unknown",
          st: parsed.subject.st || "Unknown",
          c: parsed.subject.c || "",
          serialNumber: parsed.serialNumber,
          validFrom: parsed.validFrom,
          validUntil: parsed.validUntil,
          sigAlgorithm: parsed.sigAlgorithm,
          keyAlgorithm: parsed.keyAlgorithm,
          certSha256: parsed.certSha256,
          certFingerprint: parsed.fingerprintShort,
        },
        notes: buildSigningNotes(parsed),
      };
    } else {
      signing = unsignedFallback("CERT block found but could not be parsed.");
    }
  } else {
    signing = unsignedFallback("No META-INF/*.RSA/.DSA/.EC signature block found.");
  }

  /* 9. Hashes */
  onProgress(8, ANALYSIS_STEPS[8]);
  const [sha256Hex, sha1Hex] = await Promise.all([sha256(bytes), sha1(bytes)]);
  const md5Hex = md5(bytes);

  /* 10. Render */
  onProgress(9, ANALYSIS_STEPS[9]);

  // Decide which file bodies to buffer for the asset preview pane.
  //   - AndroidManifest.xml          (always; manifest preview wants the decoded XML)
  //   - all classes*.dex             ≤ 4 MB each
  //   - all META-INF/*               (signing block inspection)
  //   - all *.so                     ≤ 2 MB each
  //   - every image                  ≤ 1 MB each
  //   - every "suspicious" file
  //   - every file                   ≤ 256 KB
  // Capped at 32 MB total transferred to the main thread.
  const RAW_TOTAL_CAP = 32 * 1024 * 1024;
  const rawFiles: Record<string, Uint8Array> = {};
  const bufferedSet = new Set<string>();
  let rawTotal = 0;
  const eligible = (name: string, size: number, isSuspicious: boolean): boolean => {
    if (isSuspicious) return size <= 4 * 1024 * 1024;
    if (name === "AndroidManifest.xml") return true;
    if (/^classes\d*\.dex$/.test(name)) return size <= 4 * 1024 * 1024;
    if (name.startsWith("META-INF/")) return size <= 1 * 1024 * 1024;
    if (name.endsWith(".so")) return size <= 2 * 1024 * 1024;
    if (/\.(png|jpg|jpeg|webp|gif|svg|ico)$/i.test(name)) return size <= 1 * 1024 * 1024;
    return size <= 256 * 1024;
  };
  // Build asset tree with suspicious flags AND bufferedInPreview flags.
  const flatPaths = Object.entries(unzipped).map(([name, b]) => {
    const suspicious = SUSPICIOUS_FILES.has(name.split("/").pop() || "") || /encrypted|payload/i.test(name);
    if (eligible(name, b.length, suspicious) && rawTotal + b.length <= RAW_TOTAL_CAP) {
      rawFiles[name] = b;
      bufferedSet.add(name);
      rawTotal += b.length;
    }
    return {
      name,
      size: b.length,
      suspicious,
      bufferedInPreview: bufferedSet.has(name),
    };
  });
  const tree = buildTree(flatPaths);

  // Obfuscation detection.
  const obfuscation = detectObfuscation(allDexStrings, soNames, unzipped);

  // Build time: prefer the newest entry mtime from the base APK's central
  // directory; merge in META-INF/MANIFEST.MF Build-Date / Created-By when set.
  const baseApkForTime =
    containerInfo.kind === "apk" ? bytes : containerInfo.baseApkBytes || bytes;
  let buildTime: BuildTimeInfo | undefined;
  const newest = newestZipEntryMtime(baseApkForTime);
  const mfBytes = unzipped["META-INF/MANIFEST.MF"];
  const mfParsed = mfBytes ? parseManifestMf(mfBytes) : {};
  if (newest || mfParsed.buildDate || mfParsed.createdBy) {
    buildTime = {
      zipMtime: newest ? newest.toISOString() : null,
      manifestBuildDate: mfParsed.buildDate,
      manifestCreatedBy: mfParsed.createdBy,
    };
  }
  manifest.buildTime = buildTime;

  // If a container surfaced split APKs, reflect them in the splits view.
  if (containerInfo.kind !== "apk" && containerInfo.splitApks.length > 0) {
    const splitLabels = containerInfo.splitApks.map((p) => {
      const base = p.split("/").pop() || p;
      return base.replace(/\.apk$/i, "");
    });
    splits.presentSplits = ["base", ...splitLabels];
    splits.missingSplits = splits.requiredSplits.filter((r) => !splits.presentSplits.includes(r));
  }

  // Errors / issues (analysis-time warnings).
  const errors: ErrorEntry[] = [...containerNotes];
  if (splitParseFailures.length > 0) {
    errors.push({
      severity: "warn",
      icon: "warn",
      title: `Could not unzip ${splitParseFailures.length} split APK(s) — their libs aren't merged into the architecture summary.`,
      detail: `Splits that failed to parse:\n  ${splitParseFailures.join("\n  ")}`,
    });
  }
  if (splits.missingSplits.length > 0 && containerInfo.kind === "apk") {
    errors.push({
      severity: "warn",
      icon: "warn",
      title: "Configuration splits missing — this looks like a base APK without its splits.",
      detail: `Detected required splits in AndroidManifest: ${splits.missingSplits.join(", ")}. None of these were uploaded. Static analysis will work, but the install simulation will fail and language resources / per-DPI assets cannot be inspected.\n\nTo get a complete picture, upload all split APKs together, or provide the .apks / .apkm / .xapk bundle.`,
    });
  }
  if (obfuscation.packer) {
    errors.push({
      severity: "warn",
      icon: "warn",
      title: "Packed application — static analysis is partial.",
      detail: `Detected ${obfuscation.packer}. The actual application code is likely encrypted in assets and decrypted at runtime. The visible classes.dex contains only the packer stub plus a few decoy classes.\n\nTo see the real dex, unpack with a packer-aware tool (e.g. FRIDA + DexExtractor, FART, or dynamic memory dump).`,
    });
  }
  if (manifest.targetSdk > 0 && manifest.targetSdk < 33) {
    errors.push({
      severity: "info",
      icon: "info",
      title: `Target SDK ${manifest.targetSdk} is below current Play Store minimum.`,
      detail: `Google Play has required target API 33+ since Aug 31, 2024 for new apps and updates. This APK could not be published on Play today as-is. It may still install on devices via sideloading or third-party stores.`,
    });
  }
  if (!manifest.package) {
    errors.push({
      severity: "danger",
      icon: "alert",
      title: "Manifest decoding failed or package missing.",
      detail:
        "Could not decode AndroidManifest.xml — the file may be malformed or use an unsupported AXML variant. Results below are best-effort.",
    });
  }
  if (signing.notes.length > 0 && !signing.googlePlaySigned) {
    // already surfaced in signing tab; no extra warning needed.
  }

  const parsedIn = +((performance.now() - t0) / 1000).toFixed(2);

  return {
    file: {
      name: fileName,
      size: totalSize,
      sizeLabel: formatBytes(totalSize),
      uploadedAt: new Date().toISOString(),
      parsedIn,
    },
    manifest,
    hashes: {
      md5: md5Hex,
      sha1: sha1Hex,
      sha256: sha256Hex,
      fileSize: totalSize,
    },
    signing,
    architecture: {
      abis: abiList,
      primary: primaryAbi,
      hasNativeCode: soNames.length > 0,
      nativeLibCount: soNames.length,
    },
    splits,
    googlePlayServices: detection.gms,
    integrity: {
      safetynet: {
        detected: detection.integrity.safetynet.detected,
        apiClass: detection.integrity.safetynet.apiClass,
        deprecated: detection.integrity.safetynet.detected,
        note: detection.integrity.safetynet.detected
          ? "SafetyNet Attestation deprecated; replaced by Play Integrity in 2024."
          : undefined,
      },
      playIntegrity: detection.integrity.playIntegrity,
    },
    obfuscation,
    permissions: permissionsCatalog,
    activities,
    libraries: detection.libraries,
    yara: yaraMatches,
    errors,
    strings: stringsEntries.slice(0, 3000),
    assets: { tree },
    rawFiles,
    decodedManifestXml: manifestDoc.xml,
    codeIndex,
  };
}

/** Heuristic: does a buffer look like printable text (UTF-8/ASCII)? */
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

function detectSchemes(files: Record<string, Uint8Array>, apkBytes: Uint8Array): string[] {
  const schemes: string[] = [];
  // v1: presence of META-INF/MANIFEST.MF and a *.SF file.
  if (files["META-INF/MANIFEST.MF"]) schemes.push("v1 (JAR)");
  // v2/v3 are in the APK Signing Block before the central directory. Look for the magic
  // string "APK Sig Block 42" in the last few hundred KB of the file.
  const tail = apkBytes.subarray(Math.max(0, apkBytes.length - 1024 * 256));
  const magic = "APK Sig Block 42";
  const td = new TextDecoder("latin1");
  const tailText = td.decode(tail);
  const blockIdx = tailText.indexOf(magic);
  if (blockIdx >= 0) {
    schemes.push("v2");
    // The v3 scheme uses a distinct ID inside the block; we approximate by always reporting v2.
    // A real v3 indicator: 0xF05368C0 ID inside the signing block.
    // Cheap heuristic — count 4-byte windows around the magic.
    for (let i = 0; i < tail.length - 4; i++) {
      if (tail[i] === 0xc0 && tail[i + 1] === 0x68 && tail[i + 2] === 0x53 && tail[i + 3] === 0xf0) {
        schemes.push("v3");
        break;
      }
    }
  }
  return schemes;
}

function isLikelyPlaySigned(subject: Record<string, string>): boolean {
  const cn = (subject.cn || "").toLowerCase();
  const o = (subject.o || "").toLowerCase();
  return (
    o.includes("google") ||
    cn.includes("google play app signing") ||
    cn === "google" ||
    cn.includes("upload")
  );
}

function buildSigningNotes(
  parsed: NonNullable<Awaited<ReturnType<typeof parseSignatureBlock>>>,
): string[] {
  const notes: string[] = [];
  // Validity window.
  try {
    const fromYear = parseInt(parsed.validFrom.slice(0, 4), 10);
    const untilYear = parseInt(parsed.validUntil.slice(0, 4), 10);
    if (untilYear - fromYear >= 30) {
      notes.push(`Certificate valid for ${untilYear - fromYear} years — common for self-signed dev certs.`);
    }
  } catch {
    /* ignore */
  }
  if (!isLikelyPlaySigned(parsed.subject)) {
    notes.push("Self-signed certificate. Not rotated through Play App Signing.");
  }
  return notes;
}

function unsignedFallback(reason: string): ApkData["signing"] {
  return {
    signed: false,
    schemes: [],
    googlePlaySigned: false,
    signer: {
      cn: "",
      ou: "",
      o: "",
      l: "",
      st: "",
      c: "",
      serialNumber: "",
      validFrom: "",
      validUntil: "",
      sigAlgorithm: "",
      keyAlgorithm: "",
      certSha256: "",
      certFingerprint: "",
    },
    notes: [reason],
  };
}

/* ---------- Container detection (.apkm / .xapk / .apks / .aab) ---------- */

export interface ContainerInfo {
  kind: "apk" | "apkm" | "xapk" | "apks" | "aab";
  baseApkBytes?: Uint8Array;
  baseApkName?: string;
  splitApks: string[];
  /** Bytes for each split APK keyed by inner-zip name. */
  splitApkBytes: Record<string, Uint8Array>;
  metaFiles: string[];
}

/** Quick check: does an inner APK's AndroidManifest.xml carry a split= attribute? */
function manifestHasSplitAttr(apkBytes: Uint8Array): boolean | null {
  try {
    const inner = unzipSync(apkBytes);
    const m = inner["AndroidManifest.xml"];
    if (!m) return null;
    const doc = decodeAxml(m);
    if (!doc.root) return null;
    return getAttr(doc.root, "split") != null;
  } catch {
    return null;
  }
}

/** Read the package name out of an inner APK's manifest. */
function manifestPackage(apkBytes: Uint8Array): string | null {
  try {
    const inner = unzipSync(apkBytes);
    const m = inner["AndroidManifest.xml"];
    if (!m) return null;
    const doc = decodeAxml(m);
    return doc.root ? getAttr(doc.root, "package") : null;
  } catch {
    return null;
  }
}

function kindFromName(fileName: string): "apkm" | "xapk" | "apks" | null {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".apkm")) return "apkm";
  if (lower.endsWith(".xapk")) return "xapk";
  if (lower.endsWith(".apks")) return "apks";
  return null;
}

function detectContainer(
  unzipped: Record<string, Uint8Array>,
  fileName: string,
  forceContainer: boolean,
): ContainerInfo {
  const entries = Object.entries(unzipped);

  // AAB — Android App Bundle: has BundleConfig.pb at the root.
  if (unzipped["BundleConfig.pb"] || fileName.toLowerCase().endsWith(".aab")) {
    return { kind: "aab", splitApks: [], splitApkBytes: {}, metaFiles: [] };
  }

  const innerApks = entries.filter(([n]) => n.toLowerCase().endsWith(".apk"));
  const hasTopManifest = !!unzipped["AndroidManifest.xml"];

  // Not a container: a normal APK has AndroidManifest.xml at the top and no
  // nested .apk files. (We still allow forceContainer when the caller pre-
  // packed multiple files into a synthetic zip.)
  if (innerApks.length === 0 || (hasTopManifest && !forceContainer)) {
    return { kind: "apk", splitApks: [], splitApkBytes: {}, metaFiles: [] };
  }

  const kind: ContainerInfo["kind"] = kindFromName(fileName) ?? "apks";

  // Pick a base APK in priority order.
  let baseName: string | null = null;
  let baseBytes: Uint8Array | null = null;

  // (1) literal "base.apk" — the convention in .apks bundles.
  const literalBase = innerApks.find(([n]) => /(^|\/)base\.apk$/i.test(n));
  if (literalBase) {
    baseName = literalBase[0];
    baseBytes = literalBase[1];
  }

  // (2) <package>.apk — XAPK convention. Try to read the package from
  //     manifest.json or info.json if present.
  if (!baseName) {
    const metaText: string =
      (unzipped["manifest.json"] && strFromU8(unzipped["manifest.json"])) ||
      (unzipped["info.json"] && strFromU8(unzipped["info.json"])) ||
      "";
    let pkg: string | null = null;
    if (metaText) {
      try {
        const meta = JSON.parse(metaText);
        pkg = meta.package_name || meta.pname || meta.package || meta.pkg || null;
      } catch {
        // best-effort regex fall-through
        const m = metaText.match(/"package_name"\s*:\s*"([^"]+)"|"pname"\s*:\s*"([^"]+)"|"package"\s*:\s*"([^"]+)"/);
        pkg = m ? (m[1] || m[2] || m[3]) : null;
      }
    }
    if (pkg) {
      const want = pkg + ".apk";
      const m = innerApks.find(([n]) => n.toLowerCase().endsWith("/" + want.toLowerCase()) || n.toLowerCase() === want.toLowerCase());
      if (m) {
        baseName = m[0];
        baseBytes = m[1];
      }
    }
  }

  // (3) Fallback: inspect every inner APK's manifest and pick the one
  //     whose root <manifest> has no split= attribute. This is robust to
  //     vendor-specific filenames (XAPKs from APKPure often name the base
  //     by package, e.g. com.whatsapp.apk).
  if (!baseName) {
    for (const [n, b] of innerApks) {
      const hasSplit = manifestHasSplitAttr(b);
      if (hasSplit === false) {
        baseName = n;
        baseBytes = b;
        break;
      }
    }
  }

  // (4) Last resort: the largest inner APK.
  if (!baseName && innerApks.length > 0) {
    const sorted = [...innerApks].sort((a, b) => b[1].length - a[1].length);
    baseName = sorted[0][0];
    baseBytes = sorted[0][1];
  }

  const splitPairs = innerApks.filter(([n]) => n !== baseName);
  const splitApks = splitPairs.map(([n]) => n);
  const splitApkBytes: Record<string, Uint8Array> = {};
  for (const [n, b] of splitPairs) splitApkBytes[n] = b;

  const metaFiles = entries
    .filter(([n]) => !n.toLowerCase().endsWith(".apk") && !n.toLowerCase().endsWith(".apk/"))
    .filter(([n]) => /\.(json|png|jpg|jpeg|webp|ico|properties|txt|sbn|md5|pb|yml|yaml)$/i.test(n))
    .map(([n]) => n)
    .slice(0, 16);

  return {
    kind,
    baseApkBytes: baseBytes ?? undefined,
    baseApkName: baseName ?? undefined,
    splitApks,
    splitApkBytes,
    metaFiles,
  };
}

/* ---------- Shannon entropy (used for the generic-packer heuristic) ---------- */

function shannonEntropy(buf: Uint8Array, sampleSize = 65536): number {
  // Sample a window in the middle of the buffer for speed on large files.
  const n = buf.length;
  if (n === 0) return 0;
  const start = Math.max(0, Math.floor(n / 2) - Math.floor(sampleSize / 2));
  const end = Math.min(n, start + sampleSize);
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[buf[i]]++;
  const len = end - start;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    h -= p * Math.log2(p);
  }
  return h;
}

/* ---------- Obfuscation / packer detection ---------- */

interface PackerSignature {
  name: string;
  classMatches?: (RegExp | string)[];
  soMatches?: RegExp[];
  assetMatches?: RegExp[];
}

const PACKERS: PackerSignature[] = [
  {
    name: "Bangcle / Jiagu (com.stub.StubApp entry)",
    classMatches: ["com/stub/StubApp"],
    soMatches: [/libjiagu(_64|_a64|_x86|_x64)?\.so$/i],
  },
  {
    name: "Tencent Legu (libshella / libshellx / Bugly)",
    classMatches: ["com/tencent/StubShell"],
    soMatches: [/libshell[a-z]?\.so$/i, /libBugly\.so$/i, /libtup\.so$/i],
  },
  {
    name: "Qihoo 360 (libprotectClass)",
    classMatches: ["com/qihoo/util/StubApp"],
    soMatches: [/libprotectClass(_x86)?\.so$/i, /lib360RP\.so$/i],
  },
  {
    name: "Bangcle Secneo",
    soMatches: [/libsecexe\.so$/i, /libsecmain\.so$/i, /libDexHelper\.so$/i],
    assetMatches: [/^assets\/secdata\d+\.jar$/i],
  },
  {
    name: "Alibaba Mobile Guard",
    classMatches: ["com/alibaba/wireless/security", "com/taobao/wireless/security"],
    soMatches: [/libsgmainso-[\d.]+\.so$/i, /libsgsecuritybody.*\.so$/i, /libmobisec\.so$/i],
    assetMatches: [/^assets\/aliprotect.*$/i, /^assets\/0\/[A-Za-z0-9]+$/],
  },
  {
    name: "NetEase Yidun (易盾)",
    classMatches: ["com/netease/mam", "com/netease/yidun", "com/netease/nis"],
    soMatches: [/libyidun\.so$/i, /libNGSecurity\.so$/i, /libnetease.*\.so$/i],
  },
  {
    name: "Ijiami (爱加密)",
    soMatches: [/libexec\.so$/i, /libexecmain\.so$/i, /libsecmain\.so$/i],
    assetMatches: [/^assets\/ijiami\.dat$/i, /^assets\/ijiami\.ajm$/i],
  },
  {
    name: "Naga packer",
    soMatches: [/libnaga\.so$/i],
    assetMatches: [/^assets\/0\/[a-z]$/i],
  },
  {
    name: "DexProtector",
    soMatches: [/lib(lt)?dexprotector\.so$/i],
  },
  {
    name: "Tencent MobileSecKit (newer)",
    soMatches: [/libmobile_sec_kit\.so$/i, /libBugly_Native\.so$/i, /libtosprotection.*\.so$/i],
  },
];

function detectObfuscation(
  dexStrings: string[],
  soNames: string[],
  unzipped: Record<string, Uint8Array>,
): ApkData["obfuscation"] {
  const indicators: ApkData["obfuscation"]["indicators"] = [];
  let packer: string | null = null;

  // ---- Vendor-specific packer fingerprinting (PACKERS table) ----
  const assetNames = Object.keys(unzipped);
  for (const sig of PACKERS) {
    const classHit = sig.classMatches?.find((needle) =>
      typeof needle === "string"
        ? dexStrings.some((s) => s.includes(needle))
        : dexStrings.some((s) => needle.test(s)),
    );
    const soHit = sig.soMatches?.flatMap((re) => soNames.filter((n) => re.test(n)))[0];
    const assetHit = sig.assetMatches?.flatMap((re) => assetNames.filter((n) => re.test(n)))[0];
    if (classHit || soHit || assetHit) {
      if (!packer) packer = sig.name;
      const detail =
        [
          classHit ? `class ${String(classHit)}` : null,
          soHit ? `native lib ${soHit}` : null,
          assetHit ? `asset ${assetHit}` : null,
        ]
          .filter(Boolean)
          .join(" · ") || sig.name;
      indicators.push({ kind: "Native code packer", detail: `${sig.name} — ${detail}` });
    }
  }

  // ---- Class-name mangling heuristic ----
  let mangled = 0;
  let total = 0;
  for (const s of dexStrings) {
    if (s.length > 2 && s[0] === "L" && s.endsWith(";")) {
      total++;
      const inner = s.slice(1, -1);
      const last = inner.split("/").pop() || "";
      if (last.length <= 2 && /^[a-z$]{1,2}$/.test(last)) mangled++;
    }
  }
  const mangleRatio = total > 0 ? mangled / total : 0;
  if (mangleRatio > 0.3) {
    indicators.push({
      kind: "Class name mangling",
      detail: `${(mangleRatio * 100).toFixed(1)}% of classes use 1–2 character names`,
    });
  }

  // ---- Dynamic dex loading ----
  if (dexStrings.some((s) => s.includes("DexClassLoader") || s.includes("PathClassLoader"))) {
    indicators.push({ kind: "Dynamic dex loading", detail: "DexClassLoader.loadClass() observed" });
  }

  // ---- Generic-packer heuristic ---------------------------------------
  // When the main classes.dex is unusually small AND a large high-entropy
  // payload lives in assets/, the app is almost certainly packed even if
  // no vendor fingerprint matched. This is what catches Qidian-style
  // apps that use vendor-customized packers we don't have a signature for.
  if (!packer) {
    const dexBytes = unzipped["classes.dex"];
    const dexSize = dexBytes ? dexBytes.length : 0;
    let bigPayload: { name: string; size: number; entropy: number } | null = null;
    for (const [n, b] of Object.entries(unzipped)) {
      if (!n.startsWith("assets/")) continue;
      if (b.length < 1024 * 1024) continue;
      // Skip well-known compressed asset types that are inherently high-entropy.
      if (/\.(zip|jar|apk|7z|gz|xz|bz2|zst|mp4|m4a|webm|webp|png|jpg|jpeg|woff2?)$/i.test(n)) continue;
      const e = shannonEntropy(b);
      if (e >= 7.5) {
        if (!bigPayload || b.length > bigPayload.size) {
          bigPayload = { name: n, size: b.length, entropy: e };
        }
      }
    }
    if (dexSize > 0 && dexSize < 500 * 1024 && bigPayload) {
      packer = "Generic (high-entropy encrypted payload + tiny classes.dex)";
      indicators.push({
        kind: "Generic packer (heuristic)",
        detail: `classes.dex is ${(dexSize / 1024).toFixed(1)} KB while ${bigPayload.name} is ${(bigPayload.size / 1024 / 1024).toFixed(2)} MB at H≈${bigPayload.entropy.toFixed(2)} bits/byte — looks like an encrypted dex payload that will be decrypted at runtime by an unidentified packer.`,
      });
    } else if (bigPayload) {
      // Even without a small dex, surface the high-entropy asset as a softer indicator.
      indicators.push({
        kind: "High-entropy asset",
        detail: `${bigPayload.name} (${(bigPayload.size / 1024 / 1024).toFixed(2)} MB) at H≈${bigPayload.entropy.toFixed(2)} bits/byte — possibly an encrypted payload, dynamically loaded resource, or compressed media.`,
      });
    }
  }

  let confidence: "low" | "medium" | "high" = "low";
  if (packer || mangleRatio > 0.6) confidence = "high";
  else if (indicators.length >= 2) confidence = "medium";

  return {
    detected: indicators.length > 0,
    confidence,
    indicators,
    packer,
  };
}
