/** APK analysis orchestrator. Pulls together unzip, axml, dex, hashes, libs, yara. */

import { unzipSync, strFromU8 } from "fflate";
import type {
  ApkData,
  ActivityItem,
  AssetNode,
  ErrorEntry,
  IntentFilter,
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
import { isDexMagic, parseDex, parseDexStrings } from "./dex";
import { extractStrings, hexOffset } from "./strings";
import { buildPermissions } from "./permissions";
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

function buildTree(paths: { name: string; size: number; suspicious?: boolean }[]): AssetNode[] {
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
  activities: ActivityItem[];
  splits: ApkData["splits"];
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
    activities,
    splits,
  };
}

export async function analyzeApk(
  fileName: string,
  bytes: Uint8Array,
  onProgress: ProgressFn,
): Promise<ApkData> {
  const t0 = performance.now();
  const totalSize = bytes.length;

  /* 1. Verify zip + list contents. */
  onProgress(0, ANALYSIS_STEPS[0]);
  let unzipped: Record<string, Uint8Array>;
  try {
    unzipped = unzipSync(bytes);
  } catch (e) {
    throw new Error("Invalid or corrupt APK (zip): " + (e as Error).message);
  }

  /* 2. AndroidManifest.xml */
  onProgress(1, ANALYSIS_STEPS[1]);
  const manifestBytes = unzipped["AndroidManifest.xml"];
  let manifestDoc: AxmlDocument = { root: null, xml: "" };
  if (manifestBytes) {
    manifestDoc = decodeAxml(manifestBytes);
  }
  const { manifest, permissions: permNames, activities, splits } = readManifest(manifestDoc);
  const permissionsCatalog = buildPermissions(permNames);

  /* 3. DEX disassembly (strings + types + methods + fields + classes) */
  onProgress(2, ANALYSIS_STEPS[2]);
  const dexFiles = Object.entries(unzipped)
    .filter(([n, b]) => /^classes\d*\.dex$/.test(n) && isDexMagic(b));

  const dexStringEntries: StringEntry[] = [];
  const allDexStrings: string[] = [];
  let dexClassesUnion = "";
  for (const [_name, bytes] of dexFiles) {
    const dis = parseDex(bytes);
    // Strings go to the strings tab + the YARA dex haystack.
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
  // Backwards compat: parseDexStrings still exists for callers that only need strings.
  void parseDexStrings;

  /* 4. Native libs */
  onProgress(3, ANALYSIS_STEPS[3]);
  const soEntries = Object.entries(unzipped).filter(([n]) => n.startsWith("lib/") && n.endsWith(".so"));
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

  // Build asset tree with suspicious flags.
  const flatPaths = Object.entries(unzipped).map(([name, b]) => ({
    name,
    size: b.length,
    suspicious: SUSPICIOUS_FILES.has(name.split("/").pop() || "") || /encrypted|payload/i.test(name),
  }));
  const tree = buildTree(flatPaths);

  // Obfuscation detection.
  const obfuscation = detectObfuscation(allDexStrings, soNames, dexFiles.length);

  // Errors / issues (analysis-time warnings).
  const errors: ErrorEntry[] = [];
  if (splits.missingSplits.length > 0) {
    errors.push({
      severity: "warn",
      icon: "warn",
      title: "Configuration splits missing — this looks like a base APK without its splits.",
      detail: `Detected required splits in AndroidManifest: ${splits.missingSplits.join(", ")}. None of these were uploaded. Static analysis will work, but the install simulation will fail and language resources / per-DPI assets cannot be inspected.\n\nTo get a complete picture, upload all split APKs together, or provide the .apks bundle.`,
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
    rawFiles: {
      "AndroidManifest.xml": manifestBytes ?? new Uint8Array(),
    },
    decodedManifestXml: manifestDoc.xml,
  };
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

function detectObfuscation(
  dexStrings: string[],
  soNames: string[],
  dexCount: number,
): ApkData["obfuscation"] {
  const indicators: ApkData["obfuscation"]["indicators"] = [];
  let packer: string | null = null;

  // Jiagu detection.
  const stub = dexStrings.find((s) => s === "Lcom/stub/StubApp;" || s.includes("com/stub/StubApp"));
  const jiaguSo = soNames.find((n) => /libjiagu/.test(n));
  if (stub || jiaguSo) {
    packer = "Jiagu (com.stub.StubApp entry)";
    indicators.push({ kind: "Native code packer", detail: "libjiagu present — suggests Bangcle/Jiagu-family packer" });
  }
  // Tencent legu.
  if (soNames.some((n) => /libshell|libBugly/.test(n))) {
    packer = packer || "Tencent Legu (libshell)";
    indicators.push({ kind: "Native code packer", detail: "libshell.so present — likely Tencent Legu packer" });
  }
  // Class-name mangling: lots of 1- or 2-char L… type names.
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
  let mangleRatio = total > 0 ? mangled / total : 0;
  if (mangleRatio > 0.3) {
    indicators.push({
      kind: "Class name mangling",
      detail: `${(mangleRatio * 100).toFixed(1)}% of classes use 1–2 character names`,
    });
  }
  // Reflection heavy.
  if (dexStrings.some((s) => s.includes("DexClassLoader") || s.includes("PathClassLoader"))) {
    indicators.push({ kind: "Dynamic dex loading", detail: "DexClassLoader.loadClass() observed" });
  }
  if (dexStrings.includes("Ljava/lang/reflect/Method;")) {
    // ok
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
