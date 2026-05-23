export type Severity = "danger" | "warn" | "info" | "ok" | "neutral";

export interface FileInfo {
  name: string;
  size: number;
  sizeLabel: string;
  uploadedAt: string;
  parsedIn: number;
}

export interface ManifestInfo {
  package: string;
  versionName: string;
  versionCode: number;
  minSdk: number;
  targetSdk: number;
  compileSdk: number;
  applicationLabel: string;
  mainActivity: string;
  debuggable: boolean;
  allowBackup: boolean;
  networkSecurityConfig: string | null;
  usesCleartextTraffic: boolean;
  applicationName: string | null;
  buildTime?: BuildTimeInfo;
}

export interface BuildTimeInfo {
  /** ISO 8601 timestamp derived from the newest ZIP entry mtime. */
  zipMtime: string | null;
  /** Build-Date line from META-INF/MANIFEST.MF when present. */
  manifestBuildDate?: string;
  /** Created-By line from META-INF/MANIFEST.MF when present. */
  manifestCreatedBy?: string;
}

export interface Hashes {
  md5: string;
  sha1: string;
  sha256: string;
  fileSize: number;
}

export interface SignerSubject {
  cn: string;
  ou: string;
  o: string;
  l: string;
  st: string;
  c: string;
  serialNumber: string;
  validFrom: string;
  validUntil: string;
  sigAlgorithm: string;
  keyAlgorithm: string;
  certSha256: string;
  certFingerprint: string;
}

export interface SigningInfo {
  signed: boolean;
  schemes: string[];
  googlePlaySigned: boolean;
  signer: SignerSubject;
  notes: string[];
}

export interface Architecture {
  abis: string[];
  primary: string;
  hasNativeCode: boolean;
  nativeLibCount: number;
}

export interface Splits {
  isBase: boolean;
  requiredSplits: string[];
  presentSplits: string[];
  missingSplits: string[];
}

export interface GooglePlayServices {
  detected: boolean;
  components: string[];
}

export interface IntegrityInfo {
  safetynet: {
    detected: boolean;
    apiClass: string | null;
    deprecated?: boolean;
    note?: string;
  };
  playIntegrity: {
    detected: boolean;
    apiClass: string | null;
  };
}

export interface ObfuscationInfo {
  detected: boolean;
  confidence: "low" | "medium" | "high";
  indicators: { kind: string; detail: string }[];
  packer: string | null;
}

export type PermissionOrigin = "android" | "own" | "thirdParty";

export interface PermissionItem {
  name: string;
  protection: string;
  severity: Severity;
  desc: string;
  tags?: string[];
  /** Where the permission comes from:
   *  - "android": framework permission (android.permission.* / android.*)
   *  - "own": declared by this app (via <permission> or matches package prefix)
   *  - "thirdParty": defined by another app / SDK (e.g. c2dm, vendors). */
  origin: PermissionOrigin;
  /** True for permissions this app declared with its own <permission> tag. */
  declaredHere?: boolean;
}

export interface IntentFilterData {
  scheme: string;
  host?: string;
  path?: string;
}

export interface IntentFilter {
  action: string;
  categories?: string[];
  data?: IntentFilterData[];
}

export interface ActivityItem {
  name: string;
  shortName: string;
  exported: boolean;
  launcher: boolean;
  launchMode: string;
  theme?: string;
  configChanges?: string;
  isAlias?: boolean;
  aliasTarget?: string;
  severity: Severity;
  intentFilters: IntentFilter[];
  flags?: string[];
  note?: string;
  /** True if the activity name looks R8/ProGuard-mangled (e.g. "kj.Jte"). */
  obfuscated?: boolean;
}

export interface LibraryItem {
  id: string;
  name: string;
  version: string;
  friendly: string;
  category: string;
  severity: Severity;
  indicator?: string;
  note?: string;
  url?: string;
  /** Name of the split APK this library was found in, if any. */
  splitSource?: string;
}

export interface YaraMatch {
  id: string;
  rule: string;
  severity: Severity;
  confidence: 1 | 2 | 3 | 4 | 5;
  desc: string;
  tags: string[];
  evidence: string;
  caveat: string;
  /** MITRE ATT&CK technique ID, e.g. "T1626.001". */
  attack?: string;
  /** MITRE ATT&CK tactic name, e.g. "Privilege Escalation". */
  tactic?: string;
}

export interface ErrorEntry {
  severity: "info" | "warn" | "danger";
  icon: "info" | "warn" | "alert";
  title: string;
  detail: string;
}

export interface StringEntry {
  off: string;
  src: "dex" | "res" | "lib" | "asset";
  v: string;
}

export type AssetKind =
  | "manifest"
  | "dex"
  | "arsc"
  | "folder"
  | "xml"
  | "image"
  | "text"
  | "cert"
  | "binary"
  | "so";

export interface AssetNode {
  p: string;
  kind: AssetKind;
  size?: number;
  children?: AssetNode[];
  suspicious?: boolean;
  /** True if the worker buffered this file's bytes into ApkData.rawFiles
   *  so the asset preview / hex view can render it on the main thread. */
  bufferedInPreview?: boolean;
}

export interface CodeClassRef {
  /** Dex type descriptor, e.g. "Lcom/foo/Bar;". */
  type: string;
  /** Dotted form, e.g. "com.foo.Bar". */
  dotted: string;
  /** Name of the dex file (e.g. "classes.dex"). */
  dex: string;
  superType: string | null;
  accessFlags: number;
  interfaces: string[];
  methodCount: number;
  fieldCount: number;
}

export interface CodeStringRef {
  dex: string;
  off: string;
  v: string;
}

export interface CodeIndex {
  /** All class declarations across all dex files, keyed by dotted name. */
  classes: Record<string, CodeClassRef>;
  /** Flat list (lossless) for iteration. */
  classList: CodeClassRef[];
  /** Sampled dex strings (capped) for substring search; keyed by dex name. */
  dexStrings: { dex: string; strings: { off: string; v: string }[] }[];
}

export interface ApkData {
  file: FileInfo;
  manifest: ManifestInfo;
  hashes: Hashes;
  signing: SigningInfo;
  architecture: Architecture;
  splits: Splits;
  googlePlayServices: GooglePlayServices;
  integrity: IntegrityInfo;
  obfuscation: ObfuscationInfo;
  permissions: PermissionItem[];
  activities: ActivityItem[];
  libraries: LibraryItem[];
  yara: YaraMatch[];
  errors: ErrorEntry[];
  strings: StringEntry[];
  assets: { tree: AssetNode[] };
  /** Raw bytes for selected files keyed by path (only for small/preview-worthy entries). */
  rawFiles?: Record<string, Uint8Array>;
  /** Decoded AndroidManifest.xml text (best-effort). */
  decodedManifestXml?: string;
  /** Lightweight code index for the "show in code" feature. */
  codeIndex?: CodeIndex;
}

export type WorkerProgress =
  | { kind: "step"; idx: number; total: number; label: string }
  | { kind: "done"; data: ApkData }
  | { kind: "error"; message: string };
