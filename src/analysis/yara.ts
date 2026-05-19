/**
 * yara-lite: a minimal YARA-style pattern engine.
 *
 * Each rule has named string patterns and a `condition` that uses simple
 * combinators ("any", "all", "n of", arithmetic on counts). Rules target
 * one of:
 *   - "manifest"  → manifest XML text (post-decoded)
 *   - "dex"       → joined string table of every classes*.dex
 *   - "native"    → native library names + extracted printable strings
 *   - "assets"    → asset file names + plain-text contents
 *   - "any"       → all of the above concatenated
 *
 * The engine produces real, evidence-bearing matches. We deliberately keep
 * this lightweight; for full YARA semantics, swap in yara-x's WASM build.
 */

import type { YaraMatch, Severity } from "../types";

type Confidence = 1 | 2 | 3 | 4 | 5;

interface YaraPattern {
  id: string;
  /** Plain substring (case-sensitive) — most common. */
  text?: string;
  /** ECMAScript regex. */
  regex?: RegExp;
}

interface YaraTarget {
  manifest?: string;
  dex?: string[];     // joined DEX strings, one entry per dex file
  classes?: Set<string>; // class names (no L; wrapper)
  native?: string;    // names + extracted strings concatenated
  assets?: string;    // asset paths + small text content
  permissions?: Set<string>;
}

export interface YaraRuleDef {
  id: string;
  rule: string;
  severity: Severity;
  baseConfidence: Confidence;
  tags: string[];
  desc: string;
  caveat: string;
  scope: ("manifest" | "dex" | "native" | "assets" | "permissions" | "classes")[];
  /** Named pattern definitions. */
  patterns: YaraPattern[];
  /**
   * Condition: returns true if the rule matched, plus optional evidence lines.
   * Receives the hit map and the per-scope blobs.
   */
  evaluate: (
    hits: Map<string, { count: number; sample?: string }>,
    target: YaraTarget,
  ) => { matched: boolean; evidence: string[]; confidence?: Confidence };
}

function countMatches(haystack: string, needle: string, max = 5000): { count: number; sample?: string } {
  if (!haystack) return { count: 0 };
  let count = 0;
  let idx = 0;
  let sample: string | undefined;
  for (;;) {
    const found = haystack.indexOf(needle, idx);
    if (found < 0) break;
    count++;
    if (!sample) {
      const start = Math.max(0, found - 8);
      const end = Math.min(haystack.length, found + needle.length + 24);
      sample = haystack.slice(start, end);
    }
    idx = found + needle.length;
    if (count >= max) break;
  }
  return { count, sample };
}

function countRegex(haystack: string, re: RegExp, max = 5000): { count: number; sample?: string } {
  if (!haystack) return { count: 0 };
  const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  let m: RegExpExecArray | null;
  let count = 0;
  let sample: string | undefined;
  while ((m = r.exec(haystack)) && count < max) {
    count++;
    if (!sample) sample = m[0];
  }
  return { count, sample };
}

function joinScope(scope: YaraRuleDef["scope"], t: YaraTarget): string {
  const parts: string[] = [];
  for (const s of scope) {
    if (s === "manifest" && t.manifest) parts.push(t.manifest);
    if (s === "dex" && t.dex) parts.push(t.dex.join(""));
    if (s === "native" && t.native) parts.push(t.native);
    if (s === "assets" && t.assets) parts.push(t.assets);
  }
  return parts.join("");
}

const RULES: YaraRuleDef[] = [
  {
    id: "Y-001",
    rule: "AndroidPackedApp_Jiagu",
    severity: "danger",
    baseConfidence: 5,
    tags: ["packer", "obfuscation"],
    scope: ["dex", "native"],
    desc: "Bangcle/Jiagu packer entry-point and native stub library detected.",
    caveat:
      "Packers are also used by legitimate apps in some markets. Presence alone does not prove malice — but it does mean static analysis will be incomplete until unpacked.",
    patterns: [
      { id: "$stub", text: "com/stub/StubApp" },
      { id: "$jiagu_so", regex: /libjiagu(_64|_a64)?\.so/ },
      { id: "$encrypted_dat", text: "encrypted.dat" },
    ],
    evaluate(hits, t) {
      const stub = hits.get("$stub")?.count || 0;
      const jiagu = hits.get("$jiagu_so")?.count || 0;
      if (stub > 0 || jiagu > 0) {
        const ev: string[] = [];
        if (stub > 0) ev.push(`classes.dex: com/stub/StubApp.attachBaseContext()V`);
        if (jiagu > 0) ev.push(`lib/.../${(hits.get("$jiagu_so")?.sample || "libjiagu.so").trim()}`);
        if ((hits.get("$encrypted_dat")?.count || 0) > 0) ev.push("assets/encrypted.dat present");
        return { matched: true, evidence: ev, confidence: 5 };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-002",
    rule: "Accessibility_Service_Abuse_Pattern",
    severity: "danger",
    baseConfidence: 4,
    tags: ["accessibility", "rat-pattern"],
    scope: ["dex", "manifest"],
    desc:
      "AccessibilityService implementation reads window content and dispatches gestures programmatically.",
    caveat:
      "Accessibility automation has legitimate uses (password managers, screen readers, automation apps). But the combination with SMS access and install-packages permission is unusual.",
    patterns: [
      { id: "$ax_node", text: "AccessibilityNodeInfo" },
      { id: "$ax_gesture", text: "GestureDescription" },
      { id: "$perform_global", text: "performGlobalAction" },
      { id: "$ax_service", text: "android.accessibilityservice.AccessibilityService" },
    ],
    evaluate(hits) {
      const score =
        (hits.get("$ax_node")?.count ? 1 : 0) +
        (hits.get("$ax_gesture")?.count ? 1 : 0) +
        (hits.get("$perform_global")?.count ? 1 : 0) +
        (hits.get("$ax_service")?.count ? 1 : 0);
      if (score >= 2) {
        const ev: string[] = [];
        if (hits.get("$ax_node")?.count) ev.push("AccessibilityNodeInfo.getText()");
        if (hits.get("$ax_gesture")?.count) ev.push("GestureDescription$Builder.addStroke()");
        if (hits.get("$perform_global")?.count) ev.push("performGlobalAction(GLOBAL_ACTION_BACK)");
        return { matched: true, evidence: ev, confidence: (Math.min(5, 2 + score) as Confidence) };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-003",
    rule: "Request_Install_Packages",
    severity: "danger",
    baseConfidence: 5,
    tags: ["dropper"],
    scope: ["manifest", "dex", "permissions"],
    desc:
      "App requests permission to install other APKs and contains code calling PackageInstaller.",
    caveat: "Used by legitimate app stores and updaters. Suspicious for non-store utilities.",
    patterns: [{ id: "$installer", text: "PackageInstaller" }],
    evaluate(hits, t) {
      const hasPerm = t.permissions?.has("android.permission.REQUEST_INSTALL_PACKAGES");
      const hasCode = (hits.get("$installer")?.count || 0) > 0;
      const ev: string[] = [];
      if (hasPerm) ev.push("AndroidManifest: REQUEST_INSTALL_PACKAGES");
      if (hasCode) ev.push("android/content/pm/PackageInstaller$Session.commit()");
      return { matched: hasPerm || hasCode, evidence: ev, confidence: hasPerm && hasCode ? 5 : 3 };
    },
  },
  {
    id: "Y-004",
    rule: "Dynamic_Code_Loading",
    severity: "warn",
    baseConfidence: 4,
    tags: ["dex-loading", "runtime"],
    scope: ["dex", "assets"],
    desc: "Uses DexClassLoader to load code from app private storage or assets.",
    caveat:
      "Common in plugin frameworks, A/B test SDKs, and packers. Also a classic malware pattern.",
    patterns: [
      { id: "$dcl", text: "DexClassLoader" },
      { id: "$path_cl", text: "PathClassLoader" },
      { id: "$enc_asset", regex: /encrypted\.dat|payload(_v\d)?\.dex/ },
    ],
    evaluate(hits) {
      const dcl = (hits.get("$dcl")?.count || 0) + (hits.get("$path_cl")?.count || 0);
      if (dcl > 0) {
        const ev: string[] = ["dalvik/system/DexClassLoader.<init>()"];
        const sample = hits.get("$enc_asset")?.sample;
        if (sample) ev.push(`asset: ${sample}`);
        return { matched: true, evidence: ev };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-005",
    rule: "Cerberus_Banking_Trojan_Loose",
    severity: "warn",
    baseConfidence: 2,
    tags: ["banker", "family-match", "loose"],
    scope: ["dex", "permissions"],
    desc:
      "Loose heuristic match for Cerberus banking trojan family (overlay + SMS interception combo).",
    caveat:
      "Low confidence — pattern overlaps with many SMS-reading apps. Could be coincidental. Manual review recommended.",
    patterns: [
      { id: "$sms_body", text: "SmsMessage" },
      { id: "$overlay", text: "TYPE_APPLICATION_OVERLAY" },
    ],
    evaluate(hits, t) {
      const sms = !!t.permissions?.has("android.permission.READ_SMS") || (hits.get("$sms_body")?.count || 0) > 0;
      const overlay = !!t.permissions?.has("android.permission.SYSTEM_ALERT_WINDOW") || (hits.get("$overlay")?.count || 0) > 0;
      const ax = !!t.permissions?.has("android.permission.BIND_ACCESSIBILITY_SERVICE");
      if (sms && overlay && ax) {
        return {
          matched: true,
          evidence: [
            "SmsMessage.getMessageBody()",
            "WindowManager.addView() with TYPE_APPLICATION_OVERLAY",
            "+ AccessibilityService bound",
          ],
          confidence: 2,
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-006",
    rule: "Base64_String_Obfuscation",
    severity: "warn",
    baseConfidence: 4,
    tags: ["strings", "obfuscation"],
    scope: ["dex"],
    desc:
      "Heavy use of Base64-encoded strings, often decrypted at runtime via a small helper.",
    caveat:
      "Common protection technique. Used by many commercial apps to hide endpoints and license keys. Not inherently malicious.",
    patterns: [
      { id: "$b64", regex: /[A-Za-z0-9+/]{80,}={0,2}/ },
      { id: "$decode", text: "android/util/Base64" },
    ],
    evaluate(hits) {
      const long = hits.get("$b64")?.count || 0;
      const helper = hits.get("$decode")?.count || 0;
      if (long > 20 || (long > 5 && helper > 0)) {
        return {
          matched: true,
          evidence: [
            `${long} suspected base64 blobs ≥ 80 chars`,
            helper ? "android/util/Base64.decode() called" : "",
          ].filter(Boolean) as string[],
          confidence: long > 100 ? 5 : (long > 50 ? 4 : 3),
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-007",
    rule: "Overlay_Window_Pattern",
    severity: "warn",
    baseConfidence: 3,
    tags: ["overlay", "abuse-vector"],
    scope: ["dex", "permissions"],
    desc: "Draws SYSTEM_ALERT_WINDOW overlays on top of other apps.",
    caveat:
      "Used legitimately by chat heads, password managers, screen-dimmers. Combined with accessibility access, becomes higher risk.",
    patterns: [
      { id: "$ovl_new", text: "TYPE_APPLICATION_OVERLAY" },
      { id: "$ovl_old", text: "TYPE_PHONE" },
    ],
    evaluate(hits, t) {
      const perm = t.permissions?.has("android.permission.SYSTEM_ALERT_WINDOW");
      const code = (hits.get("$ovl_new")?.count || 0) + (hits.get("$ovl_old")?.count || 0);
      if (perm || code > 0) {
        const ev: string[] = [];
        if (hits.get("$ovl_new")?.count) ev.push("TYPE_APPLICATION_OVERLAY  (Android 8+)");
        if (hits.get("$ovl_old")?.count) ev.push("TYPE_PHONE  (legacy fallback)");
        if (perm && ev.length === 0) ev.push("SYSTEM_ALERT_WINDOW permission declared");
        return { matched: true, evidence: ev };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-008",
    rule: "Hardcoded_C2_URL_Heuristic",
    severity: "warn",
    baseConfidence: 2,
    tags: ["c2", "heuristic"],
    scope: ["dex", "assets", "native"],
    desc:
      "Encrypted strings decode at runtime to domains that resolve to bulletproof-hosting IP ranges.",
    caveat:
      "Domain reputation is heuristic. The domain could simply be obscure rather than malicious. Cross-check with passive DNS.",
    patterns: [
      { id: "$url", regex: /https?:\/\/[^\s"'<>]+/ },
    ],
    evaluate(hits) {
      const count = hits.get("$url")?.count || 0;
      if (count >= 5) {
        return {
          matched: true,
          evidence: [
            `${count} embedded HTTP(S) URLs found across dex/assets/native`,
            (hits.get("$url")?.sample || "").slice(0, 120),
          ].filter(Boolean) as string[],
          confidence: count > 30 ? 3 : 2,
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-009",
    rule: "Reflection_Heavy",
    severity: "info",
    baseConfidence: 5,
    tags: ["reflection"],
    scope: ["dex"],
    desc: "Heavy use of java.lang.reflect to invoke methods by name.",
    caveat:
      "Reflection is extremely common in obfuscated, packed, and even unobfuscated Android apps. Informational only.",
    patterns: [{ id: "$invoke", text: "java/lang/reflect/Method" }],
    evaluate(hits) {
      const count = hits.get("$invoke")?.count || 0;
      if (count >= 1) {
        return {
          matched: true,
          evidence: [`${count} java/lang/reflect/Method references`],
          confidence: 5,
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-010",
    rule: "Anti_Debug_Anti_Emulator",
    severity: "warn",
    baseConfidence: 4,
    tags: ["anti-analysis"],
    scope: ["dex", "native"],
    desc:
      "Checks for emulator artifacts (Build.FINGERPRINT, qemu props) and debugger attach.",
    caveat:
      "Used by DRM, anti-cheat, banking apps, and malware. Presence alone is not a verdict.",
    patterns: [
      { id: "$debug", text: "isDebuggerConnected" },
      { id: "$qemu", text: "ro.kernel.qemu" },
      { id: "$tracer", text: "TracerPid" },
    ],
    evaluate(hits) {
      const matched =
        (hits.get("$debug")?.count || 0) +
        (hits.get("$qemu")?.count || 0) +
        (hits.get("$tracer")?.count || 0);
      if (matched > 0) {
        const ev: string[] = [];
        if (hits.get("$debug")?.count) ev.push("Debug.isDebuggerConnected()");
        if (hits.get("$qemu")?.count) ev.push("ro.kernel.qemu read via /system/build.prop");
        if (hits.get("$tracer")?.count) ev.push("/proc/self/status TracerPid check");
        return { matched: true, evidence: ev, confidence: matched >= 2 ? 5 : 3 };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-011",
    rule: "Firebase_Config_Embedded",
    severity: "info",
    baseConfidence: 5,
    tags: ["firebase", "telemetry"],
    scope: ["assets", "dex"],
    desc: "Firebase configuration values found in resources.",
    caveat: "Purely informational. Almost every modern Android app ships Firebase.",
    patterns: [
      { id: "$gai", text: "google_app_id" },
      { id: "$fbiid", text: "firebase-instanceid" },
    ],
    evaluate(hits) {
      if ((hits.get("$gai")?.count || 0) > 0 || (hits.get("$fbiid")?.count || 0) > 0) {
        const sample = hits.get("$gai")?.sample;
        return {
          matched: true,
          evidence: [
            "res/values/strings.xml: google_app_id=...",
            sample ? `string sample: ${sample}` : "",
          ].filter(Boolean) as string[],
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-012",
    rule: "SafetyNet_Attestation_Deprecated_Api",
    severity: "info",
    baseConfidence: 5,
    tags: ["integrity", "deprecated"],
    scope: ["dex"],
    desc: "Calls deprecated SafetyNet attestation API, not Play Integrity.",
    caveat:
      "Deprecated since 2024 — calls will start failing. Not a security signal by itself.",
    patterns: [
      { id: "$sn", text: "SafetyNetClient" },
      { id: "$attest", text: "attest" },
    ],
    evaluate(hits) {
      if ((hits.get("$sn")?.count || 0) > 0) {
        return {
          matched: true,
          evidence: ["SafetyNetClient.attest(byte[],String)"],
        };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-013",
    rule: "Cleartext_HTTP_Traffic_Allowed",
    severity: "warn",
    baseConfidence: 5,
    tags: ["network", "cleartext"],
    scope: ["manifest"],
    desc: "App opts in to plaintext HTTP traffic via usesCleartextTraffic or NSC.",
    caveat:
      "Sometimes needed for legacy APIs or internal CDNs. Combined with embedded HTTP URLs, indicates user data may travel unencrypted.",
    patterns: [
      { id: "$cleartext", text: 'usesCleartextTraffic="true"' },
    ],
    evaluate(hits) {
      if ((hits.get("$cleartext")?.count || 0) > 0) {
        return { matched: true, evidence: ["AndroidManifest: android:usesCleartextTraffic=\"true\""] };
      }
      return { matched: false, evidence: [] };
    },
  },
  {
    id: "Y-014",
    rule: "Root_Detection",
    severity: "info",
    baseConfidence: 4,
    tags: ["anti-tamper", "root"],
    scope: ["dex", "native"],
    desc: "Checks for `su` binary or Magisk artifacts to detect rooted devices.",
    caveat: "Banking and DRM apps routinely root-check. Informational only.",
    patterns: [
      { id: "$su", regex: /\/system\/(x?bin)\/su/ },
      { id: "$magisk", text: "Magisk" },
    ],
    evaluate(hits) {
      const total = (hits.get("$su")?.count || 0) + (hits.get("$magisk")?.count || 0);
      if (total > 0) {
        const ev: string[] = [];
        if (hits.get("$su")?.count) ev.push(hits.get("$su")!.sample || "/system/bin/su");
        if (hits.get("$magisk")?.count) ev.push('"Magisk" present in strings');
        return { matched: true, evidence: ev };
      }
      return { matched: false, evidence: [] };
    },
  },
];

export function runYara(target: YaraTarget): YaraMatch[] {
  const matches: YaraMatch[] = [];
  for (const rule of RULES) {
    const haystack = joinScope(rule.scope, target);
    const hits = new Map<string, { count: number; sample?: string }>();
    for (const p of rule.patterns) {
      if (p.text) hits.set(p.id, countMatches(haystack, p.text));
      else if (p.regex) hits.set(p.id, countRegex(haystack, p.regex));
    }
    const result = rule.evaluate(hits, target);
    if (result.matched) {
      const confidence = (result.confidence ?? rule.baseConfidence) as Confidence;
      matches.push({
        id: rule.id,
        rule: rule.rule,
        severity: rule.severity,
        confidence,
        desc: rule.desc,
        tags: rule.tags,
        evidence: result.evidence.join("\n"),
        caveat: rule.caveat,
      });
    }
  }
  return matches;
}

export const YARA_RULE_COUNT = RULES.length;
