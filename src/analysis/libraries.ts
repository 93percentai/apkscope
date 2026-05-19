/** Library / SDK fingerprinting from package names in DEX + native lib names. */

import type { LibraryItem, Severity } from "../types";

interface LibFingerprint {
  id: string;
  name: string;
  friendly: string;
  category: string;
  severity: Severity;
  /** Detect via class-name prefix appearing in DEX strings (Lcom/foo/bar). */
  classPrefixes?: string[];
  /** Detect via raw substring in DEX or strings tables. */
  substrings?: string[];
  /** Detect via lib/*.so filename. */
  nativeLibs?: string[];
  url?: string;
  note?: string;
}

const FINGERPRINTS: LibFingerprint[] = [
  {
    id: "okhttp3",
    name: "okhttp3 / okio",
    friendly: "Square OkHttp HTTP client",
    category: "Networking",
    severity: "info",
    classPrefixes: ["okhttp3/", "okio/"],
    url: "https://square.github.io/okhttp/",
  },
  {
    id: "retrofit2",
    name: "com.squareup.retrofit2",
    friendly: "Square Retrofit type-safe HTTP",
    category: "Networking",
    severity: "info",
    classPrefixes: ["retrofit2/"],
    url: "https://square.github.io/retrofit/",
  },
  {
    id: "androidx",
    name: "androidx.{core,appcompat,lifecycle,...}",
    friendly: "AndroidX Jetpack",
    category: "Framework",
    severity: "info",
    classPrefixes: ["androidx/"],
  },
  {
    id: "kotlin",
    name: "kotlin-stdlib",
    friendly: "Kotlin standard library",
    category: "Language runtime",
    severity: "info",
    classPrefixes: ["kotlin/", "kotlinx/"],
  },
  {
    id: "firebase",
    name: "com.google.firebase.*",
    friendly: "Firebase (Analytics + Messaging + Crashlytics)",
    category: "Analytics / messaging",
    severity: "info",
    classPrefixes: ["com/google/firebase/"],
  },
  {
    id: "gms-ads",
    name: "com.google.android.gms:play-services-ads",
    friendly: "Google Mobile Ads / AdMob",
    category: "Advertising",
    severity: "info",
    classPrefixes: ["com/google/android/gms/ads/"],
  },
  {
    id: "gms-base",
    name: "com.google.android.gms:play-services-base",
    friendly: "Google Play Services (base)",
    category: "Framework",
    severity: "info",
    classPrefixes: ["com/google/android/gms/common/", "com/google/android/gms/internal/"],
  },
  {
    id: "appsflyer",
    name: "com.appsflyer:af-android-sdk",
    friendly: "AppsFlyer attribution SDK",
    category: "Attribution / advertising",
    severity: "warn",
    classPrefixes: ["com/appsflyer/"],
    note: "Collects device fingerprinting signals.",
  },
  {
    id: "facebook",
    name: "com.facebook.android:facebook-core",
    friendly: "Meta SDK (login + analytics)",
    category: "SDK · social",
    severity: "warn",
    classPrefixes: ["com/facebook/"],
    note: "Unusual for a utility app — common in monetization wrappers.",
  },
  {
    id: "ironsource",
    name: "com.ironsource:mediationsdk",
    friendly: "ironSource ad mediation",
    category: "Advertising",
    severity: "warn",
    classPrefixes: ["com/ironsource/"],
    note: "Mediates multiple ad networks; loads code dynamically.",
  },
  {
    id: "unity-ads",
    name: "com.unity3d.ads",
    friendly: "Unity Ads",
    category: "Advertising",
    severity: "info",
    classPrefixes: ["com/unity3d/ads/", "com/unity3d/services/"],
  },
  {
    id: "applovin",
    name: "com.applovin:applovin-sdk",
    friendly: "AppLovin MAX",
    category: "Advertising",
    severity: "info",
    classPrefixes: ["com/applovin/"],
  },
  {
    id: "jiagu",
    name: "com.stub.StubApp + libjiagu_64.so",
    friendly: "Bangcle Jiagu packer (or fork)",
    category: "Packer / protection",
    severity: "danger",
    classPrefixes: ["com/stub/StubApp"],
    nativeLibs: ["libjiagu.so", "libjiagu_64.so", "libjiagu_a64.so"],
    note: "Aggressively obfuscates dex by decrypting at runtime. Common in Chinese app stores, occasionally used to hide malicious payloads.",
  },
  {
    id: "dexguard",
    name: "DexGuard runtime stubs",
    friendly: "Guardsquare DexGuard (or look-alike)",
    category: "Obfuscator",
    severity: "warn",
    substrings: ["DexGuard", "com/guardsquare/dexguard"],
    note: "String/class encryption patterns match DexGuard. Could also be a copycat.",
  },
  {
    id: "tencent-tinker",
    name: "Tencent Tinker (hot-patch)",
    friendly: "Tencent Tinker dynamic patcher",
    category: "Hot patching",
    severity: "warn",
    classPrefixes: ["com/tencent/tinker/"],
  },
  {
    id: "openssl",
    name: "libssl.so",
    friendly: "OpenSSL",
    category: "Crypto / native",
    severity: "info",
    nativeLibs: ["libssl.so", "libcrypto.so"],
  },
  {
    id: "sqlcipher",
    name: "net.sqlcipher",
    friendly: "SQLCipher (encrypted SQLite)",
    category: "Storage",
    severity: "info",
    classPrefixes: ["net/sqlcipher/"],
  },
  {
    id: "glide",
    name: "com.github.bumptech.glide",
    friendly: "Glide image loading",
    category: "Imaging",
    severity: "info",
    classPrefixes: ["com/bumptech/glide/"],
  },
  {
    id: "picasso",
    name: "com.squareup.picasso",
    friendly: "Picasso image loading",
    category: "Imaging",
    severity: "info",
    classPrefixes: ["com/squareup/picasso/"],
  },
  {
    id: "gson",
    name: "com.google.gson",
    friendly: "Gson JSON",
    category: "Serialization",
    severity: "info",
    classPrefixes: ["com/google/gson/"],
  },
  {
    id: "rxjava",
    name: "io.reactivex.rxjava",
    friendly: "RxJava",
    category: "Reactive",
    severity: "info",
    classPrefixes: ["io/reactivex/", "rx/"],
  },
  {
    id: "flutter",
    name: "io.flutter",
    friendly: "Flutter engine",
    category: "Framework",
    severity: "info",
    classPrefixes: ["io/flutter/"],
    nativeLibs: ["libflutter.so", "libapp.so"],
  },
  {
    id: "reactnative",
    name: "com.facebook.react",
    friendly: "React Native",
    category: "Framework",
    severity: "info",
    classPrefixes: ["com/facebook/react/"],
    nativeLibs: ["libreactnativejni.so", "libjscexecutor.so"],
  },
  {
    id: "moshi",
    name: "com.squareup.moshi",
    friendly: "Moshi JSON",
    category: "Serialization",
    severity: "info",
    classPrefixes: ["com/squareup/moshi/"],
  },
];

const GMS_COMPONENTS: { prefix: string; label: string }[] = [
  { prefix: "com/google/android/gms/ads/", label: "play-services-ads" },
  { prefix: "com/google/android/gms/auth/", label: "play-services-auth" },
  { prefix: "com/google/android/gms/common/", label: "play-services-base" },
  { prefix: "com/google/android/gms/tasks/", label: "play-services-tasks" },
  { prefix: "com/google/android/gms/measurement/", label: "play-services-measurement" },
  { prefix: "com/google/firebase/messaging/", label: "firebase-messaging" },
  { prefix: "com/google/firebase/analytics/", label: "firebase-analytics" },
  { prefix: "com/google/firebase/crashlytics/", label: "firebase-crashlytics" },
  { prefix: "com/google/android/gms/safetynet/", label: "play-services-safetynet" },
  { prefix: "com/google/android/play/core/integrity/", label: "play-integrity" },
  { prefix: "com/google/android/gms/maps/", label: "play-services-maps" },
];

export interface LibraryDetectionResult {
  libraries: LibraryItem[];
  gms: { detected: boolean; components: string[] };
  integrity: {
    safetynet: { detected: boolean; apiClass: string | null };
    playIntegrity: { detected: boolean; apiClass: string | null };
  };
}

export function fingerprintLibraries(
  dexStrings: string[],
  soNames: string[],
): LibraryDetectionResult {
  // Build a haystack: just join everything once into a single set of
  // class names, but we also need substring scanning, so keep arrays.
  const classSet = new Set<string>();
  for (const s of dexStrings) {
    // DEX type strings look like "Lcom/foo/Bar;" — strip the L…;
    if (s.length > 2 && s[0] === "L" && s.endsWith(";")) {
      classSet.add(s.slice(1, -1));
    }
  }

  const libs: LibraryItem[] = [];
  for (const fp of FINGERPRINTS) {
    let hit = false;
    let evidence = "";

    if (fp.classPrefixes) {
      for (const cp of fp.classPrefixes) {
        let count = 0;
        for (const c of classSet) {
          if (c.startsWith(cp)) {
            count++;
            if (count >= 200) break;
          }
        }
        if (count > 0) {
          hit = true;
          evidence = `${count} classes under ${cp}*`;
          break;
        }
      }
    }
    if (!hit && fp.substrings) {
      for (const sub of fp.substrings) {
        for (const s of dexStrings) {
          if (s.includes(sub)) {
            hit = true;
            evidence = `string "${sub}" in dex`;
            break;
          }
        }
        if (hit) break;
      }
    }
    if (!hit && fp.nativeLibs) {
      for (const so of fp.nativeLibs) {
        if (soNames.some((n) => n.endsWith("/" + so) || n === so)) {
          hit = true;
          evidence = `${so} present`;
          break;
        }
      }
    }

    if (hit) {
      libs.push({
        id: fp.id,
        name: fp.name,
        version: "—",
        friendly: fp.friendly,
        category: fp.category,
        severity: fp.severity,
        indicator: evidence,
        note: fp.note,
        url: fp.url,
      });
    }
  }

  // Add any unidentified native libs.
  const knownSos = new Set<string>(
    FINGERPRINTS.flatMap((f) => f.nativeLibs || []),
  );
  knownSos.add("libssl.so");
  knownSos.add("libcrypto.so");
  knownSos.add("libc++_shared.so");

  const unknownSos = soNames.filter((n) => {
    const base = n.split("/").pop()!;
    return !knownSos.has(base);
  });
  if (unknownSos.length > 0) {
    libs.push({
      id: "native-unknown",
      name: unknownSos.slice(0, 4).map((n) => n.split("/").pop()).join(", "),
      version: "—",
      friendly: "(unidentified native libraries)",
      category: "Native · unidentified",
      severity: "warn",
      indicator: `${unknownSos.length} .so file(s) without a public signature`,
      note: "No matching symbols, no public attribution. Review the binary strings.",
    });
  }

  // GMS components
  const gms: string[] = [];
  for (const c of GMS_COMPONENTS) {
    let count = 0;
    for (const cls of classSet) {
      if (cls.startsWith(c.prefix)) {
        count++;
        if (count >= 1) break;
      }
    }
    if (count > 0) gms.push(c.label);
  }

  // Integrity API detection
  let safetynetClass: string | null = null;
  let playIntegrityClass: string | null = null;
  for (const cls of classSet) {
    if (!safetynetClass && cls.startsWith("com/google/android/gms/safetynet/")) {
      safetynetClass = cls.replace(/\//g, ".");
    }
    if (!playIntegrityClass && cls.startsWith("com/google/android/play/core/integrity/")) {
      playIntegrityClass = cls.replace(/\//g, ".");
    }
    if (safetynetClass && playIntegrityClass) break;
  }

  return {
    libraries: libs,
    gms: { detected: gms.length > 0, components: gms },
    integrity: {
      safetynet: { detected: !!safetynetClass, apiClass: safetynetClass },
      playIntegrity: { detected: !!playIntegrityClass, apiClass: playIntegrityClass },
    },
  };
}
