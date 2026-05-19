# apkscope

Local-only APK analyzer that runs entirely in your browser. Drop an `.apk`,
get a forensics-style report — package identity, signing certificate,
permissions, activities, libraries / SDKs, YARA matches, strings, and a
full file tree. Nothing is uploaded; parsing happens in a Web Worker.

## Stack

- **React 18 + TypeScript + Vite** UI
- **fflate** for zip extraction
- **Custom AXML decoder** for binary `AndroidManifest.xml`
- **Custom DEX string-table parser** (header + `string_ids` + MUTF-8)
- **Best-effort PKCS#7 / X.509 walker** for the v1 signing block
  (subject DN, validity, serial, algorithm + cert hash fingerprint)
- **SubtleCrypto** for SHA-1 / SHA-256 + tiny pure-JS MD5
- **yara-lite** — bundled rule engine with 14 Android-focused rules
- **Library fingerprint table** (okhttp, retrofit, AndroidX, Kotlin,
  Firebase, GMS, AppsFlyer, Facebook, Flutter, RN, Jiagu, DexGuard, ...)

All analysis runs off the main thread (`src/analysis/worker.ts`).

## Run

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # static bundle in dist/
```

## Layout

```
src/
  App.tsx                       top-level shell + section routing
  main.tsx
  styles.css                    design tokens + component CSS
  types.ts                      ApkData / WorkerProgress contract
  components/
    atoms.tsx                   Icon, Badge, CopyChip, ...
    Header.tsx Sidebar.tsx DropZone.tsx
    Overview.tsx Signing.tsx Permissions.tsx Activities.tsx
    Libraries.tsx Yara.tsx Strings.tsx Assets.tsx Errors.tsx
  analysis/
    apk.ts             orchestrator
    worker.ts          Web Worker entry
    axml.ts            binary AndroidManifest.xml decoder
    dex.ts             DEX string_ids table parser
    strings.ts         printable-string scanner for native libs
    hashes.ts          SHA-1/256 + MD5
    cert.ts            X.509 / PKCS#7 walker
    permissions.ts     permission catalog (severity, tags, descriptions)
    libraries.ts       library fingerprint table
    yara.ts            yara-lite rule engine + 14 bundled rules
```

## Rule scope

YARA-lite rules currently target:
- packed apps (Jiagu)
- accessibility-service abuse patterns
- dropper patterns (`REQUEST_INSTALL_PACKAGES` + `PackageInstaller`)
- dynamic code loading (`DexClassLoader`)
- Cerberus-family (loose, low confidence)
- base64 obfuscation
- overlay window abuse
- hardcoded C2 / URL heuristics
- reflection-heavy code
- anti-debug / anti-emulator
- embedded Firebase config
- deprecated SafetyNet attestation API
- cleartext HTTP allowed
- root detection (`/system/bin/su`, Magisk)

The full ruleset, including each rule's evidence shape and caveat, is in
`src/analysis/yara.ts`. There is intentionally **no overall risk score** —
each match is a signal, not a verdict.
