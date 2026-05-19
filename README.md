# apkscope

Local-only APK analyzer that runs entirely in your browser. Drop an `.apk`,
get a forensics-style report — package identity, signing certificate,
permissions, activities, libraries / SDKs, YARA matches, strings, and a
full file tree. Nothing is uploaded; parsing happens in a Web Worker.

## What's actually parsed in-browser

- **Zip** via `fflate`
- **Binary `AndroidManifest.xml`** via a hand-rolled AXML decoder
  (`src/analysis/axml.ts`)
- **DEX disassembly-style view** via a hand-rolled DEX parser
  (`src/analysis/dex.ts`) — strings, types, methods, fields, class defs.
  Not full smali (no code_item decoder); apktool/baksmali isn't ported.
- **PKCS#7 / X.509 signer block** via a small ASN.1 walker
  (`src/analysis/cert.ts`) — subject DN, validity, serial, key+sig algo,
  cert SHA-256 + short fingerprint
- **APK Signature Scheme v1 / v2 / v3** probe (presence)
- **SHA-1 + SHA-256** via SubtleCrypto, **MD5** via tiny pure-JS impl
- **Native libs**: filename scan + printable-string extraction
- **Libraries / SDKs** fingerprinted against an in-tree table
  (OkHttp, Retrofit, AndroidX, Kotlin, Firebase, GMS, AppsFlyer, Facebook,
  Flutter, RN, Jiagu, DexGuard, Tencent Tinker, AppLovin, Vungle, ...)
- **YARA-DSL engine** — a real subset of YARA syntax (see below)

All analysis happens in `src/analysis/worker.ts` off the main thread.

## YARA pipeline

apkscope ships its own small YARA implementation rather than trying to
embed a full WASM build of `yara-x`. Rules are written in real YARA
syntax in `src/data/rules.yar` and parsed by `src/analysis/yara-dsl.ts`.

### Supported YARA subset

- `rule NAME [: TAG...] { meta: ... strings: ... condition: ... }`
- `meta:` keys including `severity` (info / warn / danger),
  `confidence` (1–5), `tags`, `caveat`, `scope`
  (`manifest,dex,native,assets,permissions,any`)
- `strings:`
  - `$id = "literal"` with optional `nocase`, `wide`, `ascii`
    modifiers
  - `$id = /regex/` with optional `i` flag → JS regex
- `condition:` boolean expressions
  - `$a` / `not $a` / `$a and $b` / `$a or ($b and $c)`
  - `#a > N` / `>=` / `<` / `<=` / `==` / `!=`
  - `any of them` / `all of them` / `<N> of them`
  - `any of ($pfx*)` / `all of (...)` / `<N> of (...)`

### Unsupported (intentional)

- Hex pattern strings `{ AA BB ?? CC }`
- The `androguard` module (used by many public Android rules)
- The `for any/all of $x : (...)` loop construct
- `at`/`in` offset operators
- YARA modules (hash, pe, math, ...)

Rules that need any of the above are silently skipped at load time with a
warning. To get full YARA semantics, swap in
[yara-x](https://github.com/VirusTotal/yara-x)'s WASM build; only
`src/analysis/yara.ts` changes.

### Bundled rules

36 rules covering:

| Category | Rules |
|---|---|
| Packers | AndroidPackedApp_Jiagu / TencentLegu / Qihoo360 |
| Generic capabilities | Accessibility_Service_Abuse_Pattern, Request_Install_Packages_Dropper, Dynamic_Code_Loading, Reflection_Heavy, Anti_Debug_Anti_Emulator, Overlay_Window_Pattern, Base64_String_Obfuscation, Cleartext_HTTP_Traffic_Allowed |
| Integrity / anti-tamper | SafetyNet_Attestation_Deprecated_Api, Play_Integrity_Api, Root_Detection, Frida_Detection_Or_Hooking |
| Permissions-driven | Background_Location, Device_Admin_Receiver, Notification_Listener_Service, SMS_Interception_Pattern, Call_Forwarding_USSD |
| Network / C2 heuristics | Hardcoded_HTTPS_URL_Heuristic, Hardcoded_Telegram_Bot_Token, Hardcoded_Pastebin_C2 |
| Family-loose matches | Cerberus_Banker_Loose, Anubis_Banker_Loose, FluBot_String_Indicator, Joker_Subscription_Fraud_Hint |
| Other | WebView_JavaScriptInterface, Crypto_Wallet_Address_Patterns, Hidden_App_Icon, Foreground_Service_Type_Special_Use, Firebase_Config_Embedded, Native_Crypto_OpenSSL_Old, SQLCipher_DB_Encryption, Ad_SDK_AppLovin / Vungle |

Detection logic was rebuilt from public technique descriptions (papers,
blog posts, MITRE ATT&CK Mobile pages). Public reference YARA repos that
informed the family list — none of their rule text was copied:

- https://github.com/Yara-Rules/rules (Mobile_Malware / deprecated/Android — GPL-2)
- https://github.com/Neo23x0/signature-base
- https://github.com/reversinglabs/reversinglabs-yara-rules
- https://github.com/ESETresearch/malware-ioc
- https://github.com/airbnb/binaryalert
- https://github.com/elastic/protections-artifacts
- https://github.com/InQuest/awesome-yara

### Editing rules

Rules live in `src/data/rules.yar`. They're baked into a TS module at
build time via `scripts/build-rules.mjs` (so the same source works under
Vite and Node test runners). After editing the `.yar` file:

```bash
npm run build:rules
```

The deliberate product decision (carried over from the design handoff):
**no overall risk score**. Each rule is a signal, not a verdict.

## What was *not* ported

- **apktool / baksmali** — full smali disassembly. apktool is a Java
  tool; porting it would mean either compiling the JVM to WASM
  (CheerpJ, ~30 MB runtime) or rewriting baksmali's instruction
  decoder. Out of scope here. The DEX side instead exposes the
  string / type / method / field / class_def tables, which is enough to
  drive the YARA + library + strings views.
- **resources.arsc decoder** — beyond the printable-string scan.
- **APK Signature Scheme v4** verification — only schemes v1/v2/v3 are
  probed by presence.

## Run

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # static bundle in dist/
```

## Layout

```
scripts/build-rules.mjs        rules.yar → rules.ts codegen
src/
  App.tsx                       top-level shell + section routing
  main.tsx
  styles.css                    design tokens + component CSS
  types.ts                      ApkData / WorkerProgress contract
  components/                   ported design (Header, Sidebar, DropZone,
                                Overview, Signing, Permissions, Activities,
                                Libraries, Yara, Strings, Assets, Errors)
  analysis/
    apk.ts             orchestrator
    worker.ts          Web Worker entry
    axml.ts            binary AndroidManifest.xml decoder
    dex.ts             DEX header / string_ids / type_ids / method_ids / class_defs
    strings.ts         printable-string scanner for native libs
    hashes.ts          SHA-1/256 + MD5
    cert.ts            X.509 / PKCS#7 walker
    permissions.ts     permission catalog (severity, tags, descriptions)
    libraries.ts       library fingerprint table
    yara-dsl.ts        YARA-DSL parser + runtime
    yara.ts            rule loader + runner
  data/
    rules.yar          authored rule source
    rules.ts           generated bundle (do not edit)
```
