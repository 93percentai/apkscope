# apkscope

**Local-only Android APK analyzer that runs entirely in your browser.**
Drop an `.apk` (or `.apkm`, `.xapk`, `.apks`, or a multi-file split set)
and get a forensics-style report: package identity, signing certificate,
permissions (grouped by who defines them), activities, libraries / SDKs,
**YARA matches against an 88-rule Android-malware ruleset mapped to
MITRE ATT&CK Mobile**, strings, a smali-style code view, and a full file
tree with real hex/text/image previews. Nothing is uploaded. Parsing
happens in a Web Worker.

![Overview](docs/screenshots/01-overview.png)

---

## Features

- **No backend.** The dropped file never leaves the browser tab. The
  worker unzips, decodes, fingerprints, and scans on the main device's
  CPU.
- **Container formats.** `.apk`, `.apkm` (APKMirror), `.xapk` (APKPure),
  `.apks` (PackageInstaller bundle). Drop multiple files at once and
  apkscope treats them as a split-APK set — native libs and dex from
  every `config.<abi>.apk` / feature split are merged into the analysis
  so the architecture, code index, and library fingerprinting see the
  full picture, not just `base.apk`.
- **Real AXML decoder** — handles AAPT2 binary `AndroidManifest.xml`
  end-to-end (string pool, resource map, typed values). Collects both
  `<uses-permission>` requests *and* the app's own `<permission>`
  declarations.
- **Three-bucket permission view** — separates Android-framework
  permissions, permissions declared by *this* app (e.g. for gating its
  own ContentProviders), and permissions defined by other apps / SDKs
  (push services, OEM features, vendor SDKs). Severity is informational
  per-row — no overall risk score, by design.
- **DEX disassembly-style view** — full string table plus type / proto /
  field / method / class_def tables. Feeds the YARA dex haystack so
  rules can match on class paths and method signatures, not just
  string-pool fragments.
- **`/code` section with smali-style class headers** — every activity,
  permission, and library row has a *code* button that opens the new
  Code view filtered to the matching class definition and dex string
  hits. Also browsable: free-text class / string search across all
  parsed `classes*.dex` files.
- **Obfuscation detection.** R8 / ProGuard-mangled class names
  (`kj.Jte`-style) are detected from the manifest and tagged with an
  *obfuscated* badge plus a top-of-page banner explaining that those
  *are* the real post-mangling names. Class-name mangling ratio and
  dynamic `DexClassLoader` use also feed the Overview's obfuscation
  tile.
- **Real PKCS#7 / X.509 walker** — extracts subject DN, validity,
  serial number, key + signature algorithm, cert SHA-256 + short
  fingerprint. Probes APK Signature Scheme v1 / v2 / v3 presence.
- **In-browser hashing** — SHA-1 and SHA-256 via SubtleCrypto, MD5 via a
  small pure-JS impl.
- **Build-time recovery** — derives the build timestamp from the ZIP
  central-directory mtimes (with `META-INF/MANIFEST.MF` `Build-Date` /
  `Created-By` mixed in when present). Catches reproducible-build
  fingerprints too — F-Droid's `SOURCE_DATE_EPOCH=315532800`
  normalisation shows up as `1981-01-01`, which is itself a signal.
- **API → Android version mapping.** Target / min / compile SDK numbers
  are rendered with the matching Android release name (e.g. *34
  (Android 14)*) in both the Overview and the sidebar info pane.
- **YARA-DSL engine + 88-rule ruleset mapped to MITRE ATT&CK Mobile** —
  see "YARA pipeline" below.
- **Library / SDK fingerprinting** — OkHttp, Retrofit, AndroidX,
  Kotlin, Firebase, GMS, AppsFlyer, Facebook, Flutter, React Native,
  AppLovin, Vungle, plus every major Chinese-market packer. Libraries
  found in a split APK are tagged with a *split* badge.
- **Vendor-packer & generic-packer detection** — Jiagu, Tencent Legu,
  Qihoo 360, Bangcle Secneo, Alibaba Mobile Guard, NetEase Yidun,
  Ijiami, Naga, DexProtector, Tencent MobileSecKit. A Shannon-entropy
  fallback catches vendor-customised packers (e.g. Qidian/Webnovel)
  with no stable fingerprint.
- **Smart asset previews.** Images render as bitmaps; binaries get a
  paged 16-byte-per-row hex dump; text-ish files render decoded UTF-8.
  The toolbar button flips between *hex* and *text* depending on the
  current view, and extension-less files that look printable
  auto-default to text instead of dumping unreadable hex.

---

## Screenshots

| Drop-zone | Overview | Signing |
|---|---|---|
| ![](docs/screenshots/00-drop-zone.png) | ![](docs/screenshots/01-overview.png) | ![](docs/screenshots/02-signing.png) |

| Permissions | Activities | Libraries |
|---|---|---|
| ![](docs/screenshots/03-permissions.png) | ![](docs/screenshots/04-activities.png) | ![](docs/screenshots/05-libraries.png) |

| YARA matches | Strings | Code |
|---|---|---|
| ![](docs/screenshots/06-yara.png) | ![](docs/screenshots/07-strings.png) | ![](docs/screenshots/08-code.png) |

| Files & assets | Issues |
|---|---|
| ![](docs/screenshots/09-files-assets.png) | ![](docs/screenshots/10-issues.png) |

*Screenshots are live captures of the running UI against the F-Droid
client APK (`org.fdroid.fdroid`, ~12 MB, reproducible build). Regenerate
with the dev server running and Playwright installed:*

```bash
PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
  node scripts/screenshot.mjs /path/to/sample.apk
```

---

## Run

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # static bundle in dist/  (deploy to Cloudflare Pages, Vercel, etc.)
```

The production build is a static SPA. Deploy guidance for Cloudflare
Pages is in `docs/cloudflare-pages.md` if/when added; the short version:
**Build command** `npm run build`, **Build output directory** `dist`,
**Node version** `20`.

---

## YARA pipeline

apkscope ships its own small YARA implementation rather than embedding
a full `yara-x` WASM build. The grammar covers most of what
Android-malware rules need; rules that don't fit are skipped at load
time with a warning.

### Authoring rules

Rules live in **`src/data/rules.yar`** as real YARA syntax. After
editing, run:

```bash
npm run build:rules
```

…which codegens `src/data/rules.ts` (the same source then works under
both Vite and the Node-side test harness).

### Supported subset

- `rule NAME [: TAG…] { meta: … strings: … condition: … }`
- `meta:` keys: `severity` (`info` / `warn` / `danger`),
  `confidence` (1–5), `tags`, `caveat`, `scope`
  (`manifest,dex,native,assets,permissions,any`)
- `strings:`
  - `$id = "literal"` with optional `nocase`, `wide`, `ascii`
    modifiers
  - `$id = /regex/` with optional `i` flag (compiled to a JS RegExp)
- `condition:`
  - `$a` / `not $a` / `$a and $b` / `$a or ($b and $c)`
  - `#a > N` / `>=` / `<` / `<=` / `==` / `!=`
  - `any of them` / `all of them` / `<N> of them`
  - `any of ($pfx*)` / `all of (…)` / `<N> of (…)`

### Unsupported (intentional)

- Hex pattern strings `{ AA BB ?? CC }`
- The `androguard` module (used by many public Android rules)
- The `for any/all of $x : (…)` loop construct
- `at` / `in` offset operators
- YARA modules (`hash`, `pe`, `math`, …)

To get full YARA semantics, swap `src/analysis/yara.ts` for a shim
around [`yara-x`](https://github.com/VirusTotal/yara-x)'s WASM build —
the rest of the pipeline doesn't need to change.

### Bundled ruleset — 88 rules, mapped to MITRE ATT&CK Mobile

Every rule carries an `attack` meta key with its primary ATT&CK Mobile
technique ID and a `tactic` meta key with the tactic name. The YARA
section renders the technique as a hyperlink to the official
[attack.mitre.org](https://attack.mitre.org/matrices/mobile/) page.

**88 of 88 rules are ATT&CK-tagged**, covering 11 of the 12 active
Mobile tactics:

| Tactic | Rules |
|---|---|
| **Defense Evasion** (TA0030) | 24 — every vendor packer (Jiagu, Tencent Legu, Tencent MobileSecKit, Qihoo 360, Bangcle Secneo, Alibaba Mobile Guard, NetEase Yidun, Ijiami, Naga, DexProtector) + dropper, dynamic code loading, base64 obfuscation, anti-debug / anti-emulator, sandbox checks, hidden icon, anti-uninstall DPM, root/Frida detection, deprecated SafetyNet, system-app masquerade |
| **Credential Access** (TA0031) | 14 — overlay window pattern, every Cerberus-lineage banker (SharkBot, Ermac, GodFather, TeaBot/Anatsa, BlackRock, FluBot, Cerberus, Anubis), clipboard reads, AndroidKeyStore reads, custom InputMethodService, crypto-wallet clipper pattern, mSpy-stalkerware keylogger |
| **Collection** (TA0032) | 12 — notification listener, SMS interception, contacts / calendar / call-log readers, audio capture, screen capture, video capture, Vultur/Octo screen-share, Snoopza/TheTruthSpy data harvesters |
| **Command and Control** (TA0037) | 11 — hardcoded HTTPS URL, hardcoded Pastebin / web-service dead-drop, cleartext HTTP allowed, Hydra TOR module, Firebase config, ad SDK loopback, TLS pinning, SQLCipher, old OpenSSL |
| **Impact** (TA0034) | 7 — ransomware loop, premium SMS send, USSD call-control, BRATA factory-reset, Joker subscription fraud, click-fraud touch injection, account-access removal |
| **Discovery** (TA0032) | 4 — installed-apps enumeration, system-info fingerprinting, process discovery, background-location tracking |
| **Persistence** (TA0028) | 4 — boot-triggered receivers, foreground-service stickiness, xHelper-style ultra-persistence, foreground-service special-use abuse |
| **Privilege Escalation** (TA0029) | 4 — Accessibility-service abuse, Device Admin escalation, root-exploit toolkit bundling, FlexiSPY rooted-device install |
| **Execution** (TA0041) | 3 — Runtime.exec shell, native System.loadLibrary, WebView JavaScriptInterface |
| **Initial Access** (TA0027) | 3 — Pegasus indicator, Predator/Cytrox indicator, phishing-URL patterns |
| **Exfiltration** (TA0036) | 2 — Telegram bot exfil, DNS exfiltration heuristic |

The only active Mobile tactic *not* covered is **Lateral Movement**
(TA0033). Mobile lateral movement (e.g. T1428 Exploitation of Trusted
Network Relationship, T1458 Replication Through Removable Media) has
no reliable APK-side static signature — these techniques manifest in
network behaviour, not in the binary.

### Detection-rule sources & credits

The **stalkerware** rules (Snoopza, mSpy, TheTruthSpy, FlexiSPY) adapt
distinctive indicators originally catalogued by:

- **AssoEchap**, *"Stalkerware Indicators of Compromise"* —
  <https://github.com/AssoEchap/stalkerware-indicators> · **CC-BY 4.0**

Family designations and IOC categories were also informed by the
following public collections. No rule text is reproduced here, but
they're why this ruleset covers what it does:

- [Yara-Rules/rules](https://github.com/Yara-Rules/rules) (mobile_malware / deprecated/Android · GPL-2)
- [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (Florian Roth)
- [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) (Apache-2)
- [eset/malware-ioc](https://github.com/eset/malware-ioc) (BSD-2)
- [airbnb/binaryalert](https://github.com/airbnb/binaryalert) (Apache-2)
- [InQuest/awesome-yara](https://github.com/InQuest/awesome-yara)

Banking-trojan / dropper / nation-state spyware rules were
re-implemented from public technique descriptions in vendor reports
(**Cleafy**, **ThreatFabric**, **Lookout**, **NCC Group**, **ESET**,
**Kaspersky GReAT**, **Citizen Lab**, **Amnesty International**) and
**MITRE ATT&CK Mobile** technique pages.

The ATT&CK technique IDs and tactic taxonomy come from MITRE:

- [MITRE ATT&CK Mobile Matrix](https://attack.mitre.org/matrices/mobile/) — published under the [ATT&CK terms of use](https://attack.mitre.org/resources/terms-of-use/) (CC-BY 4.0 with attribution).

### Product decision: **no overall risk score**

apkscope deliberately does not collapse YARA matches into a single
risk number. Each rule is a signal, not a verdict. Analysts should
look at the evidence.

---

## What's not implemented (out of scope)

- **`apktool` / `baksmali`** — full smali disassembly. apktool is a JVM
  tool; a real port would mean either compiling the JVM to WASM
  (CheerpJ, ~30 MB) or rewriting baksmali's instruction decoder. The
  DEX side here covers what's actually needed for static analysis
  (string / type / method / field / class_def tables); the missing
  piece is the `code_item` (instruction) decoder.
- **`resources.arsc` decoder** beyond the printable-string scan.
- **AAB (Android App Bundle) full analysis** — detected and explained,
  but the inner manifest is proto-encoded, not AXML. Convert with
  `bundletool` first.
- **APK Signature Scheme v4** verification — only schemes v1 / v2 / v3
  are probed by presence.

---

## Architecture

```
src/
  App.tsx                       top-level shell + section routing
  main.tsx
  styles.css                    design tokens + component CSS
  types.ts                      ApkData / WorkerProgress / CodeIndex contract
  components/                   Header, Sidebar, DropZone, Overview,
                                Signing, Permissions (3-bucket),
                                Activities (+obfuscation banner),
                                Libraries, Yara, Strings, CodeRef,
                                Assets, Errors
  analysis/                     all run inside the Web Worker
    apk.ts             orchestrator + container detection + split-APK
                       merge + ZIP-mtime build-time extraction +
                       generic-packer entropy heuristic + code index
                       builder
    worker.ts          Web Worker entry
    axml.ts            binary AndroidManifest.xml decoder
    dex.ts             header / string_ids / type_ids / method_ids /
                       field_ids / class_def_items + classHeader()
                       smali-style pretty-printer
    sdk.ts             API level → Android version name table
    strings.ts         printable-string scanner for native libs
    text-detect.ts     "is this buffer printable text?" heuristic for
                       the assets preview's smart hex/text toggle
    hashes.ts          SHA-1 + SHA-256 + MD5
    cert.ts            X.509 / PKCS#7 walker (subject DN, validity,
                       sig + key algo, fingerprints)
    permissions.ts     ~70-entry permission catalog + origin classifier
                       (android / own / thirdParty)
    libraries.ts       library fingerprint table (20+ SDKs)
    yara-dsl.ts        YARA-DSL parser + runtime
    yara.ts            rule loader + runner

  data/
    rules.yar          authored rule source — 88 rules
    rules.ts           generated bundle (do not edit by hand)

scripts/
  build-rules.mjs      rules.yar → rules.ts codegen
  screenshot.mjs       Playwright capture script for docs/screenshots/

docs/
  screenshots/         live captures of every section (F-Droid sample)
```

---

## Verification

The repo has no test runner wired up, but the analyzer's correctness is
guarded by a ~150-assertion suite that exercises:

- four real F-Droid APKs (org.fdroid.fdroid 15 MB, KeePassDX 16 MB,
  K-9 Mail 10 MB, An.stop)
- synthetic APKM, XAPK (WhatsApp-style package-named base), APKS,
  and multi-file split-set containers
- AAB detection with helpful error
- edge cases: unsigned APK, malformed manifest, missing manifest, zero
  dex, truncated dex, garbage CERT.RSA, truncated zip, 32 MB
  `rawFiles` cap
- every vendor packer fixture lighting up the right YARA rule + the
  Overview "Packer" tile
- the generic-packer entropy heuristic firing on a tiny-dex +
  high-entropy asset payload (the Qidian/Webnovel case)
- PNG bytes surviving the worker → main thread round-trip for image
  preview
- all 88 rules parse cleanly with zero ID collisions

The suite lives under git history as `test-audit.ts` — run with
`npx tsx test-audit.ts` after dropping any APK at `/tmp/fdroid-app.apk`.

---

## License

See `LICENSE` if/when added. The bundled `rules.yar` ruleset is
apkscope-original except for stalkerware family indicators adapted
from AssoEchap/stalkerware-indicators (CC-BY 4.0) — credit retained
in the file header.
