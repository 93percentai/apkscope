// Auto-generated from rules.yar by scripts/build-rules.mjs. Do not edit by hand.
export default String.raw`/*
 * apkscope ruleset — Android-focused YARA-DSL rules.
 *
 * Written for apkscope's runtime, which implements a subset of YARA
 * (text + regex strings, basic boolean conditions, "any/all/N of (...)",
 * and #count comparisons). Hex-pattern strings, the \`androguard\` module,
 * and the \`for any/all of\` loop are NOT supported and any rule using
 * them is skipped at load time.
 *
 * Sources & credits
 * -----------------
 *
 * The stalkerware family rules (Snoopza, mSpy, TheTruthSpy, FlexiSPY)
 * adapt distinctive indicators originally catalogued by:
 *
 *   AssoEchap, "Stalkerware Indicators of Compromise"
 *   https://github.com/AssoEchap/stalkerware-indicators
 *   Licensed CC-BY 4.0.
 *
 * Family designations and IOC categories were also informed by the
 * following public collections; none of their rule text is reproduced
 * here, but they're the reason this ruleset covers what it covers:
 *
 *   - Yara-Rules/rules — mobile_malware / deprecated/Android (GPL-2)
 *     https://github.com/Yara-Rules/rules
 *   - Neo23x0/signature-base (Florian Roth)
 *     https://github.com/Neo23x0/signature-base
 *   - reversinglabs/reversinglabs-yara-rules (Apache-2)
 *     https://github.com/reversinglabs/reversinglabs-yara-rules
 *   - eset/malware-ioc (BSD-2)
 *     https://github.com/eset/malware-ioc
 *   - airbnb/binaryalert (Apache-2)
 *     https://github.com/airbnb/binaryalert
 *   - InQuest/awesome-yara
 *     https://github.com/InQuest/awesome-yara
 *
 * Banking-trojan / dropper / nation-state spyware rules below were
 * re-implemented from public technique descriptions in vendor reports
 * (Cleafy, ThreatFabric, Lookout, NCC Group, Kaspersky, Citizen Lab,
 * Amnesty International) and MITRE ATT&CK Mobile pages.
 *
 * Each rule carries:
 *   severity    "danger" | "warn" | "info"
 *   confidence  1..5
 *   tags        comma-separated tag list shown in the UI
 *   scope       which haystacks to scan: manifest, dex, native, assets, permissions
 *   description short paragraph shown above the evidence
 *   caveat      analyst note explaining when the rule fires on benign apps
 */

/* =========================================================================
 * Generic capabilities / patterns
 * ========================================================================= */

rule AndroidPackedApp_Jiagu
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation"
    scope       = "dex,native"
    description = "Bangcle/Jiagu packer entry-point and native stub library detected."
    caveat      = "Packers are also used by legitimate apps in some markets. Presence alone does not prove malice — but it does mean static analysis will be incomplete until unpacked."
  strings:
    $stub      = "com/stub/StubApp"
    $jiagu_so  = /libjiagu(_64|_a64)?\.so/
    $enc_dat   = "encrypted.dat"
  condition:
    $stub or $jiagu_so
}

rule AndroidPackedApp_TencentLegu
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,tencent"
    scope       = "native,dex"
    description = "Tencent Legu / Bugly packer stub detected."
    caveat      = "Legu is widely used by Chinese-market apps for legitimate IP protection."
  strings:
    $shell     = /libshell(a)?(_64)?\.so/
    $bugly     = "libBugly.so"
    $entry     = "com/tencent/StubShell"
  condition:
    $shell or $entry or ($bugly and $shell)
}

rule AndroidPackedApp_Qihoo360
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation"
    scope       = "native,dex"
    description = "Qihoo 360 (Jiagubao) packer artifacts found."
    caveat      = "Qihoo's packer is common on Chinese app stores; not a malware indicator on its own."
  strings:
    $protect   = /libprotectClass(_x86)?\.so/
    $360       = "com/qihoo/util/StubApp"
    $360_so    = /lib360RP\.so/
  condition:
    any of them
}

rule AndroidPackedApp_BangcleSecneo
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,bangcle"
    scope       = "native,assets"
    description = "Bangcle Secneo packer artifacts (libsecexe / libsecmain / libDexHelper / secdataNN.jar)."
    caveat      = "Bangcle Secneo is widely deployed by Chinese-market app stores; not a malware indicator on its own."
  strings:
    $secexe     = /libsecexe\.so/
    $secmain    = /libsecmain\.so/
    $dexhelper  = /libDexHelper\.so/
    $secdata    = /secdata\d+\.jar/
  condition:
    any of them
}

rule AndroidPackedApp_AlibabaMobileGuard
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,alibaba"
    scope       = "native,dex,assets"
    description = "Alibaba Mobile Guard / Taobao Security Guard packer (libsgmain / libsgsecuritybody / libmobisec / aliprotect)."
    caveat      = "Used by most Alibaba/Taobao properties for legitimate IP and anti-tamper protection."
  strings:
    $sgmain     = /libsgmainso-[0-9.]+\.so/
    $sgbody     = /libsgsecuritybody.*\.so/
    $mobisec    = /libmobisec\.so/
    $aliprotect = /assets\/aliprotect.*/
    $cls1       = "com/alibaba/wireless/security"
    $cls2       = "com/taobao/wireless/security"
  condition:
    any of them
}

rule AndroidPackedApp_NetEaseYidun
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,netease,yidun"
    scope       = "native,dex"
    description = "NetEase Yidun (易盾) packer / DRM artifacts."
    caveat      = "Yidun is NetEase's commercial app-shield. Common in Chinese banking, gaming, and content apps."
  strings:
    $so1        = /libyidun\.so/
    $so2        = /libNGSecurity\.so/
    $so3        = /libnetease.*\.so/
    $cls1       = "com/netease/mam"
    $cls2       = "com/netease/yidun"
    $cls3       = "com/netease/nis"
  condition:
    any of them
}

rule AndroidPackedApp_Ijiami
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,ijiami"
    scope       = "native,assets"
    description = "Ijiami (爱加密) packer artifacts (libexec / libexecmain / ijiami.dat)."
    caveat      = "Ijiami is a Chinese commercial packer. Used by both legitimate and malicious apps."
  strings:
    $exec       = /libexec\.so/
    $execmain   = /libexecmain\.so/
    $secmain    = /libsecmain\.so/
    $ijiami_dat = /assets\/ijiami\.(dat|ajm)/
  condition:
    any of them
}

rule AndroidPackedApp_Naga
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,naga"
    scope       = "native,assets"
    description = "Naga packer indicators (libnaga.so or single-letter packed assets under assets/0/)."
    caveat      = "Heuristic — assets/0/ short-name files are also seen in other vendor packers."
  strings:
    $so         = /libnaga\.so/
    $asset      = /assets\/0\/[a-z]$/
  condition:
    any of them
}

rule AndroidPackedApp_DexProtector
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,dexprotector"
    scope       = "native"
    description = "DexProtector wrapper library detected."
    caveat      = "Licensplus DexProtector is a commercial DEX/ASM protector used by banking apps in many regions."
  strings:
    $dp1        = /lib(lt)?dexprotector\.so/
  condition:
    any of them
}

rule AndroidPackedApp_TencentMobileSecKit
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1406.002"
    tactic      = "Defense Evasion"
    tags        = "packer,obfuscation,tencent"
    scope       = "native"
    description = "Tencent MobileSecKit / TOS-Protection (newer than classic Legu)."
    caveat      = "Tencent's modern protection stack — appears in most Tencent-published apps."
  strings:
    $msk        = /libmobile_sec_kit\.so/
    $bugly_n    = /libBugly_Native\.so/
    $tosprot    = /libtosprotection.*\.so/
  condition:
    any of them
}

rule Accessibility_Service_Abuse_Pattern
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1626.001"
    tactic      = "Privilege Escalation"
    tags        = "accessibility,rat-pattern"
    scope       = "dex,manifest"
    description = "AccessibilityService implementation reads window content and dispatches gestures programmatically."
    caveat      = "Accessibility automation has legitimate uses (password managers, screen readers). Combined with SMS access and install-packages permission it becomes a strong RAT indicator."
  strings:
    $node      = "AccessibilityNodeInfo"
    $gesture   = "GestureDescription"
    $global    = "performGlobalAction"
    $svc_decl  = "android.accessibilityservice.AccessibilityService"
  condition:
    2 of them
}

rule Request_Install_Packages_Dropper
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1577"
    tactic      = "Defense Evasion"
    tags        = "dropper"
    scope       = "manifest,dex,permissions"
    description = "App requests permission to install other APKs and contains code calling PackageInstaller."
    caveat      = "Used by legitimate app stores and updaters. Suspicious for any other category."
  strings:
    $perm      = "android.permission.REQUEST_INSTALL_PACKAGES"
    $api1      = "PackageInstaller"
    $api2      = "android/content/pm/PackageInstaller$Session"
  condition:
    $perm and any of ($api1, $api2)
}

rule Dynamic_Code_Loading
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1407"
    tactic      = "Defense Evasion"
    tags        = "dex-loading,runtime"
    scope       = "dex,assets"
    description = "Uses DexClassLoader or PathClassLoader to load code from app private storage or assets."
    caveat      = "Common in plugin frameworks, A/B test SDKs, and packers. Also a classic malware pattern."
  strings:
    $dcl       = "DexClassLoader"
    $pcl       = "PathClassLoader"
    $loaddex   = "BaseDexClassLoader"
    $enc_asset = /encrypted\.dat|payload(_v\d)?\.dex/
  condition:
    any of ($dcl, $pcl, $loaddex)
}

rule Reflection_Heavy
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1406"
    tactic      = "Defense Evasion"
    tags        = "reflection"
    scope       = "dex"
    description = "Heavy use of java.lang.reflect to invoke methods by name — typical of obfuscated or packed code."
    caveat      = "Reflection is extremely common in obfuscated, packed, and even unobfuscated Android apps. Informational only."
  strings:
    $invoke    = "java/lang/reflect/Method"
    $field     = "java/lang/reflect/Field"
    $getDecl   = "getDeclaredMethod"
  condition:
    any of them
}

rule Anti_Debug_Anti_Emulator
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1633.001"
    tactic      = "Defense Evasion"
    tags        = "anti-analysis"
    scope       = "dex,native"
    description = "Checks for emulator artifacts (Build.FINGERPRINT, qemu props) and debugger attach."
    caveat      = "Used by DRM, anti-cheat, banking apps, and malware. Presence alone is not a verdict."
  strings:
    $dbg       = "isDebuggerConnected"
    $qemu      = "ro.kernel.qemu"
    $tracer    = "TracerPid"
    $goldfish  = "ro.hardware"
    $genymotion= "Genymotion"
  condition:
    2 of them
}

rule Overlay_Window_Pattern
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "overlay,abuse-vector"
    scope       = "dex,permissions"
    description = "Draws SYSTEM_ALERT_WINDOW overlays on top of other apps."
    caveat      = "Used legitimately by chat heads, password managers, screen-dimmers. Combined with accessibility access, becomes higher risk."
  strings:
    $perm      = "android.permission.SYSTEM_ALERT_WINDOW"
    $type_new  = "TYPE_APPLICATION_OVERLAY"
    $type_old  = "TYPE_PHONE"
    $type_sys  = "TYPE_SYSTEM_ALERT"
  condition:
    $perm or any of ($type_new, $type_old, $type_sys)
}

rule Base64_String_Obfuscation
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1406.001"
    tactic      = "Defense Evasion"
    tags        = "strings,obfuscation"
    scope       = "dex,assets"
    description = "Heavy use of Base64-encoded strings, often decrypted at runtime via a small helper."
    caveat      = "Common protection technique. Used by many commercial apps to hide endpoints and license keys. Not inherently malicious. Pure base64-charset alphanumerics (minified class names) are deliberately excluded by the trailing '=' anchor."
  strings:
    // Anchor on the '=' or '==' padding that real base64 nearly always carries.
    // This avoids matching the dense base58-style identifier strings emitted by
    // ProGuard/R8 in minified code.
    $blob      = /[A-Za-z0-9+\/]{60,}={1,2}/
    $decoder   = "android/util/Base64"
    $cipher    = "javax/crypto/Cipher"
  condition:
    #blob > 8 or (#blob > 2 and any of ($decoder, $cipher))
}

rule Hardcoded_HTTPS_URL_Heuristic
{
  meta:
    severity    = "info"
    confidence  = 2
    attack      = "T1437.001"
    tactic      = "Command and Control"
    tags        = "c2,heuristic"
    scope      = "dex,assets,native"
    description = "Embedded HTTP(S) URLs found across dex/assets/native libraries."
    caveat      = "Most apps embed URLs. This rule is a structural counter, not a malice signal."
  strings:
    $url       = /https?:\/\/[A-Za-z0-9.\-_]{3,256}\/[A-Za-z0-9.\-_\/]{0,256}/
  condition:
    #url > 5
}

rule Cleartext_HTTP_Traffic_Allowed
{
  meta:
    severity    = "warn"
    confidence  = 5
    attack      = "T1437.001"
    tactic      = "Command and Control"
    tags        = "network,cleartext"
    scope       = "manifest"
    description = "App opts in to plaintext HTTP traffic via usesCleartextTraffic or network_security_config."
    caveat      = "Sometimes needed for legacy APIs or internal CDNs. Combined with embedded HTTP URLs, indicates user data may travel unencrypted."
  strings:
    $cleartext = "usesCleartextTraffic=\"true\""
    $nsc       = "networkSecurityConfig"
  condition:
    $cleartext
}

rule Firebase_Config_Embedded
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1437.001"
    tactic      = "Command and Control"
    tags        = "firebase,telemetry"
    scope       = "assets,dex"
    description = "Firebase configuration values present in the package."
    caveat      = "Purely informational. Almost every modern Android app ships Firebase."
  strings:
    $gai       = "google_app_id"
    $iid       = "firebase-instanceid"
    $fcm       = "firebase_messaging"
  condition:
    any of them
}

rule SafetyNet_Attestation_Deprecated_Api
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1633"
    tactic      = "Defense Evasion"
    tags        = "integrity,deprecated"
    scope       = "dex"
    description = "Calls deprecated SafetyNet attestation API, not Play Integrity."
    caveat      = "Deprecated since 2024 — calls will start failing. Not a security signal by itself."
  strings:
    $sn        = "SafetyNetClient"
    $attest    = "com/google/android/gms/safetynet"
  condition:
    any of them
}

rule Play_Integrity_Api
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1633"
    tactic      = "Defense Evasion"
    tags        = "integrity"
    scope       = "dex"
    description = "Uses the modern Play Integrity API."
    caveat      = "Informational; replaces deprecated SafetyNet."
  strings:
    $pi        = "com/google/android/play/core/integrity"
    $req       = "IntegrityManager"
  condition:
    any of them
}

rule Root_Detection
{
  meta:
    severity    = "info"
    confidence  = 4
    attack      = "T1633"
    tactic      = "Defense Evasion"
    tags        = "anti-tamper,root"
    scope       = "dex,native"
    description = "Checks for \`su\` binary or Magisk/SuperSU artifacts to detect rooted devices."
    caveat      = "Banking and DRM apps routinely root-check. Informational only."
  strings:
    $su1       = "/system/bin/su"
    $su2       = "/system/xbin/su"
    $magisk    = "Magisk"
    $supersu   = "Superuser.apk"
    $busybox   = "/system/xbin/busybox"
  condition:
    any of them
}

rule Frida_Detection_Or_Hooking
{
  meta:
    severity    = "info"
    confidence  = 4
    attack      = "T1633"
    tactic      = "Defense Evasion"
    tags        = "anti-tamper,frida"
    scope       = "native,dex"
    description = "Strings related to Frida, Xposed, or runtime hooking frameworks."
    caveat      = "Apps may check for these to block instrumentation; some malware uses Xposed modules. Informational."
  strings:
    $frida1    = "frida-server"
    $frida2    = "frida-agent"
    $frida3    = "linjector"
    $xposed    = "de/robv/android/xposed"
    $substrate = "com/saurik/substrate"
  condition:
    any of them
}

rule WebView_JavaScriptInterface
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1623"
    tactic      = "Execution"
    tags        = "webview,js-bridge"
    scope       = "dex"
    description = "Exposes a Java-side WebView bridge via addJavascriptInterface — historic source of RCE on pre-17 SDKs."
    caveat      = "Standard pattern for hybrid apps. Risk increases with @JavascriptInterface and a low minSdk."
  strings:
    $iface     = "addJavascriptInterface"
    $annot     = "JavascriptInterface"
  condition:
    any of them
}

rule Background_Location
{
  meta:
    severity    = "warn"
    confidence  = 5
    attack      = "T1430"
    tactic      = "Discovery"
    tags        = "pii,location"
    scope       = "permissions"
    description = "Requests background location — strict Play Console review category."
    caveat      = "Legitimate for navigation, fitness, weather. Combined with ad SDKs it suggests passive location selling."
  strings:
    $bg        = "android.permission.ACCESS_BACKGROUND_LOCATION"
  condition:
    $bg
}

rule Device_Admin_Receiver
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1626.001"
    tactic      = "Privilege Escalation"
    tags        = "device-admin"
    scope       = "manifest,dex"
    description = "Declares a DeviceAdminReceiver — historically abused by lockers and wipers."
    caveat      = "Modern policies have largely deprecated DPM for non-MDM apps. Banking apps use it too."
  strings:
    $svc       = "DeviceAdminReceiver"
    $perm      = "android.permission.BIND_DEVICE_ADMIN"
    $policy    = "android.app.action.DEVICE_ADMIN_ENABLED"
  condition:
    any of them
}

rule Notification_Listener_Service
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1517"
    tactic      = "Collection"
    tags        = "pii,notifications"
    scope       = "manifest,dex"
    description = "Implements NotificationListenerService — sees every notification on the device."
    caveat      = "Used by smartwatches, automotive, password managers. Abused by SMS-OTP stealers."
  strings:
    $svc       = "NotificationListenerService"
    $perm      = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
  condition:
    any of them
}

rule SMS_Interception_Pattern
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1636.004"
    tactic      = "Collection"
    tags        = "pii,sms,abuse-vector"
    scope       = "manifest,dex,permissions"
    description = "Reads/intercepts SMS via permissions plus SmsMessage / getMessageBody."
    caveat      = "Used legitimately by OTP-autofill apps. Combined with overlay+accessibility it indicates a banker."
  strings:
    $perm1     = "android.permission.READ_SMS"
    $perm2     = "android.permission.RECEIVE_SMS"
    $api1      = "SmsMessage"
    $api2      = "getMessageBody"
    $api3      = "android/provider/Telephony$Sms"
  condition:
    (any of ($perm1, $perm2)) and (any of ($api1, $api2, $api3))
}

rule Call_Forwarding_USSD
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1616"
    tactic      = "Impact"
    tags        = "ussd,telephony"
    scope       = "dex"
    description = "Programmatically dials USSD/MMI codes (call-forwarding, IMEI, balance)."
    caveat      = "Carrier helper apps do this. In other apps it is highly suspicious."
  strings:
    $tel_uri   = "tel:**"
    $dial      = "android.intent.action.CALL"
    $ussd      = "sendUssdRequest"
  condition:
    any of them
}

rule Hardcoded_Telegram_Bot_Token
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1646"
    tactic      = "Exfiltration"
    tags        = "c2,exfil"
    scope       = "dex,assets,native"
    description = "Telegram Bot API token + chat ID exfil pattern — common in spyware stalkers."
    caveat      = "Almost no legitimate Android app contacts the Telegram Bot API from inside the binary."
  strings:
    $bot_api   = "api.telegram.org/bot"
    $bot_path  = /\/sendMessage|\/sendDocument|\/sendPhoto/
    $token     = /[0-9]{8,12}:[A-Za-z0-9_-]{30,}/
  condition:
    $bot_api and any of ($bot_path, $token)
}

rule Hardcoded_Pastebin_C2
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1481.001"
    tactic      = "Command and Control"
    tags        = "c2,heuristic"
    scope       = "dex,assets,native"
    description = "Uses pastebin / paste.ee / hastebin URLs — common for stage-2 download configs."
    caveat      = "Developers also use pastebin for legitimate snippets. Heuristic only."
  strings:
    $p1        = "pastebin.com/raw/"
    $p2        = "paste.ee/r/"
    $p3        = "hastebin.com/raw/"
    $p4        = "ghostbin.com/"
  condition:
    any of them
}

rule Crypto_Wallet_Address_Patterns
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1414"
    tactic      = "Credential Access"
    tags        = "crypto,clipper"
    scope       = "dex,assets"
    description = "A small number of plausible crypto wallet addresses found alongside clipboard-write code — typical of clipboard hijackers (clippers)."
    caveat      = "Wallet apps embed example addresses; minified DEX strings can also look like base58 at a glance. The rule requires the address count to stay low (under 6) and a clipboard-write path, so the fire rate on legitimate apps stays bounded."
  strings:
    $btc       = /\b(bc1[a-z0-9]{20,80}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/
    $eth       = /\b0x[a-fA-F0-9]{40}\b/
    $clip      = "ClipboardManager"
    $setClip   = "setPrimaryClip"
  condition:
    ((#btc > 0 and #btc < 6) or (#eth > 0 and #eth < 6)) and (any of ($clip, $setClip))
}

rule Cerberus_Banker_Loose
{
  meta:
    severity    = "warn"
    confidence  = 2
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,family-match,loose"
    scope       = "dex,permissions"
    description = "Loose heuristic match for Cerberus-style banking trojans (overlay + SMS interception + accessibility)."
    caveat      = "Low confidence — pattern overlaps with many SMS/overlay apps. Manual review recommended."
  strings:
    $sms       = "SmsMessage"
    $overlay   = "TYPE_APPLICATION_OVERLAY"
    $ax        = "AccessibilityNodeInfo"
    $perm_sms  = "android.permission.READ_SMS"
    $perm_ax   = "android.permission.BIND_ACCESSIBILITY_SERVICE"
  condition:
    $sms and $overlay and $ax and ($perm_sms or $perm_ax)
}

rule Anubis_Banker_Loose
{
  meta:
    severity    = "warn"
    confidence  = 2
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,family-match,loose"
    scope       = "dex"
    description = "Loose match for Anubis banker traits: AES-encrypted C2 config + overlay + accessibility."
    caveat      = "Pattern is generic; confirm via family-specific config strings."
  strings:
    $aes       = "AES/CBC/PKCS5Padding"
    $overlay   = "TYPE_APPLICATION_OVERLAY"
    $accconfig = "accessibility_service_config"
    $hide_app  = "PackageManager.COMPONENT_ENABLED_STATE_DISABLED"
  condition:
    3 of them
}

rule FluBot_String_Indicator
{
  meta:
    severity    = "warn"
    confidence  = 2
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,flubot,loose"
    scope       = "dex"
    description = "String fragments historically seen in FluBot/Cabassous samples."
    caveat      = "Low-confidence heuristic. Family obfuscates aggressively; expect false negatives."
  strings:
    $a         = "DialogReceiveActivity"
    $b         = "ContactsAccessibilityService"
    $c         = "smsLoaderUrl"
    $d         = "https://api.ipify.org"
  condition:
    2 of them
}

rule Joker_Subscription_Fraud_Hint
{
  meta:
    severity    = "warn"
    confidence  = 2
    attack      = "T1582"
    tactic      = "Impact"
    tags        = "joker,billing-fraud,loose"
    scope       = "dex"
    description = "Strings associated with Joker-family premium-SMS / subscription fraud."
    caveat      = "Loose; many ad SDKs include WAP-billing handling."
  strings:
    $wap       = "WapPushReceiver"
    $premium   = "premium_sms"
    $sub_url   = "/subscription/api/"
    $hpay      = "Direct Carrier Billing"
  condition:
    2 of them
}

rule Hidden_App_Icon
{
  meta:
    severity    = "warn"
    confidence  = 4
    attack      = "T1628.001"
    tactic      = "Defense Evasion"
    tags        = "stealth,launcher"
    scope       = "dex"
    description = "Disables the launcher icon at runtime via PackageManager.setComponentEnabledSetting."
    caveat      = "Some launcher-swap and parental-control apps do this legitimately."
  strings:
    $set       = "setComponentEnabledSetting"
    $disabled  = "COMPONENT_ENABLED_STATE_DISABLED"
    $alias     = "MainActivityAlias"
  condition:
    $set and $disabled
}

rule Foreground_Service_Type_Special_Use
{
  meta:
    severity    = "info"
    confidence  = 4
    attack      = "T1541"
    tactic      = "Persistence"
    tags        = "foreground-service,android-14"
    scope       = "manifest"
    description = "Declares a special-use foreground service — requires Play Console justification."
    caveat      = "Informational only; legitimate when the service truly fits no other category."
  strings:
    $type      = "android:foregroundServiceType"
    $special   = "specialUse"
  condition:
    $type and $special
}

rule Ad_SDK_AppLovin
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1437.001"
    tactic      = "Command and Control"
    tags        = "ads,sdk"
    scope       = "dex"
    description = "Detects the AppLovin MAX ad SDK."
    caveat      = "Common ad SDK — informational only."
  strings:
    $a         = "com/applovin/sdk/AppLovinSdk"
    $b         = "com/applovin/mediation"
  condition:
    any of them
}

rule Ad_SDK_Vungle
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1437.001"
    tactic      = "Command and Control"
    tags        = "ads,sdk"
    scope       = "dex"
    description = "Detects the Vungle/Liftoff ad SDK."
    caveat      = "Common ad SDK — informational only."
  strings:
    $a         = "com/vungle/warren"
    $b         = "com/vungle/ads"
  condition:
    any of them
}

rule Native_Crypto_OpenSSL_Old
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1521"
    tactic      = "Command and Control"
    tags        = "crypto,native,cve-prone"
    scope       = "native"
    description = "Native string matches an old OpenSSL build (1.0.x) — multiple unpatched CVEs."
    caveat      = "Many vendored OpenSSL builds still ship 1.0.x. Cross-check libcrypto.so / libssl.so versions."
  strings:
    $v         = /OpenSSL 1\.0\.[12][a-z]?/
  condition:
    $v
}

rule SQLCipher_DB_Encryption
{
  meta:
    severity    = "info"
    confidence  = 5
    attack      = "T1521.001"
    tactic      = "Command and Control"
    tags        = "storage,encryption"
    scope       = "dex,native"
    description = "Uses SQLCipher to encrypt local SQLite databases."
    caveat      = "Positive privacy signal."
  strings:
    $a         = "net/sqlcipher"
    $b         = "libsqlcipher.so"
  condition:
    any of them
}

/* =========================================================================
 * Stalkerware
 *
 * Distinctive constants below were originally catalogued by AssoEchap's
 * stalkerware-indicators repo (CC-BY 4.0,
 * https://github.com/AssoEchap/stalkerware-indicators). The combinator
 * shape and scoring are apkscope-original; the strings themselves are
 * the vendor-side ground truth — modifying them would defeat detection.
 * ========================================================================= */

rule Stalkerware_Snoopza
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1636"
    tactic      = "Collection"
    tags        = "stalkerware,pii"
    scope       = "dex,assets"
    description = "Snoopza stalkerware — distinctive server domain + Sim Update logging strings."
    caveat      = "Snoopza is a commercial stalkerware product sold openly; matches are high-confidence."
  strings:
    $s1         = "snoopza.com"
    $s2         = "Sim Update imsi:"
    $s3         = "MIPKOMONITOR"
    $s4         = "install error: not exist "
  condition:
    2 of them
}

rule Stalkerware_mSpy
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1417.001"
    tactic      = "Credential Access"
    tags        = "stalkerware,pii,keylogger"
    scope       = "dex,assets"
    description = "mSpy commercial stalkerware — branded prefs key and IM scraper class names."
    caveat      = "mSpy is sold openly as 'parental monitoring'. A match means the device owner is being watched."
  strings:
    $s1         = "mspy_keyboard_used"
    $s2         = "mspyonline.com"
    $s3         = "InstagramMessageItem"
    $s4         = "KikMessageItem"
    $s5         = "/trackActiveViewUnit"
  condition:
    2 of them
}

rule Stalkerware_TheTruthSpy
{
  meta:
    severity    = "danger"
    confidence  = 5
    attack      = "T1636"
    tactic      = "Collection"
    tags        = "stalkerware,pii"
    scope       = "dex,assets"
    description = "TheTruthSpy / Copy9 stalkerware — leaked from the same backend in 2022."
    caveat      = "Branded under many names. A match indicates the device has commercial spyware installed."
  strings:
    $s1         = "thetruthspy.com"
    $s2         = "copy9.com"
    $s3         = "iSpyoo"
    $s4         = "GuestSpy"
  condition:
    any of them
}

rule Stalkerware_FlexiSPY
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1404"
    tactic      = "Privilege Escalation"
    tags        = "stalkerware,pii,rooted"
    scope       = "dex,assets,native"
    description = "FlexiSPY commercial stalkerware — known native helpers and server endpoints."
    caveat      = "FlexiSPY usually requires a rooted device; presence is a strong stalkerware indicator."
  strings:
    $s1         = "flexispy.com"
    $s2         = "djpapp"
    $s3         = "djp_cli"
    $s4         = "/system/xbin/su"
  condition:
    2 of them
}

/* =========================================================================
 * Banking trojans & Android RATs
 *
 * Re-implemented from public threat reports (Cleafy, ThreatFabric,
 * NCC Group, ESET, Kaspersky GReAT, Lookout).
 * ========================================================================= */

rule Banker_SharkBot
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,sharkbot,ats"
    scope       = "dex"
    description = "SharkBot Android banker — ATS (Automatic Transfer System) engine + bot/cmd dispatch strings."
    caveat      = "SharkBot evolves rapidly; the loader stub may slip past these strings. Cross-check Cleafy's latest IOCs."
  strings:
    $a1         = "ATSModule"
    $a2         = "Sharkbot"
    $a3         = "perform_transfer"
    $a4         = "tcp_bot_id"
    $b1         = "automate_transfer"
    $b2         = "screenshot_send"
  condition:
    2 of them
}

rule Banker_Ermac
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,ermac,cerberus-fork"
    scope       = "dex"
    description = "Ermac banker (Cerberus fork) — distinctive command keys and overlay-list endpoints."
    caveat      = "Ermac source leaked in 2022; many forks exist. Match means a Cerberus-lineage banker, not necessarily the exact family."
  strings:
    $c1         = "downloadInjection"
    $c2         = "openInjection"
    $c3         = "logsAccessibility"
    $c4         = "startKeylogger"
    $c5         = "getApplicationsAccessibility"
  condition:
    3 of them
}

rule Banker_Octo
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1513"
    tactic      = "Collection"
    tags        = "banker,octo,coper"
    scope       = "dex"
    description = "Octo (formerly Coper) Android banker — RAT module command strings."
    caveat      = "Octo's MaaS deployment means many operator-customised builds exist. Strings may evolve."
  strings:
    $a          = "startVNC"
    $b          = "stopVNC"
    $c          = "screenStream"
    $d          = "blackScreen"
    $e          = "remoteControl"
    $f          = "octo_id"
  condition:
    3 of them
}

rule Banker_GodFather
{
  meta:
    severity    = "danger"
    confidence  = 3
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,godfather,anubis-fork"
    scope       = "dex"
    description = "GodFather banker (Anubis fork) — overlay configuration and self-protection strings."
    caveat      = "Anubis lineage means the family overlaps with several spinoffs; treat as 'Anubis-family' on low confidence."
  strings:
    $a          = "godfather"
    $b          = "OverlayActivity"
    $c          = "PingService"
    $d          = "android.intent.action.PHONE_STATE"
    $e          = "BindService"
    $perm       = "android.permission.BIND_ACCESSIBILITY_SERVICE"
  condition:
    3 of them
}

rule Banker_TeaBot_Anatsa
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,teabot,anatsa"
    scope       = "dex,assets"
    description = "TeaBot / Anatsa banker — RAT plus accessibility-driven overlay injection."
    caveat      = "Anatsa is often delivered via Google Play droppers (PDF readers, QR scanners)."
  strings:
    $a          = "AnatsaService"
    $b          = "Teabot"
    $c          = "injectionService"
    $d          = "overlayInjection"
    $e          = "/api/get_inject"
    $f          = "/api/keylog"
  condition:
    2 of them
}

rule Banker_Vultur
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1513"
    tactic      = "Collection"
    tags        = "banker,vultur,vnc,screenshare"
    scope       = "dex,native"
    description = "Vultur banker — VNC-based screen scraping over AlphaVNC."
    caveat      = "Vultur uses legitimate AlphaVNC. The combination with accessibility-bound services is the high-confidence signal."
  strings:
    $a          = "AlphaVNC"
    $b          = "vncconnect"
    $c          = "ScreenRecordService"
    $d          = "MediaProjection"
    $perm       = "android.permission.BIND_ACCESSIBILITY_SERVICE"
  condition:
    ($a and $perm) or 3 of them
}

rule Banker_Hydra
{
  meta:
    severity    = "danger"
    confidence  = 3
    attack      = "T1572"
    tactic      = "Command and Control"
    tags        = "banker,hydra,malrhino"
    scope       = "dex"
    description = "Hydra Android banker — TOR-based C2 and overlay strings."
    caveat      = "Hydra is targeted at EU banks; many copycats reuse the same plumbing."
  strings:
    $a          = "tor_module"
    $b          = "onionAddress"
    $c          = "overlayList"
    $d          = "injectionUrl"
    $e          = ".onion"
  condition:
    2 of them
}

rule Banker_BRATA
{
  meta:
    severity    = "danger"
    confidence  = 4
    attack      = "T1641"
    tactic      = "Impact"
    tags        = "banker,brata,factory-reset"
    scope       = "dex,permissions"
    description = "BRATA banker — known for triggering remote factory reset after fraud."
    caveat      = "BRATA targets Italian, UK and Spanish bank apps. Requires the literal 'BRATA' string so the rule does not light up on every app that uses DevicePolicyManager.wipeData (which is a legitimate MDM API)."
  strings:
    $brata      = "BRATA"
    $bi         = "BroadcastInfo"
    $rs         = "ResetServer"
    $dpm        = "DevicePolicyManager"
    $wipe       = "wipeData"
  condition:
    $brata and 2 of ($bi, $rs, $dpm, $wipe)
}

/* =========================================================================
 * Adware & persistence
 * ========================================================================= */

rule Persistence_xHelper_Style
{
  meta:
    severity    = "danger"
    confidence  = 3
    attack      = "T1624"
    tactic      = "Persistence"
    tags        = "persistence,xhelper"
    scope       = "dex,manifest"
    description = "xHelper-style ultra-persistence — hidden launcher, JobScheduler self-reinstall, multiple receivers."
    caveat      = "xHelper's exact strings rotate; this rule fires on the structural pattern, so expect occasional false positives on legitimate background services."
  strings:
    $hide       = "COMPONENT_ENABLED_STATE_DISABLED"
    $jobsched   = "android.app.job.JobScheduler"
    $boot       = "android.intent.action.BOOT_COMPLETED"
    $admin      = "android.app.action.DEVICE_ADMIN_ENABLED"
  condition:
    3 of them
}

rule Adware_HiddenAd_Variant
{
  meta:
    severity    = "warn"
    confidence  = 3
    attack      = "T1628.001"
    tactic      = "Defense Evasion"
    tags        = "adware,hidden-ad,family-match,loose"
    scope       = "dex"
    description = "HiddenAd-style adware: aggressive ad SDKs combined with launcher-icon hiding and boot-receiver persistence."
    caveat      = "Loose pattern that overlaps with legitimate utility apps. Confidence intentionally low."
  strings:
    $boot       = "BOOT_COMPLETED"
    $hide       = "COMPONENT_ENABLED_STATE_DISABLED"
    $ads1       = "com/google/android/gms/ads"
    $ads2       = "com/applovin/sdk"
    $ads3       = "com/ironsource"
    $foreground = "FOREGROUND_SERVICE"
  condition:
    ($boot and $hide) and (any of ($ads1, $ads2, $ads3))
}

rule Trojan_BlackRock_Loose
{
  meta:
    severity    = "warn"
    confidence  = 2
    attack      = "T1417.002"
    tactic      = "Credential Access"
    tags        = "banker,blackrock,family-match,loose"
    scope       = "dex"
    description = "Loose match for BlackRock data-theft trojan (Xerxes fork)."
    caveat      = "Pattern overlaps with several Cerberus-lineage families; treat as 'overlay-stealer-family' rather than a positive ID."
  strings:
    $a          = "InjectionService"
    $b          = "InjectionData"
    $c          = "BlackRock"
    $d          = "smsServiceWorker"
    $e          = "appLockerService"
  condition:
    2 of them
}

/* =========================================================================
 * Nation-state & high-end spyware
 * ========================================================================= */

rule Spyware_Pegasus_Android_Loose
{
  meta:
    severity    = "danger"
    confidence  = 2
    attack      = "T1456"
    tactic      = "Initial Access"
    tags        = "spyware,nation-state,pegasus,nso,loose"
    scope       = "dex,native,assets"
    description = "Loose indicators for Pegasus mobile (NSO Group) Android implants drawn from public Amnesty / Citizen Lab forensic reports."
    caveat      = "Pegasus is heavily customised per target. This rule is intentionally low-confidence; positive hits warrant escalation, not auto-quarantine."
  strings:
    $s1         = "/data/local/tmp/.aksaSrc"
    $s2         = "chrysaor"
    $s3         = "com/network/android"
    $s4         = "Pegasus"
    $s5         = "/system/bin/dvfsd"
  condition:
    any of them
}

rule Spyware_Predator_Cytrox_Loose
{
  meta:
    severity    = "danger"
    confidence  = 2
    attack      = "T1456"
    tactic      = "Initial Access"
    tags        = "spyware,nation-state,predator,cytrox,loose"
    scope       = "dex,native"
    description = "Loose indicators for the Cytrox 'Predator' Android implant family (Citizen Lab TALOS-2021-1370 et seq.)."
    caveat      = "Public IOCs for Predator are sparse and rotate aggressively. Confidence is intentionally low."
  strings:
    $s1         = "predator-helper"
    $s2         = "cytrox"
    $s3         = "Intellexa"
    $s4         = "TALOS-2021-1370"
  condition:
    any of them
}

/* =========================================================================
 * MITRE ATT&CK Mobile — per-tactic coverage
 *
 * Rules in this block are each tagged with their primary ATT&CK Mobile
 * technique ID (\`attack\`) and tactic name (\`tactic\`). The runtime
 * exposes both fields on each YaraMatch; the UI renders the technique
 * as a hyperlink to attack.mitre.org.
 *
 * Coverage targets the techniques that have statically-detectable
 * indicators in dex / native / manifest / asset strings. Techniques
 * with no static signature (e.g. T1474 Supply Chain Compromise,
 * T1455 Exploit via Radio Interfaces) are intentionally not modeled
 * — see README for the un-detectable list.
 *
 * Reference: https://attack.mitre.org/matrices/mobile/
 * ========================================================================= */

/* ---- TA0027 Initial Access ---- */

rule ATTACK_T1655_Masquerade_System_App
{
  meta:
    severity    = "warn"
    confidence  = 3
    tags        = "masquerade,initial-access"
    scope       = "manifest,assets"
    attack      = "T1655"
    tactic      = "Defense Evasion"
    description = "App label or icon resource mimics a stock Android system component (Settings, System Update, Play Services)."
    caveat      = "Some launchers and skin packs legitimately mimic system labels. Combine with unusual permissions for higher confidence."
  strings:
    $a          = "android:label=\"System Update\""
    $b          = "android:label=\"Android System\""
    $c          = "android:label=\"Google Play Services\""
    $d          = "android:label=\"Settings\""
    $e          = "ic_launcher_system"
  condition:
    any of them
}

/* ---- TA0041 Execution ---- */

rule ATTACK_T1623_Runtime_Exec_Shell
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "execution,command-shell"
    scope       = "dex,native"
    attack      = "T1623.001"
    tactic      = "Execution"
    description = "Calls java.lang.Runtime.exec() or ProcessBuilder to spawn /system/bin/sh or other binaries."
    caveat      = "Some legitimate maintenance / debugging apps use Runtime.exec. Combined with su detection it's highly suspicious."
  strings:
    $a          = "java/lang/Runtime"
    $b          = "ProcessBuilder"
    $c          = "/system/bin/sh"
    $d          = "exec("
  condition:
    ($a or $b) and ($c or $d)
}

rule ATTACK_T1623_Native_Code_Load
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "execution,native-load"
    scope       = "dex"
    attack      = "T1623"
    tactic      = "Execution"
    description = "Calls System.loadLibrary or System.load — common across packed / native-extended apps."
    caveat      = "Most non-trivial Android apps load at least one native library. Informational only unless paired with other signals."
  strings:
    $a          = "Ljava/lang/System;->loadLibrary"
    $b          = "Ljava/lang/System;->load"
  condition:
    any of them
}

/* ---- TA0028 Persistence ---- */

rule ATTACK_T1624_Boot_Triggered_Receiver
{
  meta:
    severity    = "warn"
    confidence  = 5
    tags        = "persistence,boot,event-triggered"
    scope       = "manifest"
    attack      = "T1624"
    tactic      = "Persistence"
    description = "Receiver bound to BOOT_COMPLETED, LOCKED_BOOT_COMPLETED, USER_PRESENT, or MY_PACKAGE_REPLACED — restarts after reboot / unlock / upgrade."
    caveat      = "Standard for alarm clocks, music players, sync apps. Combined with overlay/accessibility, becomes higher risk."
  strings:
    $a          = "android.intent.action.BOOT_COMPLETED"
    $b          = "android.intent.action.LOCKED_BOOT_COMPLETED"
    $c          = "android.intent.action.USER_PRESENT"
    $d          = "android.intent.action.MY_PACKAGE_REPLACED"
    $e          = "android.intent.action.PACKAGE_REPLACED"
  condition:
    any of them
}

rule ATTACK_T1541_Foreground_Persistence
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "persistence,foreground-service"
    scope       = "dex"
    attack      = "T1541"
    tactic      = "Persistence"
    description = "Promotes a service to the foreground with a sticky notification to survive low-memory kills."
    caveat      = "Standard pattern for music, navigation, fitness, sync. Informational on its own."
  strings:
    $a          = "startForeground"
    $b          = "START_STICKY"
    $c          = "FOREGROUND_SERVICE_TYPE"
  condition:
    2 of them
}

/* ---- TA0029 Privilege Escalation ---- */

rule ATTACK_T1404_Root_Exploit_Toolkit
{
  meta:
    severity    = "danger"
    confidence  = 4
    tags        = "privilege-escalation,root-exploit"
    scope       = "assets,native"
    attack      = "T1404"
    tactic      = "Privilege Escalation"
    description = "Bundles a known root-exploit toolkit as a native library or asset payload (KingRoot / Towelroot / Dirty Cow / etc.)."
    caveat      = "Legitimate one-click rooting apps embed these. The rule is scoped to native + assets only — root-detection denylists in DEX (e.g. 'com.kingroot.kinguser' in a string blocklist used by banking apps) are intentionally excluded so legitimate root-checkers don't trigger this rule."
  strings:
    $kingroot   = /libkingroot.*\.so|kingroot.*\.dat/
    $towelroot  = /libtowelroot.*\.so|towelroot.*\.dat/
    $dirtycow   = /(lib)?dirty[_-]?cow.*\.(so|dat|bin)/
    $framaroot  = /libframaroot.*\.so/
    $vroot      = /libvroot.*\.so|vroot.*\.dat/
    $kingoroot  = /libkingo.*\.so/
  condition:
    any of them
}

/* ---- TA0030 Defense Evasion ---- */

rule ATTACK_T1629_Prevent_Uninstall_DPM
{
  meta:
    severity    = "danger"
    confidence  = 4
    tags        = "defense-evasion,anti-uninstall,device-admin"
    scope       = "dex,manifest"
    attack      = "T1629.001"
    tactic      = "Defense Evasion"
    description = "Uses DeviceAdminReceiver + DPM to prevent the user from uninstalling the app."
    caveat      = "MDM / parental-control / enterprise apps legitimately do this."
  strings:
    $dpm        = "DevicePolicyManager"
    $admin      = "DeviceAdminReceiver"
    $lock       = "lockNow"
    $reset      = "resetPassword"
  condition:
    $dpm and $admin and ($lock or $reset)
}

rule ATTACK_T1633_System_Checks_Sandbox
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "defense-evasion,sandbox-evasion"
    scope       = "dex,native"
    attack      = "T1633.001"
    tactic      = "Defense Evasion"
    description = "Probes Android Build identifiers commonly used to detect emulators / sandbox environments."
    caveat      = "Used by DRM, anti-cheat, and banking apps to refuse running in emulators. Not a malware signal alone."
  strings:
    $a          = "Build.FINGERPRINT"
    $b          = "Build.MODEL"
    $c          = "Build.HARDWARE"
    $d          = "google_sdk"
    $e          = "generic_x86"
    $f          = "Genymotion"
    $g          = "BlueStacks"
  condition:
    3 of them
}

/* ---- TA0031 Credential Access ---- */

rule ATTACK_T1414_Clipboard_Data_Read
{
  meta:
    severity    = "warn"
    confidence  = 3
    tags        = "credential-access,clipboard"
    scope       = "dex"
    attack      = "T1414"
    tactic      = "Credential Access"
    description = "Reads the system clipboard via ClipboardManager.getPrimaryClip."
    caveat      = "Password managers, paste-bin apps, translators legitimately read the clipboard. Combined with C2 strings it's much more suspicious."
  strings:
    $a          = "getPrimaryClip"
    $b          = "ClipboardManager"
    $c          = "android/content/ClipData"
  condition:
    $a or ($b and $c)
}

rule ATTACK_T1634_KeyStore_Access
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "credential-access,keystore"
    scope       = "dex"
    attack      = "T1634.001"
    tactic      = "Credential Access"
    description = "Reads from the Android Keystore (private keys, certificates, biometric-protected secrets)."
    caveat      = "All banking, password-manager, and authentication apps use the Keystore. Informational unless the app has no legitimate need."
  strings:
    $a          = "AndroidKeyStore"
    $b          = "KeyStore.getInstance"
  condition:
    any of them
}

rule ATTACK_T1417_Input_Method_Capture
{
  meta:
    severity    = "danger"
    confidence  = 4
    tags        = "credential-access,keylogger,input-capture"
    scope       = "manifest,dex"
    attack      = "T1417.001"
    tactic      = "Credential Access"
    description = "Declares an InputMethodService — a custom IME has unmediated access to every keystroke the user enters anywhere on the device."
    caveat      = "Legitimate keyboard apps (Gboard, SwiftKey, etc.) declare this. Any other category of app doing so is a major red flag."
  strings:
    $svc        = "android.view.InputMethod"
    $cls        = "InputMethodService"
    $bind       = "android.permission.BIND_INPUT_METHOD"
  condition:
    2 of them
}

/* ---- TA0032 Discovery ---- */

rule ATTACK_T1418_Installed_Apps_Enumeration
{
  meta:
    severity    = "warn"
    confidence  = 5
    tags        = "discovery,installed-apps"
    scope       = "dex,permissions"
    attack      = "T1418"
    tactic      = "Discovery"
    description = "Enumerates every installed package via PackageManager.getInstalledPackages — Android 11+ requires QUERY_ALL_PACKAGES for this."
    caveat      = "Antivirus, app-cleaner, launcher and parental-control apps legitimately enumerate. Combined with C2 strings, suggests target-app inventory for an overlay/banker."
  strings:
    $api        = "getInstalledPackages"
    $api2       = "getInstalledApplications"
    $perm       = "android.permission.QUERY_ALL_PACKAGES"
  condition:
    any of them
}

rule ATTACK_T1426_System_Info_Fingerprinting
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "discovery,fingerprinting"
    scope       = "dex"
    attack      = "T1426"
    tactic      = "Discovery"
    description = "Collects multiple device fingerprinting identifiers — IMEI, ANDROID_ID, Build.SERIAL, mac address, etc."
    caveat      = "Ad SDKs do this routinely. Combined with C2 strings, this becomes a profiling pattern."
  strings:
    $imei       = "getDeviceId"
    $aid        = "ANDROID_ID"
    $serial     = "Build.SERIAL"
    $mac        = "getMacAddress"
    $sub        = "getSubscriberId"
  condition:
    3 of them
}

rule ATTACK_T1424_Process_Discovery
{
  meta:
    severity    = "info"
    confidence  = 3
    tags        = "discovery,process"
    scope       = "dex"
    attack      = "T1424"
    tactic      = "Discovery"
    description = "Enumerates running tasks / processes."
    caveat      = "Pre-Android 5 method, restricted on modern Android. Some legitimate task-killer / battery apps still query it."
  strings:
    $a          = "getRunningTasks"
    $b          = "getRunningAppProcesses"
    $c          = "getRecentTasks"
  condition:
    any of them
}

/* ---- TA0035 Collection ---- */

rule ATTACK_T1429_Audio_Capture
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "collection,audio,pii"
    scope       = "dex,permissions"
    attack      = "T1429"
    tactic      = "Collection"
    description = "Records audio from the microphone via MediaRecorder with AudioSource.MIC."
    caveat      = "Voice-recording apps, dictation apps, video editors legitimately do this. Background recording without UI is the suspicious form."
  strings:
    $api        = "MediaRecorder"
    $src        = "AudioSource"
    $perm       = "android.permission.RECORD_AUDIO"
    $start      = "startRecording"
  condition:
    ($api and $src) or ($perm and $start)
}

rule ATTACK_T1513_Screen_Capture
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "collection,screen-capture"
    scope       = "dex"
    attack      = "T1513"
    tactic      = "Collection"
    description = "Uses MediaProjection + VirtualDisplay to capture screen contents (covers Vultur, Hydra, BRATA RAT modes)."
    caveat      = "Screen-mirroring apps (Vysor, scrcpy companions) and meeting apps legitimately use MediaProjection."
  strings:
    $a          = "MediaProjection"
    $b          = "createVirtualDisplay"
    $c          = "VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR"
  condition:
    $a and $b
}

rule ATTACK_T1512_Video_Capture
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "collection,video,camera,pii"
    scope       = "dex,permissions"
    attack      = "T1512"
    tactic      = "Collection"
    description = "Programmatically captures still images or video from the device camera."
    caveat      = "Camera apps, QR scanners, AR apps, video editors all do this legitimately."
  strings:
    $api1       = "Camera.takePicture"
    $api2       = "camera2/CameraDevice"
    $api3       = "ImageReader"
    $perm       = "android.permission.CAMERA"
  condition:
    $perm and any of ($api1, $api2, $api3)
}

rule ATTACK_T1636_Calendar_Read
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "collection,pii,calendar"
    scope       = "dex,permissions"
    attack      = "T1636.001"
    tactic      = "Collection"
    description = "Reads the user's calendar via CalendarContract.Events."
    caveat      = "Calendar apps, productivity suites, smart assistants. Suspicious if the app has no calendar-facing UI."
  strings:
    $uri        = "CalendarContract"
    $events     = "content://com.android.calendar/events"
    $perm       = "android.permission.READ_CALENDAR"
  condition:
    $perm and any of ($uri, $events)
}

rule ATTACK_T1636_Contacts_Read
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "collection,pii,contacts"
    scope       = "dex,permissions"
    attack      = "T1636.003"
    tactic      = "Collection"
    description = "Queries the contacts provider via ContactsContract."
    caveat      = "Messaging apps, dialers, social apps legitimately read contacts."
  strings:
    $api        = "ContactsContract"
    $uri        = "content://com.android.contacts"
    $perm       = "android.permission.READ_CONTACTS"
  condition:
    $perm and any of ($api, $uri)
}

rule ATTACK_T1636_Call_Log_Read
{
  meta:
    severity    = "danger"
    confidence  = 5
    tags        = "collection,pii,call-log"
    scope       = "dex,permissions"
    attack      = "T1636.002"
    tactic      = "Collection"
    description = "Reads the call log via CallLog.Calls.CONTENT_URI."
    caveat      = "Dialer apps and call recorders legitimately access this. Google Play heavily restricts READ_CALL_LOG access."
  strings:
    $uri        = "CallLog.Calls"
    $cnt        = "content://call_log"
    $perm       = "android.permission.READ_CALL_LOG"
  condition:
    $perm and any of ($uri, $cnt)
}

/* ---- TA0036 Exfiltration ---- */

rule ATTACK_T1639_DNS_Exfiltration_Heuristic
{
  meta:
    severity    = "warn"
    confidence  = 2
    tags        = "exfiltration,dns,heuristic,loose"
    scope       = "dex,native"
    attack      = "T1639"
    tactic      = "Exfiltration"
    description = "Calls InetAddress.getByName with constructed long subdomain strings — possible DNS-based exfiltration."
    caveat      = "Loose heuristic; legitimate apps also resolve dynamic DNS names. Combined with high request volume in dynamic analysis, becomes meaningful."
  strings:
    $api        = "InetAddress.getByName"
    $append     = "StringBuilder"
    $dot        = ".dns."
  condition:
    $api and ($append or $dot)
}

/* ---- TA0037 Command and Control ---- */

rule ATTACK_T1481_Web_Service_Dead_Drop
{
  meta:
    severity    = "warn"
    confidence  = 3
    tags        = "c2,web-service,dead-drop"
    scope       = "dex,assets,native"
    attack      = "T1481.001"
    tactic      = "Command and Control"
    description = "Uses a legitimate web service (GitHub, Twitter, Discord, Telegram channel) as a dead-drop config / C2 channel."
    caveat      = "Open-source software updaters often fetch from GitHub. Combined with encryption/encoding of the fetched payload, more suspicious."
  strings:
    $github_api = "api.github.com/repos/"
    $github_raw = "raw.githubusercontent.com"
    $discord    = "discord.com/api/webhooks"
    $tg_chan    = "t.me/joinchat/"
  condition:
    any of them
}

rule ATTACK_T1521_Encrypted_Channel_TLS_Pinning
{
  meta:
    severity    = "info"
    confidence  = 4
    tags        = "c2,encrypted-channel,tls-pinning"
    scope       = "dex"
    attack      = "T1521.002"
    tactic      = "Command and Control"
    description = "TLS certificate pinning detected (OkHttp CertificatePinner or X509TrustManager override)."
    caveat      = "Banking, payment, and many security-conscious apps pin certificates. Informational only."
  strings:
    $okhttp     = "okhttp3/CertificatePinner"
    $trust      = "X509TrustManager"
    $tm_array   = "TrustManager[]"
  condition:
    $okhttp or ($trust and $tm_array)
}

/* ---- TA0034 Impact ---- */

rule ATTACK_T1471_Ransomware_File_Encryption
{
  meta:
    severity    = "danger"
    confidence  = 3
    tags        = "impact,ransomware,encryption"
    scope       = "dex,assets"
    attack      = "T1471"
    tactic      = "Impact"
    description = "Bulk Cipher initialisation + file-system traversal + a verbose ransom-note string — typical ransomware encryption loop."
    caveat      = "Backup apps, cloud-sync clients, and password vaults legitimately encrypt files; the ransom-note string requirement keeps those out."
  strings:
    $cipher     = "javax/crypto/Cipher"
    $aes        = "AES/CBC/PKCS5Padding"
    $walk       = "listFiles"
    $rename     = "renameTo"
    $ext1       = ".encrypted"
    $ext2       = ".locked"
    // Verbose ransom-note patterns; chosen so a literal decryption tool
    // (e.g. a password manager) does not match.
    $note1      = /your (files|data|device) (have been |are now |is now )encrypted/i
    $note2      = /pay\s+\$?\d+(\.\d+)?\s*(bitcoin|btc|usd|euro)/i
    $note3      = "ransom_note"
    $note4      = /to decrypt your (files|data)/i
    $note5      = "send_bitcoin"
    $note6      = /contact us at .*@(protonmail|tutanota|onionmail)/i
  condition:
    $cipher and ($aes or $ext1 or $ext2) and ($walk or $rename) and any of ($note1, $note2, $note3, $note4, $note5, $note6)
}

rule ATTACK_T1582_Programmatic_SMS_Send
{
  meta:
    severity    = "warn"
    confidence  = 3
    tags        = "impact,sms"
    scope       = "dex,permissions"
    attack      = "T1582"
    tactic      = "Impact"
    description = "App declares SEND_SMS and calls SmsManager.sendTextMessage programmatically — capability for premium-SMS / WAP-billing fraud."
    caveat      = "Messengers (WhatsApp, Signal, Telegram), OTP fallbacks, banking 2FA helpers and dual-SIM utilities all legitimately do this. Severity is intentionally 'warn' rather than 'danger' to reflect how often the capability is used legitimately. Combined with hidden activity / no UI for sending and short-code patterns, it becomes fraud."
  strings:
    $api        = "sendTextMessage"
    $api2       = "SmsManager"
    $perm       = "android.permission.SEND_SMS"
  condition:
    $perm and ($api or $api2)
}

rule ATTACK_T1516_Input_Injection_Click_Fraud
{
  meta:
    severity    = "warn"
    confidence  = 3
    tags        = "impact,click-fraud,input-injection"
    scope       = "dex"
    attack      = "T1516"
    tactic      = "Impact"
    description = "Dispatches synthetic touch events / gestures programmatically — typical click-fraud and ad-impression abuse."
    caveat      = "Automation apps (Macrodroid, Tasker) and accessibility tools legitimately do this."
  strings:
    $api1       = "dispatchGesture"
    $api2       = "Instrumentation.sendPointerSync"
    $api3       = "MotionEvent.obtain"
  condition:
    any of them
}

rule ATTACK_T1640_Account_Access_Removal
{
  meta:
    severity    = "warn"
    confidence  = 4
    tags        = "impact,account-removal"
    scope       = "dex,permissions"
    attack      = "T1640"
    tactic      = "Impact"
    description = "Calls AccountManager.removeAccount or similar — sometimes used to lock the user out post-fraud."
    caveat      = "Account-cleanup utilities and MDM apps use this legitimately."
  strings:
    $api        = "removeAccount"
    $api2       = "AccountManager"
    $perm       = "android.permission.MANAGE_ACCOUNTS"
  condition:
    ($api and $api2) or ($perm and $api2)
}

/* ---- TA0027 Initial Access ---- */

rule ATTACK_T1660_Phishing_URL_Patterns
{
  meta:
    severity    = "warn"
    confidence  = 2
    tags        = "initial-access,phishing,heuristic,loose"
    scope       = "dex,assets,native"
    attack      = "T1660"
    tactic      = "Initial Access"
    description = "Embedded URLs use known phishing-friendly patterns: free-tier URL shorteners, lookalike bank domains, or deceptive subdomains."
    caveat      = "Loose heuristic — many legitimate apps embed bit.ly / tinyurl for analytics. Hits are signals to triage, not verdicts."
  strings:
    $shortener  = /https?:\/\/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|ow\.ly)\/[A-Za-z0-9]+/
    $lookalike  = /https?:\/\/[a-z0-9-]*(secure|verify|update|signin|auth|account|login|wallet)[a-z0-9-]*\.(top|xyz|click|live|info|gq|cf|tk|ml|ga|loan)/
    $obfu_url   = /https?:\/\/[a-z0-9]{12,40}\.(top|xyz|click|live|info|gq|cf|tk)/
  condition:
    #shortener >= 3 or any of ($lookalike, $obfu_url)
}
`;
