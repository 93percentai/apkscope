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
    tags        = "banker,brata,factory-reset"
    scope       = "dex,permissions"
    description = "BRATA banker — known for triggering remote factory reset after fraud."
    caveat      = "BRATA targets Italian, UK and Spanish bank apps. The DPM/factory-reset signal is the distinctive bit."
  strings:
    $a          = "BRATA"
    $b          = "BroadcastInfo"
    $c          = "ResetServer"
    $d          = "DevicePolicyManager"
    $dpm        = "android.app.action.DEVICE_ADMIN_ENABLED"
    $wipe       = "wipeData"
  condition:
    ($d and $wipe) or 3 of them
}

/* =========================================================================
 * Adware & persistence
 * ========================================================================= */

rule Persistence_xHelper_Style
{
  meta:
    severity    = "danger"
    confidence  = 3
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
`;
