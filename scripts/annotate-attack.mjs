/**
 * Back-annotates existing rules in src/data/rules.yar with `attack` and
 * `tactic` meta keys for rules that map cleanly to a MITRE ATT&CK Mobile
 * technique. Idempotent: re-running has no effect on rules already
 * carrying the meta lines.
 */
import { readFileSync, writeFileSync } from "node:fs";

const MAP = {
  // Packers — Software Packing (T1406.002, Defense Evasion)
  AndroidPackedApp_Jiagu:                  { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_TencentLegu:            { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_Qihoo360:               { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_BangcleSecneo:          { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_AlibabaMobileGuard:     { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_NetEaseYidun:           { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_Ijiami:                 { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_Naga:                   { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_DexProtector:           { attack: "T1406.002", tactic: "Defense Evasion" },
  AndroidPackedApp_TencentMobileSecKit:    { attack: "T1406.002", tactic: "Defense Evasion" },

  Accessibility_Service_Abuse_Pattern:     { attack: "T1626.001", tactic: "Privilege Escalation" },
  Request_Install_Packages_Dropper:        { attack: "T1577",     tactic: "Defense Evasion" },
  Dynamic_Code_Loading:                    { attack: "T1407",     tactic: "Defense Evasion" },
  Reflection_Heavy:                        { attack: "T1406",     tactic: "Defense Evasion" },
  Anti_Debug_Anti_Emulator:                { attack: "T1633.001", tactic: "Defense Evasion" },
  Overlay_Window_Pattern:                  { attack: "T1417.002", tactic: "Credential Access" },
  Base64_String_Obfuscation:               { attack: "T1406.001", tactic: "Defense Evasion" },
  Hardcoded_HTTPS_URL_Heuristic:           { attack: "T1437.001", tactic: "Command and Control" },
  Cleartext_HTTP_Traffic_Allowed:          { attack: "T1437.001", tactic: "Command and Control" },
  Firebase_Config_Embedded:                { attack: "T1437.001", tactic: "Command and Control" },
  SafetyNet_Attestation_Deprecated_Api:    { attack: "T1633",     tactic: "Defense Evasion" },
  Play_Integrity_Api:                      { attack: "T1633",     tactic: "Defense Evasion" },
  Root_Detection:                          { attack: "T1633",     tactic: "Defense Evasion" },
  Frida_Detection_Or_Hooking:              { attack: "T1633",     tactic: "Defense Evasion" },
  WebView_JavaScriptInterface:             { attack: "T1623",     tactic: "Execution" },
  Background_Location:                     { attack: "T1430",     tactic: "Discovery" },
  Device_Admin_Receiver:                   { attack: "T1626.001", tactic: "Privilege Escalation" },
  Notification_Listener_Service:           { attack: "T1517",     tactic: "Collection" },
  SMS_Interception_Pattern:                { attack: "T1636.004", tactic: "Collection" },
  Call_Forwarding_USSD:                    { attack: "T1616",     tactic: "Impact" },
  Hardcoded_Telegram_Bot_Token:            { attack: "T1646",     tactic: "Exfiltration" },
  Hardcoded_Pastebin_C2:                   { attack: "T1481.001", tactic: "Command and Control" },
  Crypto_Wallet_Address_Patterns:          { attack: "T1414",     tactic: "Credential Access" },
  Cerberus_Banker_Loose:                   { attack: "T1417.002", tactic: "Credential Access" },
  Anubis_Banker_Loose:                     { attack: "T1417.002", tactic: "Credential Access" },
  FluBot_String_Indicator:                 { attack: "T1417.002", tactic: "Credential Access" },
  Joker_Subscription_Fraud_Hint:           { attack: "T1582",     tactic: "Impact" },
  Hidden_App_Icon:                         { attack: "T1628.001", tactic: "Defense Evasion" },
  Foreground_Service_Type_Special_Use:     { attack: "T1541",     tactic: "Persistence" },
  Ad_SDK_AppLovin:                         { attack: "T1437.001", tactic: "Command and Control" },
  Ad_SDK_Vungle:                           { attack: "T1437.001", tactic: "Command and Control" },
  Native_Crypto_OpenSSL_Old:               { attack: "T1521",     tactic: "Command and Control" },
  SQLCipher_DB_Encryption:                 { attack: "T1521.001", tactic: "Command and Control" },

  Stalkerware_Snoopza:                     { attack: "T1636",     tactic: "Collection" },
  Stalkerware_mSpy:                        { attack: "T1417.001", tactic: "Credential Access" },
  Stalkerware_TheTruthSpy:                 { attack: "T1636",     tactic: "Collection" },
  Stalkerware_FlexiSPY:                    { attack: "T1404",     tactic: "Privilege Escalation" },

  Banker_SharkBot:                         { attack: "T1417.002", tactic: "Credential Access" },
  Banker_Ermac:                            { attack: "T1417.002", tactic: "Credential Access" },
  Banker_Octo:                             { attack: "T1513",     tactic: "Collection" },
  Banker_GodFather:                        { attack: "T1417.002", tactic: "Credential Access" },
  Banker_TeaBot_Anatsa:                    { attack: "T1417.002", tactic: "Credential Access" },
  Banker_Vultur:                           { attack: "T1513",     tactic: "Collection" },
  Banker_Hydra:                            { attack: "T1572",     tactic: "Command and Control" },
  Banker_BRATA:                            { attack: "T1641",     tactic: "Impact" },

  Persistence_xHelper_Style:               { attack: "T1624",     tactic: "Persistence" },
  Adware_HiddenAd_Variant:                 { attack: "T1628.001", tactic: "Defense Evasion" },
  Trojan_BlackRock_Loose:                  { attack: "T1417.002", tactic: "Credential Access" },
  Spyware_Pegasus_Android_Loose:           { attack: "T1456",     tactic: "Initial Access" },
  Spyware_Predator_Cytrox_Loose:           { attack: "T1456",     tactic: "Initial Access" },
};

const path = "src/data/rules.yar";
let text = readFileSync(path, "utf8");
let mutated = 0;
for (const [name, { attack, tactic }] of Object.entries(MAP)) {
  const ruleRe = new RegExp(
    `(rule ${name}\\s*(?::[^{]+)?\\{[\\s\\S]*?meta:\\s*[\\s\\S]*?confidence\\s*=\\s*[1-5]\\s*\\n)`,
  );
  const m = text.match(ruleRe);
  if (!m) {
    console.warn("! rule not found:", name);
    continue;
  }
  const block = m[1];
  if (block.includes("attack ")) continue;
  const insertion = `    attack      = "${attack}"\n    tactic      = "${tactic}"\n`;
  text = text.replace(block, block + insertion);
  mutated++;
}
writeFileSync(path, text);
console.log("annotated rules:", mutated);
