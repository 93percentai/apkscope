/** Permission catalog — severity, protection level, description, tags. */

import type { PermissionItem, PermissionOrigin, Severity } from "../types";

interface PermInfo {
  protection: string;
  severity: Severity;
  desc: string;
  tags?: string[];
}

/** Custom <permission> declared in this app's manifest. */
export interface DeclaredPermission {
  name: string;
  protectionLevel?: string;
  description?: string;
}

const CATALOG: Record<string, PermInfo> = {
  "android.permission.INTERNET":                       { protection: "normal",    severity: "info",   desc: "Open network sockets." },
  "android.permission.ACCESS_NETWORK_STATE":           { protection: "normal",    severity: "info",   desc: "Read network state." },
  "android.permission.ACCESS_WIFI_STATE":              { protection: "normal",    severity: "info",   desc: "Read Wi-Fi state." },
  "android.permission.CHANGE_WIFI_STATE":              { protection: "normal",    severity: "warn",   desc: "Change Wi-Fi connectivity state." },
  "android.permission.WAKE_LOCK":                      { protection: "normal",    severity: "info",   desc: "Keep the device awake." },
  "android.permission.FOREGROUND_SERVICE":             { protection: "normal",    severity: "info",   desc: "Run a foreground service." },
  "android.permission.FOREGROUND_SERVICE_DATA_SYNC":   { protection: "normal",    severity: "info",   desc: "Run a foreground data-sync service." },
  "android.permission.VIBRATE":                        { protection: "normal",    severity: "info",   desc: "Control the vibrator." },
  "android.permission.POST_NOTIFICATIONS":             { protection: "dangerous", severity: "info",   desc: "Show notifications (Android 13+)." },

  "android.permission.RECEIVE_BOOT_COMPLETED":         { protection: "normal",    severity: "warn",   desc: "Run code on device boot.", tags: ["persistence"] },
  "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": { protection: "normal", severity: "warn", desc: "Run unrestricted in background.", tags: ["persistence"] },
  "android.permission.SCHEDULE_EXACT_ALARM":           { protection: "normal",    severity: "warn",   desc: "Schedule exact alarms.", tags: ["persistence"] },
  "android.permission.USE_EXACT_ALARM":                { protection: "normal",    severity: "warn",   desc: "Schedule exact alarms (signature variant)." },

  "android.permission.READ_EXTERNAL_STORAGE":          { protection: "dangerous", severity: "warn",   desc: "Read user files on shared storage." },
  "android.permission.WRITE_EXTERNAL_STORAGE":         { protection: "dangerous", severity: "warn",   desc: "Modify user files on shared storage." },
  "android.permission.MANAGE_EXTERNAL_STORAGE":        { protection: "signature", severity: "danger", desc: "Manage all files on shared storage.", tags: ["high-risk"] },

  "android.permission.READ_CONTACTS":                  { protection: "dangerous", severity: "danger", desc: "Read the user's contacts.", tags: ["pii", "unusual"] },
  "android.permission.WRITE_CONTACTS":                 { protection: "dangerous", severity: "danger", desc: "Modify the user's contacts.", tags: ["pii"] },
  "android.permission.READ_SMS":                       { protection: "dangerous", severity: "danger", desc: "Read incoming and stored SMS messages.", tags: ["pii", "high-risk", "rare"] },
  "android.permission.RECEIVE_SMS":                    { protection: "dangerous", severity: "danger", desc: "Intercept SMS messages as they arrive.", tags: ["high-risk", "rare"] },
  "android.permission.SEND_SMS":                       { protection: "dangerous", severity: "danger", desc: "Send SMS messages.", tags: ["abuse-vector"] },
  "android.permission.READ_CALL_LOG":                  { protection: "dangerous", severity: "danger", desc: "Read the call log.", tags: ["pii"] },
  "android.permission.WRITE_CALL_LOG":                 { protection: "dangerous", severity: "danger", desc: "Modify the call log.", tags: ["pii"] },
  "android.permission.READ_PHONE_STATE":               { protection: "dangerous", severity: "warn",   desc: "Read phone state, IMEI on older API levels.", tags: ["fingerprinting"] },
  "android.permission.READ_PHONE_NUMBERS":             { protection: "dangerous", severity: "warn",   desc: "Read the device's phone numbers.", tags: ["pii"] },
  "android.permission.CALL_PHONE":                     { protection: "dangerous", severity: "warn",   desc: "Initiate phone calls without user confirmation." },

  "android.permission.ACCESS_FINE_LOCATION":           { protection: "dangerous", severity: "warn",   desc: "Access precise GPS location.", tags: ["pii"] },
  "android.permission.ACCESS_COARSE_LOCATION":         { protection: "dangerous", severity: "warn",   desc: "Access approximate network-based location.", tags: ["pii"] },
  "android.permission.ACCESS_BACKGROUND_LOCATION":     { protection: "dangerous", severity: "danger", desc: "Access location in the background.", tags: ["pii"] },

  "android.permission.CAMERA":                         { protection: "dangerous", severity: "warn",   desc: "Use device cameras.", tags: ["pii"] },
  "android.permission.RECORD_AUDIO":                   { protection: "dangerous", severity: "danger", desc: "Record audio from the microphone.", tags: ["pii", "unusual"] },

  "android.permission.GET_ACCOUNTS":                   { protection: "dangerous", severity: "warn",   desc: "List on-device accounts.", tags: ["pii"] },
  "android.permission.USE_CREDENTIALS":                { protection: "dangerous", severity: "warn",   desc: "Use the account authenticator." },

  "android.permission.SYSTEM_ALERT_WINDOW":            { protection: "signature/appop", severity: "danger", desc: "Draw windows on top of other apps.", tags: ["overlay", "abuse-vector"] },
  "android.permission.REQUEST_INSTALL_PACKAGES":       { protection: "signature/appop", severity: "danger", desc: "Install packages from this app.", tags: ["dropper", "high-risk"] },
  "android.permission.DELETE_PACKAGES":                { protection: "signature", severity: "danger", desc: "Delete other installed packages." },
  "android.permission.INSTALL_PACKAGES":               { protection: "signature", severity: "danger", desc: "Install packages (system-level)." },
  "android.permission.QUERY_ALL_PACKAGES":             { protection: "normal",    severity: "warn",   desc: "Enumerate every installed package.", tags: ["fingerprinting"] },
  "android.permission.BIND_ACCESSIBILITY_SERVICE":     { protection: "signature", severity: "danger", desc: "Bind to AccessibilityService — full UI read/control.", tags: ["abuse-vector", "high-risk"] },
  "android.permission.BIND_DEVICE_ADMIN":              { protection: "signature", severity: "danger", desc: "Bind to a device-admin component." },
  "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": { protection: "signature", severity: "danger", desc: "Read all device notifications.", tags: ["pii", "abuse-vector"] },
  "android.permission.WRITE_SETTINGS":                 { protection: "signature/appop", severity: "warn", desc: "Modify system settings.", tags: ["abuse-vector"] },

  "android.permission.READ_CALENDAR":                  { protection: "dangerous", severity: "warn",   desc: "Read calendar events.", tags: ["pii"] },
  "android.permission.WRITE_CALENDAR":                 { protection: "dangerous", severity: "warn",   desc: "Modify calendar events.", tags: ["pii"] },

  "android.permission.BLUETOOTH":                      { protection: "normal",    severity: "info",   desc: "Use Bluetooth." },
  "android.permission.BLUETOOTH_ADMIN":                { protection: "normal",    severity: "warn",   desc: "Administer Bluetooth (pair, etc.)." },
  "android.permission.BLUETOOTH_CONNECT":              { protection: "dangerous", severity: "warn",   desc: "Connect to paired Bluetooth devices." },
  "android.permission.BLUETOOTH_SCAN":                 { protection: "dangerous", severity: "warn",   desc: "Scan for Bluetooth devices.", tags: ["fingerprinting"] },

  "android.permission.NFC":                            { protection: "normal",    severity: "info",   desc: "Communicate over NFC." },
};

function classifyOrigin(
  name: string,
  pkg: string,
  declaredHere: Set<string>,
): PermissionOrigin {
  if (declaredHere.has(name)) return "own";
  if (name.startsWith("android.permission.") || name.startsWith("android.")) return "android";
  if (pkg && (name === pkg || name.startsWith(pkg + "."))) return "own";
  return "thirdParty";
}

export function buildPermissions(
  names: string[],
  pkg: string = "",
  declared: DeclaredPermission[] = [],
): PermissionItem[] {
  const declaredMap = new Map<string, DeclaredPermission>(
    declared.map((d) => [d.name, d]),
  );
  const declaredSet = new Set(declaredMap.keys());

  // Also include declared permissions that aren't in `uses-permission` — the app
  // declared them for OTHER apps to request, so they should still show in the
  // "own permissions" bucket.
  const allNames = new Set<string>(names);
  for (const d of declared) allNames.add(d.name);

  return Array.from(allNames).map((name) => {
    const origin = classifyOrigin(name, pkg, declaredSet);
    const info = CATALOG[name];
    if (info) {
      return { name, ...info, origin, declaredHere: declaredSet.has(name) };
    }

    // For app-declared <permission> entries we have authoritative info.
    const decl = declaredMap.get(name);
    if (decl) {
      return {
        name,
        protection: decl.protectionLevel || "normal",
        severity: "info" as Severity,
        desc: decl.description || "Custom permission declared by this app.",
        origin,
        declaredHere: true,
      };
    }

    // Heuristics for unknowns.
    const lower = name.toLowerCase();
    let severity: Severity = "info";
    if (/sms|contact|location|record_audio|camera|call_log|read_phone/.test(lower)) severity = "danger";
    else if (/admin|root|install|settings|overlay|accessibility|external_storage/.test(lower)) severity = "warn";
    return {
      name,
      protection: "unknown",
      severity,
      desc:
        origin === "thirdParty"
          ? "Defined by another app or SDK. The owning app gates access; this app is requesting it."
          : "No catalog entry — review the Android docs.",
      origin,
    };
  });
}
