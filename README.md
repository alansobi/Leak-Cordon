# Leak Cordon (`com.leakcordon.firewall`)

**100% local, zero-cloud, no-root Android privacy firewall, 4-layer ad & tracker blocker, automatic banking/UPI split-tunneling manager, and offline link sanitizer.**

Leak Cordon creates an on-device virtual network interface (`VpnService`) to stop in-app ad SDKs, sneaky tracker telemetry, CNAME cloaking, and encrypted-DNS bypasses before they leave your device—without root access, accounts, or sending a single byte to any external server.

---

## 100% Local Zero-Cloud Architecture

Most firewalls and ad blockers either require root, forward traffic through third-party DNS relays, or disrupt sensitive banking checkouts. Leak Cordon runs strictly on-device:

- **No `INTERNET` Permission in `AndroidManifest.xml`:** Leak Cordon omits `<uses-permission android:name="android.permission.INTERNET" />` by design, guaranteeing at the Android OS sandbox level that the firewall itself cannot phone home or exfiltrate logs.
- **On-Device Storage Only:** Traffic logs (rolling 2,500-entry window), per-app rules, custom domain/regex overrides, and sanitized URLs are stored locally in Room SQLite (`leak_cordon_local.db`) and DataStore (`leak_cordon_prefs`) with cloud backup explicitly disabled (`android:allowBackup="false"`).
- **Zero SSL/TLS Interception:** Leak Cordon never installs root CAs or terminates TLS connections, keeping banking, UPI, and certificate-pinned apps intact.

---

## Multi-Layer Ad & Tracker Blocking Engine

Traffic filtering runs locally inside `RuleEngine` and `DnsPacketParser` (`IPv4` + `IPv6`, UDP/TCP DNS):

1. **Layer 1 — Exact & Parent Subdomain `HashSet` (`blocklist_hosts.txt`):** Sub-millisecond host lookups walk parent subdomains (`sub.tracker.adnet.com` -> `tracker.adnet.com` -> `adnet.com`) to catch rotating ad hosts across AdMob, AppLovin, Unity Ads, IronSource, Vungle, Meta Audience Network, InMobi, DoubleClick, Taboola, Outbrain, and OEM telemetry.
2. **Layer 2 — Wildcard & Regex Ad Shield (`ad_patterns.txt`):** Matches dynamic ad/telemetry patterns while respecting `essential_whitelist.txt` (Google Play Integrity, FCM push, OS connectivity, NPCI/UPI infrastructure) first.
3. **Layer 3 — CNAME Cloaking Unmasker:** Inspects DNS answer CNAME targets (`eulerian.net`, `omtrdc.net`, `2o7.net`, etc.) and sinkholes disguised first-party tracker aliases.
4. **Layer 4 — Direct IP CIDR & Anti-DoT/DoH Bypass Lock:** Drops hardcoded ad-SDK CIDR IP ranges (`IP_AD_DROP`), sends immediate TCP RST packets so apps never hang waiting for ad timeouts, and blocks unauthorized DoT (port `853`) and public DNS/DoH bypass IPs (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`).

---

## Automatic Banking & UPI Split-Tunneling

- **Pre-Configured Banking Allowlist (`banking_allowlist.json`):** Automatically scans installed packages via `BankingBypassManager` and excludes Indian & global banking, UPI, and digital identity apps (Google Pay, PhonePe, Paytm, BHIM, SBI YONO, HDFC, ICICI iMobile, Axis Mobile, Kotak, CRED, DigiLocker, mAadhaar, UMANG) from the VPN tunnel (`Builder.addDisallowedApplication`) so payments run natively.
- **3-Minute Payment Safe Mode (`PaymentTileService`):** Quick Settings tile & Dashboard toggle that temporarily relaxes strict/regex rules for 3 minutes during complex checkouts while keeping phishing blocks active, then auto-restores full protection.
- **Screen-Share Fraud Detector (`ScreenGuardDetector`):** Monitors `DisplayManager` locally for active unsecure virtual displays or screen-casting sessions and posts a high-priority local warning banner and notification.

---

## App Tabs & Local Privacy Utilities

- **Shield:** Animated VPN toggle (`Protected` / `Paused` / `Payment Safe Mode`), live split counters (`Ads Blocked` vs `Trackers & Leaks Stopped`), quick toggles (`Aggressive Ad-Regex & IP Blocking`, `Strict Screen-Off Lockdown`, `Banking Auto-Bypass`, `Block DoT / DoH Ad-Bypass`, `Restore Cordon on Boot`), and an offline 4-layer Wire Probe.
- **Inspector:** Live `LazyColumn` stream of Room traffic logs with color-coded pills (`ALLOWED`, `AD BLOCKED`, `LEAK BLOCKED`), exact rule badges (`HOST_BLOCK`, `REGEX_AD_PATTERN`, `CNAME_CLOAK`, `IP_AD_RANGE`, `DOH_LEAK`, `APP_FIREWALL`, `CUSTOM_RULE`), and one-tap **Block** / **Whitelist** overrides.
- **Apps:** Searchable per-app firewall with `All Apps`, `Banking & UPI`, and `Internet Blocked` filters plus independent toggles for **Direct Bypass (Banking/Smooth Mode)** and **Block All Internet**.
- **Tools:** Custom Domain / Wildcard / `regex:` rule manager, inline **Link Sanitizer** (also available from Android's system Share sheet via `LinkSanitizerActivity` to strip `utm_*`, `fbclid`, `gclid`, `si`, etc. and auto-copy the clean URL), and **CSV / libpcap Export** to `Downloads/LeakCordon/` via `MediaStore` + scoped `FileProvider`.

---

## Android 13+ Sideload Restricted-Settings Instructions

When installing a debug or release APK outside Google Play on Android 13, 14, or 15:

1. Download the APK from [**Releases**](../../releases) or GitHub Actions artifacts (`leak-cordon-debug-apk`) and install it on Android 8.0+ (Min SDK 26).
2. If Android displays *"Restricted setting"* or disables notification/background toggles for a sideloaded app:
   - Open **Settings -> Apps -> See all apps -> Leak Cordon**.
   - Tap the **three-dot menu (`⋮`)** in the top-right corner.
   - Select **Allow restricted settings** and authenticate with your screen lock.
3. Open **Leak Cordon**, grant notification & local VPN permissions when prompted, and tap the **Shield** button.

---

## Transparent `AndroidManifest.xml` Permissions Breakdown

Every declared permission is strictly offline and auditable in `app/src/main/AndroidManifest.xml`:

| Permission / Component | Purpose |
| :--- | :--- |
| `BIND_VPN_SERVICE` | Protects `LocalFirewallVpnService` so only the Android OS can bind the local `tun0` VPN interface. |
| `FOREGROUND_SERVICE` & `FOREGROUND_SERVICE_SPECIAL_USE` | Keeps the local packet filter running reliably with a persistent low-priority notification (`specialUse` subtype documented). |
| `POST_NOTIFICATIONS` | Displays the local VPN status notification and high-priority Screen-Share Fraud alerts on Android 13+. |
| `QUERY_ALL_PACKAGES` | Reads installed app names and package IDs strictly on-device for the Per-App Firewall and Banking Auto-Bypass. |
| `RECEIVE_BOOT_COMPLETED` | Allows `BootCompletedReceiver` to restart `LocalFirewallVpnService` after device reboot or app update when enabled. |
| *(No `INTERNET` permission)* | Intentionally omitted so the app cannot transmit telemetry or logs off-device. |

---

## Build From Source (JDK 17)

```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```

The installable APK is written to `app/build/outputs/apk/debug/app-debug.apk`. Automated CI builds are configured in `.github/workflows/build_apk.yml`.
