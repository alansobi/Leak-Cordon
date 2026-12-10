# 🛡️ Leak Cordon

**A 100% local, zero-cloud, no-root Android privacy firewall and multi-layer ad blocker.**

Leak Cordon creates an on-device virtual network interface (`VpnService`) to stop trackers, sneaky in-app ads, CNAME cloaking, and silent background data leaks before they leave your phone—without sending a single byte to any external server. Built with automatic split-tunneling so **Google Pay, UPI, and banking apps work smoothly** with zero interruptions.

---

## ✨ Why Leak Cordon?

Most firewalls and ad blockers either require root access, route your private traffic through third-party servers, or break banking and payment apps. Leak Cordon solves all three locally on your device:

* **100% Local & Zero-Cloud:** All packet inspection, DNS sinkholing, and ad filtering happen directly on your phone's CPU. Zero external servers, zero accounts, and zero telemetry.
* **No Root Required:** Uses Android's native `VpnService` API to protect your device out of the box.
* **Smooth Banking & UPI Experience:** Automatically detects and excludes banking, payment, and government apps from the VPN tunnel (`addDisallowedApplication`), ensuring zero VPN-detection blocks or payment timeouts.

---

## 🚀 Key Features

### 🔒 Multi-Layer Ad & Tracker Blocking
* **Local DNS Sinkhole:** Instantly null-routes (`0.0.0.0` / `::`) ad networks, telemetry endpoints, and phishing domains in under 1 millisecond.
* **Wildcard & Regex Ad Shield:** Catches rotating ad subdomains and aggressive mobile ad SDKs (AdMob, AppLovin, Unity Ads, IronSource, DoubleClick, etc.).
* **CNAME Cloaking Unmasker:** Detects third-party trackers hiding behind first-party subdomains and blocks them automatically.
* **Anti-Bypass DNS Lock:** Blocks unauthorized DNS-over-TLS (port `853`) and hardcoded public DNS/DoH bypasses (`8.8.8.8`, `1.1.1.1`) so ad SDKs cannot sneak around your filter.
* **IPv4 & IPv6 Leak Protection:** Filters both IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) traffic so nothing slips through unmonitored.

### 💳 Banking & Payment Compatibility
* **Auto Banking Split-Tunneling:** Pre-configured offline allowlist for major UPI, banking, and digital identity apps so they connect directly to your network untouched.
* **Zero SSL/TLS Interception:** Never modifies HTTPS certificates, preventing security warnings or certificate-pinning errors.
* **3-Minute Payment Safe Mode:** One-tap Quick Settings tile that temporarily relaxes strict background rules during online checkouts while keeping phishing blocks active.
* **Screen-Share Fraud Alert:** Warns you locally if active screen sharing or casting is detected when opening financial apps.

### 🛠️ Per-App Control & Privacy Tools
* **Per-App Internet Blocker:** Cut off Wi-Fi and mobile data completely for offline apps, calculators, keyboards, and local games.
* **Strict Screen-Off Lockdown:** Automatically drops non-essential background traffic whenever your phone screen is locked.
* **Offline Tracking Link Sanitizer:** Share any URL to Leak Cordon to strip hidden tracking tags (`utm_*`, `fbclid`, `gclid`, `igshid`, `si`) locally.
* **Live Traffic Inspector & PCAP Export:** Inspect real-time app connections locally and export `.pcap` or `.csv` logs to verify zero data slippage for yourself.

---

## 📲 Installation

1. Go to the [**Releases**](../../releases) section of this repository.
2. Download the latest `LeakCordon-vX.X.apk` file.
3. Install the APK on your Android device (Android 8.0 / SDK 26 or higher).
4. **Android 13+ Users:** If Android restricts background or notification permissions for sideloaded APKs, open **Settings → Apps → Leak Cordon → Tap the 3 dots (top-right) → Allow restricted settings**.
5. Open Leak Cordon, tap the **Shield** button, and accept the local VPN connection prompt.

---

## 🔍 Transparency & Permissions

You can verify Leak Cordon's privacy guarantees directly inside `AndroidManifest.xml`:
* `BIND_VPN_SERVICE` — Creates the local `tun0` interface on your device to filter packets locally.
* `QUERY_ALL_PACKAGES` — Used strictly on-device to display your installed apps in the Per-App Firewall and automatically exclude banking/UPI apps.
* `FOREGROUND_SERVICE` & `POST_NOTIFICATIONS` — Keeps the local firewall alive reliably in the background and alerts you to screen-share risks.
* `RECEIVE_BOOT_COMPLETED` — Restarts protection automatically after a phone reboot (optional).

---

## 🛠️ Tech Stack

* **Language:** Kotlin
* **UI:** Jetpack Compose (Material 3)
* **Local Storage:** Room SQLite
* **Networking:** Android `VpnService` (Custom IPv4/IPv6 & DNS Packet Parser)
* **CI/CD:** GitHub Actions (Automated APK builds)

---

## 📄 License

This project is open-source under the **MIT License**. Feel free to inspect, fork, and audit the code.
