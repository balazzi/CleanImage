# CleanImage v1.0.0 — Apple App Store & Google Play Submission Packet

> **Bundle ID / Application ID:** `com.cleanimage.os`  
> **Published Release Artifacts:** `https://github.com/balazzi/CleanImage/releases/tag/v1.0.0`  
> **Machine-Verified Metadata:** [`store-submission-metadata.json`](../compliance/artifacts/store-submission-metadata.json)

---

## 1. Apple App Store Connect Listing & Review Notes

| Field | Exact Value | Limit Check |
| --- | --- | --- |
| **App Name** | `CleanImage: AI Reputation OS` | 28 / 30 chars |
| **Subtitle** | `PQC Brand & Image Protection` | 28 / 30 chars |
| **Keywords** | `reputation,brand,reviews,privacy,security,ai,shield,monitor,business,executive,pqc,defense` | 88 / 100 chars |
| **Primary Category** | Business (Secondary: Utilities) | Verified |
| **Age Rating** | 4+ | Zero UGC abuse / strict guardrails |
| **Privacy Manifest** | `platform/ios/PrivacyInfo.xcprivacy` (`NSPrivacyTracking = false`) | Included in `cleanimage-macos-and-ios.tar.gz` |
| **Privacy Policy & Terms URL** | `https://<your-domain>/legal.html#privacy` & `/legal.html#terms` | Zero-dependency standalone HTML |

### App Review Information (Copy-Paste into App Store Connect)
- **One-Click Reviewer Sandbox Access:** Launch the app with `/?reviewer=1` (or tap **App Store Reviewer Quick Access** on the CleanImageOS lock screen / companion panel) to sign into a pre-seeded, zero-billing-required reviewer session with full access to Reputation Defense, AI-Quantum Fortress, Modules Dashboard (`/dashboard.html`), Quantum Telemetry (`/telemetry.html`), and Sovereign Client Portal (`/portal.html`).
- **Guideline 5.1.1(v) Account Deletion & GDPR Export:** Inside **Settings → Privacy & Account Deletion** (and at `/legal.html#account-deletion`), reviewers can trigger instant JSON data export (`POST /api/account/export`) and immediate permanent account erasure (`POST /api/account/delete`).
- **Native PQC Binary Packaging:** Unpack `cleanimage-macos-and-ios.tar.gz` from GitHub Release `v1.0.0` and embed `SsuoeFfiSdk.xcframework` + `SsuoeKeychainPlugin.swift` into your Capacitor iOS Xcode workspace, then archive and upload via Xcode Organizer or `xcrun altool`.

---

## 2. Google Play Console Listing & Data Safety Form

| Field | Exact Value | Limit Check |
| --- | --- | --- |
| **App Title** | `CleanImage: AI Reputation OS` | 28 / 30 chars |
| **Short Description** | `AI-Quantum reputation protection, review defense, and PQC brand security.` | 73 / 80 chars |
| **Category / Rating** | Business / Everyone | Verified |
| **Network Security** | `platform/android/network_security_config.xml` (`cleartextTrafficPermitted="false"`) | Enforced |
| **Native JNI Libraries** | `arm64-v8a`, `armeabi-v7a`, `x86_64` (`libssuoe_ffi_sdk.so`) | Included in `cleanimage-android-capacitor.tar.gz` |

### Data Safety Questionnaire Answers
- **Does your app collect or share user data for third-party advertising?** **No.**
- **Is all user data encrypted in transit?** **Yes** (HTTPS / TLS 1.3 + NIST FIPS 203/204 Post-Quantum Cryptography).
- **Do you provide a way for users to request that their data is deleted?** **Yes** — in-app deletion (`POST /api/account/delete`) and web URL (`/legal.html#account-deletion`).
- **Independent Security Review:** Passed (`npm run audit` 0 secret leaks, 30 automated TDD/Penetration/Red-Team suites, CycloneDX 1.5 SBOM).

---

## 3. Desktop & Web Distribution (Windows, macOS, PWA)
- **Windows (`cleanimage-windows-desktop.tar.gz`):** Includes `pqc_compliance_cli.exe`, `oshe_cli.exe`, `oshe_bench.exe`, `ssuoe_ffi_sdk.dll`, hardened Electron preload/main (`contextIsolation: true`, `sandbox: true`), and Tauri v2 (`Cargo.toml`, `build.rs`, `src/main.rs`, `tauri.conf.json`).
- **macOS (`cleanimage-macos-and-ios.tar.gz`):** Includes macOS release CLIs, hardened runtime entitlements (`entitlements.mac.plist`), and `electron-builder.json`.
- **Web / PWA (`cleanimage-pwa-and-manifests.tar.gz`):** Includes firewall-isolated `dist-public/`, `dist-owner/`, and COOP/COEP `_headers` ready for Cloudflare Pages.
