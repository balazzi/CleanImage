# CleanImage (`CleanImageOS`) — App Store, Google Play & Microsoft Store Reviewer Guide

> **Copy-Paste Submission Packet** for Apple App Store Connect (App Review Information), Google Play Console (App Access & Data Safety), and Microsoft Partner Center (Notes for Certification).

---

## 1. Zero-Paywall, Zero-Login Reviewer Access (Apple Guideline 2.1 · Google Play App Access)

CleanImage operates **100% locally and deterministically** with zero external API keys, zero credit card requirements, and zero login wall for reviewers.

### Copy-Paste Notes for Store Reviewers
```text
CleanImage (CleanImageOS) includes a built-in, zero-paywall App Store Reviewer Sandbox so you can inspect every feature immediately without creating an account, entering payment information, or supplying third-party API keys:

1. Launch the app (or open `/?reviewer=1` in the web/PWA build).
2. On the Lock Screen, tap "App Store Reviewer & Guided Onboarding" (or click "1-Click Reviewer Sandbox" in the desktop companion panel).
3. Click "1-Click Activate Reviewer Sandbox". This creates a local sandbox session (`reviewer-sandbox@cleanimage.app`, paywallBypassedForReview=true), unlocks CleanImageOS, and provides an interactive 5-step verification checklist.
4. Click "Inspect ->" on any checklist item to verify:
   - Lock/Home Screen, Status Bar, Dock, Notification Center, Control Center & 432Hz Music Player
   - Messages Auto-Responder (20-Agent Swarm + HIPAA zero-PHI redaction + Independent Audit Agent)
   - Quantum Fortress (Native Rust #![no_std] FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, 3-of-5 Shamir, Monte Carlo VaR, Ring Buffer, C-ABI & 20-Artifact SBOM)
   - Plans (Clear monthly/annual pricing, 24-hour auto-renewal & cancellation disclosure)
   - Settings -> Account Privacy & Self-Service Deletion (Export JSON data & Permanently Delete Account by typing DELETE)
5. Full Privacy Policy, Terms of Service, Auto-Renewal Terms, Reviewer Disclosure & Account Deletion Policy are hosted at `/legal.html` (and inside the Policies app).
```

---

## 2. Mandatory Policy & Guideline Compliance Matrix

| Store Requirement | Implementation & Verification Path |
|---|---|
| **Apple Guideline 2.1 (App Completeness)** | All 10 CleanImageOS apps, PQC primitives, 20-Agent Swarm, Music Player, and SSUOE Rust binary execute offline with zero placeholder stubs. |
| **Apple Guideline 3.1.2 (Auto-Renewable Subscriptions)** | Plans app & `/legal.html#subscriptions-billing` explicitly disclose monthly/annual billing cadence, 24-hour renewal cutoff, anytime cancellation via OS subscription settings or Stripe Billing Portal, and links to Terms & Privacy Policy. |
| **Apple Guideline 5.1.1(v) & Google Play Account Deletion** | In-app self-service permanent deletion inside **Settings → Account Privacy & Self-Service Deletion** (`POST /api/account/delete` requiring `"DELETE"` confirmation, issuing a SHA3-256 deletion receipt) + GDPR/CCPA data export (`POST /api/account/export`). |
| **Apple Privacy Manifest (`PrivacyInfo.xcprivacy`)** | `platform/ios/PrivacyInfo.xcprivacy` declares `NSPrivacyTracking = false`, empty `NSPrivacyTrackingDomains`, zero third-party ad/analytics SDKs, and exact Required Reason API codes (`CA92.1`, `C617.1`). |
| **Apple Export Compliance (`ITSAppUsesNonExemptEncryption`)** | Declared in `platform/ios/Info.plist`; FIPS 203/204/205 & AES-256-GCM cryptography inventory documented in `docs/PQC_ROADMAP.md` and `compliance/artifacts/ARTIFACT_INDEX.json`. |
| **Google Play Data Safety & AI Content Policy** | `platform/android/network_security_config.xml` enforces `cleartextTrafficPermitted="false"`; `core/guardrails.ts` + `security/contentSafety.ts` + `security/secretLeakGuard.ts` block hate, violence, prompt injection, jailbreaks, FTC fake reviews, and PII/PHI leakage. |
| **Microsoft Store / macOS Hardened Runtime** | `platform/windows/electron-main.cjs` enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`; `platform/macos/entitlements.mac.plist` and `platform/tauri/tauri.conf.json` enforce hardened runtime & strict CSP. |

---

## 3. One-Click Build · Deploy · Release · Submit — Repository Secrets Reference

Run locally in zero-secret verification mode anytime:
```bash
npm run release:dry-run
```

Trigger full multi-platform build, deploy, release, and store submission in GitHub Actions via:
- **Actions → `CleanImage One-Click Build, Deploy, Release & Submit (All 11 Targets)` → Run workflow** (or push a semantic tag `v1.0.0`).

Configure only the optional repository secrets corresponding to the live cloud/store targets you wish to submit (`submit_live: true`):

| Target | Optional GitHub Actions Secrets | Dry-Run Without Secrets |
|---|---|---|
| **Cloudflare Pages & Worker** | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | Verifies `dist-public/`, `dist-owner/`, COOP/COEP `_headers`, firewall isolation & edge sink smoke tests |
| **Supabase PostgreSQL + RLS** | `SUPABASE_ACCESS_TOKEN`, `SUPABASE_PROJECT_REF` | Verifies all SQL migrations enforce `ENABLE ROW LEVEL SECURITY` + append-only triggers + SHA-256 hashes |
| **Stripe Webhook Sync** | `STRIPE_SECRET_KEY`, `CLEANIMAGE_PUBLIC_ORIGIN` | Executes live HMAC-SHA256 multi-`v1` rotation, tamper rejection & replay-protection self-test |
| **iOS App Store / TestFlight** | `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` | Builds & archives `SsuoeFfiSdk.xcframework` + `Info.plist` + `PrivacyInfo.xcprivacy` |
| **Google Play Console** | `GOOGLE_PLAY_SERVICE_ACCOUNT_JSON` | Builds & archives `arm64-v8a` / `armeabi-v7a` / `x86_64` JNI `.so` + Capacitor 6 manifests |
| **Windows / macOS / Tauri / GitHub Release** | Automatic via `GITHUB_TOKEN` | Builds Rust CLI/DLL, packages Electron + Tauri v2 + SBOM + ML-DSA-87 `RELEASE_MANIFEST.json` |
