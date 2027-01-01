# CleanImageOS Accessibility Coverage (WCAG 2.2 AA)

## Automated Web Gates
- `scripts/a11y-web.mjs`: Audits live CleanImageOS routes (`/`, `/bedrock.html`, `/dashboard.html`, `/portal.html`, `/investors.html`, `/telemetry.html`, `/runbooks.html`, `/legal.html`) for WCAG 2.2 AA landmarks, `<html lang>`, `<title>`, responsive viewport, `<img alt>`, form control labels, and per-request CSP script nonces.
- `lighthouserc.json`: Enforces >= 0.95 accessibility score and >= 0.90 PWA/best-practices budgets.

## Native Mobile & Desktop Gates
- `scripts/a11y-native.sh`: Runs Android Espresso `AccessibilityChecks` and iOS/macOS `XCUITest` VoiceOver traversal when platform workspaces are attached.

## Manual Pre-Release Sign-Off
- Screen reader traversal (VoiceOver, TalkBack, NVDA)
- Full keyboard navigation (`Tab`, `Shift+Tab`, `Escape`, `Ctrl+K` Command Palette)
- 200% zoom, `prefers-reduced-motion`, and high-contrast verification
