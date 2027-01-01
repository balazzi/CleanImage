# Placeholders to Replace on Adoption

When adopting this reusable program into a new repository, replace every template token below and run `bash scripts/check-placeholders.sh` before your first release. (All values are already configured for CleanImage v3.0.0.)

| Placeholder Token | Target Locations | CleanImage Adopted Value |
|---|---|---|
| `com.example.app` | Tauri, Capacitor, Store Submit | `com.cleanimage.os` |
| `YOUR_PROJECT` | Edge Workers, Region Health, Supabase scripts | `cleanimage-sovereign` (`SUPABASE_URL`) |
| `example.com` | Configs, Store Metadata, Runbooks, Pentest | `cleanimage.app` |
| `REPLACE_ME` | `wrangler.toml` / `wrangler.jsonc` | Configured env/binding IDs |
| `@org/` | `.github/CODEOWNERS` | `@balazzi` |
| `REPLACE_WITH_TAURI_PUBKEY` | `src-tauri/tauri.conf.json` | CleanImage Ed25519 + ML-DSA-87 release pubkey |
