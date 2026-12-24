# Brinkfeed

A cybersecurity threat feed that keeps you updated on new vulnerabilities, active exploits, and patches. Alerts are ranked by your role (SOC analyst, pen tester, IT admin, student, developer, or general).

> Status: early planning. Phase 1 (feed ingestion and data model) is in design and has not been built yet.

## Planned features

- Official sources first: NVD CVE API, CISA KEV, FIRST EPSS, vendor advisories (Android, Apple, Microsoft, Chrome, Mozilla)
- Global news layer (Google News RSS, CNN RSS), clearly labelled as news
- Role-based relevance scoring
- Desktop app (Tauri 2 with Rust core) for Windows, macOS, and Linux
- Android app (React Native with Expo), distributed as a signed APK from the landing page
- Sign-in with email/password, Google, or GitHub (Firebase Auth)

## Repository layout

- apps/desktop/ : Tauri 2 desktop app (Rust core + web UI)
- apps/mobile/ : Expo / React Native Android app
- functions/ : Firebase Cloud Functions (feed ingestion, scoring, push)
- web/ : Landing page and download site
- docs/ : Specs and decisions

## Getting started (for contributors)

1. Clone the repo and install Node.js 22 or newer.
2. Copy `.env.example` to `.env` and fill in your own keys. Never commit `.env`.
3. Read `CONTRIBUTING.md` before opening a pull request.

Setup instructions will be expanded as each phase lands.

## Security

Found a vulnerability in this project? Please read [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

To be decided before the first public release.
