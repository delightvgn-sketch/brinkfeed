# 0001: Phase 1 decisions

Status: accepted

## Decisions

1. Language: plain JavaScript with ES modules on Node 22 (not TypeScript).
2. Vendor sources in Phase 1: Android Security Bulletin, Chrome releases, Brave releases, and Firefox (Mozilla) advisories.
3. Email verification is required before a role can be saved.
4. Role weights: the defaults in docs/phase-1-spec.md, stored in functions/config/roles.json.
5. Desktop and mobile sign-in handoff: one-time exchange code (valid 60 seconds, single use), never a token in the URL.

## Consequences

- Apple, Microsoft MSRC, and Mozilla are not in the first pass. Firefox is covered through Mozilla advisories.
- Brave is Chromium-based, so some Chrome advisories also affect it. Its own release notes are still ingested separately.
