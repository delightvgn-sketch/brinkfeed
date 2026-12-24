# Brinkfeed Phase 1 Spec: Ingestion, Data Model, Scoring, Auth

Status: draft for review. No code is written until this is approved.

## Goal

Build the backend core. Collect official vulnerability data on a schedule, store it in a clean data model, score every alert for each user role, and let people create accounts and pick a role. Phase 1 has no app UI beyond a test endpoint.

## Scope

In scope:
- Scheduled ingestion from NVD, CISA KEV, FIRST EPSS, and vendor advisories (see the vendor list under Open decisions)
- Normalized alert storage with deduplication
- Role-based relevance scoring
- Accounts: email and password, Google, GitHub; role and stack selection
- Firestore security rules
- Tests for parsers and scoring

Out of scope (later phases): mobile and desktop UI, push notifications, news feeds, landing page downloads, paid tier.

## Architecture

- Firebase project on the Blaze (pay-as-you-go) plan, required for scheduled Cloud Functions
- Cloud Functions 2nd gen in functions/, JavaScript with ES modules on Node 22, tests with Node's built-in test runner (no extra framework)
- Layout:
  - functions/src/ingest/: one module per source, each with a fetch function and a parse function
  - functions/src/normalize/: maps raw records to the Alert shape
  - functions/src/score/: pure scoring functions
  - functions/src/store/: Firestore writes with deduplication
  - functions/src/api/: callable functions for profile setup and the test read endpoint
  - functions/config/: roles.json and categories.json (editable without code changes)
  - functions/test/fixtures/: saved sample feed responses for tests

## Data model (Firestore)

sources/{sourceId}
- name, kind (nvd, kev, epss, vendor_rss), url, enabled
- cursor: map (NVD: last modified end timestamp; RSS: ETag and last seen item id)
- lastRunAt, lastStatus (ok or error), lastError (max 500 characters)

alerts/{alertId}
- alertId: the CVE ID when one exists, otherwise a SHA-256 hash of the canonical URL
- kind: cve or advisory
- cveId: string or null
- title (max 200 characters), summary (max 1000 characters, plain text)
- publishedAt, updatedAt, ingestedAt, lastSeenAt: timestamps
- sourceIds: array of source IDs
- references: array of URLs (max 20)
- cvss: map with score (0 to 10 or null), vector (string or null), version (string or null)
- epss: number from 0 to 1, or null; epssDate
- kevListed: boolean; kevDueDate: date or null
- exploitPublic: boolean, true when an NVD reference is tagged as exploit
- vendors and products: arrays of lowercase strings
- cwes: array of strings
- categories: subset of web, endpoint, network, cloud, mobile, supply-chain, identity, other
- roleScores: map from role name to score (0 to 100), computed on ingest

users/{uid}
- email, displayName
- role: one of student, soc_analyst, pentester, it_admin, developer, general
- stack: array of { vendor, product } (max 50 entries, each string max 60 characters)
- emailVerified: mirrored from Firebase Auth, read-only for clients
- createdAt, updatedAt

Why roleScores lives on the alert: scores are the same for every user with the same role, so we compute six numbers per alert once, not one per user. The per-user stack boost is applied at read time.

## Scoring

Per alert, with all inputs in the range 0 to 1:
- c = CVSS score divided by 10 (if CVSS is missing, use 0.5 as a neutral default and mark the alert)
- e = EPSS score (if missing, 0)
- k = 1 if KEV-listed, else 0
- x = 1 if public exploit code is referenced, else 0

Base score:
base = 0.35 times c, plus 0.30 times e, plus 0.25 times k, plus 0.10 times x

Role relevance multiplier:
r = the highest category weight among the alert's categories for that role (1.0 if none match), clamped to 0.5 through 1.5

Role score:
roleScore = min(100, round(100 times base times r))

Stack boost, applied at read time: add 10 points (capped at 100) when any of the alert's vendors or products matches an entry in the user's stack.

Default sort: roleScore descending, then publishedAt descending.

Default role weights (in functions/config/roles.json, editable):
- soc_analyst: endpoint 1.3, network 1.3, identity 1.2, cloud 1.1, web 1.0, mobile 1.0, supply-chain 1.0, other 0.8
- pentester: web 1.3, network 1.2, identity 1.2, cloud 1.1, mobile 1.0, endpoint 1.0, supply-chain 1.0, other 0.8
- it_admin: endpoint 1.3, network 1.2, cloud 1.1, identity 1.1, web 1.0, mobile 1.0, supply-chain 1.0, other 1.0
- developer: supply-chain 1.4, web 1.3, cloud 1.1, mobile 1.1, identity 1.0, endpoint 0.9, network 0.9, other 1.0
- student: every category 1.0
- general: every category 1.0

Categories are assigned by a rule-based map (in functions/config/categories.json) using CWE IDs and product keywords. Anything unmatched goes to other. This is heuristic and will be tuned using real data.

## Ingestion schedule

NVD 2.0 API: every 2 hours. Incremental pulls by last-modified date range, with an initial backfill of the last 30 days. Uses our API key (50 requests per rolling 30 seconds), with a pause of about 700 ms between pages and exponential backoff on 403 and 503 responses. NVD limits date-range size, so the range is split into windows (check the current limit when implementing).

CISA KEV: every 6 hours. Fetch the JSON feed and update kevListed for matching CVE IDs.

FIRST EPSS: once daily, plus a lookup for each newly inserted CVE. Batches of up to 100 CVEs per request.

Vendor advisories: hourly. Conditional requests (ETag or If-Modified-Since). Track seen item IDs so nothing is processed twice.

Failure handling: each source runs independently. A failing source records lastStatus error and lastError, and does not stop the others. Existing alert data is kept.

Deduplication: upsert by alertId. Merge sourceIds rather than replacing them. Never overwrite a newer updatedAt with an older one. Ingested text is stripped of HTML and truncated to the field limits above.

## Accounts and auth

Providers: email and password, Google, GitHub (Firebase Auth).
- Email and password: minimum 12 characters, verification email sent on sign-up.
- Google and GitHub: enabled in the Firebase console. The GitHub client secret lives only in the Firebase provider settings, never in the app.
- Role selection: after sign-in, the user picks a role and stack. A callable function setProfile validates the role against the enum and checks the stack limits. Email verification is required before a role can be saved (recommended; see Open decisions).

Desktop and mobile sign-in: web popups are unreliable inside app windows, so sign-in happens in the system browser on the landing page (web/). After sign-in, the page redirects to a custom scheme (brinkfeed://auth?code=...). The one-time code expires in 60 seconds and is exchanged by a callable function for a Firebase custom token. Tokens are never placed directly in the URL.

## Security rules and limits

- alerts: readable by signed-in users with a verified email; no client writes
- sources: no client access (server only)
- users/{uid}: a user can read their own document and update displayName and stack. Role and emailVerified can only change through setProfile.
- All callable functions are rate-limited per user and validate input length and type.
- Secrets (NVD API key, GitHub client secret) are stored in Firebase Secret Manager, never in code or the repository.

## Operations

- Structured logs per run: source, record count, duration, error count
- A Google Cloud budget alert with a low threshold
- Scheduler times are set in UTC; the dashboard displays Africa/Nairobi time

## Testing and acceptance criteria

Tests:
- Parser tests against saved fixtures for NVD, KEV, EPSS, and each vendor source
- Scoring tests for edge cases: missing CVSS, missing EPSS, KEV-only, all maximum, every role
- Integration tests in the Firebase Emulator Suite

Phase 1 is done when:
1. A 30-day NVD backfill completes without errors.
2. Running ingestion twice creates no duplicate alerts.
3. A KEV-listed CVE has kevListed set to true.
4. A new user verifies their email, selects a role, and the test endpoint returns alerts ordered by that role's score.
5. A failing source does not stop the other sources.
6. A repository scan finds no secrets (run git grep for key patterns before each push).

## Rough effort

About 2 to 3 weeks of part-time work. This estimate is uncertain until the vendor parsers are scoped.

## Open decisions

1. Language: plain JavaScript (recommended, matches your current skills) or TypeScript?
2. Vendor sources in Phase 1: start with Android Security Bulletin and Chrome releases only (recommended), or add Apple, Microsoft MSRC, and Mozilla too?
3. Require email verification before a role can be saved? (recommended: yes)
4. Accept the default role weights above, or adjust them?
5. Sign-in handoff: one-time exchange code (recommended, described above) or a simpler approach?
