# 0003: Supabase backend

Status: accepted

## Context

The Firebase project is on the Spark plan. Firestore caps writes at 20,000 and reads at 50,000 per day, and shares those caps across the whole project. A failed backfill used up both on 1 January 2027. The Supabase free plan has no per-day row caps, the data is relational, and Supabase Auth covers email, Google, and GitHub sign-in.

## Decision

- Postgres on Supabase holds alerts, source state, and profiles.
- Each alert is one row: an indexed `alert_id`, `updated_at`, `kev_listed`, and `epss`, plus the full alert as a `jsonb` document.
- Ingest runs in GitHub Actions with the service role key. That key bypasses row-level security, so it lives only in the GitHub secret `SUPABASE_SERVICE_ROLE_KEY` and must never reach the app.
- Signed-in users can read alerts and read and write their own profile, under row-level security. Clients cannot write alerts or source state.
- Email sign-up requires email confirmation. Google and GitHub sign-in are enabled in the Supabase dashboard.
- Free Supabase projects pause after about a week without activity. The 2-hourly ingest keeps the project active.

## Consequences

- The Firestore adapter and rules are replaced. They stay in the repo until the Supabase path is verified, then they are removed along with `firebase-admin`.
- Scoring, NVD, KEV, and EPSS parsing, categorization, and profile validation are unchanged.
