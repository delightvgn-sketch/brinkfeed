# 0002: Free-tier architecture

Status: accepted

## Context

The Firebase project (brinkfeed-b0f89) is on the Spark (free) plan. Firestore, Authentication, and Hosting are free on Spark. Cloud Functions cannot be deployed on Spark, so the phase-1 spec's scheduled ingest and `setProfile` callable cannot run there.

## Decision

- Scheduled ingest runs as a Node script in GitHub Actions on a cron schedule. It writes to Firestore through `firebase-admin`. The service account key lives only in the GitHub secret `FIREBASE_SERVICE_ACCOUNT_JSON`.
- Profile saves are written directly by the client. Firestore security rules check the shape of each write: verified email, a known role, stack size limit, display name length, and server timestamps.
- Rules cannot check the format of each stack entry (vendor and product). That check stays in `validateProfile`, which the client runs before it writes. The rules are a backstop, not the full check.
- If the project moves to Blaze later, callables and scheduled functions can return without changing the data model.

## Consequences

- GitHub Actions cron can start a few minutes late. That is acceptable for this app.
- The service account key has full project access, so it must never be committed. `.gitignore` already covers `serviceAccount*.json` and `firebase-adminsdk*.json`.
- Rules changes need a manual deploy with the Firebase CLI until a deploy workflow exists.
- This supersedes the parts of `docs/phase-1-spec.md` that describe a `setProfile` callable and Cloud Functions scheduled ingest. The rest of the spec still applies.
