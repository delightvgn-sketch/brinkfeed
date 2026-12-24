# Contributing to Brinkfeed

Thanks for helping out. A few ground rules keep this project safe to run publicly.

## Workflow

1. Open an issue first for anything bigger than a small fix, so we agree on the approach.
2. Create a branch from `main`: `git checkout -b feature/short-description`.
3. Keep commits small and descriptive.
4. Open a pull request into `main`. At least one maintainer reviews before merge.

## Secrets and API keys (important)

This repository is public. Anyone can read its history.

- Never commit API keys, tokens, passwords, service account files, or `.env` files.
- Use `.env.example` for placeholders only.
- If you accidentally commit a secret, tell a maintainer immediately. Treat the key as compromised and rotate it. Deleting the commit is not enough.

## Code style

- Keep feed-ingestion logic and scoring logic in separate, testable modules.
- Add tests for any change to the role-scoring formula.
