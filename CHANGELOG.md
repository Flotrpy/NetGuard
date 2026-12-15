# Changelog

## 0.1.0 — 2026-12-15

First tagged release. NetGuard is a defensive platform: scan only what you own or are authorized
to assess.

### Fixed

- **A fresh install had no database tables.** Only the tests created them, so the documented
  start-up (`uvicorn netguard.main:create_app --factory`) answered the first request with
  `no such table: jobs`. The API and the standalone worker now run the Alembic migrations on
  start-up (`NETGUARD_AUTO_MIGRATE`, on by default outside tests). A new test checks that the
  migrated schema has the same tables and columns as the ORM models.

### Added

- `docker-compose.yml`, `backend/Dockerfile` and `frontend/Dockerfile` for self-hosting.
- `SECURITY.md`, Dependabot, issue forms and a pull request template.

### Removed

- `backend/_fix.py`, a one-off patch script for `rules_js.py` that was committed by accident; its
  edits were already applied.
