# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository foundation: expanded `.gitignore`, static privacy/leak audit (`scripts/privacy-audit.mjs`),
  dedicated `privacy-audit` CI job, `AGENTS.md`, `docs/RELEASING.md`, release notes configuration
  (`.github/release.yml`), issue and pull-request templates, and a README quick-start section.

## [0.1.0] - 2026-12-20

### Added

- Spring Boot 4 & Java 25 readiness MCP server with three tools: `analyze_pom_sb4_readiness`
  (65-rule compatibility database over raw `pom.xml` or dependency lists), `check_virtual_thread_config`
  (virtual-thread / HikariCP / Tomcat diagnostics and fix snippets), and `estimate_sb4_migration_effort`
  (deterministic person-days, risk score, wave plan and verification checklist).
- Apify Standby (Streamable HTTP) entrypoint plus local stdio entrypoint, with Pay-Per-Event pricing
  declared in `.actor/pay_per_event.json` and a dry-run billing meter for local runs.
- Optional online lookups against Maven Central and OSV.dev with per-request timeouts and degraded-status fallback.
- Unit, stdio/HTTP end-to-end and Docker JSON-RPC smoke tests.

### Fixed

- `.actor/actor.json` now uses `actorSpecification` 1 schema.
- Linux procfs hang in billing telemetry under file-backed storage.

### Infrastructure

- GitHub Actions CI workflow running install, typecheck, tests, privacy audit and a Docker build smoke test.
