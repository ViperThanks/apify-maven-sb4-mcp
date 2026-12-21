# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-21

### Changed

- `estimate_sb4_migration_effort` input contract tightened: `parent.version` is now required (aligned with
  `AnalyzeInputSchema`), empty input is rejected instead of returning a default estimate, and explicit
  `findingCounts` takes precedence over `pomXml`/`dependencies` without parsing the POM.

### Fixed

- Standby HTTP server now validates and try/catches request-target parsing, returning HTTP 400 for malformed
  targets such as `GET //` instead of crashing the process; the crash path is covered by the HTTP E2E test
  and `scripts/docker-smoke.mjs`.
- Chained Maven property interpolation no longer leaks first-pass `Unresolved property` warnings into
  `stats.parseWarnings`.
- `COMPILER-PARAMETERS-MISSING` respects the Spring Boot parent default, the `maven.compiler.parameters`
  property and explicit plugin overrides, removing false positives on Boot-parent POMs.
- `analyze_pom_sb4_readiness` no longer fails with no result when the second (online lookup) pay-per-event
  charge fails: it degrades `online` to `skipped`/`billing` and reports only the successful first charge.
- `estimate_sb4_migration_effort` treats explicit `findingCounts` as the `finding-counts` basis and skips
  POM parsing, fixing silently discarded findings and basis mislabeling when both inputs are supplied.
- Explicit MCP server version now comes from the shared package version constant; `package.json` bumped to
  0.1.1.
- Local loopback Standby mode enables Host header validation (DNS-rebinding protection) for the MCP transport.
- Added regressions for malformed request-targets, DNS-rebinding Host validation, chained properties,
  Boot-parent compiler parameters, second-charge billing degradation, estimator precedence, schema
  validation messages and the HikariCP default pool size of 10.

### Infrastructure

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
