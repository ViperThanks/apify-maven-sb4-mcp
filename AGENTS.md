# AGENTS.md

Guidance for human and AI contributors working in this repository.

## Project

`apify-maven-sb4-mcp` is a TypeScript (Node.js >= 22.18, ESM) MCP server that ships as an Apify
Standby-mode Actor (Streamable HTTP) and as a local stdio server. It exposes three deterministic
tools: `analyze_pom_sb4_readiness`, `check_virtual_thread_config`, and `estimate_sb4_migration_effort`.

## Repository map

| Path | Responsibility | Notes |
|---|---|---|
| `src/` | Server implementation: MCP tools/schemas, `pom.xml` parser and rules, VT checker, estimator, online lookups, billing, HTTP/stdio entrypoints | Redline: do not change behavior without an explicit task and tests |
| `test/` | Unit and end-to-end tests (`node --test` via `tsx`) and XML/YAML fixtures | Keep existing assertions intact; add cases for new behavior |
| `.actor/` | Apify Actor metadata: `actor.json`, input schema, pay-per-event pricing | Redline: pricing and schema changes affect billing |
| `Dockerfile` | Actor image definition (Node 22) | Redline: platform build source of truth |
| `scripts/` | `docker-smoke.mjs` (live container JSON-RPC smoke), `privacy-audit.mjs` (static leak scan) | No external dependencies for the audit script |
| `.github/` | CI workflow, release-notes categories, issue and PR templates | |
| `docs/` | Maintainer documentation (see `docs/RELEASING.md`) | |
| `dist/` | TypeScript build output (gitignored) | Never edit by hand |

## Build, run, test

```bash
npm ci                      # install from lockfile only
npm run build               # tsc -> dist/
npm run typecheck           # tsc --noEmit
npm test                    # build + full test suite (unit + stdio/HTTP E2E)
npm run privacy-audit       # static leak scan; must exit 0
node scripts/docker-smoke.mjs  # optional: live Docker smoke test (needs Docker)
```

Local stdio entrypoint after `npm run build`: `node dist/stdio.js`.
HTTP Standby entrypoint: `npm start` (honours `ACTOR_WEB_SERVER_PORT` / `PORT`).

## Contribution rules

- Do not touch `src/`, `.actor/` or `Dockerfile` in documentation/infrastructure-only changes.
- Never commit `.env*`, credentials, tokens, private keys, telemetry logs (`*.jsonl`), build output or `node_modules`.
- Keep docs free of personal absolute paths (use repository-relative paths or `~`), private/internal IPs,
  internal hostnames, and personal e-mail addresses; `npm run privacy-audit` enforces this and prints only
  redacted `file:line` locations.
- Do not add Docker image pulls or heavy jobs to CI without need; the privacy audit runs dependency-free.
- Releases follow `docs/RELEASING.md` (SemVer tags `vMAJOR.MINOR.PATCH` + CHANGELOG sync). Do not bump
  versions or publish/tag from feature or foundation branches.
