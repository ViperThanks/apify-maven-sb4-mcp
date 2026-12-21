# Spring Boot 4 Readiness MCP Server — pom.xml analyzer, virtual-thread diagnosis & migration estimate

[![ViperThanks/apify-maven-sb4-mcp MCP server](https://glama.ai/mcp/servers/ViperThanks/apify-maven-sb4-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ViperThanks/apify-maven-sb4-mcp)

**Maven `pom.xml` → Spring Boot 4 / Jackson 3 / Spring Security 7 / Hibernate 7 / Jakarta EE 11 / Java 25 readiness in one MCP tool call.** Runs as an **Apify Standby-mode MCP server with Pay-Per-Event pricing ($0.01–$0.03 per tool call)** or locally over **stdio** for Claude Desktop, Cursor, Claude Code, Antigravity and CI agents. No code upload, no scraping — a deterministic rule engine plus optional lookups against official public APIs (Maven Central, OSV.dev).

- **Apify Standby MCP endpoint:** `https://mcp.apify.com/YOUR_ACTOR_ID/maven-sb4-compat-mcp` (streamable HTTP, JSON-RPC 2.0)
- **Local stdio:** `node dist/stdio.js` from a checkout (`npx apify-maven-sb4-mcp` once published to npm)
- **3 tools**, structured JSON output, deterministic results, 65-rule compatibility database (reviewed 2026-12)

---

## Quick start

Requirements: Node.js >= 22.18 and npm.

```bash
npm ci                                  # 1) install dependencies from the lockfile
npm run build && node dist/stdio.js     # 2) build and start the MCP server over stdio
npm test                                # 3) run the build and full test suite
```

The stdio server reads MCP JSON-RPC from stdin and writes responses to stdout (diagnostics go to stderr);
it waits for a client, so pipe an `initialize` request or configure it in your MCP client (see [Connect](#connect)).
For the HTTP Standby entrypoint use `npm start` after building. Run `npm run privacy-audit` to verify the tree
contains no secrets, personal paths, private IPs or internal hostnames.

---

## Why (the problem)

Spring Boot 4.0 (Nov 2025) ended OSS support on **2026-12-31**; teams are moving from Boot 3.x to **4.1 / 4.2** and from Java 17/21 to **Java 25**. OpenRewrite handles the mechanical AST edits, but the dependency-level breakages are still manual and easy to miss:

| Breakage | Symptom after the upgrade |
|---|---|
| Jackson 2 (`com.fasterxml.jackson.core`) still declared | Boot 4 auto-configures Jackson 3 (`tools.jackson.*`); no `ObjectMapper` bean, `MappingJackson2HttpMessageConverter` gone |
| `javax.servlet` / `javax.validation` / `javax.xml.bind` artifacts | Classpath clash with Jakarta EE 11 (Servlet 6.1, Validation 3.1, JAXB 4) |
| `spring-boot-starter-undertow` / `-jersey` / `-hateoas` | Starters removed in Boot 4 — dependency resolution fails |
| Spring Security 6.x pinned | `.and()`, `authorizeRequests()`, `antMatchers()` removed in Security 7 |
| Hibernate 6.x / legacy `org.hibernate` groupId | `Session.doWork`, `ResultTransformer`, versioned dialects removed in Hibernate 7 |
| Lombok < 1.18.42, Byte Buddy < 1.17, ASM < 9.8, Mockito < 5.17 | Compilation / mocking fails on JDK 25 |
| `spring.threads.virtual.enabled=true` with default HikariCP pool | The pool (10) becomes the global concurrency ceiling; the 11th JDBC-bound virtual thread waits 30 s and fails |

This MCP server turns those checks into three agent-callable tools so an AI coding agent (or a release checklist bot) can answer *"are we ready for Boot 4?"*, *"why do we run out of connections under virtual threads?"* and *"how many person-days is this upgrade?"* without leaving the IDE or the chat.

## MCP Tools

### 1. `analyze_pom_sb4_readiness`

Parses raw `pom.xml` (namespace-agnostic, `${property}` interpolation, parent / BOM / property / plugin Boot detection) or a structured dependency list, evaluates it against the built-in rule database and returns ranked findings with replacement coordinates.

**Input**

```json
{
  "pomXml": "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">...</project>",
  "onlineLookup": false,
  "targetBootLine": "4.2"
}
```

Alternative input: `{"dependencies": [{"groupId": "javax.servlet", "artifactId": "javax.servlet-api", "version": "4.0.1"}], "properties": {"java.version": "21"}, "parent": {"groupId": "org.springframework.boot", "artifactId": "spring-boot-starter-parent", "version": "3.5.7"}}`.

**Output (structuredContent, abbreviated)**

```json
{
  "verdict": "blocked",
  "targetBootLine": "4.2",
  "boot": { "version": "3.4.1", "line": "3.4", "source": "parent", "artifact": "org.springframework.boot:spring-boot-starter-parent" },
  "java": { "version": 17, "source": "java.version" },
  "summary": { "blocker": 5, "high": 3, "medium": 1, "low": 1, "info": 1 },
  "totalFindings": 11,
  "findings": [
    {
      "ruleId": "JAKARTA-SERVLET",
      "category": "jakarta",
      "severity": "blocker",
      "status": "replaced",
      "artifact": "javax.servlet:javax.servlet-api:4.0.1",
      "version": "4.0.1",
      "title": "javax.servlet artifacts (pre-Jakarta)",
      "detail": "Boot 4 runs on Servlet 6.1 (Tomcat 11) with the jakarta.servlet namespace; ...",
      "action": "Replace with jakarta.servlet:jakarta.servlet-api (6.1) or simply the servlet starter.",
      "replacement": "jakarta.servlet:jakarta.servlet-api (>= 6.1.0)",
      "refs": ["https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-4.0-Migration-Guide"]
    }
  ],
  "nextStep": "Fix the blocker first: ...",
  "stats": { "dependenciesEvaluated": 17, "rulesInDatabase": 65, "parseWarnings": [] },
  "rulesVerifiedOn": "2026-12",
  "online": null,
  "billing": { "mode": "apify", "chargedUsd": 0.01, "events": [{ "eventName": "tool-call-analyze-pom", "count": 1, "chargedCount": 1, "eventPriceUsd": 0.01 }] }
}
```

With `"onlineLookup": true` the `online` section is filled from **Maven Central Search** (latest release per artifact → `updateCandidates`) and **OSV.dev** (`vulns` → CVE / GHSA ids, aliases, fixed versions) with a 4 s timeout per request; provider failures become `"status": "degraded"` with a reason, never an error.

### 2. `check_virtual_thread_config`

Diagnoses `application.yml` / `application.properties` for Java 25 virtual-thread pitfalls and outputs ready-to-paste fix snippets.

**Input**

```json
{
  "config": "spring:\n  threads:\n    virtual:\n      enabled: true\n  datasource:\n    url: jdbc:postgresql://db.example.internal:5432/app\nserver:\n  tomcat:\n    threads:\n      max: 200\n",
  "dbMaxConnections": 100,
  "appInstanceCount": 1,
  "cpuCores": 8,
  "javaVersion": 25
}
```

**Output (abbreviated)**

```json
{
  "format": "yaml",
  "virtualThreadsEnabled": true,
  "detected": { "server": "tomcat", "hikari": { "maximumPoolSize": null, "minimumIdle": null, "connectionTimeoutMs": null }, "tomcat": { "threadsMax": 200, "maxConnections": null } },
  "findings": [
    { "id": "VT-HIKARI-POOL-UNSET", "severity": "high", "keys": ["spring.datasource.hikari.maximum-pool-size"], "title": "HikariCP maximum-pool-size is not set — the default (10) is now the global concurrency ceiling", "fix": "Set spring.datasource.hikari.maximum-pool-size explicitly (recommended 17 for this input) ..." },
    { "id": "VT-TOMCAT-THREADS-IGNORED", "severity": "medium", "keys": ["server.tomcat.threads.max"], "title": "server.tomcat.threads.* is ignored when virtual threads are enabled (threads.max=200 has no effect)", "fix": "Remove server.tomcat.threads.* and bound concurrency where the work lands ..." }
  ],
  "poolSizing": { "formulaCpuBound": "connections = cpu_cores * 2 + effective_spindle_count", "cpuBasedCeiling": 17, "dbBasedCeiling": 80, "recommendedMaximumPoolSize": 17, "recommendedConcurrencyLimit": 68 },
  "suggestedYaml": "spring:\n  datasource:\n    hikari:\n      maximum-pool-size: 17\n      minimum-idle: 17\n      connection-timeout: 15000ms\n  task:\n    execution:\n      simple:\n        concurrency-limit: 68\n",
  "suggestedProperties": "spring.datasource.hikari.maximum-pool-size=17\n...",
  "billing": { "mode": "apify", "chargedUsd": 0.01, "events": [{ "eventName": "tool-call-vt-config", "count": 1, "chargedCount": 1, "eventPriceUsd": 0.01 }] }
}
```

Checks: pool unset / pool × instances > database budget, `minimum-idle > maximum-pool-size`, `server.tomcat.threads.*` and `server.jetty.threads.*` ignored, `spring.task.*.pool.*` replaced by `simple.concurrency-limit`, unbounded `@Async`, `connection-timeout > 30 s`, `spring.mvc.async.request-timeout < connection-timeout`, `validation-timeout` range, `allow-pool-suspension` pinning, `server.undertow.*` (removed in Boot 4), pre-JDK 24 `synchronized` pinning (JEP 491).

### 3. `estimate_sb4_migration_effort`

**Input**

```json
{ "pomXml": "<project>...</project>", "moduleCount": 4, "testCoverageLevel": "medium", "teamSize": 2 }
```

or `{ "findingCounts": { "blocker": 2, "high": 3 }, "moduleCount": 1, "testCoverageLevel": "low" }` from a previous analysis.

**Output (abbreviated)**

```json
{
  "inputs": { "moduleCount": 1, "testCoverageLevel": "low", "teamSize": 2, "basis": "finding-counts", "bootVersion": null, "javaVersion": null, "findingCounts": { "blocker": 2, "high": 3, "medium": 0, "low": 0, "info": 0 } },
  "personDays": { "low": 12.9, "expected": 16.1, "high": 20.9, "breakdown": [{ "item": "Baseline Boot 3.5 -> 4.2 upgrade (1 module(s) x 3 d)", "personDays": 3 }, { "item": "Findings remediation (...)", "personDays": 6 }, { "item": "Regression & verification (test coverage: low)", "personDays": 2.5 }] },
  "calendar": { "elapsedWeeks": { "low": 1.5, "expected": 1.9, "high": 2.4 } },
  "risk": { "score": 61, "level": "critical", "factors": [{ "factor": "Blocking findings", "points": 30, "detail": "2 blocker(s) x 15 pts (cap 50)" }] },
  "wavePlan": [{ "index": 0, "name": "Wave 0 — Boot 4.2 bump, starters and Jackson 3", "personDays": 4.8, "focus": ["..."], "exitCriteria": ["Application context starts", "..."] }],
  "verificationChecklist": ["mvn -B -DskipTests compile test-compile succeeds ...", "..."],
  "billing": { "mode": "apify", "chargedUsd": 0.01, "events": [{ "eventName": "tool-call-estimate", "count": 1, "chargedCount": 1, "eventPriceUsd": 0.01 }] }
}
```

Identical inputs always produce identical numbers (no randomness, no timestamps).

## Pricing (Pay-Per-Event)

| Event | When | USD |
|---|---|---|
| `tool-call-analyze-pom` | every `analyze_pom_sb4_readiness` call | **$0.01** |
| `online-lookup-analyze-pom` | only when `onlineLookup: true` (adds Maven Central + OSV.dev lookups) | **$0.02** |
| `tool-call-vt-config` | every `check_virtual_thread_config` call | **$0.01** |
| `tool-call-estimate` | every `estimate_sb4_migration_effort` call | **$0.01** |

A typical session (POM analysis with lookups + config check + estimate) costs **$0.05**. The charge is taken **before** the work runs; a failed charge (budget exhausted) returns an error result instead of unpaid work. `maxChargeEventCountUsd` caps the total per run. See `.actor/pay_per_event.json`.

## Connect

### Apify Standby (Streamable HTTP)

Any MCP client that supports Streamable HTTP:

```json
{
  "mcpServers": {
    "maven-sb4-compat": {
      "type": "http",
      "url": "https://mcp.apify.com/YOUR_ACTOR_ID/maven-sb4-compat-mcp",
      "headers": { "Authorization": "Bearer APIFY_TOKEN" }
    }
  }
}
```

Claude Code / Cursor / Antigravity:

```bash
claude mcp add --transport http maven-sb4-compat "https://mcp.apify.com/YOUR_ACTOR_ID/maven-sb4-compat-mcp" --header "Authorization: Bearer APIFY_TOKEN"
```

Raw JSON-RPC (what the Apify MCP gateway does for you):

```bash
curl -sS -X POST "https://mcp.apify.com/YOUR_ACTOR_ID/maven-sb4-compat-mcp" \
  -H "Authorization: Bearer APIFY_TOKEN" \
  -H "content-type: application/json" -H "accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
```

The Actor's own Standby container exposes `GET /` (readiness probe), `GET /health` and `POST /mcp` on `ACTOR_WEB_SERVER_PORT` (default 3000).

### Local stdio (no Apify account, no charges)

```json
{
  "mcpServers": {
    "maven-sb4-compat": { "command": "node", "args": ["/path/to/apify-maven-sb4-mcp/dist/stdio.js"], "env": { "SB4_MCP_ONLINE_LOOKUP": "1" } }
  }
}
```

(once published: `"command": "npx", "args": ["-y", "apify-maven-sb4-mcp"]`). From a checkout: `npm install && npm run build && node dist/stdio.js` (or `npm run dev:stdio` for the TypeScript source). Diagnostics go to stderr; dry-run billing telemetry to `$TMPDIR/apify-maven-sb4-mcp/billing-dryrun.jsonl` (override with `SB4_MCP_BILLING_LOG`).

Environment: `SB4_MCP_ONLINE_LOOKUP=1|0` (default for `onlineLookup` locally), `APIFY_IS_AT_HOME=1` (set by the platform: enables `Actor.charge`, defaults `onlineLookup` to true), `ACTOR_WEB_SERVER_PORT` (binds `0.0.0.0` when set, `PORT` is honoured as a fallback), `SB4_MCP_HOST` (explicit bind address; local default `127.0.0.1`), `MCP_JSON_RESPONSE=0` (SSE responses instead of JSON), `SB4_MCP_LOG_LEVEL=debug|info|warn|error`.

## Deploy to the Apify Store

```bash
apify login                      # or APIFY_TOKEN env var
apify create maven-sb4-compat-mcp --type docker  # skip when the directory already exists
apify push                       # builds the Dockerfile and uploads the Actor
```

Then in the Apify Console: enable **Standby mode** for the Actor (build `latest`, 512 MB is enough), confirm **Pay per event** pricing in *Monetization* (it is read from `.actor/pay_per_event.json`), publish to the Store. The MCP endpoint appears under *Integrations → MCP server*.

Notes: the Dockerfile is authoritative for the build — if a future Apify CLI version rejects `"type": "docker"` or `"maxChargeEventCountUsd"` in the JSON files, delete those two lines and push again; neither affects runtime behaviour.

## Publish to the official MCP Registry (dry-run only)

`server.json` targets `io.github.ViperThanks/apify-maven-sb4-mcp` as an npm package (`apify-maven-sb4-mcp@0.1.0`). The npm package is **not yet published** and the Apify Standby endpoint still contains the `YOUR_ACTOR_ID` placeholder, so `server.json` intentionally declares `packages` only (no placeholder `remotes`). Publishing to the MCP Registry has these prerequisites; only schema/validation dry-runs have been run so far (nothing has been published):

1. **Publish the npm package first.** Add `"mcpName": "io.github.ViperThanks/apify-maven-sb4-mcp"` to `package.json` (it **must** match `server.json` `name`), then run `npm run build && npm publish --access public`. Confirm `https://registry.npmjs.org/apify-maven-sb4-mcp/0.1.0` returns that exact `mcpName`.
2. **Install the official `mcp-publisher` CLI.** Use `brew install mcp-publisher` or the release binary from `https://github.com/modelcontextprotocol/registry/releases`. Do **not** use `npx mcp-publisher`: the npm package with that name is an unrelated project.
3. **Authenticate to the GitHub namespace.** Run `mcp-publisher login github` (device flow). Personal account `ViperThanks` grants the `io.github.ViperThanks/*` namespace; publishing under an organization requires an org Owner and the GitHub Actions OIDC flow (or a PAT with `read:org`).
4. **Validate, then publish.** `mcp-publisher validate` is a read-only dry run (it posts `server.json` to the registry's `/v0/validate` endpoint, no login or write). After steps 1–3 succeed, run `mcp-publisher publish` and verify with `curl 'https://registry.modelcontextprotocol.io/v0/servers?search=io.github.ViperThanks/apify-maven-sb4-mcp'`.

Keep `package.json` `version` and `server.json` `version` in lockstep for every release; the registry only accepts a published, exact npm version (dist-tags such as `latest` are rejected). To add the hosted Apify endpoint later, deploy the Actor first and add its verified Standby URL under `remotes` in `server.json`.

## Development

```bash
npm install
npm run build          # tsc -> dist/
npm test               # build + node --test (unit tests, mocked Maven Central / OSV.dev, real stdio + HTTP E2E)
npm run privacy-audit  # greps the tree for home paths, IPs, secrets, employer terms
npm run smoke:docker   # docker build -t mcp-smoke:ci . + live JSON-RPC smoke test of the running container (readiness, health, initialize, tools/call, adversarial input)
docker build -t maven-sb4-compat-mcp . && docker run --rm -p 3000:3000 -e ACTOR_WEB_SERVER_PORT=3000 maven-sb4-compat-mcp
```

GitHub Actions (`.github/workflows/ci.yml`) runs `npm ci`, typecheck and `npm test` in the `test-and-audit` job, the dependency-free privacy audit in a dedicated `privacy-audit` job, and the Docker build + `scripts/docker-smoke.mjs` smoke test against the built image, on every push to `main` and every pull request.

Layout: `src/server.ts` (MCP tools) · `src/data/compat-rules.ts` (rule database) · `src/pom/` (parser + engine) · `src/vt/checker.ts` · `src/estimate/estimator.ts` · `src/online/lookup.ts` · `src/billing/ppe.ts` (Pay-Per-Event meter) · `src/http-standby.ts` · `src/stdio.ts`.

## Disclaimer

Results are generated by a deterministic rule database and public APIs; they are a starting point for a migration plan, not a guarantee of compatibility. Always validate with your own build, test suite and staging rollout. Maven Central and OSV.dev are trademarks of their respective owners; this project is not affiliated with the Apache Software Foundation, Broadcom or the OSV project.

## License

MIT
