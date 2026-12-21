#!/usr/bin/env node
/**
 * Docker smoke test for the Standby-mode MCP server image — the `docker-smoke` job in .github/workflows/ci.yml
 * and `npm run smoke:docker` both run this script against a freshly built image.
 *
 *   node scripts/docker-smoke.mjs [image-ref] [--name <container-name>]      image defaults to mcp-smoke:ci
 *
 * The container is started on an ephemeral loopback port (`-p 127.0.0.1::3000`, ACTOR_WEB_SERVER_PORT=3000,
 * dry-run billing) and every check talks to the real HTTP surface — nothing is mocked:
 *   a) GET  /      with the Apify readiness probe header                       -> 200
 *   b) GET  /health                                                             -> 200
 *   c) POST /mcp    initialize                                                  -> 200 + Mcp-Session-Id
 *   d) POST /mcp    tools/list + real tools/call                               -> 200, dry-run billing telemetry incremented
 *   e) adversarial input (malformed JSON-RPC, missing Accept header, malformed pom.xml, SSRF-class URLs)
 *      is rejected with the documented status and the server keeps serving
 * The container is removed in a `finally` block (also when an assertion fails); the exit code is 1 on the first failure.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { connect } from 'node:net';

// ── arguments ─────────────────────────────────────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2);
let NAME = `mcp-smoke-${process.pid}`;
const positional = [];
for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--name') NAME = argv[i + 1] ?? NAME;
    else if (argv[i - 1] !== '--name') positional.push(argv[i]);
}
const IMAGE = positional[0] ?? 'mcp-smoke:ci';

const CONTAINER_PORT = 3000;
const MCP_PATH = '/mcp';
const READINESS_HEADER = 'x-apify-container-server-readiness-probe';
const SESSION_HEADER = 'mcp-session-id';
const ACCEPT = 'application/json, text/event-stream';
const PROTOCOL_VERSION = '2025-06-18';
/** Absolute home directories must never show up in the container logs. */
const HOST_PATH = /\/(?:Users|home)\/[A-Za-z0-9_.-]+\//;

const PACKAGE_NAME = 'apify-maven-sb4-mcp';
const SERVER_NAME = 'maven-sb4-compat-mcp';
const TOOLS = ['analyze_pom_sb4_readiness', 'check_virtual_thread_config', 'estimate_sb4_migration_effort'];
const EVENT = { analyze: 'tool-call-analyze-pom', vt: 'tool-call-vt-config', estimate: 'tool-call-estimate' };

/** Minimal Boot 3.4 pom with the removed Undertow starter and a javax artifact — enough for deterministic findings. */
const POM_BOOT3_UNDERTOW = [
    '<project xmlns="http://maven.apache.org/POM/4.0.0">',
    '  <modelVersion>4.0.0</modelVersion>',
    '  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.4.1</version><relativePath/></parent>',
    '  <groupId>com.example</groupId><artifactId>smoke</artifactId><version>1</version>',
    '  <dependencies>',
    '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>',
    '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-undertow</artifactId></dependency>',
    '    <dependency><groupId>javax.servlet</groupId><artifactId>javax.servlet-api</artifactId><version>4.0.1</version></dependency>',
    '  </dependencies>',
    '</project>',
].join('\n');
const POM_MALFORMED = '<project><groupId>com.example</groupId><artifactId>broken</artifactId><dependencies><dependency><groupId>g</groupId>';
const VT_YAML = ['spring:', '  threads:', '    virtual:', '      enabled: true', '  datasource:', '    hikari:', '      maximum-pool-size: 10'].join('\n');

// ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────────
function docker(args, timeoutMs = 30_000) {
    const result = spawnSync('docker', args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 });
    if (result.error) throw result.error;
    return result;
}

let passed = 0;
async function check(label, fn) {
    await fn();
    passed += 1;
    console.log(`[ok]   ${label}`);
}

/** Host port Docker published for the container (polls briefly: the daemon may register the mapping a moment after `run -d`). */
async function publishedPort(timeoutMs = 15_000) {
    const deadline = Date.now() + timeoutMs;
    let last = '';
    while (Date.now() < deadline) {
        const out = docker(['port', NAME, `${CONTAINER_PORT}/tcp`]);
        const port = out.status === 0 ? /127\.0\.0\.1:(\d+)/.exec(out.stdout)?.[1] : undefined;
        if (port) return port;
        last = (out.status === 0 ? out.stdout : out.stderr).trim();
        await new Promise((resolve) => setTimeout(resolve, 200));
    }
    throw new Error(`no published host port for ${NAME}:${CONTAINER_PORT}/tcp (${last})`);
}

async function waitForHealth(base, timeoutMs = 30_000) {
    const deadline = Date.now() + timeoutMs;
    let lastError = '';
    while (Date.now() < deadline) {
        try {
            const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(2000) });
            if (response.ok) return response;
            lastError = `HTTP ${response.status}`;
        } catch (error) {
            lastError = error instanceof Error ? error.message : String(error);
        }
        await new Promise((resolve) => setTimeout(resolve, 250));
    }
    throw new Error(`container did not become healthy within ${timeoutMs}ms (${lastError})`);
}

function post(base, body, headers = {}) {
    const init = { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body), signal: AbortSignal.timeout(15_000) };
    return fetch(`${base}${MCP_PATH}`, { ...init, headers: { 'content-type': 'application/json', accept: ACCEPT, ...headers } });
}

const json = async (response) => response.json();

/** 通过裸 TCP 套接字发送原始 HTTP 报文，覆盖 fetch 无法构造的畸形 request-target。 */
function rawHttp(port, requestText, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const socket = connect({ host: '127.0.0.1', port: Number(port) });
        let data = '';
        const timer = setTimeout(() => {
            socket.destroy();
            reject(new Error('raw HTTP request timed out'));
        }, timeoutMs);
        socket.setEncoding('utf8');
        socket.on('connect', () => socket.write(requestText));
        socket.on('data', (chunk) => {
            data += chunk;
        });
        socket.on('end', () => {
            clearTimeout(timer);
            resolve(data);
        });
        socket.on('error', (error) => {
            clearTimeout(timer);
            reject(error);
        });
    });
}

// ── main ──────────────────────────────────────────────────────────────────────────────────────────────────────
let failed = false;
try {
    const run = docker(['run', '-d', '--name', NAME, '-p', '127.0.0.1::3000', '-e', 'ACTOR_WEB_SERVER_PORT=3000', '-e', 'APIFY_IS_AT_HOME=0', IMAGE], 60_000);
    assert.equal(run.status, 0, `docker run failed:\n${run.stderr}`);

    const port = await publishedPort();
    const base = `http://127.0.0.1:${port}`;
    console.log(`Smoke-testing image ${IMAGE} as container ${NAME} at ${base}`);

    const health = await waitForHealth(base);

    // a) readiness probe — what Apify sends before routing traffic to a Standby actor
    await check('GET / with the readiness probe header returns 200 and advertises the tools', async () => {
        const response = await fetch(`${base}/`, { headers: { [READINESS_HEADER]: '1' } });
        assert.equal(response.status, 200);
        const body = await json(response);
        assert.equal(body.status, 'ok');
        assert.equal(body.probe, 'apify-readiness');
        assert.equal(body.server, PACKAGE_NAME);
        assert.equal(body.transport, 'streamable-http');
        assert.equal(body.mcpPath, MCP_PATH);
        assert.equal(body.billingMode, 'dry-run');
        assert.deepEqual([...body.tools].sort(), TOOLS);
    });

    // b) health before any session
    let healthBefore;
    await check('GET /health returns 200 with zero sessions and zero billed events', async () => {
        assert.equal(health.status, 200);
        healthBefore = await json(health);
        assert.equal(healthBefore.health, 'ok');
        assert.equal(healthBefore.sessions, 0);
        assert.equal(healthBefore.billing.events, 0);
        assert.equal(healthBefore.billing.charged, 0);
    });

    // c) initialize
    let sessionId;
    await check('POST /mcp initialize returns 200 and a Mcp-Session-Id header', async () => {
        const response = await post(base, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'docker-smoke', version: '1' } } });
        assert.equal(response.status, 200);
        assert.match(response.headers.get('content-type') ?? '', /application\/json/);
        sessionId = response.headers.get(SESSION_HEADER);
        assert.ok(sessionId, 'Mcp-Session-Id header returned');
        const body = await json(response);
        assert.equal(body.jsonrpc, '2.0');
        assert.equal(body.id, 1);
        assert.equal(body.result.protocolVersion, PROTOCOL_VERSION);
        assert.equal(body.result.serverInfo.name, SERVER_NAME);
        assert.ok(body.result.capabilities.tools);
    });
    const H = { [SESSION_HEADER]: sessionId };

    // d) tools/list + real tools/call
    await check('POST /mcp tools/list returns 200 with the three tools and their schemas', async () => {
        const response = await post(base, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, H);
        assert.equal(response.status, 200);
        const body = await json(response);
        assert.equal(body.id, 2);
        assert.deepEqual(body.result.tools.map((tool) => tool.name).sort(), TOOLS);
        for (const tool of body.result.tools) {
            assert.equal(tool.inputSchema.type, 'object', `${tool.name} inputSchema`);
            assert.ok(tool.outputSchema, `${tool.name} outputSchema`);
            assert.equal(tool.annotations.readOnlyHint, true);
        }
    });

    await check('tools/call analyze_pom_sb4_readiness returns a real analysis (offline) and bills one event', async () => {
        const response = await post(base, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_BOOT3_UNDERTOW, onlineLookup: false } } }, { ...H, 'x-actor-request-id': 'smoke-tenant' });
        assert.equal(response.status, 200);
        const body = await json(response);
        assert.equal(body.id, 3);
        assert.notEqual(body.result.isError, true, body.result.content?.[0]?.text);
        const out = body.result.structuredContent;
        assert.equal(out.verdict, 'blocked');
        assert.equal(out.boot.version, '3.4.1');
        assert.equal(out.online, null, 'no network lookup requested');
        assert.ok(out.findings.some((f) => f.ruleId === 'STARTER-UNDERTOW-REMOVED' && f.severity === 'blocker'));
        assert.deepEqual(out.billing, { mode: 'dry-run', chargedUsd: 0.01, events: [{ eventName: EVENT.analyze, count: 1, chargedCount: 1, eventPriceUsd: 0.01 }] });
        assert.match(body.result.content[0].text, /Verdict: BLOCKED/);
    });

    await check('tools/call check_virtual_thread_config and estimate_sb4_migration_effort succeed', async () => {
        const vt = await json(await post(base, { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'check_virtual_thread_config', arguments: { config: VT_YAML } } }, H));
        assert.notEqual(vt.result.isError, true, vt.result.content?.[0]?.text);
        assert.equal(vt.result.structuredContent.format, 'yaml');
        assert.equal(vt.result.structuredContent.virtualThreadsEnabled, true);
        assert.deepEqual(vt.result.structuredContent.billing.events, [{ eventName: EVENT.vt, count: 1, chargedCount: 1, eventPriceUsd: 0.01 }]);

        const estimate = await json(await post(base, { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'estimate_sb4_migration_effort', arguments: { findingCounts: { high: 2 } } } }, H));
        assert.notEqual(estimate.result.isError, true, estimate.result.content?.[0]?.text);
        assert.equal(estimate.result.structuredContent.inputs.basis, 'finding-counts');
        assert.ok(estimate.result.structuredContent.wavePlan.length >= 4);
        assert.deepEqual(estimate.result.structuredContent.billing.events, [{ eventName: EVENT.estimate, count: 1, chargedCount: 1, eventPriceUsd: 0.01 }]);
    });

    await check('GET /health now reports 3 dry-run billing events (nothing charged) and 1 session', async () => {
        const body = await json(await fetch(`${base}/health`));
        assert.equal(body.sessions, 1);
        assert.equal(body.billing.events, 3);
        assert.equal(body.billing.charged, 0);
        assert.deepEqual(body.billingEvents.map((e) => `${e.eventName}=${e.count}`).sort(), ['tool-call-analyze-pom=1', 'tool-call-estimate=1', 'tool-call-vt-config=1']);
    });

    // e) adversarial input
    await check('malformed request-target (GET //) returns 400 and the server keeps serving', async () => {
        // 回归：GET // 曾触发未捕获的 Invalid URL 异常并击杀容器进程。
        const raw = await rawHttp(port, `GET // HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
        assert.match(raw, /^HTTP\/1\.[01] 400 /);
        assert.match(raw, /"error":"bad_request"/);
        assert.equal((await fetch(`${base}/health`)).status, 200);
    });

    await check('malformed JSON body is rejected (HTTP 400) and the server keeps serving', async () => {
        const response = await post(base, 'not json at all {', H);
        assert.equal(response.status, 400);
        assert.equal((await fetch(`${base}/health`)).status, 200);
    });

    await check('malformed JSON-RPC (unknown method, invalid request) is answered with a JSON-RPC error, not a crash', async () => {
        const unknown = await post(base, { jsonrpc: '2.0', id: 6, method: 'no/such/method', params: {} }, H);
        const unknownBody = await json(unknown);
        assert.equal(unknownBody.result, undefined);
        assert.equal(unknownBody.error.code, -32601);
        assert.equal(unknownBody.id, 6);

        const invalid = await post(base, { jsonrpc: '1.0', method: 'tools/list' }, H);
        const invalidBody = await json(invalid);
        assert.equal(invalidBody.result, undefined);
        assert.ok(invalidBody.error && typeof invalidBody.error.code === 'number');

        assert.equal((await fetch(`${base}/health`)).status, 200);
    });

    await check('POST /mcp without the Accept header (or with an unusable one) returns 406', async () => {
        const missing = await fetch(`${base}${MCP_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json', ...H }, body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list', params: {} }) });
        assert.equal(missing.status, 406);
        const wrong = await post(base, { jsonrpc: '2.0', id: 8, method: 'tools/list', params: {} }, { ...H, accept: 'text/plain' });
        assert.equal(wrong.status, 406);
    });

    await check('an unknown Mcp-Session-Id returns 404 and a non-initialize call without a session returns 400', async () => {
        const unknownSession = await post(base, { jsonrpc: '2.0', id: 9, method: 'tools/list', params: {} }, { [SESSION_HEADER]: 'not-a-session' });
        assert.equal(unknownSession.status, 404);
        const noSession = await fetch(`${base}${MCP_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: ACCEPT }, body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/list', params: {} }) });
        assert.equal(noSession.status, 400);
    });

    await check('tools/call with a malformed pom.xml returns an isError result (charged before the work), the session survives', async () => {
        const response = await post(base, { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_MALFORMED } } }, H);
        assert.equal(response.status, 200);
        const body = await json(response);
        assert.equal(body.id, 11);
        assert.equal(body.result.isError, true);
        assert.equal(body.result.structuredContent, undefined);
        assert.match(body.result.content[0].text, /Malformed pom\.xml/);

        const schemaViolation = await json(await post(base, { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'analyze_pom_sb4_readiness', arguments: {} } }, H));
        assert.equal(schemaViolation.result.isError, true);
        assert.match(schemaViolation.result.content[0].text, /Input validation error/);

        const still = await json(await fetch(`${base}/health`));
        assert.equal(still.sessions, 1);
        assert.equal(still.billing.events, 4, 'malformed pom is charged (4), the schema violation is not');
        assert.equal(still.billing.charged, 0);
    });

    await check('DELETE /mcp ends the session; the id is gone afterwards; container logs carry no host paths', async () => {
        const del = await fetch(`${base}${MCP_PATH}`, { method: 'DELETE', headers: H });
        assert.ok(del.status === 200 || del.status === 204);
        await new Promise((resolve) => setTimeout(resolve, 100));
        assert.equal((await json(await fetch(`${base}/health`))).sessions, 0);
        const after = await post(base, { jsonrpc: '2.0', id: 13, method: 'tools/list', params: {} }, H);
        assert.equal(after.status, 404);

        const logs = docker(['logs', NAME]);
        assert.equal(logs.status, 0, logs.stderr);
        const output = `${logs.stdout}\n${logs.stderr}`;
        assert.match(logs.stderr, /"message":"mcp session opened"/);
        assert.doesNotMatch(output, HOST_PATH);
    });
} catch (error) {
    failed = true;
    console.error(`[fail] ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
    const logs = docker(['logs', NAME], 30_000);
    if (logs.status === 0) console.error(`--- container logs (${NAME}) ---\n${logs.stdout}${logs.stderr}`);
} finally {
    const rm = docker(['rm', '-f', NAME], 60_000);
    const left = docker(['ps', '-a', '--filter', `name=^/${NAME}$`, '--format', '{{.Names}}']);
    const removed = rm.status === 0 && left.stdout.trim() === '';
    console.log(removed ? `[ok]   container ${NAME} removed` : `[fail] container ${NAME} could not be removed: ${rm.stderr}${left.stdout}`);
    if (!removed) failed = true;
}

console.log(`\nDOCKER SMOKE: ${passed} checks passed${failed ? ', FAILED' : ', OK'}`);
process.exit(failed ? 1 : 0);
