import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { startHttpStandby, MCP_PATH, READINESS_HEADER, SESSION_HEADER, type StandbyHandle } from '../dist/http-standby.js';
import { createPpeMeter } from '../dist/billing/ppe.js';
import { ACTOR_REQUEST_ID_HEADER } from '../dist/billing/request-context.js';
import { POM_BOOT34, VT_PROPERTIES, POM_BOOT42_CLEAN } from './helpers.js';

const ACCEPT = 'application/json, text/event-stream';
const PROTOCOL = '2025-06-18';

function tempLog(t: TestContext): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'sb4-http-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    return path.join(dir, 'billing.jsonl');
}

async function startStandby(t: TestContext, jsonResponse = true): Promise<{ handle: StandbyHandle; billingLog: string }> {
    const billingLog = tempLog(t);
    const handle = await startHttpStandby({
        port: 0,
        host: '127.0.0.1',
        jsonResponse,
        meter: createPpeMeter({ isAtHome: false, logPath: billingLog }),
        onlineLookupDefault: false,
    });
    t.after(() => handle.close());
    assert.notEqual(handle.port, 3000, 'ephemeral port assigned');
    return { handle, billingLog };
}

function post(url: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
    return fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: ACCEPT, [SESSION_HEADER]: '', ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000) });
}

/** 通过裸 TCP 套接字发送原始 HTTP 报文，用于覆盖 fetch 会自动规范化的畸形 request-target。 */
function rawHttp(port: number, requestText: string, timeoutMs = 5000): Promise<string> {
    return new Promise((resolve, reject) => {
        const socket = connect({ host: '127.0.0.1', port });
        let data = '';
        const timer = setTimeout(() => {
            socket.destroy();
            reject(new Error('raw HTTP request timed out'));
        }, timeoutMs);
        socket.setEncoding('utf8');
        socket.on('connect', () => socket.write(requestText));
        socket.on('data', (chunk: string) => {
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

test('real HTTP standby: readiness probe, health, MCP initialize + tools/list + tools/call over Streamable HTTP (JSON mode)', async (t) => {
    const { handle, billingLog } = await startStandby(t, true);
    const base = `http://127.0.0.1:${handle.port}`;

    // readiness probe with the Apify header
    const probe = await fetch(`${base}/`, { headers: { [READINESS_HEADER]: '1' } });
    assert.equal(probe.status, 200);
    const probeBody = (await probe.json()) as any;
    assert.equal(probeBody.status, 'ok');
    assert.equal(probeBody.probe, 'apify-readiness');
    assert.equal(probeBody.mcpPath, '/mcp');
    assert.deepEqual(probeBody.tools.sort(), ['analyze_pom_sb4_readiness', 'check_virtual_thread_config', 'estimate_sb4_migration_effort']);

    // plain GET / (browser / curl) and HEAD /
    const landing = await fetch(`${base}/`);
    assert.equal(landing.status, 200);
    assert.equal(((await landing.json()) as any).probe, null);
    const head = await fetch(`${base}/`, { method: 'HEAD' });
    assert.equal(head.status, 200);

    // health
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    const healthBody = (await health.json()) as any;
    assert.equal(healthBody.health, 'ok');
    assert.equal(healthBody.billingMode, 'dry-run');
    assert.equal(healthBody.billing.events, 0);

    // unknown path
    const missing = await fetch(`${base}/nope`);
    assert.equal(missing.status, 404);

    // CORS preflight
    const options = await fetch(`${base}/mcp`, { method: 'OPTIONS', headers: { origin: 'https://client.example' } });
    assert.equal(options.status, 204);
    assert.equal(options.headers.get('access-control-allow-origin'), 'https://client.example');

    // MCP: initialize without session -> session id in response header
    const init = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'e2e-http', version: '1' } } });
    assert.equal(init.status, 200);
    assert.match(init.headers.get('content-type') ?? '', /application\/json/);
    const sessionId = init.headers.get(SESSION_HEADER);
    assert.ok(sessionId, 'Mcp-Session-Id header returned');
    const initBody = (await init.json()) as any;
    assert.equal(initBody.jsonrpc, '2.0');
    assert.equal(initBody.id, 1);
    assert.equal(initBody.result.serverInfo.name, 'maven-sb4-compat-mcp');
    assert.equal(handle.stats().sessions, 1);

    const H = { [SESSION_HEADER]: sessionId as string };

    // notifications/initialized (no response body expected -> 202)
    const initialized = await fetch(`${base}${MCP_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: ACCEPT, ...H }, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
    assert.ok(initialized.status === 202 || initialized.status === 200);

    // tools/list
    const list = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, H);
    assert.equal(list.status, 200);
    const listBody = (await list.json()) as any;
    assert.equal(listBody.id, 2);
    assert.deepEqual(listBody.result.tools.map((x: any) => x.name).sort(), ['analyze_pom_sb4_readiness', 'check_virtual_thread_config', 'estimate_sb4_migration_effort']);
    assert.ok(listBody.result.tools.every((x: any) => x.inputSchema && x.outputSchema));

    // tools/call analyze with a tenant request id -> attributed in billing telemetry
    const call = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_BOOT34, onlineLookup: false } } }, { ...H, [ACTOR_REQUEST_ID_HEADER]: 'tenant-7' });
    assert.equal(call.status, 200);
    const callBody = (await call.json()) as any;
    assert.equal(callBody.id, 3);
    assert.notEqual(callBody.result.isError, true);
    assert.equal(callBody.result.structuredContent.verdict, 'blocked');
    assert.equal(callBody.result.structuredContent.billing.events[0].eventName, 'tool-call-analyze-pom');
    assert.equal(callBody.result.structuredContent.billing.mode, 'dry-run');

    // tools/call vt (properties) + estimate (clean pom)
    const vt = (await (await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'check_virtual_thread_config', arguments: { config: VT_PROPERTIES } } }, H)).json()) as any;
    assert.equal(vt.result.structuredContent.format, 'properties');
    assert.ok(vt.result.structuredContent.findings.some((f: any) => f.id === 'VT-HIKARI-POOL-DB-CEILING'));
    const est = (await (await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'estimate_sb4_migration_effort', arguments: { pomXml: POM_BOOT42_CLEAN } } }, H)).json()) as any;
    assert.equal(est.result.structuredContent.risk.level, 'low');

    // protocol errors: unknown session -> 404, missing session on non-initialize -> 400, missing Accept -> 406
    const unknown = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 6, method: 'tools/list', params: {} }, { [SESSION_HEADER]: 'not-a-session' });
    assert.equal(unknown.status, 404);
    const noSession = await fetch(`${base}${MCP_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: ACCEPT }, body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list', params: {} }) });
    assert.equal(noSession.status, 400);
    const badAccept = await fetch(`${base}${MCP_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'text/plain' }, body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'initialize', params: {} }) });
    assert.equal(badAccept.status, 406);

    // health reflects the three charged tool calls
    const healthAfter = (await (await fetch(`${base}/health`)).json()) as any;
    assert.equal(healthAfter.billing.events, 3);
    assert.deepEqual(healthAfter.billingEvents.map((e: any) => e.eventName).sort(), ['tool-call-analyze-pom', 'tool-call-estimate', 'tool-call-vt-config']);

    // DELETE ends the session; the next call with that id is 404
    const del = await fetch(`${base}${MCP_PATH}`, { method: 'DELETE', headers: H });
    assert.ok(del.status === 200 || del.status === 204);
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(handle.stats().sessions, 0);
    const afterDelete = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 9, method: 'tools/list', params: {} }, H);
    assert.equal(afterDelete.status, 404);

    const lines = readFileSync(billingLog, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.equal(lines.find((l) => l.eventName === 'tool-call-analyze-pom').requestId, 'tenant-7', 'X-Actor-Request-ID propagated to the charge call');
    assert.equal(lines.find((l) => l.eventName === 'tool-call-vt-config').requestId, undefined);
});

test('malformed request-target (GET //) returns 400 without crashing and the server keeps serving', async (t) => {
    const { handle } = await startStandby(t, true);
    const base = `http://127.0.0.1:${handle.port}`;
    // 回归：畸形 request-target 曾让 new URL 抛出未捕获异常并击杀进程。
    for (const target of ['//', '///', '/\\evil']) {
        const raw = await rawHttp(handle.port, `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${handle.port}\r\nConnection: close\r\n\r\n`);
        assert.match(raw, /^HTTP\/1\.[01] 400 /, `target ${target} must be rejected with 400`);
        assert.match(raw, /"error":"bad_request"/);
    }
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200, 'process survived malformed request targets');
});

test('local loopback listener rejects foreign Host headers for DNS-rebinding protection', async (t) => {
    // 回归：本地回环必须校验 Host 头，拒绝 DNS 重绑定来源并保持服务可用。
    const { handle } = await startStandby(t, true);
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'spoof', version: '1' } } });
    const raw = await rawHttp(
        handle.port,
        `POST ${MCP_PATH} HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\nAccept: ${ACCEPT}\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
    );
    assert.match(raw, /^HTTP\/1\.[01] 403 /);
    assert.equal((await fetch(`http://127.0.0.1:${handle.port}/health`)).status, 200);
});

test('SSE mode: initialize and tools/call stream a single JSON-RPC response over text/event-stream', async (t) => {
    const { handle } = await startStandby(t, false);
    const base = `http://127.0.0.1:${handle.port}`;
    const init = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'e2e-sse', version: '1' } } });
    assert.equal(init.status, 200);
    assert.match(init.headers.get('content-type') ?? '', /text\/event-stream/);
    const sessionId = init.headers.get(SESSION_HEADER);
    assert.ok(sessionId);
    const text = await init.text();
    const dataLines = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => JSON.parse(l.slice(5).trim()));
    const response = dataLines.find((m) => m.id === 1);
    assert.equal(response.result.serverInfo.name, 'maven-sb4-compat-mcp');
    assert.ok(dataLines.every((m) => m.jsonrpc === '2.0'));

    const call = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'estimate_sb4_migration_effort', arguments: { findingCounts: { high: 2 } } } }, { [SESSION_HEADER]: sessionId as string });
    assert.equal(call.status, 200);
    const callText = await call.text();
    const callMessages = callText.split('\n').filter((l) => l.startsWith('data:')).map((l) => JSON.parse(l.slice(5).trim()));
    const result = callMessages.find((m) => m.id === 2);
    assert.equal(result.result.structuredContent.inputs.basis, 'finding-counts');
});

test('standalone SSE stream on GET /mcp, missing session -> 400, idle sweeper and close() release sessions', async (t) => {
    const { handle } = await startStandby(t, true);
    const base = `http://127.0.0.1:${handle.port}`;
    const noSession = await fetch(`${base}${MCP_PATH}`, { headers: { accept: ACCEPT } });
    assert.equal(noSession.status, 400, 'GET /mcp without Mcp-Session-Id is rejected');
    const init = await post(`${base}${MCP_PATH}`, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'x', version: '1' } } });
    const sessionId = init.headers.get(SESSION_HEADER) as string;
    const controller = new AbortController();
    const stream = await fetch(`${base}${MCP_PATH}`, { headers: { accept: ACCEPT, [SESSION_HEADER]: sessionId }, signal: controller.signal });
    assert.equal(stream.status, 200, 'standalone SSE stream is offered even in JSON response mode');
    assert.match(stream.headers.get('content-type') ?? '', /text\/event-stream/);
    controller.abort();
    assert.equal(handle.stats().sessions, 1);
    await handle.close();
    assert.equal(handle.stats().sessions, 0, 'close() tears sessions down');
    const afterClose = await fetch(`${base}/health`).catch((error) => error);
    assert.ok(afterClose instanceof Error, 'server socket is closed');

    // Idle sweeper: 1 ms idle threshold, 40 ms interval -> the session disappears without a DELETE
    const billingLog = tempLog(t);
    const sweeper = await startHttpStandby({ port: 0, host: '127.0.0.1', jsonResponse: true, meter: createPpeMeter({ isAtHome: false, logPath: billingLog }), sessionIdleMs: 1, sweepIntervalMs: 40 });
    t.after(() => sweeper.close());
    await post(`http://127.0.0.1:${sweeper.port}${MCP_PATH}`, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'x', version: '1' } } });
    assert.equal(sweeper.stats().sessions, 1);
    await new Promise((resolve) => setTimeout(resolve, 250));
    assert.equal(sweeper.stats().sessions, 0, 'idle session swept');
});
