import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createPpeMeter, EVENT_PRICES_USD, PPE_EVENTS, eventPriceUsd, defaultBillingLogPath, type Charger } from '../dist/billing/ppe.js';
import { currentRequestId, requestIdFromHeaders, runWithRequestScope, ACTOR_REQUEST_ID_HEADER } from '../dist/billing/request-context.js';
import { startHttpStandby, MCP_PATH, SESSION_HEADER } from '../dist/http-standby.js';
import { POM_BOOT34 } from './helpers.js';

function tempLog(): { dir: string; file: string; cleanup: () => void } {
    const dir = mkdtempSync(path.join(tmpdir(), 'ppe-test-'));
    return { dir, file: path.join(dir, 'nested', 'billing.jsonl'), cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

test('pricing table matches the four pay-per-event names and the documented $0.01–$0.03 range', () => {
    assert.deepEqual(EVENT_PRICES_USD, {
        'tool-call-analyze-pom': 0.01,
        'online-lookup-analyze-pom': 0.02,
        'tool-call-vt-config': 0.01,
        'tool-call-estimate': 0.01,
    });
    assert.equal(eventPriceUsd('tool-call-analyze-pom'), 0.01);
    assert.equal(eventPriceUsd('unknown-event'), null);
    const payPerEvent = JSON.parse(readFileSync(new URL('../.actor/pay_per_event.json', import.meta.url), 'utf8')) as { pricingModel: string; pricingInfos: Array<{ eventName: string; eventPriceUsd: number }> };
    assert.equal(payPerEvent.pricingModel, 'payPerEvent');
    for (const [eventName, price] of Object.entries(EVENT_PRICES_USD)) {
        const info = payPerEvent.pricingInfos.find((p) => p.eventName === eventName);
        assert.ok(info, `${eventName} must be declared in .actor/pay_per_event.json`);
        assert.equal(info.eventPriceUsd, price, `${eventName} price must match the Actor pricing configuration`);
    }
    assert.ok(payPerEvent.pricingInfos.every((p) => /^[a-z0-9-]{1,40}$/.test(p.eventName)));
});

test('dry-run mode records structured telemetry (file + in-memory summary) and never charges', async () => {
    const tmp = tempLog();
    try {
        const meter = createPpeMeter({ isAtHome: false, logPath: tmp.file });
        assert.equal(meter.mode, 'dry-run');
        const a = await meter.chargeEvent(PPE_EVENTS.analyzePom);
        const b = await meter.chargeEvent(PPE_EVENTS.onlineLookup);
        const c = await meter.chargeEvent(PPE_EVENTS.vtConfig, 3);
        assert.equal(a.ok, true);
        assert.equal(a.mode, 'dry-run');
        assert.equal(a.chargedCount, 1);
        assert.equal(a.eventPriceUsd, 0.01);
        assert.equal(a.chargedUsd, null);
        assert.equal(c.count, 3);
        assert.equal(c.chargedCount, 3);
        const lines = readFileSync(tmp.file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        assert.equal(lines.length, 3);
        assert.equal(lines[0].eventName, 'tool-call-analyze-pom');
        assert.equal(lines[1].eventName, 'online-lookup-analyze-pom');
        assert.equal(lines[2].count, 3);
        assert.ok(lines.every((l) => l.ts && l.mode === 'dry-run' && l.ok === true));
        assert.deepEqual(meter.summary().map((e) => [e.eventName, e.count]), [['tool-call-analyze-pom', 1], ['online-lookup-analyze-pom', 1], ['tool-call-vt-config', 1]]);
        assert.deepEqual(meter.totals(), { events: 3, charged: 0, failures: 0, usd: 0 });
    } finally {
        tmp.cleanup();
    }
});

test('apify mode charges through the injected charger and reports the charged USD', async () => {
    const calls: Array<{ eventName: string; count: number; requestId?: string }> = [];
    const charger: Charger = async (req) => {
        calls.push(req);
        return { chargedCount: req.count };
    };
    const meter = createPpeMeter({ isAtHome: true, charger, persist: false });
    assert.equal(meter.mode, 'apify');
    const outcome = await meter.chargeEvent(PPE_EVENTS.onlineLookup, 2);
    assert.equal(outcome.ok, true);
    assert.equal(outcome.chargedCount, 2);
    assert.equal(outcome.chargedUsd, 0.04);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].eventName, 'online-lookup-analyze-pom');
    assert.equal(calls[0].count, 2);
    assert.equal(calls[0].requestId, undefined);
    assert.deepEqual(meter.totals(), { events: 1, charged: 2, failures: 0, usd: 0.04 });
});

test('apify mode surfaces partial charges and charger failures as ok=false without throwing', async () => {
    const partial = createPpeMeter({ isAtHome: true, charger: async () => ({ chargedCount: 0 }), persist: false });
    const p = await partial.chargeEvent(PPE_EVENTS.estimate);
    assert.equal(p.ok, false);
    assert.equal(p.chargedCount, 0);
    assert.match(p.error ?? '', /partial charge/);
    assert.equal(p.chargedUsd, 0);

    const failing = createPpeMeter({ isAtHome: true, charger: async () => { throw new Error('payment required'); }, persist: false });
    const f = await failing.chargeEvent(PPE_EVENTS.vtConfig);
    assert.equal(f.ok, false);
    assert.equal(f.error, 'payment required');
    assert.equal(failing.totals().failures, 1);
});

test('X-Actor-Request-ID from the current request scope is forwarded to the charger', async () => {
    const seen: string[] = [];
    const charger: Charger = async (req) => {
        seen.push(req.requestId ?? 'none');
        return { chargedCount: 1 };
    };
    const meter = createPpeMeter({ isAtHome: true, charger, persist: false });
    await runWithRequestScope({ requestId: 'req-42' }, () => meter.chargeEvent(PPE_EVENTS.analyzePom));
    await meter.chargeEvent(PPE_EVENTS.analyzePom);
    assert.deepEqual(seen, ['req-42', 'none']);
    assert.equal(currentRequestId(), undefined, 'scope does not leak outside the request');
    assert.equal(requestIdFromHeaders({ [ACTOR_REQUEST_ID_HEADER]: 'abc' }), 'abc');
    assert.equal(requestIdFromHeaders({ 'X-Actor-Request-Id': ['x', 'y'] }), 'x');
    assert.equal(requestIdFromHeaders({ get: (name: string) => (name.toLowerCase() === ACTOR_REQUEST_ID_HEADER ? ' from-headers ' : null) }), 'from-headers');
    assert.equal(requestIdFromHeaders({}), undefined);
});

test('SB4_MCP_BILLING_LOG overrides the default telemetry path', async () => {
    const previous = process.env.SB4_MCP_BILLING_LOG;
    try {
        process.env.SB4_MCP_BILLING_LOG = '/tmp/custom-billing.jsonl';
        assert.equal(defaultBillingLogPath(), path.resolve('/tmp/custom-billing.jsonl'));
        delete process.env.SB4_MCP_BILLING_LOG;
        assert.match(defaultBillingLogPath(), /apify-maven-sb4-mcp\/billing-dryrun\.jsonl$/);
    } finally {
        if (previous === undefined) delete process.env.SB4_MCP_BILLING_LOG;
        else process.env.SB4_MCP_BILLING_LOG = previous;
    }
});

test('telemetry write failures never break charging: a path below a regular file fails fast on every platform (ENOTDIR)', async (t) => {
    const notADir = path.join(tmpdir(), `ppe-not-a-dir-${process.pid}`);
    writeFileSync(notADir, 'regular file');
    t.after(() => rmSync(notADir, { force: true }));
    const logPath = path.join(notADir, 'nested', 'billing.jsonl');
    const broken = createPpeMeter({ isAtHome: false, logPath });
    assert.equal((await broken.chargeEvent(PPE_EVENTS.estimate)).ok, true);
    assert.equal(existsSync(logPath), false, 'nothing was written');
    assert.equal((await broken.chargeEvent(PPE_EVENTS.vtConfig)).ok, true, 'later charges are unaffected');
    assert.deepEqual(broken.totals(), { events: 2, charged: 0, failures: 0, usd: 0 }, 'in-memory summary keeps working');
});

test('telemetry directory creation cannot hang: on Linux a procfs path fails fast instead of retrying forever (regression)', async (t) => {
    if (process.platform !== 'linux') {
        t.skip('procfs exists only on Linux');
        return;
    }
    // Node's recursive mkdir answers ENOENT on procfs for a path whose parent exists and then retries forever.
    const hung = createPpeMeter({ isAtHome: false, logPath: `/proc/ppe-${process.pid}/nested/billing.jsonl` });
    const started = Date.now();
    assert.equal((await hung.chargeEvent(PPE_EVENTS.estimate)).ok, true);
    assert.ok(Date.now() - started < 1_000, `charge resolved in ${Date.now() - started}ms`);
    assert.equal(hung.totals().events, 1);
});

test('apify mode: second charge (onlineLookup) failure degrades to offline analysis and bills only the first charge', async (t) => {
    // 回归：第二笔 onlineLookup 扣费失败不得丢弃已付费分析，billing 只记首笔成功扣费。
    const calls: string[] = [];
    const charger: Charger = async (req) => {
        calls.push(req.eventName);
        if (req.eventName === PPE_EVENTS.onlineLookup) throw new Error('budget exhausted');
        return { chargedCount: req.count };
    };
    const meter = createPpeMeter({ isAtHome: true, charger, persist: false });
    const handle = await startHttpStandby({ port: 0, host: '127.0.0.1', jsonResponse: true, meter, onlineLookupDefault: true });
    t.after(() => handle.close());
    const base = `http://127.0.0.1:${handle.port}`;
    const accept = 'application/json, text/event-stream';
    const init = await fetch(`${base}${MCP_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'billing-test', version: '1' } } }),
    });
    assert.equal(init.status, 200);
    const sessionId = init.headers.get(SESSION_HEADER);
    assert.ok(sessionId);

    const call = await fetch(`${base}${MCP_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept, [SESSION_HEADER]: sessionId as string },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_BOOT34, onlineLookup: true } } }),
    });
    assert.equal(call.status, 200);
    const body = (await call.json()) as any;
    assert.notEqual(body.result.isError, true, body.result.content?.[0]?.text);
    const output = body.result.structuredContent;
    assert.equal(output.verdict, 'blocked', 'offline analysis is still delivered');
    assert.equal(output.online.status, 'skipped');
    assert.equal(output.online.reason, 'billing');
    assert.equal(output.billing.chargedUsd, 0.01, 'only the successful analyze charge is reported');
    assert.equal(output.billing.events.length, 1);
    assert.equal(output.billing.events[0].eventName, PPE_EVENTS.analyzePom);
    assert.equal(output.billing.events[0].chargedCount, 1);
    assert.deepEqual(calls, [PPE_EVENTS.analyzePom, PPE_EVENTS.onlineLookup]);
    assert.equal(meter.totals().failures, 1);
});
