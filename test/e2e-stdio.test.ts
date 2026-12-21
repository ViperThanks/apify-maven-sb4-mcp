import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { POM_BOOT34, POM_BOOT42_CLEAN, VT_EXHAUSTION_YML, POM_MALFORMED } from './helpers.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SERVER_ENTRY = path.join(ROOT, 'dist', 'stdio.js');

interface JsonRpcResponse {
    jsonrpc: '2.0';
    id?: number | string | null;
    result?: unknown;
    error?: { code: number; message: string; data?: unknown };
}

class StdioMcpClient {
    private nextId = 1;
    private readonly pending = new Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }>();
    readonly stderrLines: string[] = [];
    private readonly rl;

    constructor(private readonly child: ChildProcessWithoutNullStreams, private readonly timeoutMs = 15_000) {
        this.rl = createInterface({ input: child.stdout });
        this.rl.on('line', (line) => this.onLine(line));
        child.stderr.on('data', (chunk: Buffer) => this.stderrLines.push(...chunk.toString('utf8').split('\n').filter(Boolean)));
    }

    private onLine(line: string): void {
        if (!line.trim()) return;
        let message: JsonRpcResponse;
        try {
            message = JSON.parse(line) as JsonRpcResponse;
        } catch {
            assert.fail(`non-JSON line on stdout: ${line}`);
            return;
        }
        if (typeof message.id === 'number') {
            const entry = this.pending.get(message.id);
            if (!entry) return;
            clearTimeout(entry.timer);
            this.pending.delete(message.id);
            if (message.error) entry.reject(Object.assign(new Error(message.error.message), { code: message.error.code }));
            else entry.resolve(message.result);
        }
    }

    request(method: string, params: Record<string, unknown> = {}): Promise<any> {
        const id = this.nextId++;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(id);
                reject(new Error(`timeout waiting for response to ${method} (id ${id})`));
            }, this.timeoutMs);
            this.pending.set(id, { resolve, reject, timer });
            this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
        });
    }

    notify(method: string, params: Record<string, unknown> = {}): void {
        this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
    }

    async close(): Promise<void> {
        this.child.stdin.end();
        await new Promise<void>((resolve) => {
            const timer = setTimeout(() => {
                this.child.kill('SIGKILL');
                resolve();
            }, 3000);
            this.child.once('exit', () => {
                clearTimeout(timer);
                resolve();
            });
        });
        this.rl.close();
    }
}

async function startServer(t: TestContext, env: Record<string, string>): Promise<StdioMcpClient> {
    const child = spawn(process.execPath, [SERVER_ENTRY], {
        cwd: ROOT,
        env: { ...process.env, APIFY_IS_AT_HOME: '0', SB4_MCP_ONLINE_LOOKUP: '0', SB4_MCP_LOG_LEVEL: 'error', ...env },
        stdio: ['pipe', 'pipe', 'pipe'],
    }) as ChildProcessWithoutNullStreams;
    const client = new StdioMcpClient(child);
    t.after(() => client.close());
    return client;
}

test('real stdio MCP roundtrip: initialize -> tools/list -> tools/call x3 with PPE metering', async (t) => {
    const tmp = mkdtempSync(path.join(tmpdir(), 'sb4-stdio-'));
    t.after(() => rmSync(tmp, { recursive: true, force: true }));
    const billingLog = path.join(tmp, 'billing.jsonl');
    const client = await startServer(t, { SB4_MCP_BILLING_LOG: billingLog });

    // 1. initialize
    const init = await client.request('initialize', {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'e2e-stdio-test', version: '1.0.0' },
    });
    assert.equal(init.protocolVersion, '2025-06-18');
    assert.equal(init.serverInfo.name, 'maven-sb4-compat-mcp');
    assert.equal(init.serverInfo.version, '0.1.1');
    assert.ok(init.capabilities.tools, 'tools capability advertised');
    assert.ok(typeof init.instructions === 'string' && init.instructions.includes('analyze_pom_sb4_readiness'));
    client.notify('notifications/initialized');

    // 2. tools/list
    const tools = await client.request('tools/list');
    assert.deepEqual(tools.tools.map((x: any) => x.name).sort(), ['analyze_pom_sb4_readiness', 'check_virtual_thread_config', 'estimate_sb4_migration_effort']);
    for (const tool of tools.tools) {
        assert.equal(tool.inputSchema.type, 'object');
        assert.ok(tool.outputSchema, `${tool.name} must publish an outputSchema for structured results`);
        assert.ok(tool.description.length > 200, `${tool.name} needs an agent-selectable description`);
        assert.equal(tool.annotations.readOnlyHint, true);
        assert.equal(tool.annotations.destructiveHint, false);
    }
    const analyze = tools.tools.find((x: any) => x.name === 'analyze_pom_sb4_readiness');
    assert.deepEqual(Object.keys(analyze.inputSchema.properties).sort(), ['dependencies', 'onlineLookup', 'parent', 'pomXml', 'properties', 'targetBootLine']);
    assert.equal(analyze.annotations.openWorldHint, true, 'may call Maven Central / OSV');
    const vt = tools.tools.find((x: any) => x.name === 'check_virtual_thread_config');
    assert.deepEqual(vt.inputSchema.required, ['config']);
    assert.equal(vt.annotations.openWorldHint, false);
    assert.ok(/virtual/i.test(vt.description) && /HikariCP/i.test(vt.description));

    // 3a. analyze (offline)
    const analyzed = await client.request('tools/call', { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_BOOT34, onlineLookup: false } });
    assert.notEqual(analyzed.isError, true, analyzed.content?.[0]?.text);
    assert.equal(analyzed.structuredContent.verdict, 'blocked');
    assert.equal(analyzed.structuredContent.boot.version, '3.4.1');
    assert.ok(analyzed.structuredContent.findings.some((f: any) => f.ruleId === 'STARTER-UNDERTOW-REMOVED' && f.severity === 'blocker'));
    assert.equal(analyzed.structuredContent.online, null, 'no network lookup requested');
    assert.deepEqual(analyzed.structuredContent.billing, {
        mode: 'dry-run',
        chargedUsd: 0.01,
        events: [{ eventName: 'tool-call-analyze-pom', count: 1, chargedCount: 1, eventPriceUsd: 0.01 }],
    });
    assert.equal(analyzed.content[0].type, 'text');
    assert.match(analyzed.content[0].text, /Verdict: BLOCKED/);
    assert.match(analyzed.content[0].text, /Next step:/);

    // 3b. virtual thread config
    const vtResult = await client.request('tools/call', { name: 'check_virtual_thread_config', arguments: { config: VT_EXHAUSTION_YML, javaVersion: 21 } });
    assert.notEqual(vtResult.isError, true);
    assert.equal(vtResult.structuredContent.virtualThreadsEnabled, true);
    assert.ok(vtResult.structuredContent.findings.some((f: any) => f.id === 'VT-HIKARI-POOL-UNSET' && f.severity === 'high'));
    assert.equal(vtResult.structuredContent.poolSizing.recommendedMaximumPoolSize, 17);
    assert.match(vtResult.structuredContent.suggestedYaml, /maximum-pool-size: 17/);
    assert.deepEqual(vtResult.structuredContent.billing.events, [{ eventName: 'tool-call-vt-config', count: 1, chargedCount: 1, eventPriceUsd: 0.01 }]);

    // 3c. effort estimate from the clean Boot 4.2 pom
    const estimate = await client.request('tools/call', { name: 'estimate_sb4_migration_effort', arguments: { pomXml: POM_BOOT42_CLEAN, moduleCount: 2, testCoverageLevel: 'high', teamSize: 3 } });
    assert.notEqual(estimate.isError, true);
    assert.equal(estimate.structuredContent.inputs.basis, 'pom');
    assert.equal(estimate.structuredContent.personDays.expected, 9, '2 modules x 3 baseline + (2 + 2 x 0.5) regression, coverage multiplier 1.0');
    assert.equal(estimate.structuredContent.risk.level, 'low');
    assert.equal(estimate.structuredContent.wavePlan.length, 4);
    assert.equal(estimate.structuredContent.billing.events[0].eventName, 'tool-call-estimate');

    // 4. malformed input is charged (charge happens before the work) and reported as a tool error, not a crash
    const bad = await client.request('tools/call', { name: 'analyze_pom_sb4_readiness', arguments: { pomXml: POM_MALFORMED } });
    assert.equal(bad.isError, true);
    assert.match(bad.content[0].text, /Malformed pom\.xml/);
    assert.equal(bad.structuredContent, undefined);

    // 5. schema violation -> Input validation error delivered as an isError result (the handler never runs, nothing is charged)
    const invalid = await client.request('tools/call', { name: 'analyze_pom_sb4_readiness', arguments: {} });
    assert.equal(invalid.isError, true);
    assert.match(invalid.content[0].text, /Input validation error/);
    const unknownTool = await client.request('tools/call', { name: 'does_not_exist', arguments: {} });
    assert.equal(unknownTool.isError, true, 'handler-level errors come back as isError results');
    assert.match(unknownTool.content[0].text, /not found|-32602/);

    // 6. PPE charge counts recorded by the dry-run meter
    const lines = readFileSync(billingLog, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const counts: Record<string, number> = {};
    for (const line of lines) counts[line.eventName] = (counts[line.eventName] ?? 0) + 1;
    assert.deepEqual(counts, { 'tool-call-analyze-pom': 2, 'tool-call-vt-config': 1, 'tool-call-estimate': 1 });
    assert.ok(lines.every((l) => l.mode === 'dry-run' && l.ok === true));
    assert.ok(client.stderrLines.every((l) => !l.includes('ppe dry-run')), 'info-level logs are suppressed at error level; stdout carried only JSON-RPC');
});

test('stdio server rejects unknown protocol versions gracefully and shuts down on stdin end', async (t) => {
    const client = await startServer(t, { SB4_MCP_LOG_LEVEL: 'error' });
    const init = await client.request('initialize', { protocolVersion: '1999-01-01', capabilities: {}, clientInfo: { name: 'x', version: '0' } });
    assert.ok(typeof init.protocolVersion === 'string');
    const exited = new Promise<number | null>((resolve) => client['child'].once('exit', resolve));
    client['child'].stdin.end();
    const code = await Promise.race([exited, new Promise<null>((resolve) => setTimeout(() => resolve(null), 5000))]);
    assert.equal(code, 0, 'server exits cleanly when stdin closes');
});
