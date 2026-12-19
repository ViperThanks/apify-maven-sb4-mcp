import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { runOnlineLookup, queryMavenLatest, queryOsvBatch, collectQueryableArtifacts, DEFAULT_ONLINE_OPTIONS } from '../dist/online/lookup.js';
import type { Dependency } from '../dist/pom/parser.js';

interface MockServer {
    server: Server;
    baseUrl: string;
    hits: Array<{ method: string; url: string; body?: string }>;
}

async function startMock(handler: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, hit: MockServer['hits'][number]) => void): Promise<MockServer> {
    const hits: MockServer['hits'] = [];
    const server = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            hits.push({ method: req.method ?? '', url: req.url ?? '', body: Buffer.concat(chunks).toString('utf8') });
            handler(req, res, hits[hits.length - 1]);
        });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    return { server, baseUrl: `http://127.0.0.1:${port}`, hits };
}

const MAVEN_OK = { response: { numFound: 1, docs: [{ id: 'org.springframework.boot:spring-boot-starter-web', g: 'org.springframework.boot', a: 'spring-boot-starter-web', latestVersion: '4.2.0', timestamp: 1_700_000_000_000 }] } };
const OSV_BATCH = { results: [{ vulns: [{ id: 'GHSA-1111-aaaa-bbbb-cccc', modified: '2025-01-01T00:00:00Z' }] }, {}] };
const OSV_DETAIL = { id: 'GHSA-1111-aaaa-bbbb-cccc', aliases: ['CVE-2025-0001'], summary: 'Example advisory', affected: [{ ranges: [{ type: 'ECOSYSTEM', events: [{ fixed: '2.17.1' }] }] }] };

const deps: Dependency[] = [
    { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-web', version: '3.4.1', declaredIn: 'dependencies' },
    { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.17.0', declaredIn: 'dependencies' },
    { groupId: 'junit', artifactId: 'junit', version: '4.13.2', scope: 'test', declaredIn: 'dependencies' },
    { groupId: 'com.example', artifactId: 'unversioned', declaredIn: 'dependencies' },
];

test('collectQueryableArtifacts dedupes, skips test/provided/unversioned artifacts and honours the cap', () => {
    const list = collectQueryableArtifacts([...deps, { ...deps[0], declaredIn: 'dependencyManagement' }], 10);
    assert.deepEqual(list.map((a) => a.gav), ['org.springframework.boot:spring-boot-starter-web', 'com.fasterxml.jackson.core:jackson-databind']);
    assert.equal(collectQueryableArtifacts(deps, 1).length, 1);
});

test('success path: Maven Central latest + OSV batch + vulnerability details are aggregated', async () => {
    const mock = await startMock((req, res, hit) => {
        if (hit.url.includes('/ok/solrsearch/select')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify(MAVEN_OK));
        } else if (hit.url === '/ok/v1/querybatch') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify(OSV_BATCH));
        } else if (hit.url.startsWith('/ok/v1/vulns/')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify(OSV_DETAIL));
        } else {
            res.writeHead(404);
            res.end();
        }
    });
    try {
        const result = await runOnlineLookup(deps, { mavenSearchBaseUrl: `${mock.baseUrl}/ok/solrsearch/select`, osvBaseUrl: `${mock.baseUrl}/ok/v1`, timeoutMs: 3000 });
        assert.equal(result.status, 'ok');
        assert.equal(result.mavenCentral.status, 'ok');
        assert.equal(result.mavenCentral.checked, 2);
        assert.equal(result.mavenCentral.results[0].latestVersion, '4.2.0');
        assert.equal(result.osv.status, 'ok');
        assert.equal(result.osv.queried, 2);
        assert.equal(result.osv.vulnerabilities.length, 1);
        assert.equal(result.osv.vulnerabilities[0].id, 'GHSA-1111-aaaa-bbbb-cccc');
        assert.deepEqual(result.osv.vulnerabilities[0].aliases, ['CVE-2025-0001']);
        assert.deepEqual(result.osv.vulnerabilities[0].fixedIn, ['2.17.1']);
        const batchHit = mock.hits.find((h) => h.url === '/ok/v1/querybatch');
        assert.ok(batchHit);
        const body = JSON.parse(batchHit.body ?? '{}');
        assert.deepEqual(body.queries, [
            { package: { name: 'org.springframework.boot:spring-boot-starter-web', ecosystem: 'Maven' }, version: '3.4.1' },
            { package: { name: 'com.fasterxml.jackson.core:jackson-databind', ecosystem: 'Maven' }, version: '2.17.0' },
        ]);
        const mavenHit = mock.hits.find((h) => h.url.includes('/ok/solrsearch/select'));
        assert.match(mavenHit?.url ?? '', /q=g:%22org\.springframework\.boot%22\+AND\+a:%22spring-boot-starter-web%22&rows=1&wt=json/);
        assert.equal(DEFAULT_ONLINE_OPTIONS.mavenSearchBaseUrl, 'https://search.maven.org/solrsearch/select');
        assert.equal(DEFAULT_ONLINE_OPTIONS.osvBaseUrl, 'https://api.osv.dev/v1');
    } finally {
        mock.server.close();
    }
});

test('graceful degradation: HTTP 500 from both providers yields status=degraded with reasons, never throws', async () => {
    const mock = await startMock((_req, res) => {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end('boom');
    });
    try {
        const result = await runOnlineLookup(deps, { mavenSearchBaseUrl: `${mock.baseUrl}/fail/solrsearch/select`, osvBaseUrl: `${mock.baseUrl}/fail/v1`, timeoutMs: 3000, concurrency: 2 });
        assert.equal(result.status, 'degraded');
        assert.equal(result.mavenCentral.status, 'error');
        assert.equal(result.osv.status, 'error');
        assert.match(result.mavenCentral.error ?? '', /HTTP 500/);
        assert.match(result.osv.error ?? '', /HTTP 500/);
        assert.match(result.reason ?? '', /maven-central: .*osv: .*/);
        assert.ok(result.mavenCentral.results.every((r) => r.latestVersion === null && r.error));
        assert.equal(result.osv.vulnerabilities.length, 0);
    } finally {
        mock.server.close();
    }
});

test('graceful degradation: provider timeout is reported and the other provider still succeeds', async () => {
    const mock = await startMock((req, res, hit) => {
        if (hit.url.includes('/slow/solrsearch/select')) {
            // never answers within the client timeout
            setTimeout(() => {
                try {
                    if (!res.writableEnded && !res.destroyed) {
                        res.writeHead(200);
                        res.end(JSON.stringify(MAVEN_OK));
                    }
                } catch {
                    // client already aborted
                }
            }, 1500);
            return;
        }
        if (hit.url === '/slow/v1/querybatch') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ results: [{}, {}] }));
            return;
        }
        res.writeHead(404);
        res.end();
    });
    try {
        const started = Date.now();
        const result = await runOnlineLookup(deps, { mavenSearchBaseUrl: `${mock.baseUrl}/slow/solrsearch/select`, osvBaseUrl: `${mock.baseUrl}/slow/v1`, timeoutMs: 200, concurrency: 4 });
        const elapsed = Date.now() - started;
        assert.ok(elapsed < 1400, `client must abort at ~200ms per request, took ${elapsed}ms`);
        assert.equal(result.status, 'degraded');
        assert.equal(result.mavenCentral.status, 'error');
        assert.match(result.mavenCentral.error ?? '', /timeout/);
        assert.equal(result.osv.status, 'ok', 'OSV succeeded independently');
        assert.equal(result.osv.vulnerabilities.length, 0);
    } finally {
        mock.server.close();
    }
});

test('invalid JSON and partial failures are reported without throwing', async () => {
    const mock = await startMock((_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('<html>not json</html>');
    });
    try {
        const maven = await queryMavenLatest([{ gav: 'g:a', version: '1' }], { ...DEFAULT_ONLINE_OPTIONS, mavenSearchBaseUrl: `${mock.baseUrl}/x`, timeoutMs: 2000 });
        assert.equal(maven.results[0].latestVersion, null);
        assert.match(maven.results[0].error ?? '', /not valid JSON/);
        const osv = await queryOsvBatch([{ gav: 'g:a', version: '1' }], { ...DEFAULT_ONLINE_OPTIONS, osvBaseUrl: `${mock.baseUrl}/x`, timeoutMs: 2000 });
        assert.match(osv.error ?? '', /not valid JSON/);
        assert.equal(osv.vulnerabilities.length, 0);
        const empty = await queryOsvBatch([], DEFAULT_ONLINE_OPTIONS);
        assert.deepEqual(empty, { vulnerabilities: [] });
    } finally {
        mock.server.close();
    }
});

test('a custom fetchImpl (injected in tests / proxies) is used instead of global fetch', async () => {
    const calls: string[] = [];
    const fetchImpl = async (input: string | URL) => {
        calls.push(String(input));
        if (String(input).includes('/v1/')) return new Response('unavailable', { status: 503 });
        return new Response(JSON.stringify(MAVEN_OK), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const result = await runOnlineLookup(deps.slice(0, 1), { fetchImpl, timeoutMs: 1000, osvBaseUrl: 'https://osv.invalid/v1' });
    assert.equal(calls.length, 2, 'one Maven Central query + one OSV batch call');
    assert.equal(result.mavenCentral.results[0].latestVersion, '4.2.0');
    assert.equal(result.osv.status, 'error');
});
