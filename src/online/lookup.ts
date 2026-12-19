/**
 * Official public API clients used when `onlineLookup: true`.
 *
 *  - Maven Central Search REST API  (https://search.maven.org/solrsearch/select)  -> latest published version
 *  - OSV.dev batch vulnerability API (https://api.osv.dev/v1/querybatch)          -> known CVE/GHSA ids
 *
 * No scraping, no browser. Every call has a hard timeout via AbortSignal, runs with bounded concurrency,
 * and degrades gracefully: a provider failure becomes a status field, never an exception.
 */

import type { Dependency } from '../pom/parser.js';

export interface OnlineLookupOptions {
    /** Per-request timeout in milliseconds. Default 4000. */
    timeoutMs: number;
    /** Maximum parallel in-flight requests. Default 4. */
    concurrency: number;
    /** Maximum number of distinct artifacts queried per provider. Default 60. */
    maxArtifacts: number;
    /** Fetch details (summary, aliases/CVE ids) for up to this many vulnerabilities. Default 20. */
    maxVulnerabilityDetails: number;
    mavenSearchBaseUrl: string;
    osvBaseUrl: string;
    /** Injectable fetch (defaults to global fetch). */
    fetchImpl: FetchLike;
    userAgent: string;
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface MavenLatest {
    gav: string;
    latestVersion: string | null;
    /** Epoch millis of the latest release, when the API reports it. */
    timestamp?: number;
    error?: string;
}

export interface VulnerabilityHit {
    gav: string;
    version: string;
    id: string;
    aliases: string[];
    summary: string | null;
    fixedIn: string[];
}

export type ProviderStatus = 'ok' | 'partial' | 'error' | 'skipped';
export type OsvStatus = 'ok' | 'error' | 'skipped';

export interface OnlineResult {
    status: 'ok' | 'degraded' | 'skipped';
    reason?: string;
    mavenCentral: {
        status: ProviderStatus;
        checked: number;
        results: MavenLatest[];
        error?: string;
    };
    osv: {
        status: OsvStatus;
        queried: number;
        vulnerabilities: VulnerabilityHit[];
        error?: string;
    };
    durationMs: number;
}

export const DEFAULT_ONLINE_OPTIONS: OnlineLookupOptions = {
    timeoutMs: 4000,
    concurrency: 4,
    maxArtifacts: 60,
    maxVulnerabilityDetails: 20,
    mavenSearchBaseUrl: 'https://search.maven.org/solrsearch/select',
    osvBaseUrl: 'https://api.osv.dev/v1',
    fetchImpl: (input, init) => fetch(input, init),
    userAgent: 'maven-sb4-compat-mcp/0.1 (+https://apify.com/store)',
};

type FailureReason = 'timeout' | `http-${number}` | 'network' | 'invalid-json' | 'invalid-response';

class ProviderError extends Error {
    readonly reason: FailureReason;

    constructor(reason: FailureReason, message: string) {
        super(message);
        this.name = 'ProviderError';
        this.reason = reason;
    }
}

function describeError(error: unknown): FailureReason {
    if (error instanceof ProviderError) return error.reason;
    const name = (error as { name?: string }).name ?? '';
    if (name === 'TimeoutError' || name === 'AbortError') return 'timeout';
    const cause = (error as { cause?: { code?: string; name?: string } }).cause;
    if (cause && (cause.name === 'TimeoutError' || cause.name === 'AbortError' || cause.code === 'UND_ERR_CONNECT_TIMEOUT' || cause.code === 'UND_ERR_HEADERS_TIMEOUT' || cause.code === 'UND_ERR_BODY_TIMEOUT')) {
        return 'timeout';
    }
    return 'network';
}

async function timedFetch(url: string, init: RequestInit, options: OnlineLookupOptions): Promise<Response> {
    try {
        return await options.fetchImpl(url, { ...init, signal: AbortSignal.timeout(options.timeoutMs) });
    } catch (error) {
        const reason = describeError(error);
        throw new ProviderError(reason, `${reason}: ${url}`);
    }
}

async function readJson<T>(response: Response): Promise<T> {
    if (response.status < 200 || response.status >= 300) {
        throw new ProviderError(`http-${response.status}`, `HTTP ${response.status}`);
    }
    let body: unknown;
    try {
        body = await response.json();
    } catch {
        throw new ProviderError('invalid-json', 'response was not valid JSON');
    }
    return body as T;
}

/** Distinct, version-resolved artifacts worth querying (test/provided scopes excluded). */
export function collectQueryableArtifacts(deps: readonly Dependency[], max: number): Array<{ gav: string; version: string }> {
    const seen = new Set<string>();
    const out: Array<{ gav: string; version: string }> = [];
    for (const dep of deps) {
        if (dep.scope && dep.scope !== 'compile' && dep.scope !== 'runtime' && dep.scope !== 'import') continue;
        if (dep.optional) continue;
        if (!dep.version || dep.version.includes('${')) continue;
        const gav = `${dep.groupId}:${dep.artifactId}`;
        if (seen.has(gav)) continue;
        seen.add(gav);
        out.push({ gav, version: dep.version });
        if (out.length >= max) break;
    }
    return out;
}

async function runPool<T, R>(items: readonly T[], concurrency: number, worker: (item: T) => Promise<R>): Promise<R[]> {
    const results: R[] = new Array(items.length);
    let cursor = 0;
    const runners = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
        while (cursor < items.length) {
            const index = cursor;
            cursor += 1;
            results[index] = await worker(items[index]);
        }
    });
    await Promise.all(runners);
    return results;
}

interface MavenSearchResponse {
    response?: { numFound?: number; docs?: Array<{ id?: string; g?: string; a?: string; latestVersion?: string; timestamp?: number }> };
}

export async function queryMavenLatest(
    artifacts: ReadonlyArray<{ gav: string; version: string }>,
    options: OnlineLookupOptions,
): Promise<{ results: MavenLatest[]; error?: string; firstFailure?: FailureReason }> {
    const results = await runPool(artifacts, options.concurrency, async (artifact): Promise<MavenLatest> => {
        const [groupId, artifactId] = splitGav(artifact.gav);
        const url = `${options.mavenSearchBaseUrl}?q=g:${encodeURIComponent(`"${groupId}"`)}+AND+a:${encodeURIComponent(`"${artifactId}"`)}&rows=1&wt=json`;
        try {
            const response = await timedFetch(url, { method: 'GET', headers: { accept: 'application/json', 'user-agent': options.userAgent } }, options);
            const json = await readJson<MavenSearchResponse>(response);
            const doc = json.response?.docs?.[0];
            if (!doc) return { gav: artifact.gav, latestVersion: null, error: 'not-found' };
            return { gav: artifact.gav, latestVersion: doc.latestVersion ?? null, timestamp: doc.timestamp };
        } catch (error) {
            return { gav: artifact.gav, latestVersion: null, error: (error as Error).message };
        }
    });
    const failed = results.filter((r) => r.error && r.error !== 'not-found');
    return { results, error: failed.length > 0 ? `${failed.length} of ${results.length} queries failed (${failed[0].error})` : undefined };
}

function splitGav(gav: string): [string, string] {
    const index = gav.indexOf(':');
    return index === -1 ? [gav, ''] : [gav.slice(0, index), gav.slice(index + 1)];
}

interface OsvQueryBatchResponse {
    results?: Array<{ vulns?: Array<{ id: string; modified?: string }> } | {}>;
}

interface OsvVulnerability {
    id: string;
    summary?: string;
    aliases?: string[];
    affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }>; type?: string }> }>;
}

export async function queryOsvBatch(
    artifacts: ReadonlyArray<{ gav: string; version: string }>,
    options: OnlineLookupOptions,
): Promise<{ vulnerabilities: VulnerabilityHit[]; error?: string }> {
    if (artifacts.length === 0) return { vulnerabilities: [] };
    const body = {
        queries: artifacts.map((a) => ({ package: { name: a.gav, ecosystem: 'Maven' }, version: a.version })),
    };
    let parsed: OsvQueryBatchResponse;
    try {
        const response = await timedFetch(
            `${options.osvBaseUrl}/querybatch`,
            { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': options.userAgent }, body: JSON.stringify(body) },
            options,
        );
        parsed = await readJson<OsvQueryBatchResponse>(response);
    } catch (error) {
        return { vulnerabilities: [], error: (error as Error).message };
    }
    const hits: Array<{ artifact: { gav: string; version: string }; id: string }> = [];
    const list = parsed.results ?? [];
    for (let i = 0; i < artifacts.length; i++) {
        const entry = list[i] as { vulns?: Array<{ id: string }> } | undefined;
        for (const vuln of entry?.vulns ?? []) {
            if (vuln.id) hits.push({ artifact: artifacts[i], id: vuln.id });
        }
    }
    if (hits.length === 0) return { vulnerabilities: [] };

    const idsToDetail = [...new Set(hits.map((h) => h.id))].slice(0, options.maxVulnerabilityDetails);
    const details = new Map<string, OsvVulnerability>();
    await runPool(idsToDetail, options.concurrency, async (id) => {
        try {
            const response = await timedFetch(
                `${options.osvBaseUrl}/vulns/${encodeURIComponent(id)}`,
                { method: 'GET', headers: { accept: 'application/json', 'user-agent': options.userAgent } },
                options,
            );
            details.set(id, await readJson<OsvVulnerability>(response));
        } catch {
            // details are best-effort; the id list alone is still useful
        }
    });

    const vulnerabilities = hits.map((hit): VulnerabilityHit => {
        const detail = details.get(hit.id);
        const fixedIn = new Set<string>();
        for (const affected of detail?.affected ?? []) {
            for (const range of affected.ranges ?? []) {
                for (const event of range.events ?? []) {
                    if (event.fixed) fixedIn.add(event.fixed);
                }
            }
        }
        return {
            gav: hit.artifact.gav,
            version: hit.artifact.version,
            id: hit.id,
            aliases: detail?.aliases ?? [],
            summary: detail?.summary ?? null,
            fixedIn: [...fixedIn],
        };
    });
    return { vulnerabilities };
}

/** Run both providers against the dependency list; never throws. */
export async function runOnlineLookup(deps: readonly Dependency[], overrides: Partial<OnlineLookupOptions> = {}): Promise<OnlineResult> {
    const options: OnlineLookupOptions = { ...DEFAULT_ONLINE_OPTIONS, ...overrides };
    const started = Date.now();
    const artifacts = collectQueryableArtifacts(deps, options.maxArtifacts);

    const [maven, osv] = await Promise.all([queryMavenLatest(artifacts, options), queryOsvBatch(artifacts, options)]);

    const mavenStatus: ProviderStatus = artifacts.length === 0 ? 'skipped' : maven.error ? (maven.results.some((r) => r.latestVersion) ? 'partial' : 'error') : 'ok';
    const osvStatus: OsvStatus = artifacts.length === 0 ? 'skipped' : osv.error ? 'error' : 'ok';

    let status: OnlineResult['status'] = 'ok';
    let reason: string | undefined;
    if (mavenStatus === 'error' || osvStatus === 'error') {
        status = 'degraded';
        reason = [maven.error ? `maven-central: ${maven.error}` : null, osv.error ? `osv: ${osv.error}` : null].filter(Boolean).join('; ') || undefined;
    } else if (mavenStatus === 'partial') {
        status = 'degraded';
        reason = maven.error;
    }

    return {
        status,
        reason,
        mavenCentral: { status: mavenStatus, checked: artifacts.length, results: maven.results, error: maven.error },
        osv: { status: osvStatus, queried: artifacts.length, vulnerabilities: osv.vulnerabilities, error: osv.error },
        durationMs: Date.now() - started,
    };
}
