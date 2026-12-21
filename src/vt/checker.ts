/**
 * Java 25 virtual-thread configuration diagnosis (YAML or properties).
 *
 * Looks for the production pitfalls that appear once `spring.threads.virtual.enabled=true`:
 *  - servlet container thread pools that are silently ignored (Tomcat / Jetty switch to a virtual-thread executor)
 *  - HikariCP pool sizing: the pool becomes the hard ceiling for every JDBC-bound virtual thread
 *  - connection / async / validation timeouts that hide or amplify pool exhaustion
 *  - spring.task.* thread-pool keys that no longer apply (SimpleAsyncTaskExecutor with a concurrency limit)
 *  - Undertow (removed in Boot 4) and pre-JDK 24 pinning reminders
 */

import { parseAllDocuments } from 'yaml';
import type { Severity } from '../data/compat-rules.js';
import { SB4_FACTS } from '../data/compat-rules.js';

export type ConfigFormat = 'yaml' | 'properties';
export type VtStatus = 'issue' | 'attention' | 'ok';

export interface VtFinding {
    id: string;
    severity: Severity;
    status: VtStatus;
    keys: string[];
    title: string;
    detail: string;
    fix: string;
}

export interface VtCheckInput {
    config: string;
    format?: ConfigFormat;
    dbMaxConnections?: number;
    appInstanceCount?: number;
    cpuCores?: number;
    javaVersion?: number;
    /** Whether a datasource is expected even if no spring.datasource.* key is present (e.g. externalised config). */
    datasourceExpected?: boolean;
}

export interface PoolSizing {
    formulaCpuBound: string;
    formulaDbBound: string;
    cpuBasedCeiling: number;
    dbBasedCeiling: number;
    recommendedMaximumPoolSize: number;
    recommendedMinimumIdle: number;
    recommendedConcurrencyLimit: number;
    assumptions: string[];
}

export interface VtResult {
    format: ConfigFormat;
    virtualThreadsEnabled: boolean;
    detected: {
        server: 'tomcat' | 'jetty' | 'undertow' | 'none';
        datasourceConfigured: boolean;
        hikari: {
            maximumPoolSize: number | null;
            minimumIdle: number | null;
            connectionTimeoutMs: number | null;
            validationTimeoutMs: number | null;
            allowPoolSuspension: boolean | null;
        };
        tomcat: { maxConnections: number | null; threadsMax: number | null };
        asyncRequestTimeoutMs: number | null;
    };
    findings: VtFinding[];
    poolSizing: PoolSizing;
    suggestedYaml: string;
    suggestedProperties: string;
    formulas: string[];
    keyCount: number;
}

const SEVERITY_RANK: Record<Severity, number> = { blocker: 0, high: 1, medium: 2, low: 3, info: 4 };

/** camelCase / underscore / bracket keys -> Spring canonical kebab-case (relaxed binding). */
export function normalizeKey(key: string): string {
    return key
        .trim()
        .replace(/\[(\d+)\]/g, '.$1')
        .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
        .replace(/_/g, '-')
        .toLowerCase();
}

function flattenYaml(node: unknown, prefix: string, out: Map<string, string>, warnings: string[]): void {
    if (node === null || node === undefined) return;
    if (Array.isArray(node)) {
        node.forEach((item, index) => flattenYaml(item, `${prefix}.${index}`, out, warnings));
        return;
    }
    if (typeof node === 'object') {
        for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
            flattenYaml(value, prefix ? `${prefix}.${normalizeKey(key)}` : normalizeKey(key), out, warnings);
        }
        return;
    }
    if (prefix.length === 0) return;
    if (out.has(prefix)) warnings.push(`duplicate key ${prefix} (later value wins)`);
    out.set(prefix, scalarToString(node));
}

function scalarToString(value: unknown): string {
    if (value === null || value === undefined) return '';
    if (typeof value === 'string') return value.trim();
    return String(value);
}

export function parseYamlConfig(text: string): { keys: Map<string, string>; warnings: string[] } {
    const keys = new Map<string, string>();
    const warnings: string[] = [];
    let docs;
    try {
        docs = parseAllDocuments(text, { strict: false });
    } catch (error) {
        throw new Error(`Invalid YAML: ${(error as Error).message}`);
    }
    let documentIndex = 0;
    for (const doc of docs) {
        if (doc.errors.length > 0) {
            throw new Error(`Invalid YAML: ${doc.errors[0].message}`);
        }
        const json = doc.toJS();
        if (json === null || json === undefined) {
            documentIndex += 1;
            continue;
        }
        if (typeof json !== 'object' || Array.isArray(json)) {
            throw new Error('Invalid YAML: top-level value must be a mapping');
        }
        // Multi-document files (profile separation) are merged; the later document wins on conflicts.
        flattenYaml(json, '', keys, warnings);
        documentIndex += 1;
    }
    if (documentIndex > 1) warnings.push(`${documentIndex} YAML documents merged into one key set`);
    return { keys, warnings };
}

export function parsePropertiesConfig(text: string): { keys: Map<string, string>; warnings: string[] } {
    const keys = new Map<string, string>();
    const warnings: string[] = [];
    const lines = text.replace(/\r\n?/g, '\n').split('\n');
    let logicalLine = '';
    const flush = (): void => {
        const line = logicalLine.trim();
        logicalLine = '';
        if (line.length === 0 || line.startsWith('#') || line.startsWith('!')) return;
        const match = /^([^\s=:]+)\s*[=:]\s*(.*)$/.exec(line) ?? /^([^\s=:]+)\s+(.*)$/.exec(line);
        if (!match) {
            warnings.push(`ignored malformed line: ${line.slice(0, 60)}`);
            return;
        }
        const key = normalizeKey(match[1]);
        let value = match[2];
        if (keys.has(key)) warnings.push(`duplicate key ${key} (later value wins)`);
        keys.set(key, value.trim());
    };
    for (const rawLine of lines) {
        const line = rawLine.trimEnd();
        if (line.endsWith('\\') && !line.endsWith('\\\\')) {
            logicalLine += line.slice(0, -1);
            continue;
        }
        logicalLine += line;
        flush();
    }
    if (logicalLine.trim().length > 0) flush();
    return { keys, warnings };
}

/** Detect properties vs YAML when the caller did not say. */
export function detectFormat(text: string): ConfigFormat {
    const lines = text.replace(/\r\n?/g, '\n').split('\n').map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith('#') && !l.startsWith('!'));
    if (lines.length === 0) return 'yaml';
    let propertiesStyle = 0;
    let yamlStyle = 0;
    for (const line of lines) {
        if (/^[^\s=:]+=[^=]*$/.test(line) || /^[^\s=:]+=\s*$/.test(line)) {
            propertiesStyle += 1;
            continue;
        }
        if (/^[\w.-]+:$/.test(line) || /^-\s/.test(line) || /^\s+/.test(line)) {
            yamlStyle += 1;
            continue;
        }
        if (/^[A-Za-z0-9_.\-\[\]]+:\s+\S/.test(line) && line.split(':')[0].includes('.')) {
            propertiesStyle += 1;
            continue;
        }
        yamlStyle += 1;
    }
    return propertiesStyle >= yamlStyle ? 'properties' : 'yaml';
}

function toBool(value: string | undefined): boolean | null {
    if (value === undefined) return null;
    const v = value.trim().toLowerCase();
    if (v === 'true' || v === 'on' || v === 'yes' || v === '1') return true;
    if (v === 'false' || v === 'off' || v === 'no' || v === '0') return false;
    return null;
}

/** Spring duration syntax (`15000`, `15s`, `1m`, `500ms`, `PT15S`) -> milliseconds. */
export function toMillis(value: string | undefined): number | null {
    if (value === undefined) return null;
    const v = value.trim();
    if (/^-?\d+$/.test(v)) return Number.parseInt(v, 10);
    const match = /^(-?\d+(?:\.\d+)?)(ms|s|m|h|d)$/i.exec(v);
    if (match) {
        const n = Number.parseFloat(match[1]);
        const unit = match[2].toLowerCase();
        const mult = unit === 'ms' ? 1 : unit === 's' ? 1000 : unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000;
        return Math.round(n * mult);
    }
    const iso = /^PT(?:(\d+(?:\.\d+)?)S)?(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)H)?$/i.exec(v);
    if (iso) {
        const s = Number.parseFloat(iso[1] ?? '0');
        const m = Number.parseFloat(iso[2] ?? '0');
        const h = Number.parseFloat(iso[3] ?? '0');
        return Math.round(s * 1000 + m * 60_000 + h * 3_600_000);
    }
    return null;
}

function toInt(value: string | undefined): number | null {
    if (value === undefined) return null;
    const n = Number.parseInt(value.trim(), 10);
    return Number.isFinite(n) ? n : null;
}

function finding(id: string, severity: Severity, status: VtStatus, keys: string[], title: string, detail: string, fix: string): VtFinding {
    return { id, severity, status, keys, title, detail, fix };
}

function keysWithPrefix(keys: Map<string, string>, prefix: string): string[] {
    return [...keys.keys()].filter((k) => k === prefix || k.startsWith(`${prefix}.`));
}

function buildYamlSnippet(paths: Array<[string, string | number | boolean]>): string {
    const root: Record<string, unknown> = {};
    for (const [path, value] of paths) {
        const parts = path.split('.');
        let cursor: Record<string, unknown> = root;
        for (let i = 0; i < parts.length - 1; i++) {
            const part = parts[i];
            const next = cursor[part];
            if (typeof next !== 'object' || next === null) cursor[part] = {};
            cursor = cursor[part] as Record<string, unknown>;
        }
        cursor[parts[parts.length - 1]] = value;
    }
    return stringifyYaml(root, 0);
}

function stringifyYaml(node: Record<string, unknown>, indent: number): string {
    const pad = '  '.repeat(indent);
    return Object.entries(node)
        .map(([key, value]) => {
            if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
                const child = stringifyYaml(value as Record<string, unknown>, indent + 1);
                return `${pad}${key}:\n${child}`;
            }
            const text = typeof value === 'string' && /[:#]/.test(value) ? `"${value}"` : String(value);
            return `${pad}${key}: ${text}`;
        })
        .join('\n');
}

export function checkVirtualThreadConfig(input: VtCheckInput): VtResult {
    const format: ConfigFormat = input.format ?? detectFormat(input.config);
    const { keys } = format === 'yaml' ? parseYamlConfig(input.config) : parsePropertiesConfig(input.config);
    if (keys.size === 0) throw new Error(format === 'yaml' ? 'No configuration keys found in the YAML document' : 'No configuration keys found in the properties content');

    const dbMax = input.dbMaxConnections ?? 100;
    const instances = Math.max(1, input.appInstanceCount ?? 1);
    const cpuCores = Math.max(1, input.cpuCores ?? 8);
    const javaVersion = input.javaVersion ?? SB4_FACTS.java.recommendedLts;

    const vtEnabled = toBool(keys.get('spring.threads.virtual.enabled')) === true;
    const datasourceKeys = keysWithPrefix(keys, 'spring.datasource');
    const datasourceConfigured = datasourceKeys.length > 0 || input.datasourceExpected === true;
    const hikariPrefix = 'spring.datasource.hikari.';
    const maximumPoolSize = toInt(keys.get(`${hikariPrefix}maximum-pool-size`));
    const minimumIdle = toInt(keys.get(`${hikariPrefix}minimum-idle`));
    const connectionTimeout = toMillis(keys.get(`${hikariPrefix}connection-timeout`));
    const validationTimeout = toMillis(keys.get(`${hikariPrefix}validation-timeout`));
    const allowPoolSuspension = toBool(keys.get(`${hikariPrefix}allow-pool-suspension`));
    const maxConnections = toInt(keys.get('server.tomcat.max-connections'));
    const threadsMax = toInt(keys.get('server.tomcat.threads.max'));
    const asyncTimeout = toMillis(keys.get('spring.mvc.async.request-timeout'));

    const server: VtResult['detected']['server'] =
        keysWithPrefix(keys, 'server.undertow').length > 0 ? 'undertow' : keysWithPrefix(keys, 'server.jetty').length > 0 ? 'jetty' : keysWithPrefix(keys, 'server.tomcat').length > 0 ? 'tomcat' : 'none';

    const findings: VtFinding[] = [];

    // 1. Virtual thread switch
    if (vtEnabled) {
        findings.push(finding('VT-ENABLED-OK', 'info', 'ok', ['spring.threads.virtual.enabled'], 'Virtual threads enabled', 'spring.threads.virtual.enabled=true: Tomcat/Jetty request handling and the default applicationTaskExecutor run on virtual threads.', 'No action.'));
    } else {
        findings.push(
            finding(
                'VT-NOT-ENABLED',
                'info',
                'attention',
                ['spring.threads.virtual.enabled'],
                'Virtual threads are not enabled',
                'spring.threads.virtual.enabled is missing or false, so platform thread pools (server.tomcat.threads.*, spring.task.execution.pool.*) still apply. The pool recommendations below assume you enable virtual threads.',
                'Set spring.threads.virtual.enabled=true (Java 21+; prefer Java 25 where JEP 491 removes synchronized pinning).',
            ),
        );
    }

    // 2. Undertow removed in Boot 4
    if (server === 'undertow') {
        findings.push(
            finding(
                'VT-UNDERTOW-REMOVED',
                'blocker',
                'issue',
                keysWithPrefix(keys, 'server.undertow'),
                'Undertow server configuration — Undertow support was removed in Spring Boot 4',
                'server.undertow.* keys have no effect on Boot 4 because the Undertow starter, auto-configuration and customizers were removed (the project is unmaintained).',
                'Remove server.undertow.* and switch to Tomcat (default) or Jetty 12 via spring-boot-starter-jetty.',
            ),
        );
    }

    // 3. Container thread pools ignored under VT
    if (vtEnabled && server === 'tomcat' && keysWithPrefix(keys, 'server.tomcat.threads').length > 0) {
        findings.push(
            finding(
                'VT-TOMCAT-THREADS-IGNORED',
                'medium',
                'issue',
                keysWithPrefix(keys, 'server.tomcat.threads'),
                `server.tomcat.threads.* is ignored when virtual threads are enabled${threadsMax !== null ? ` (threads.max=${threadsMax} has no effect)` : ''}`,
                'Boot installs a virtual-thread protocol handler on Tomcat, so the platform pool bounded by threads.max / min-spare no longer limits concurrency; every accepted request gets its own virtual thread.',
                'Remove server.tomcat.threads.* and bound concurrency where the work lands instead: size the HikariCP pool, add a Semaphore/bulkhead for expensive endpoints, and limit @Async with spring.task.execution.simple.concurrency-limit.',
            ),
        );
    }
    if (vtEnabled && server === 'jetty' && keysWithPrefix(keys, 'server.jetty.threads').length > 0) {
        findings.push(
            finding(
                'VT-JETTY-THREADS-IGNORED',
                'medium',
                'issue',
                keysWithPrefix(keys, 'server.jetty.threads'),
                'server.jetty.threads.* is ignored when virtual threads are enabled',
                'With virtual threads enabled Boot configures Jetty with a virtual-thread executor; the QueuedThreadPool settings no longer apply.',
                'Remove server.jetty.threads.*; bound concurrency via the JDBC pool and explicit bulkheads.',
            ),
        );
    }

    // 4. spring.task.* pools replaced by SimpleAsyncTaskExecutor
    const executionPoolKeys = keysWithPrefix(keys, 'spring.task.execution.pool');
    if (vtEnabled && executionPoolKeys.length > 0) {
        findings.push(
            finding(
                'VT-TASK-EXEC-POOL-IGNORED',
                'medium',
                'issue',
                executionPoolKeys,
                'spring.task.execution.pool.* no longer applies with virtual threads',
                'Under virtual threads the applicationTaskExecutor becomes SimpleAsyncTaskExecutor with unbounded virtual threads; queue-capacity / core-size / max-size are ignored, so @Async work can pile up without limit.',
                'Delete spring.task.execution.pool.* and set spring.task.execution.simple.concurrency-limit to the desired bulkhead.',
            ),
        );
    }
    const schedulingPoolKeys = keysWithPrefix(keys, 'spring.task.scheduling.pool');
    if (vtEnabled && schedulingPoolKeys.length > 0) {
        findings.push(
            finding(
                'VT-TASK-SCHED-POOL-IGNORED',
                'low',
                'issue',
                schedulingPoolKeys,
                'spring.task.scheduling.pool.* no longer applies with virtual threads',
                'The scheduler also switches to SimpleAsyncTaskExecutor with virtual threads; pool.size is ignored.',
                'Remove spring.task.scheduling.pool.*; use spring.task.scheduling.simple.concurrency-limit if overlapping scheduled jobs must be bounded.',
            ),
        );
    }
    if (vtEnabled && keys.get('spring.task.execution.simple.concurrency-limit') === undefined) {
        findings.push(
            finding(
                'VT-ASYNC-NO-LIMIT',
                'low',
                'attention',
                ['spring.task.execution.simple.concurrency-limit'],
                '@Async work is unbounded',
                'With virtual threads the default task executor has no concurrency limit; a burst of @Async tasks can create millions of virtual threads that all wait on the same JDBC pool or downstream service.',
                'Set spring.task.execution.simple.concurrency-limit (a multiple of the JDBC pool size is a reasonable start).',
            ),
        );
    }

    // 5. HikariCP sizing (only meaningful when a datasource is expected)
    if (vtEnabled && datasourceConfigured) {
        // HikariCP 未显式配置 maximum-pool-size 时默认 10，该值直接决定 Tomcat 连接数与池的争用比。
        const effectiveMax = maximumPoolSize ?? 10;
        const totalConnections = effectiveMax * instances;
        if (maximumPoolSize === null) {
            findings.push(
                finding(
                    'VT-HIKARI-POOL-UNSET',
                    'high',
                    'issue',
                    [`${hikariPrefix}maximum-pool-size`],
                    'HikariCP maximum-pool-size is not set — the default (10) is now the global concurrency ceiling',
                    'Virtual threads remove the Tomcat thread limit, so every JDBC-bound request queues on HikariCP instead. With the default of 10 connections the 11th concurrent request waits up to connection-timeout (30s) and then fails with SQLTransientConnectionException.',
                    `Set spring.datasource.hikari.maximum-pool-size explicitly (recommended ${computePoolSizing(dbMax, instances, cpuCores).recommendedMaximumPoolSize} for this input) and minimum-idle to the same value for a fixed-size pool.`,
                ),
            );
        } else if (totalConnections > dbMax) {
            findings.push(
                finding(
                    'VT-HIKARI-POOL-DB-CEILING',
                    'high',
                    'issue',
                    [`${hikariPrefix}maximum-pool-size`],
                    `maximum-pool-size ${maximumPoolSize} x ${instances} instance(s) exceeds the database budget of ${dbMax} connections`,
                    `${totalConnections} connections would be opened against a database that allows ${dbMax}; the excess fails at connection time and, under virtual threads, surfaces as pool-timeouts rather than a clear 5xx.`,
                    `Lower maximum-pool-size to at most ${Math.floor((dbMax * 0.8) / instances)} (80% headroom) or raise the database max_connections.`,
                ),
            );
        }
        if (minimumIdle !== null && maximumPoolSize !== null && minimumIdle > maximumPoolSize) {
            findings.push(
                finding(
                    'VT-HIKARI-MIN-IDLE-INVALID',
                    'high',
                    'issue',
                    [`${hikariPrefix}minimum-idle`, `${hikariPrefix}maximum-pool-size`],
                    'minimum-idle is greater than maximum-pool-size',
                    `minimum-idle (${minimumIdle}) > maximum-pool-size (${maximumPoolSize}); HikariCP treats this as a configuration error at start-up.`,
                    'Set minimum-idle <= maximum-pool-size (HikariCP recommends a fixed-size pool: minimum-idle = maximum-pool-size).',
                ),
            );
        }
        if (minimumIdle !== null && maximumPoolSize !== null && minimumIdle === maximumPoolSize) {
            findings.push(finding('VT-HIKARI-FIXED-SIZE-OK', 'info', 'ok', [`${hikariPrefix}minimum-idle`, `${hikariPrefix}maximum-pool-size`], 'Fixed-size HikariCP pool', 'minimum-idle equals maximum-pool-size, the configuration HikariCP recommends for stable latency.', 'No action.'));
        }
        if (allowPoolSuspension === true) {
            findings.push(
                finding(
                    'VT-HIKARI-POOL-SUSPENSION',
                    'medium',
                    'issue',
                    [`${hikariPrefix}allow-pool-suspension`],
                    'allow-pool-suspension=true adds synchronized hand-offs on the pool bag',
                    'Pool suspension parks borrower threads inside ConcurrentBag; on HikariCP < 5 the bag uses synchronized, which pins virtual threads to carriers on JDK < 24 (JEP 491 fixes this in JDK 24+).',
                    'Disable allow-pool-suspension unless you specifically need it, and use the HikariCP 5.x line managed by Boot 4.',
                ),
            );
        }
        if (connectionTimeout !== null && connectionTimeout > 30_000) {
            findings.push(
                finding(
                    'VT-HIKARI-TIMEOUT-LONG',
                    'medium',
                    'issue',
                    [`${hikariPrefix}connection-timeout`],
                    `connection-timeout of ${connectionTimeout}ms is too long for virtual-thread workloads`,
                    'Long pool waits let an unbounded number of virtual threads sit idle holding request state, which hides exhaustion until memory or downstream timeouts fail first.',
                    'Keep connection-timeout at or below 30000ms (15000ms is a common production value) and alert on hikaricp.connections.pending.',
                ),
            );
        }
        if (asyncTimeout !== null) {
            const effectiveConnectionTimeout = connectionTimeout ?? 30_000;
            if (asyncTimeout < effectiveConnectionTimeout) {
                findings.push(
                    finding(
                        'VT-ASYNC-TIMEOUT-MISMATCH',
                        'medium',
                        'issue',
                        ['spring.mvc.async.request-timeout', `${hikariPrefix}connection-timeout`],
                        'spring.mvc.async.request-timeout is shorter than the HikariCP connection-timeout',
                        `Async requests give up after ${asyncTimeout}ms while their thread keeps waiting for a connection for up to ${effectiveConnectionTimeout}ms, so the client sees a timeout while the server still holds the virtual thread and then consumes a connection it no longer needs.`,
                        'Set spring.mvc.async.request-timeout >= the HikariCP connection-timeout (or lower connection-timeout below the async timeout).',
                    ),
                );
            }
        }
        if (validationTimeout !== null && (validationTimeout > (connectionTimeout ?? 30_000) || validationTimeout < 250)) {
            findings.push(
                finding(
                    'VT-VALIDATION-TIMEOUT-MISMATCH',
                    'medium',
                    'issue',
                    [`${hikariPrefix}validation-timeout`, `${hikariPrefix}connection-timeout`],
                    `validation-timeout of ${validationTimeout}ms is out of range`,
                    'HikariCP requires validation-timeout >= 250ms and lower than connection-timeout; otherwise connections are validated too aggressively or never fail fast.',
                    'Set validation-timeout to 5000ms (or at least 250ms and below connection-timeout).',
                ),
            );
        }
        if (server === 'tomcat') {
            const effectiveMaxConnections = maxConnections ?? 8192;
            const ratio = effectiveMaxConnections / Math.max(1, effectiveMax);
            if (ratio > 50) {
                findings.push(
                    finding(
                        'VT-TOMCAT-MAX-CONNECTIONS-RATIO',
                        'low',
                        'attention',
                        ['server.tomcat.max-connections', `${hikariPrefix}maximum-pool-size`],
                        `Up to ${effectiveMaxConnections} concurrent connections can contend for ${effectiveMax} JDBC connection(s)`,
                        `Tomcat accepts ${effectiveMaxConnections} connections${maxConnections === null ? ' (default)' : ''}; with virtual threads each request can hold a thread waiting on the pool, a ${Math.round(ratio)}:1 ratio that turns any JDBC slowdown into a broad stall.`,
                        'Add a bulkhead (Semaphore or resilience4j Bulkhead) around JDBC-heavy endpoints, or lower server.tomcat.max-connections to a value proportional to the pool.',
                    ),
                );
            }
        }
    } else if (vtEnabled && !datasourceConfigured) {
        findings.push(
            finding(
                'VT-DATASOURCE-ABSENT',
                'info',
                'attention',
                ['spring.datasource'],
                'No spring.datasource.* configuration found',
                'HikariCP sizing checks were skipped. If the datasource comes from externalised config or a bound service, apply the pool-sizing formula there.',
                'Pass datasourceExpected=true to force the pool checks, or add spring.datasource.hikari.* keys.',
            ),
        );
    }

    // 6. JDK pinning reminder
    if (vtEnabled) {
        if (javaVersion < SB4_FACTS.java.jep491FixedIn) {
            findings.push(
                finding(
                    'VT-JAVA-PRE-491',
                    'low',
                    'attention',
                    ['spring.threads.virtual.enabled'],
                    `Java ${javaVersion}: synchronized blocks still pin virtual threads`,
                    `JEP 491 landed in JDK ${SB4_FACTS.java.jep491FixedIn}. On JDK ${javaVersion} a virtual thread that blocks inside synchronized (JDBC drivers, legacy caches, Object.wait()) pins its carrier thread and can stall the whole scheduler.`,
                    'Target Java 25 LTS; in the meantime replace synchronized around blocking calls with ReentrantLock and run the test suite with -Djdk.tracePinnedThreads=full.',
                ),
            );
        } else {
            findings.push(
                finding(
                    'VT-JDK-24-PLUS-OK',
                    'info',
                    'ok',
                    ['spring.threads.virtual.enabled'],
                    `Java ${javaVersion}: synchronized no longer pins virtual threads`,
                    `JEP 491 (JDK ${SB4_FACTS.java.jep491FixedIn}+) makes synchronized blocks safe on virtual threads; Object.wait() included.`,
                    'No action; keep an eye on third-party libraries that still use ThreadLocal-heavy designs.',
                ),
            );
        }
    }

    findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.id.localeCompare(b.id));

    const poolSizing = computePoolSizing(dbMax, instances, cpuCores);
    const suggestedPaths = buildSuggestedPaths({ vtEnabled, datasourceConfigured, maximumPoolSize, minimumIdle, connectionTimeout, poolSizing, asyncTimeout, keys });
    const suggestedYaml = suggestedPaths.length > 0 ? `# Suggested application.yml changes (merge into your file)\n${buildYamlSnippet(suggestedPaths)}\n` : '# No configuration changes suggested\n';
    const suggestedProperties = suggestedPaths.length > 0 ? `# Suggested application.properties changes (merge into your file)\n${suggestedPaths.map(([k, v]) => `${k}=${v}`).join('\n')}\n` : '# No configuration changes suggested\n';

    const formulas = [
        `HikariCP starting point (single instance, mixed workload): connections = cpu_cores * 2 + effective_spindle_count -> ${cpuCores} * 2 + 1 = ${poolSizing.cpuBasedCeiling}`,
        `Database bound: sum(maximum-pool-size across all ${instances} instance(s)) <= ${dbMax} * 0.8 = ${Math.floor(dbMax * 0.8)} (20% headroom for migrations, admin tools, other services)`,
        'Demand bound (Little\'s law): required connections ~= requests_per_second * average_query_latency_seconds; if this exceeds the database bound, add caching or bulkheads rather than connections',
        `With virtual threads the servlet pool is no longer the limiter; the pool size you set is the real concurrency limit for JDBC work (recommended here: ${poolSizing.recommendedMaximumPoolSize})`,
    ];

    return {
        format,
        virtualThreadsEnabled: vtEnabled,
        detected: {
            server,
            datasourceConfigured,
            hikari: { maximumPoolSize, minimumIdle, connectionTimeoutMs: connectionTimeout, validationTimeoutMs: validationTimeout, allowPoolSuspension },
            tomcat: { maxConnections, threadsMax },
            asyncRequestTimeoutMs: asyncTimeout,
        },
        findings,
        poolSizing,
        suggestedYaml,
        suggestedProperties,
        formulas,
        keyCount: keys.size,
    };
}

function computePoolSizing(dbMax: number, instances: number, cpuCores: number): PoolSizing {
    const cpuBasedCeiling = cpuCores * 2 + 1;
    const dbBasedCeiling = Math.max(1, Math.floor((dbMax * 0.8) / instances));
    const recommended = Math.max(1, Math.min(cpuBasedCeiling, dbBasedCeiling, 200));
    const recommendedMinimumIdle = recommended;
    const recommendedConcurrencyLimit = Math.max(64, recommended * 4);
    return {
        formulaCpuBound: 'connections = cpu_cores * 2 + effective_spindle_count',
        formulaDbBound: 'sum(pool_size across instances) <= database max_connections * 0.8',
        cpuBasedCeiling,
        dbBasedCeiling,
        recommendedMaximumPoolSize: recommended,
        recommendedMinimumIdle,
        recommendedConcurrencyLimit,
        assumptions: [
            `${cpuCores} CPU core(s) per instance, one storage spindle (SSD counts as 1)`,
            `${dbMax} database max_connections shared by ${instances} application instance(s), 20% reserved for non-application sessions`,
            'OLTP-style short transactions; long-running reporting queries belong in a separate, small pool',
        ],
    };
}

type SuggestedPath = [string, string | number | boolean];

function buildSuggestedPaths(ctx: {
    vtEnabled: boolean;
    datasourceConfigured: boolean;
    maximumPoolSize: number | null;
    minimumIdle: number | null;
    connectionTimeout: number | null;
    poolSizing: PoolSizing;
    asyncTimeout: number | null;
    keys: Map<string, string>;
}): SuggestedPath[] {
    const paths: SuggestedPath[] = [];
    if (!ctx.vtEnabled) paths.push(['spring.threads.virtual.enabled', true]);
    if (ctx.datasourceConfigured) {
        const recommended = ctx.poolSizing.recommendedMaximumPoolSize;
        if (ctx.maximumPoolSize === null || ctx.maximumPoolSize > ctx.poolSizing.dbBasedCeiling) {
            paths.push(['spring.datasource.hikari.maximum-pool-size', recommended]);
            paths.push(['spring.datasource.hikari.minimum-idle', recommended]);
        } else if (ctx.minimumIdle === null || ctx.minimumIdle !== ctx.maximumPoolSize) {
            paths.push(['spring.datasource.hikari.minimum-idle', ctx.maximumPoolSize]);
        }
        if (ctx.connectionTimeout === null || ctx.connectionTimeout > 30_000) {
            paths.push(['spring.datasource.hikari.connection-timeout', '15000ms']);
        }
        const hikariTimeout = ctx.connectionTimeout !== null && ctx.connectionTimeout <= 30_000 ? ctx.connectionTimeout : 15_000;
        if (ctx.asyncTimeout !== null && ctx.asyncTimeout < hikariTimeout) {
            paths.push(['spring.mvc.async.request-timeout', `${Math.ceil(hikariTimeout / 1000)}s`]);
        }
    }
    if (ctx.keys.get('spring.task.execution.simple.concurrency-limit') === undefined) {
        paths.push(['spring.task.execution.simple.concurrency-limit', ctx.poolSizing.recommendedConcurrencyLimit]);
    }
    // Remove keys that should be dropped from the user's file are listed in findings; the snippet only adds/overrides.
    return paths;
}
