import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkVirtualThreadConfig, detectFormat, normalizeKey, parsePropertiesConfig, parseYamlConfig, toMillis } from '../dist/vt/checker.js';
import { VT_EXHAUSTION_YML, VT_NOT_ENABLED_YML, VT_PROPERTIES, VT_TUNED_YML } from './helpers.js';

const ids = (r: ReturnType<typeof checkVirtualThreadConfig>, status?: string) => r.findings.filter((f) => (status ? f.status === status : true)).map((f) => f.id);

test('exhaustion YAML: virtual threads enabled with limits in the wrong places', () => {
    const r = checkVirtualThreadConfig({ config: VT_EXHAUSTION_YML, dbMaxConnections: 100, appInstanceCount: 1, cpuCores: 8, javaVersion: 21 });
    assert.equal(r.format, 'yaml');
    assert.equal(r.virtualThreadsEnabled, true);
    assert.equal(r.detected.server, 'tomcat');
    assert.equal(r.detected.hikari.maximumPoolSize, null);
    assert.equal(r.detected.hikari.connectionTimeoutMs, 60_000);
    assert.equal(r.detected.tomcat.threadsMax, 200);
    assert.equal(r.detected.tomcat.maxConnections, 8192);
    assert.equal(r.detected.asyncRequestTimeoutMs, 5000);
    for (const expected of ['VT-HIKARI-POOL-UNSET', 'VT-TOMCAT-THREADS-IGNORED', 'VT-TASK-EXEC-POOL-IGNORED', 'VT-ASYNC-NO-LIMIT', 'VT-HIKARI-TIMEOUT-LONG', 'VT-ASYNC-TIMEOUT-MISMATCH', 'VT-HIKARI-POOL-SUSPENSION', 'VT-TOMCAT-MAX-CONNECTIONS-RATIO', 'VT-JAVA-PRE-491']) {
        assert.ok(ids(r).includes(expected), `expected ${expected}`);
    }
    assert.equal(r.findings.find((f) => f.id === 'VT-HIKARI-POOL-UNSET')?.severity, 'high');
    // 锁定 HikariCP 默认池 10 的计算口径（变异 ?? 10 -> ?? 20 时必须失败）。
    const ratio = r.findings.find((f) => f.id === 'VT-TOMCAT-MAX-CONNECTIONS-RATIO');
    assert.ok(ratio, 'expected VT-TOMCAT-MAX-CONNECTIONS-RATIO');
    assert.match(ratio.title, /8192 concurrent connections can contend for 10 JDBC connection\(s\)/);
    assert.match(ratio.detail, /Tomcat accepts 8192 connections;.*819:1 ratio/);
    assert.equal(r.poolSizing.recommendedMaximumPoolSize, 17, '8 cores * 2 + 1 = 17, db ceiling 80');
    assert.equal(r.poolSizing.dbBasedCeiling, 80);
    assert.equal(r.poolSizing.recommendedConcurrencyLimit, 68);
    assert.match(r.suggestedYaml, /maximum-pool-size: 17/);
    assert.match(r.suggestedYaml, /minimum-idle: 17/);
    assert.match(r.suggestedYaml, /connection-timeout: "?15000ms"?/);
    assert.match(r.suggestedYaml, /request-timeout: "?15s"?/);
    assert.match(r.suggestedYaml, /concurrency-limit: 68/);
    assert.match(r.suggestedProperties, /spring\.datasource\.hikari\.maximum-pool-size=17/);
    assert.ok(r.formulas.length >= 3);
    // severity ordering
    const order = ['blocker', 'high', 'medium', 'low', 'info'];
    const severities = r.findings.map((f) => f.severity);
    assert.deepEqual(severities, [...severities].sort((a, b) => order.indexOf(a) - order.indexOf(b)));
});

test('tuned YAML: fixed-size pool, bounded @Async, Java 25 — no issues', () => {
    const r = checkVirtualThreadConfig({ config: VT_TUNED_YML, dbMaxConnections: 100, appInstanceCount: 1, cpuCores: 8, javaVersion: 25 });
    assert.equal(r.virtualThreadsEnabled, true);
    assert.equal(r.detected.hikari.maximumPoolSize, 20);
    assert.equal(r.detected.hikari.minimumIdle, 20);
    assert.deepEqual(ids(r, 'issue'), []);
    assert.deepEqual(ids(r, 'attention'), []);
    for (const expected of ['VT-ENABLED-OK', 'VT-HIKARI-FIXED-SIZE-OK', 'VT-JDK-24-PLUS-OK']) assert.ok(ids(r).includes(expected), expected);
    assert.ok(!ids(r).includes('VT-ASYNC-NO-LIMIT'), 'concurrency-limit present');
    assert.ok(!ids(r).includes('VT-TOMCAT-MAX-CONNECTIONS-RATIO'), '400 connections / 20 pool = 20:1');
    assert.match(r.suggestedYaml, /No configuration changes suggested/);
});

test('properties format: pool larger than the shared database budget', () => {
    const r = checkVirtualThreadConfig({ config: VT_PROPERTIES, dbMaxConnections: 100, appInstanceCount: 2, cpuCores: 4, javaVersion: 25 });
    assert.equal(r.format, 'properties');
    assert.equal(r.virtualThreadsEnabled, true);
    assert.equal(r.detected.server, 'none');
    assert.equal(r.detected.hikari.maximumPoolSize, 150);
    assert.equal(r.detected.hikari.connectionTimeoutMs, 45_000);
    assert.ok(ids(r).includes('VT-HIKARI-POOL-DB-CEILING'), '150 x 2 instances > 100');
    assert.ok(ids(r).includes('VT-HIKARI-TIMEOUT-LONG'));
    assert.ok(ids(r).includes('VT-ASYNC-TIMEOUT-MISMATCH'), 'async 10s < hikari 45s');
    assert.equal(r.poolSizing.dbBasedCeiling, 40, 'floor(100 * 0.8 / 2)');
    assert.equal(r.poolSizing.recommendedMaximumPoolSize, 9, 'min(4*2+1, 40)');
    assert.match(r.suggestedProperties, /spring\.datasource\.hikari\.maximum-pool-size=9/);
    assert.match(r.suggestedYaml, /maximum-pool-size: 9/);
});

test('minimum-idle greater than maximum-pool-size is a high finding', () => {
    const r = checkVirtualThreadConfig({ config: 'spring.threads.virtual.enabled=true\nspring.datasource.url=jdbc:h2:mem:x\nspring.datasource.hikari.maximum-pool-size=5\nspring.datasource.hikari.minimum-idle=10\n' });
    assert.ok(ids(r).includes('VT-HIKARI-MIN-IDLE-INVALID'));
});

test('Undertow keys are a blocker regardless of the virtual thread switch', () => {
    const r = checkVirtualThreadConfig({ config: 'server:\n  undertow:\n    threads:\n      io: 4\n      worker: 64\nspring:\n  threads:\n    virtual:\n      enabled: true\n' });
    assert.equal(r.detected.server, 'undertow');
    const undertow = r.findings.find((f) => f.id === 'VT-UNDERTOW-REMOVED');
    assert.equal(undertow?.severity, 'blocker');
    assert.ok(undertow?.keys.every((k) => k.startsWith('server.undertow.')));
});

test('virtual threads disabled: container thread pool findings are not raised', () => {
    const r = checkVirtualThreadConfig({ config: VT_NOT_ENABLED_YML });
    assert.equal(r.virtualThreadsEnabled, false);
    assert.ok(ids(r).includes('VT-NOT-ENABLED'));
    assert.ok(!ids(r).includes('VT-TOMCAT-THREADS-IGNORED'));
    assert.ok(!ids(r).includes('VT-HIKARI-POOL-UNSET'));
    assert.match(r.suggestedYaml, /spring\.threads\.virtual\.enabled: true|enabled: true/);
});

test('Jetty thread keys are ignored under virtual threads', () => {
    const r = checkVirtualThreadConfig({ config: 'spring.threads.virtual.enabled=true\nserver.jetty.threads.max=200\nserver.jetty.threads.min=10\n' });
    assert.equal(r.detected.server, 'jetty');
    assert.ok(ids(r).includes('VT-JETTY-THREADS-IGNORED'));
    assert.ok(ids(r).includes('VT-DATASOURCE-ABSENT'));
});

test('datasourceExpected forces pool checks when datasource keys live elsewhere', () => {
    const r = checkVirtualThreadConfig({ config: 'spring.threads.virtual.enabled=true\n', datasourceExpected: true });
    assert.ok(ids(r).includes('VT-HIKARI-POOL-UNSET'));
    assert.ok(!ids(r).includes('VT-DATASOURCE-ABSENT'));
});

test('multi-document YAML (profiles) is merged and camelCase/underscore keys are normalised', () => {
    const r = checkVirtualThreadConfig({ config: 'spring:\n  threads:\n    virtual:\n      enabled: true\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\n  datasource:\n    hikari:\n      maximumPoolSize: 30\n      minimum-idle: 30\n' });
    assert.equal(r.detected.hikari.maximumPoolSize, 30);
    assert.ok(ids(r).includes('VT-HIKARI-FIXED-SIZE-OK'));
    assert.equal(normalizeKey('spring.datasource.hikari.maximumPoolSize'), 'spring.datasource.hikari.maximum-pool-size');
    assert.equal(normalizeKey('server[0].tomcat_threads_max'), 'server.0.tomcat-threads-max');
});

test('format detection, duration parsing and malformed input', () => {
    assert.equal(detectFormat(VT_PROPERTIES), 'properties');
    assert.equal(detectFormat(VT_EXHAUSTION_YML), 'yaml');
    assert.equal(detectFormat('spring.threads.virtual.enabled=true'), 'properties');
    assert.equal(toMillis('15000'), 15_000);
    assert.equal(toMillis('5s'), 5_000);
    assert.equal(toMillis('2m'), 120_000);
    assert.equal(toMillis('500ms'), 500);
    assert.equal(toMillis('PT30S'), 30_000);
    assert.equal(toMillis('bogus'), null);
    const props = parsePropertiesConfig('a.b=1\nc.d : x\\y\n# comment\n!also comment\n');
    assert.equal(props.keys.get('a.b'), '1');
    assert.equal(props.keys.get('c.d'), 'x\\y');
    assert.equal(props.warnings.length, 0);
    assert.throws(() => parseYamlConfig('a: [unclosed'), /Invalid YAML/);
    assert.throws(() => checkVirtualThreadConfig({ config: 'just some text\n' }), /Invalid YAML|mapping/);
    assert.throws(() => checkVirtualThreadConfig({ config: '# only a comment\n', format: 'yaml' }), /No configuration keys/);
});
