import { test } from 'node:test';
import assert from 'node:assert/strict';
import { COMPAT_RULES, COMPAT_RULES_COUNT, BOOT_VERSION_LINES, JAVA_VERSION_LINES, SB4_FACTS, findRuleForArtifact, ruleById, SEVERITY_ORDER } from '../dist/data/compat-rules.js';
import { analyze, analyzePomModel, analyzePomXml, detectBoot, detectJava } from '../dist/pom/analyzer.js';
import { parsePom } from '../dist/pom/parser.js';
import { POM_BOOT34, POM_BOOT35_BOM, POM_BOOT42_CLEAN, POM_MALFORMED } from './helpers.js';

const ids = (result: ReturnType<typeof analyzePomXml>, severity?: string) =>
    result.findings.filter((f) => (severity ? f.severity === severity : true)).map((f) => f.ruleId);

test('rule database is internally consistent', () => {
    assert.ok(COMPAT_RULES.length >= 50, `expected a rich rule database, got ${COMPAT_RULES.length}`);
    assert.equal(COMPAT_RULES_COUNT, COMPAT_RULES.length);
    const unique = new Set(COMPAT_RULES.map((r) => r.id));
    assert.equal(unique.size, COMPAT_RULES.length, 'rule ids must be unique');
    for (const rule of COMPAT_RULES) {
        assert.ok(rule.groupId.length > 0 && rule.artifactIds.length > 0, `${rule.id} needs coordinates`);
        assert.ok(rule.title.length > 10 && rule.detail.length > 40 && rule.action.length >= 5, `${rule.id} needs title/detail/action`);
        assert.ok(SEVERITY_ORDER.includes(rule.severity));
        if (rule.status === 'ok') assert.equal(rule.severity, 'info', `${rule.id} ok rules must be informational`);
    }
    assert.equal(SB4_FACTS.boot.ossSupportEnds['4.0'], '2026-12-31');
    assert.equal(SB4_FACTS.java.minimumRuntime, 17);
    assert.equal(SB4_FACTS.java.jep491FixedIn, 24);
    for (const line of [...BOOT_VERSION_LINES, ...JAVA_VERSION_LINES]) assert.ok(line.range.gte || line.range.lt);
});

test('findRuleForArtifact resolves version-sensitive rules', () => {
    assert.equal(findRuleForArtifact('org.springframework.boot', 'spring-boot-starter-undertow')?.id, 'STARTER-UNDERTOW-REMOVED');
    assert.equal(findRuleForArtifact('org.springframework.security', 'spring-security-core', '6.5.3')?.id, 'SECURITY-NEEDS-7');
    assert.equal(findRuleForArtifact('org.springframework.security', 'spring-security-core', '7.0.1')?.id, 'SECURITY-7-OK');
    assert.equal(findRuleForArtifact('org.springframework.security', 'spring-security-core')?.id, undefined, 'unknown version does not match a ranged rule');
    assert.equal(findRuleForArtifact('javax.servlet', 'anything-here')?.id, 'JAKARTA-SERVLET', 'wildcard artifact match');
    assert.equal(findRuleForArtifact('com.example', 'nope'), null);
    assert.equal(ruleById('JACKSON2-DATABIND')?.category, 'jackson');
});

test('negative case: Boot 3.4 + javax + Jackson 2 + Security 6 + Hibernate 5 is blocked', () => {
    const result = analyzePomXml(POM_BOOT34);
    assert.equal(result.verdict, 'blocked');
    assert.equal(result.boot.version, '3.4.1');
    assert.equal(result.boot.source, 'parent');
    assert.equal(result.java.version, 17);
    assert.equal(result.java.source, 'java.version');
    assert.ok(ids(result).includes('BOOT-LINE-PRE-35'));
    assert.ok(ids(result).includes('JAVA-LINE-17-20'));
    for (const expected of ['JAKARTA-SERVLET', 'JAKARTA-VALIDATION', 'JAKARTA-XMLBIND', 'JACKSON2-DATABIND', 'JACKSON2-DATATYPE', 'STARTER-WEB-RENAMED', 'STARTER-UNDERTOW-REMOVED', 'SECURITY-NEEDS-7', 'HIBERNATE-LEGACY-GROUPID', 'HIBERNATE-TYPES-LIBRARY', 'LOMBOK-NEEDS-11842', 'SPRING-CLOUD-NEEDS-2025-1', 'SPRINGDOC-NEEDS-3', 'COMPILER-PLUGIN-PARAMETERS', 'BOOT-PLUGIN-VERSION-MISMATCH']) {
        assert.ok(ids(result).includes(expected), `expected ${expected}`);
    }
    const jackson = result.findings.find((f) => f.ruleId === 'JACKSON2-DATABIND');
    assert.equal(jackson?.severity, 'high');
    assert.equal(jackson?.artifact, 'com.fasterxml.jackson.core:jackson-databind:2.17.0');
    assert.match(jackson?.replacement ?? '', /tools\.jackson\.core:jackson-databind/);
    const lombok = result.findings.find((f) => f.ruleId === 'LOMBOK-NEEDS-11842');
    assert.equal(lombok?.version, '1.18.30', 'interpolated property version is evaluated');
    const pluginMismatch = result.findings.find((f) => f.ruleId === 'BOOT-PLUGIN-VERSION-MISMATCH');
    assert.equal(pluginMismatch?.version, '3.3.0');
    assert.equal(result.stats.dependenciesEvaluated, 17, '16 dependencies + 1 managed BOM (plugins are evaluated separately)');
    assert.ok(result.summary.blocker >= 5, `blockers: ${result.summary.blocker}`);
    assert.ok(result.findings.every((f) => !f.ruleId.startsWith('BOOT-LINE-41')), 'no false positive for Boot 4');
    assert.match(result.nextStep, /Fix the blocker first/);
    // Sorted by severity.
    const order = ['blocker', 'high', 'medium', 'low', 'info'];
    const severities = result.findings.map((f) => f.severity);
    assert.deepEqual(severities, [...severities].sort((a, b) => order.indexOf(a) - order.indexOf(b)));
});

test('COMPILER-PARAMETERS-MISSING respects Boot parent defaults, maven.compiler.parameters and explicit plugin overrides', () => {
    // Boot parent 默认已配置 -parameters：仅声明 fork 的显式 compiler plugin 不应误报 medium。
    const bootParent = analyzePomXml(POM_BOOT34);
    assert.ok(!ids(bootParent).includes('COMPILER-PARAMETERS-MISSING'));

    // 非 Boot parent 项目：属性 maven.compiler.parameters=true 视为已满足。
    const noParent = `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><properties><java.version>25</java.version>__PROPS__</properties><build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><fork>true</fork></configuration></plugin></plugins></build></project>`;
    assert.ok(!ids(analyzePomXml(noParent.replace('__PROPS__', '<maven.compiler.parameters>true</maven.compiler.parameters>'))).includes('COMPILER-PARAMETERS-MISSING'));
    // 非 Boot parent 且未设置属性：保留 medium 发现。
    const missing = analyzePomXml(noParent.replace('__PROPS__', ''));
    const finding = missing.findings.find((f) => f.ruleId === 'COMPILER-PARAMETERS-MISSING');
    assert.equal(finding?.severity, 'medium');

    // Boot parent 下显式 <parameters>false</parameters> 覆盖默认值，仍应告警。
    const overrideFalse = analyzePomXml(POM_BOOT34.replace('<fork>true</fork>', '<fork>true</fork><parameters>false</parameters>'));
    assert.ok(ids(overrideFalse).includes('COMPILER-PARAMETERS-MISSING'));
    // 显式 <parameters>true</parameters> 满足要求。
    const overrideTrue = analyzePomXml(POM_BOOT34.replace('<fork>true</fork>', '<fork>true</fork><parameters>true</parameters>'));
    assert.ok(!ids(overrideTrue).includes('COMPILER-PARAMETERS-MISSING'));
});

test('BOM-first Boot 3.5 pom: Boot detected from the spring-boot-dependencies import, version-managed artifacts flagged for verification', () => {
    const result = analyzePomXml(POM_BOOT35_BOM);
    assert.equal(result.boot.version, '3.5.7');
    assert.equal(result.boot.source, 'bom');
    assert.equal(result.java.version, 21);
    assert.equal(result.java.source, 'java.version');
    assert.ok(ids(result).includes('BOOT-LINE-35'));
    assert.ok(ids(result).includes('JAVA-LINE-21-24'), 'pre-JDK 24 pinning reminder');
    assert.ok(ids(result).includes('SPRING-DATA-NEEDS-2025-1'));
    assert.ok(ids(result).includes('HIBERNATE-NEEDS-7'));
    assert.ok(ids(result).includes('STARTER-WEB-RENAMED'));
    assert.ok(ids(result, 'info').includes('STARTER-ACTUATOR-MODULARIZED'));
    assert.notEqual(result.verdict, 'blocked');
});

test('property-only Boot version detection (no parent, no BOM)', () => {
    const pom = parsePom(`<project><artifactId>x</artifactId><groupId>g</groupId><version>1</version>
  <properties><spring-boot.version>3.3.5</spring-boot.version></properties>
  <dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId><version>\${spring-boot.version}</version></dependency></dependencies></project>`);
    const boot = detectBoot(pom);
    assert.equal(boot.source, 'property');
    assert.equal(boot.version, '3.3.5');
    assert.equal(boot.artifact, 'org.springframework.boot:spring-boot-starter (${spring-boot.version})');
    assert.ok(ids(analyzePomModel(pom)).includes('BOOT-LINE-PRE-35'));
});

test('plugin-based and plain-dependency Boot detection', () => {
    const pluginPom = parsePom('<project><artifactId>x</artifactId><version>1</version><build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId><version>4.1.3</version></plugin></plugins></build></project>');
    assert.equal(detectBoot(pluginPom).source, 'plugin');
    assert.equal(detectBoot(pluginPom).line, '4.1');
    assert.ok(ids(analyzePomModel(pluginPom)).includes('BOOT-LINE-41-PLUS'));
    const depPom = parsePom('<project><artifactId>x</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-webmvc</artifactId><version>4.0.6</version></dependency></dependencies></project>');
    assert.equal(detectBoot(depPom).source, 'dependency');
    assert.ok(ids(analyzePomModel(depPom)).includes('BOOT-LINE-40'), 'Boot 4.0 EOL guidance');
    const none = parsePom('<project><artifactId>x</artifactId><version>1</version></project>');
    assert.equal(detectBoot(none).source, 'none');
    assert.ok(ids(analyzePomModel(none)).includes('BOOT-NOT-DETECTED'));
    assert.ok(ids(analyzePomModel(none)).includes('JAVA-NOT-DETECTED'));
});

test('Java detection falls back from properties to the compiler plugin', () => {
    const pluginOnly = parsePom('<project><artifactId>x</artifactId><version>1</version><build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>11</release></configuration></plugin></plugins></build></project>');
    assert.deepEqual(detectJava(pluginOnly), { version: 11, source: 'compiler-plugin' });
    const result = analyzePomModel(pluginOnly);
    const java = result.findings.find((f) => f.ruleId === 'JAVA-LINE-BELOW-17');
    assert.equal(java?.severity, 'blocker');
    const releaseProp = parsePom('<project><artifactId>x</artifactId><version>1</version><properties><maven.compiler.release>21</maven.compiler.release></properties></project>');
    assert.equal(detectJava(releaseProp).source, 'maven.compiler.release');
});

test('positive case: clean Boot 4.2 / Java 25 pom is ready with only informational findings', () => {
    const result = analyzePomXml(POM_BOOT42_CLEAN);
    assert.equal(result.verdict, 'ready', JSON.stringify(result.findings.filter((f) => f.severity !== 'info')));
    assert.equal(result.boot.version, '4.2.0');
    assert.equal(result.boot.line, '4.2');
    assert.equal(result.java.version, 25);
    assert.equal(result.summary.blocker + result.summary.high + result.summary.medium + result.summary.low, 0);
    for (const expected of ['BOOT-LINE-41-PLUS', 'JAVA-LINE-25-PLUS', 'STARTER-WEBMVC-OK', 'STARTER-JACKSON-OK', 'JACKSON3-OK', 'JACKSON-ANNOTATIONS-OK', 'SECURITY-7-OK', 'HIBERNATE-7-OK', 'JAKARTA-SERVLET-61-OK', 'STARTER-SECURITY-OK', 'STARTER-TEST-MOCKBEAN']) {
        assert.ok(ids(result).includes(expected), `expected ${expected}`);
    }
    assert.ok(!ids(result).includes('LOMBOK-NEEDS-11842'), 'lombok 1.18.42 satisfies the JDK 25 minimum');
    assert.equal(result.stats.parseWarnings.length, 0);
    assert.match(result.nextStep, /proceed with the Boot 4\.2/);
});

test('structured dependency list input works without XML', () => {
    const result = analyze({
        dependencies: [
            { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-web', version: '3.5.7' },
            { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-undertow' },
            { groupId: 'org.springframework.security', artifactId: 'spring-security-config', version: '6.5.1' },
            { groupId: 'org.hibernate.orm', artifactId: 'hibernate-core' },
        ],
        properties: { 'java.version': '21' },
        parent: { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-parent', version: '3.5.7' },
    });
    assert.equal(result.boot.source, 'parent');
    assert.equal(result.verdict, 'blocked');
    assert.ok(ids(result).includes('STARTER-UNDERTOW-REMOVED'));
    assert.ok(ids(result).includes('SECURITY-NEEDS-7'));
    const managed = result.findings.find((f) => f.ruleId === 'HIBERNATE-NEEDS-7');
    assert.equal(managed?.severity, 'info', 'version managed by a BOM -> verification hint only');
    assert.match(managed?.detail ?? '', /version is managed by a parent or BOM/i);
    assert.equal(managed?.version, null);
});

test('analysis is deterministic and the output is sorted the same way every run', () => {
    const a = analyzePomXml(POM_BOOT34);
    const b = analyzePomXml(POM_BOOT34);
    assert.deepEqual(a, b);
});

test('malformed pom raises PomParseError from analyze()', () => {
    assert.throws(() => analyze({ pomXml: POM_MALFORMED }), /Malformed pom\.xml/);
});
