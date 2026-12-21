import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePom, PomParseError, looksLikePom, modelFromStructured } from '../dist/pom/parser.js';
import { compareVersions, isVersionInRange, javaMajor, versionLine } from '../dist/util/versions.js';
import { POM_BOOT34, POM_BOOT35_BOM, POM_BOOT42_CLEAN, POM_MALFORMED } from './helpers.js';

test('parses a namespaced Boot 3.4 pom with parent, properties, dependencyManagement and plugins', () => {
    const pom = parsePom(POM_BOOT34);
    assert.equal(pom.groupId, 'com.example.shop');
    assert.equal(pom.artifactId, 'shop-api');
    assert.equal(pom.version, '1.4.0-SNAPSHOT');
    assert.deepEqual(pom.parent, { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-parent', version: '3.4.1', relativePath: '' });
    assert.equal(pom.properties['java.version'], '17');
    assert.equal(pom.properties['lombok.version'], '1.18.30');
    assert.equal(pom.dependencies.length, 16);
    assert.equal(pom.managedDependencies.length, 1);
    assert.equal(pom.managedDependencies[0].scope, 'import');
    assert.equal(pom.managedDependencies[0].type, 'pom');
    assert.equal(pom.plugins.length, 2);
    const compiler = pom.plugins.find((p) => p.artifactId === 'maven-compiler-plugin');
    assert.equal(compiler?.version, '3.11.0');
    assert.equal(compiler?.configuration.fork, 'true');
});

test('interpolates ${property} versions and reports unresolved placeholders as warnings', () => {
    const pom = parsePom(POM_BOOT34);
    const lombok = pom.dependencies.find((d) => d.artifactId === 'lombok');
    assert.equal(lombok?.rawVersion, '${lombok.version}');
    assert.equal(lombok?.version, '1.18.30');
    assert.equal(lombok?.versionProperty, 'lombok.version');
    const hibernateTypes = pom.dependencies.find((d) => d.artifactId === 'hibernate-types-60');
    assert.equal(hibernateTypes?.version, '2.21.1');
    const cloudBom = pom.managedDependencies[0];
    assert.equal(cloudBom.version, '2023.0.3');
    assert.equal(pom.warnings.length, 0);
});

test('chained property interpolation produces no spurious unresolved-property warning', () => {
    // 回归：第一遍属性解析的空属性表不应把 ${lib.version} 这类跨属性引用记进 warnings。
    const pom = parsePom(`<project>
  <groupId>g</groupId><artifactId>chain</artifactId><version>1</version>
  <properties>
    <lib.version>2.21.1</lib.version>
    <lib2.version>\${lib.version}</lib2.version>
  </properties>
  <dependencies>
    <dependency><groupId>com.example</groupId><artifactId>lib2</artifactId><version>\${lib2.version}</version></dependency>
  </dependencies>
</project>`);
    assert.equal(pom.properties['lib2.version'], '2.21.1');
    assert.equal(pom.dependencies[0].version, '2.21.1');
    assert.deepEqual(pom.warnings, []);
});

test('BOM-first pom: detects ${spring-boot.version} property, ${project.version} aliasing and unresolved properties', () => {
    const pom = parsePom(POM_BOOT35_BOM);
    assert.equal(pom.parent, undefined);
    assert.equal(pom.managedDependencies[0].artifactId, 'spring-boot-dependencies');
    assert.equal(pom.managedDependencies[0].version, '3.5.7');
    assert.equal(pom.properties['spring-boot.version'], '3.5.7');
    assert.equal(pom.properties['myapp.commons.version'], '2.0.0', 'project.version resolved through a chained property');
    const commons = pom.dependencies.find((d) => d.artifactId === 'commons');
    assert.equal(commons?.version, '2.0.0');
    assert.deepEqual(pom.warnings, ['Unresolved property ${does.not.exist}'], 'only genuinely unresolved properties are reported');
    assert.equal(pom.properties['unresolved.thing'], '${does.not.exist}');
    assert.deepEqual(pom.modules, ['service-core', 'service-web']);
    const starterWeb = pom.dependencies.find((d) => d.artifactId === 'spring-boot-starter-web');
    assert.equal(starterWeb?.version, '3.5.7');
    assert.equal(starterWeb?.versionProperty, 'spring-boot.version');
});

test('inherits groupId and version from <parent> when the project omits them', () => {
    const pom = parsePom(POM_BOOT42_CLEAN);
    assert.equal(pom.groupId, 'com.example');
    assert.equal(pom.version, '1.0.0');
    assert.equal(pom.dependencies.length, 12);
});

test('clean Boot 4.2 pom parses every artifact with its declared version', () => {
    const pom = parsePom(POM_BOOT42_CLEAN);
    const byArtifact = Object.fromEntries(pom.dependencies.map((d) => [d.artifactId, d]));
    assert.equal(byArtifact['spring-boot-starter-webmvc'].version, undefined, 'version managed by the parent');
    assert.equal(byArtifact['jackson-databind'].groupId, 'tools.jackson.core');
    assert.equal(byArtifact['jackson-databind'].version, '3.0.3');
    assert.equal(byArtifact['lombok'].optional, true);
});

test('rejects malformed XML with a typed PomParseError carrying line information', () => {
    assert.throws(() => parsePom(POM_MALFORMED), (error: unknown) => {
        assert.ok(error instanceof PomParseError);
        assert.equal(error.code, 'POM_PARSE_ERROR');
        assert.match(error.message, /Malformed pom\.xml/);
        assert.ok(error.detail.line >= 1);
        return true;
    });
    assert.throws(() => parsePom(''), PomParseError);
    assert.throws(() => parsePom('<project><artifactId>x</artifactId>'), PomParseError);
    assert.throws(() => parsePom('<foo/>'), PomParseError);
});

test('looksLikePom distinguishes pom text from other inputs', () => {
    assert.equal(looksLikePom(POM_BOOT34), true);
    assert.equal(looksLikePom('spring:\n  application:\n    name: x\n'), false);
});

test('modelFromStructured builds a PomModel from a GAV list', () => {
    const model = modelFromStructured({
        dependencies: [{ groupId: 'javax.servlet', artifactId: 'javax.servlet-api', version: '4.0.1' }],
        properties: { 'java.version': 21 },
        parent: { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-parent', version: '3.5.7' },
    });
    assert.equal(model.dependencies.length, 1);
    assert.equal(model.dependencies[0].version, '4.0.1');
    assert.equal(model.properties['java.version'], '21');
    assert.equal(model.parent?.version, '3.5.7');
});

test('Maven version comparison handles lines, snapshots and qualifiers', () => {
    assert.equal(compareVersions('3.5.7', '3.5.0'), 1);
    assert.equal(compareVersions('4.0.0', '3.5.7'), 1);
    assert.equal(compareVersions('2025.1.0', '2024.0.0'), 1);
    assert.equal(compareVersions('1.18.42', '1.18.4'), 1, 'numeric segments, not string compare');
    assert.equal(compareVersions('4.0.0-SNAPSHOT', '4.0.0'), -1);
    assert.equal(compareVersions('7.1.0.Final', '7.1.0'), 0);
    assert.equal(compareVersions('3.0.0-M1', '3.0.0-RC2'), -1);
    assert.equal(compareVersions('6.1.0', '6.1.0.RELEASE'), 0);
    assert.equal(compareVersions('not-a-version', '1.0'), null);
    assert.equal(isVersionInRange('3.5.7', { gte: '3.5.0', lt: '4.0.0' }), true);
    assert.equal(isVersionInRange('4.0.0', { gte: '3.5.0', lt: '4.0.0' }), false);
    assert.equal(isVersionInRange(null, { gte: '3.5.0' }), null);
    assert.equal(javaMajor('1.8'), 8);
    assert.equal(javaMajor('17'), 17);
    assert.equal(versionLine('4.0.3'), '4.0');
    assert.equal(versionLine('5'), '5.0');
});
