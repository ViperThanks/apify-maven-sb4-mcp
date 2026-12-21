import { test } from 'node:test';
import assert from 'node:assert/strict';
import { estimateMigrationEffort } from '../dist/estimate/estimator.js';
import { POM_BOOT34, POM_BOOT35_BOM, POM_BOOT42_CLEAN } from './helpers.js';

test('finding-counts input produces the documented deterministic numbers', () => {
    const r = estimateMigrationEffort({ findingCounts: { blocker: 2, high: 3 }, moduleCount: 1, testCoverageLevel: 'low', teamSize: 2 });
    assert.equal(r.inputs.basis, 'finding-counts');
    assert.deepEqual(r.inputs.findingCounts, { blocker: 2, high: 3, medium: 0, low: 0, info: 0 });
    // 3 base + (2*1.5 + 3*1.0) findings + 2.5 regression = 11.5 ; x1.4 low coverage = 16.1
    assert.equal(r.personDays.expected, 16.1);
    assert.equal(r.personDays.low, 12.9);
    assert.equal(r.personDays.high, 20.9);
    assert.equal(r.personDays.breakdown.length, 3);
    assert.equal(r.risk.score, 61, '30 blocker + 21 high + 10 low coverage');
    assert.equal(r.risk.level, 'critical');
    assert.equal(r.wavePlan.length, 4, 'no prep wave without a Boot/Java starting point');
    assert.equal(r.wavePlan[0].index, 0);
    assert.ok(r.verificationChecklist.length >= 9);
    assert.ok(r.verificationChecklist[0].includes('2 blocker'));
    assert.equal(r.calendar.elapsedWeeks.expected, 1.9, '16.1 d x 1.15 coordination / 2 engineers / 5 days');
    assert.deepEqual(r.inputs, { moduleCount: 1, testCoverageLevel: 'low', teamSize: 2, targetBootLine: '4.2', findingCounts: { blocker: 2, high: 3, medium: 0, low: 0, info: 0 }, bootVersion: null, javaVersion: null, basis: 'finding-counts' });
});

test('explicit findingCounts takes precedence over pomXml and never parses the POM', () => {
    // 回归：显式 counts 与 pomXml 同给时不得解析 pom、不得静默丢弃 counts，basis 必须标 finding-counts。
    const withBrokenPom = estimateMigrationEffort({ pomXml: '<project><broken', findingCounts: { blocker: 1 } });
    assert.equal(withBrokenPom.inputs.basis, 'finding-counts');
    assert.deepEqual(withBrokenPom.inputs.findingCounts, { blocker: 1, high: 0, medium: 0, low: 0, info: 0 });
    assert.equal(withBrokenPom.analysis, undefined);
    assert.equal(withBrokenPom.risk.score, 15 + 8, 'blocker 15 + unknown coverage 8');

    const blockerPom = estimateMigrationEffort({ pomXml: POM_BOOT34, findingCounts: { high: 2 } });
    assert.equal(blockerPom.inputs.basis, 'finding-counts');
    assert.equal(blockerPom.inputs.findingCounts.blocker, 0, 'POM findings are not silently merged or preferred');
    assert.equal(blockerPom.inputs.findingCounts.high, 2);
});

test('identical inputs produce identical output', () => {
    const a = estimateMigrationEffort({ pomXml: POM_BOOT34, moduleCount: 6, testCoverageLevel: 'medium', teamSize: 3 });
    const b = estimateMigrationEffort({ pomXml: POM_BOOT34, moduleCount: 6, testCoverageLevel: 'medium', teamSize: 3 });
    assert.deepEqual(a, b);
    assert.equal(JSON.stringify(a).includes('"analysis"'), true, 'analysis object is attached for callers that need the findings');
});

test('pom-based estimate detects the Boot 3.4 starting point and adds the preparation wave', () => {
    const r = estimateMigrationEffort({ pomXml: POM_BOOT34, moduleCount: 3, testCoverageLevel: 'medium' });
    assert.equal(r.inputs.basis, 'pom');
    assert.equal(r.inputs.bootVersion, '3.4.1');
    assert.equal(r.inputs.javaVersion, 17);
    assert.equal(r.inputs.findingCounts.blocker, r.analysis?.summary.blocker);
    assert.equal(r.wavePlan.length, 5);
    assert.equal(r.wavePlan[0].name, 'Wave 0 — Preparation');
    assert.ok(r.wavePlan[0].focus.some((f) => f.includes('3.5')));
    assert.ok(r.wavePlan[0].focus.some((f) => f.includes('Java 17')));
    assert.ok(r.personDays.breakdown.some((b) => b.item.startsWith('Pre-upgrade to Boot 3.5')));
    assert.ok(r.personDays.breakdown.some((b) => b.item.includes('toolchain bump')));
    assert.ok(r.verificationChecklist.some((c) => c.includes('Intermediate Boot 3.5')));
    assert.equal(r.risk.level, 'critical');
    assert.ok(r.risk.score <= 100);
});

test('modules multiply the remediation effort with a 60% reuse factor', () => {
    const one = estimateMigrationEffort({ findingCounts: { high: 4 }, moduleCount: 1, testCoverageLevel: 'high' });
    const four = estimateMigrationEffort({ findingCounts: { high: 4 }, moduleCount: 4, testCoverageLevel: 'high' });
    assert.ok(four.personDays.expected > one.personDays.expected * 2);
    assert.equal(one.personDays.expected, 9.5, '3 base + 4 findings + 2.5 regression');
    assert.equal(four.personDays.expected, 27.2, '12 base + 4 findings x (1 + 3 x 0.6) + 4 regression = 27.2');
});

test('test coverage moves the estimate and the risk score in the expected direction', () => {
    const high = estimateMigrationEffort({ pomXml: POM_BOOT35_BOM, testCoverageLevel: 'high' });
    const none = estimateMigrationEffort({ pomXml: POM_BOOT35_BOM, testCoverageLevel: 'none' });
    assert.ok(none.personDays.expected > high.personDays.expected);
    assert.ok(none.risk.score > high.risk.score);
    assert.equal(high.inputs.javaVersion, 21);
    assert.equal(high.wavePlan.length, 4, 'Java 21 and Boot 3.5 need no preparation wave');
});

test('a clean Boot 4.2 pom yields the minimum baseline estimate with a low risk level', () => {
    const r = estimateMigrationEffort({ pomXml: POM_BOOT42_CLEAN, testCoverageLevel: 'high' });
    assert.equal(r.inputs.basis, 'pom');
    assert.equal(r.inputs.findingCounts.blocker + r.inputs.findingCounts.high, 0);
    assert.equal(r.risk.score, 0);
    assert.equal(r.risk.level, 'low');
    assert.equal(r.wavePlan.length, 4);
    assert.equal(r.personDays.expected, 5.5, '3 baseline + 2.5 regression, coverage multiplier 1.0');
});

test('dependency-list input and defaults', () => {
    const r = estimateMigrationEffort({ dependencies: [{ groupId: 'javax.servlet', artifactId: 'javax.servlet-api', version: '4.0.1' }], properties: { 'java.version': 11 }, targetBootLine: '4.1' });
    assert.equal(r.inputs.basis, 'dependencies');
    assert.equal(r.inputs.targetBootLine, '4.1');
    assert.equal(r.inputs.findingCounts.blocker, 2, 'javax.servlet-api + Java 11 below the Boot 4 baseline');
    assert.equal(r.inputs.javaVersion, 11);
    assert.equal(r.inputs.testCoverageLevel, 'unknown');
    assert.equal(r.inputs.teamSize, 2);
    assert.equal(r.inputs.moduleCount, 1);
    const d = estimateMigrationEffort({});
    assert.equal(d.inputs.basis, 'defaults');
    assert.equal(d.personDays.expected, 7.2, '(3 + 2.5) x 1.3 unknown coverage');
    assert.equal(d.risk.score, 8, 'unknown coverage adds 8 points');
});
