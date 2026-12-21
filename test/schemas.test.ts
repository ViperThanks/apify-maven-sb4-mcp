import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AnalyzeInputSchema, EstimateInputSchema } from '../dist/schemas.js';

test('AnalyzeInputSchema rejects pomXml + dependencies with an accurate message', () => {
    // 回归：pomXml 与 dependencies 同给必须拒绝，报错文案不得误导为 pomXml 优先。
    const parsed = AnalyzeInputSchema.safeParse({
        pomXml: '<project><artifactId>x</artifactId></project>',
        dependencies: [{ groupId: 'g', artifactId: 'a' }],
    });
    assert.equal(parsed.success, false);
    if (parsed.success) return;
    const messages = parsed.error.issues.map((issue) => issue.message);
    assert.ok(messages.some((message) => /cannot be combined/.test(message)));
    assert.ok(!messages.some((message) => /takes precedence/.test(message)), 'rejection must not claim pomXml is used');
});

test('EstimateInputSchema requires at least one estimate basis and rejects conflicting pomXml + dependencies', () => {
    // 回归：空输入曾通过校验并以空依据返回默认估值；schema 文案也曾误导为 pomXml 优先。
    const empty = EstimateInputSchema.safeParse({});
    assert.equal(empty.success, false);
    if (!empty.success) {
        assert.ok(empty.error.issues.some((issue) => /Provide pomXml, a non-empty dependencies\[\] list, or findingCounts/.test(issue.message)));
    }

    const conflict = EstimateInputSchema.safeParse({
        pomXml: '<project><artifactId>x</artifactId></project>',
        dependencies: [{ groupId: 'g', artifactId: 'a' }],
    });
    assert.equal(conflict.success, false);
    if (!conflict.success) {
        assert.ok(conflict.error.issues.some((issue) => /cannot be combined/.test(issue.message)));
        assert.ok(!conflict.error.issues.some((issue) => /takes precedence/.test(issue.message)));
    }

    assert.equal(EstimateInputSchema.safeParse({ findingCounts: { high: 1 } }).success, true);
    // 显式 counts 与 pomXml 同给时允许通过，由 estimator 按 finding-counts 口径处理。
    assert.equal(EstimateInputSchema.safeParse({ pomXml: '<project><artifactId>x</artifactId></project>', findingCounts: { high: 1 } }).success, true);

    // 与 AnalyzeInputSchema 对齐：parent.version 必填。
    const missingParentVersion = EstimateInputSchema.safeParse({
        dependencies: [{ groupId: 'g', artifactId: 'a' }],
        parent: { groupId: 'org.springframework.boot', artifactId: 'spring-boot-starter-parent' },
    });
    assert.equal(missingParentVersion.success, false);
});
