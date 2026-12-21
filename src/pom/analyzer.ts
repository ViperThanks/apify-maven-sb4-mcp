/**
 * Compatibility rules engine: evaluates a {@link PomModel} (or a bare dependency list) against
 * the built-in rule database and produces deterministic, ranked findings.
 */

import {
    BOOT_VERSION_LINES,
    COMPAT_RULES_COUNT,
    JAVA_VERSION_LINES,
    rulesForGroup,
    type CompatRule,
    type RuleCategory,
    type RuleStatus,
    type Severity,
} from '../data/compat-rules.js';
import { modelFromStructured, parsePom, type Dependency, type Gav, type PomModel } from './parser.js';
import { compareVersions, isVersionInRange, javaMajor, versionLine, type VersionRange } from '../util/versions.js';

export interface Finding {
    ruleId: string;
    category: RuleCategory;
    severity: Severity;
    status: RuleStatus;
    /** `groupId:artifactId` (plus `:version` when known) of the matched artifact. */
    artifact?: string;
    version?: string | null;
    title: string;
    detail: string;
    action: string;
    replacement?: string;
    refs?: string[];
}

export type BootVersionSource = 'parent' | 'bom' | 'property' | 'plugin' | 'dependency' | 'none';

export interface BootDetection {
    version: string | null;
    line: string | null;
    source: BootVersionSource;
    artifact?: string;
}

export interface JavaDetection {
    version: number | null;
    source: 'java.version' | 'maven.compiler.release' | 'maven.compiler.source' | 'compiler-plugin' | 'none';
}

export type Verdict = 'ready' | 'needs-work' | 'blocked';

export interface AnalyzeInput {
    pomXml?: string;
    dependencies?: Array<{ groupId: string; artifactId: string; version?: string; scope?: string }>;
    properties?: Record<string, string | number>;
    parent?: Gav;
    /** Boot line the project should land on; only affects guidance text. */
    targetBootLine?: string;
}

export interface AnalysisResult {
    verdict: Verdict;
    boot: BootDetection;
    java: JavaDetection;
    targetBootLine: string;
    summary: Record<Severity, number>;
    totalFindings: number;
    findings: Finding[];
    stats: {
        dependenciesEvaluated: number;
        rulesInDatabase: number;
        properties: number;
        modules: number;
        parseWarnings: string[];
    };
    /** Short, human-readable next step derived from the highest-severity finding. */
    nextStep: string;
}

const SEVERITY_INDEX: Record<Severity, number> = { blocker: 0, high: 1, medium: 2, low: 3, info: 4 };

export const BOOT_PARENT_ARTIFACT = 'spring-boot-starter-parent';
export const BOOT_BOM_ARTIFACT = 'spring-boot-dependencies';
export const BOOT_GROUP = 'org.springframework.boot';

function emptySummary(): Record<Severity, number> {
    return { blocker: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function findingFromRule(rule: CompatRule, artifact: string | undefined, version: string | null | undefined): Finding {
    const item: Finding = {
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        status: rule.status,
        title: rule.title,
        detail: rule.detail,
        action: rule.action,
    };
    if (artifact) item.artifact = version ? `${artifact}:${version}` : artifact;
    item.version = version ?? null;
    if (rule.replacement) item.replacement = rule.replacement.gav + (rule.replacement.minVersion ? ` (>= ${rule.replacement.minVersion})` : '');
    if (rule.refs && rule.refs.length > 0) item.refs = [...rule.refs];
    return item;
}

function lineFinding(line: (typeof BOOT_VERSION_LINES)[number], artifact: string, version: string): Finding {
    return {
        ruleId: line.id,
        category: line.category,
        severity: line.severity,
        status: line.status,
        artifact: `${artifact}:${version}`,
        version,
        title: line.title,
        detail: line.detail,
        action: line.action,
    };
}

function javaLineFinding(line: (typeof JAVA_VERSION_LINES)[number], source: string, version: number): Finding {
    return {
        ruleId: line.id,
        category: 'java',
        severity: line.severity,
        status: line.status,
        artifact: source,
        version: String(version),
        title: line.title,
        detail: line.detail,
        action: line.action,
    };
}

function firstMatchingLine<T extends { range: VersionRange }>(lines: readonly T[], version: string): T | null {
    for (const line of lines) {
        if (isVersionInRange(version, line.range) === true) return line;
    }
    return null;
}

// ── detection ─────────────────────────────────────────────────────────────────────────────────────────────────

export function detectBoot(pom: PomModel): BootDetection {
    const parent = pom.parent;
    if (parent?.artifactId === BOOT_PARENT_ARTIFACT && parent.groupId === BOOT_GROUP && parent.version) {
        return { version: parent.version, line: versionLine(parent.version), source: 'parent', artifact: `${parent.groupId}:${parent.artifactId}` };
    }
    const bom = pom.managedDependencies.find(
        (dep) => dep.groupId === BOOT_GROUP && dep.artifactId === BOOT_BOM_ARTIFACT && (dep.scope === 'import' || dep.scope === undefined),
    );
    if (bom?.version) {
        return { version: bom.version, line: versionLine(bom.version), source: 'bom', artifact: `${bom.groupId}:${bom.artifactId}` };
    }
    const fromProperty = pom.dependencies.find(
        (dep) => dep.groupId === BOOT_GROUP && dep.versionProperty && pom.properties[dep.versionProperty] !== undefined && dep.version,
    );
    if (fromProperty?.version) {
        return {
            version: fromProperty.version,
            line: versionLine(fromProperty.version),
            source: 'property',
            artifact: `${fromProperty.groupId}:${fromProperty.artifactId} (\${${fromProperty.versionProperty}})`,
        };
    }
    const plugin = pom.plugins.find((p) => p.groupId === BOOT_GROUP && p.artifactId === 'spring-boot-maven-plugin' && p.version && !p.version.includes('${'));
    if (plugin?.version) {
        return { version: plugin.version, line: versionLine(plugin.version), source: 'plugin', artifact: `${plugin.groupId}:${plugin.artifactId}` };
    }
    const dependency = pom.dependencies.find((dep) => dep.groupId === BOOT_GROUP && dep.version && !dep.version.includes('${') && !dep.artifactId.startsWith('spring-boot-starter-parent'));
    if (dependency?.version) {
        return { version: dependency.version, line: versionLine(dependency.version), source: 'dependency', artifact: `${dependency.groupId}:${dependency.artifactId}` };
    }
    return { version: null, line: null, source: 'none' };
}

export function detectJava(pom: PomModel): JavaDetection {
    const props = pom.properties;
    const candidates: Array<[JavaDetection['source'], string | undefined]> = [
        ['java.version', props['java.version']],
        ['maven.compiler.release', props['maven.compiler.release']],
        ['maven.compiler.source', props['maven.compiler.source']],
    ];
    for (const [source, raw] of candidates) {
        const major = javaMajor(raw);
        if (major !== null) return { version: major, source };
    }
    for (const plugin of pom.plugins) {
        if (plugin.artifactId !== 'maven-compiler-plugin') continue;
        for (const key of ['release', 'source', 'target']) {
            const value = plugin.configuration[key];
            if (typeof value === 'string') {
                const major = javaMajor(value);
                if (major !== null) return { version: major, source: 'compiler-plugin' };
            }
        }
    }
    return { version: null, source: 'none' };
}

// ── evaluation ────────────────────────────────────────────────────────────────────────────────────────────────

function evaluateDependency(dep: Dependency, findings: Finding[]): void {
    for (const rule of rulesForGroup(dep.groupId)) {
        if (!rule.artifactIds.includes('*') && !rule.artifactIds.includes(artifactIdOf(dep))) continue;
        const artifact = `${dep.groupId}:${dep.artifactId}`;
        const version = dep.version && !dep.version.includes('${') ? dep.version : null;

        if (rule.range) {
            if (version) {
                if (isVersionInRange(version, rule.range) === true) findings.push(findingFromRule(rule, artifact, version));
                continue;
            }
            // Version managed elsewhere (parent/BOM) — only surface rules that would need action, and only once per artifact/rule.
            if (rule.status === 'ok') continue;
            const probe: Finding = findingFromRule(rule, artifact, null);
            probe.severity = 'info';
            probe.status = 'attention';
            probe.title = `${rule.title} — version not declared in this POM`;
            probe.detail = `${rule.detail} The version is managed by a parent or BOM that was not provided; verify it resolves to >= ${rule.range.gte ?? rule.range.lt}.`;
            findings.push(probe);
            continue;
        }
        findings.push(findingFromRule(rule, artifact, version));
    }
}

function artifactIdOf(dep: Dependency): string {
    return dep.artifactId;
}

function dedupe(findings: Finding[]): Finding[] {
    const seen = new Set<string>();
    const out: Finding[] = [];
    for (const finding of findings) {
        const key = `${finding.ruleId}|${finding.artifact ?? ''}|${finding.version ?? ''}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(finding);
    }
    return out;
}

export function analyzePomModel(pom: PomModel, targetBootLine = '4.2'): AnalysisResult {
    const findings: Finding[] = [];

    const boot = detectBoot(pom);
    if (boot.version && boot.line) {
        const line = firstMatchingLine(BOOT_VERSION_LINES, boot.version);
        if (line) findings.push(lineFinding(line, boot.artifact ?? 'spring-boot', boot.version));
    } else {
        findings.push({
            ruleId: 'BOOT-NOT-DETECTED',
            category: 'boot',
            severity: 'info',
            status: 'attention',
            title: 'Spring Boot version not detected',
            detail:
                'No spring-boot-starter-parent, spring-boot-dependencies BOM, spring-boot.version property or spring-boot-maven-plugin version was found; ' +
                'Boot version checks were skipped and only declared artifacts were evaluated.',
            action: 'Pass the full pom.xml including <parent> and <properties>, or declare dependencies[] with explicit versions.',
        });
    }

    const java = detectJava(pom);
    if (java.version !== null) {
        const line = firstMatchingLine(JAVA_VERSION_LINES, String(java.version));
        if (line) findings.push(javaLineFinding(line, java.source, java.version));
    } else {
        findings.push({
            ruleId: 'JAVA-NOT-DETECTED',
            category: 'java',
            severity: 'low',
            status: 'attention',
            title: 'Java version not declared',
            detail: 'Neither java.version / maven.compiler.release nor a maven-compiler-plugin <release> was found; the Boot 4 baseline (Java 17+) could not be verified.',
            action: 'Declare <java.version> (or maven.compiler.release) so the compiler and Boot baselines are explicit.',
        });
    }

    // spring-boot-maven-plugin version must line up with the resolved Boot version.
    const bootPlugin = pom.plugins.find((p) => p.groupId === BOOT_GROUP && p.artifactId === 'spring-boot-maven-plugin' && p.version && !p.version.includes('${'));
    if (bootPlugin?.version && boot.version && compareVersions(bootPlugin.version, boot.version) !== 0) {
        findings.push({
            ruleId: 'BOOT-PLUGIN-VERSION-MISMATCH',
            category: 'build',
            severity: 'high',
            status: 'incompatible',
            artifact: `${bootPlugin.groupId}:${bootPlugin.artifactId}:${bootPlugin.version}`,
            version: bootPlugin.version,
            title: 'spring-boot-maven-plugin version differs from the Spring Boot version',
            detail: `Plugin ${bootPlugin.version} does not match Boot ${boot.version} detected from ${boot.source}; the plugin and the framework must come from the same release.`,
            action: 'Remove the explicit plugin version (the Boot parent manages it) or align it with the Boot version.',
        });
    }

    const compilerPlugin = pom.plugins.find((p) => p.artifactId === 'maven-compiler-plugin');
    if (compilerPlugin && !compilerPlugin.managedOnly) {
        // 三处来源按优先级决定 -parameters 是否生效：显式 plugin 配置 > maven.compiler.parameters 属性 > Boot parent 默认值。
        const explicitParameters = compilerPlugin.configuration.parameters;
        const propertyParameters = pom.properties['maven.compiler.parameters'];
        const bootParentDefault = pom.parent?.groupId === BOOT_GROUP && pom.parent?.artifactId === BOOT_PARENT_ARTIFACT;
        const parametersEnabled =
            explicitParameters !== undefined
                ? explicitParameters === true || explicitParameters === 'true'
                : propertyParameters !== undefined
                  ? propertyParameters.trim().toLowerCase() === 'true'
                  : bootParentDefault;
        if (!parametersEnabled) {
            findings.push({
                ruleId: 'COMPILER-PARAMETERS-MISSING',
                category: 'build',
                severity: 'medium',
                status: 'attention',
                artifact: `${compilerPlugin.groupId ?? 'org.apache.maven.plugins'}:maven-compiler-plugin`,
                version: compilerPlugin.version ?? null,
                title: 'maven-compiler-plugin without <parameters>true</parameters>',
                detail: 'Spring Framework 7 no longer infers parameter names from bytecode debug tables; @RequestParam / @PathVariable without explicit names fail at runtime unless -parameters is set (the Boot parent sets it, an explicit plugin override can drop it).',
                action: 'Add <parameters>true</parameters> to the maven-compiler-plugin configuration or re-apply the Boot parent defaults.',
            });
        }
    }

    for (const dep of pom.dependencies) evaluateDependency(dep, findings);
    for (const dep of pom.managedDependencies) evaluateDependency(dep, findings);
    // Build plugins are Maven artifacts too (e.g. maven-compiler-plugin minimums for -parameters).
    for (const plugin of pom.plugins) {
        if (plugin.managedOnly) continue;
        evaluateDependency({ groupId: plugin.groupId ?? 'org.apache.maven.plugins', artifactId: plugin.artifactId, version: plugin.version, declaredIn: 'dependencies' }, findings);
    }

    const sorted = dedupe(findings);
    sortFindingsInPlace(sorted);

    const summary = emptySummary();
    for (const finding of sorted) summary[finding.severity] += 1;
    const nonInfo = (['blocker', 'high', 'medium', 'low'] as Severity[]).reduce((n, s) => n + summary[s], 0);
    const verdict: Verdict = summary.blocker > 0 ? 'blocked' : nonInfo > 0 ? 'needs-work' : 'ready';

    return {
        verdict,
        boot,
        java,
        targetBootLine,
        summary,
        totalFindings: sorted.length,
        findings: sorted,
        stats: {
            dependenciesEvaluated: pom.dependencies.length + pom.managedDependencies.length,
            rulesInDatabase: COMPAT_RULES_COUNT,
            properties: Object.keys(pom.properties).length,
            modules: pom.modules.length,
            parseWarnings: [...pom.warnings],
        },
        nextStep: nextStepFor(verdict, sorted, boot, targetBootLine),
    };
}

function sortFindingsInPlace(findings: Finding[]): void {
    findings.sort((a, b) => {
        const s = SEVERITY_INDEX[a.severity] - SEVERITY_INDEX[b.severity];
        if (s !== 0) return s;
        return (a.artifact ?? '').localeCompare(b.artifact ?? '') || a.ruleId.localeCompare(b.ruleId);
    });
}

function nextStepFor(verdict: Verdict, findings: Finding[], boot: BootDetection, target: string): string {
    if (verdict === 'blocked') {
        const first = findings.find((f) => f.severity === 'blocker');
        return first ? `Fix the blocker first: ${first.title} (${first.action})` : 'Fix the blocking findings before changing the Boot version.';
    }
    if (verdict === 'needs-work') {
        const first = findings.find((f) => f.severity === 'high') ?? findings.find((f) => f.severity === 'medium');
        if (boot.version && (compareVersions(boot.version, '4.0.0') ?? 0) < 0 && first) {
            return `Land on Boot 3.5 first, then resolve "${first.title}" before moving to ${target}.`;
        }
        return first ? `Resolve "${first.title}" next, then re-run the analysis to confirm the count drops.` : 'Re-run after applying the suggested actions.';
    }
    return `No blocking or upgrade findings — proceed with the Boot ${target} migration recipes and run the test suite.`;
}

/** Convenience: analyse from a raw pom.xml string. */
export function analyzePomXml(pomXml: string, targetBootLine = '4.2'): AnalysisResult {
    return analyzePomModel(parsePom(pomXml), targetBootLine);
}

/** Convenience: analyse any supported input shape. */
export function analyze(input: AnalyzeInput): AnalysisResult {
    const target = input.targetBootLine ?? '4.2';
    if (input.pomXml !== undefined && input.pomXml.trim().length > 0) {
        return analyzePomModel(parsePom(input.pomXml), target);
    }
    const model = modelFromStructured({ dependencies: input.dependencies, properties: input.properties, parent: input.parent });
    return analyzePomModel(model, target);
}
