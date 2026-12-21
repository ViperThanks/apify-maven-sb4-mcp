/**
 * Deterministic Spring Boot 4 migration effort estimator.
 *
 * Inputs: a pom.xml (or dependency list / finding counts), module count, test coverage level, team size.
 * Output: person-day range, 0-100 risk score, phased wave plan, verification checklist, assumptions.
 * No randomness, no wall-clock dependency — identical inputs always yield identical output.
 */

import { analyze, type AnalysisResult } from '../pom/analyzer.js';
import type { Severity } from '../data/compat-rules.js';

export type TestCoverageLevel = 'none' | 'low' | 'medium' | 'high' | 'unknown';

export interface EstimateInput {
    pomXml?: string;
    dependencies?: Array<{ groupId: string; artifactId: string; version?: string; scope?: string }>;
    properties?: Record<string, string | number>;
    parent?: { groupId: string; artifactId: string; version?: string };
    findingCounts?: Partial<Record<Severity, number>>;
    moduleCount?: number;
    testCoverageLevel?: TestCoverageLevel;
    teamSize?: number;
    targetBootLine?: string;
}

export interface Wave {
    index: number;
    name: string;
    focus: string[];
    personDays: number;
    exitCriteria: string[];
}

export interface EstimateResult {
    inputs: {
        moduleCount: number;
        testCoverageLevel: TestCoverageLevel;
        teamSize: number;
        targetBootLine: string;
        findingCounts: Record<Severity, number>;
        bootVersion: string | null;
        javaVersion: number | null;
        basis: 'pom' | 'dependencies' | 'finding-counts' | 'defaults';
    };
    personDays: {
        low: number;
        expected: number;
        high: number;
        breakdown: Array<{ item: string; personDays: number }>;
    };
    calendar: {
        elapsedWeeks: { low: number; expected: number; high: number };
        assumptions: string[];
    };
    risk: {
        score: number;
        level: 'low' | 'medium' | 'high' | 'critical';
        factors: Array<{ factor: string; points: number; detail: string }>;
    };
    wavePlan: Wave[];
    verificationChecklist: string[];
    assumptions: string[];
    analysis?: AnalysisResult;
}

const COVERAGE_MULTIPLIER: Record<TestCoverageLevel, number> = { none: 1.6, low: 1.4, medium: 1.15, high: 1.0, unknown: 1.3 };
const COVERAGE_POINTS: Record<TestCoverageLevel, number> = { none: 15, low: 10, medium: 5, high: 0, unknown: 8 };

const SEVERITY_DAYS: Record<Severity, number> = { blocker: 1.5, high: 1.0, medium: 0.5, low: 0.2, info: 0 };
const SEVERITY_RISK_CAP: Record<Severity, number> = { blocker: 50, high: 30, medium: 15, low: 0, info: 0 };
const SEVERITY_RISK_POINTS: Record<Severity, number> = { blocker: 15, high: 7, medium: 2, low: 0, info: 0 };

const BASE_DAYS_PER_MODULE = 3;
const JAVA_BUMP_DAYS: Array<{ below: number; days: number }> = [
    { below: 17, days: 2 },
    { below: 21, days: 1 },
];

export function round1(n: number): number {
    return Math.round(n * 10) / 10;
}

function countBySeverity(analysis: AnalysisResult | undefined, explicit?: Partial<Record<Severity, number>>): Record<Severity, number> {
    if (explicit) {
        return { blocker: explicit.blocker ?? 0, high: explicit.high ?? 0, medium: explicit.medium ?? 0, low: explicit.low ?? 0, info: explicit.info ?? 0 };
    }
    return analysis?.summary ?? { blocker: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function estimateMigrationEffort(input: EstimateInput): EstimateResult {
    const moduleCount = Math.max(1, Math.floor(input.moduleCount ?? 1));
    const testCoverageLevel: TestCoverageLevel = input.testCoverageLevel ?? 'unknown';
    const teamSize = Math.max(1, input.teamSize ?? 2);
    const targetBootLine = input.targetBootLine ?? '4.2';

    let analysis: AnalysisResult | undefined;
    let basis: EstimateResult['inputs']['basis'] = 'defaults';
    const hasExplicitCounts = input.findingCounts !== undefined;
    // 显式 findingCounts 优先：不再解析 pomXml/dependencies，避免被丢弃的发现项或无效 XML 影响整单口径。
    if (!hasExplicitCounts && input.pomXml !== undefined && input.pomXml.trim().length > 0) {
        analysis = analyze({ pomXml: input.pomXml, targetBootLine });
        basis = 'pom';
    } else if (!hasExplicitCounts && input.dependencies && input.dependencies.length > 0) {
        analysis = analyze({ dependencies: input.dependencies, properties: input.properties, parent: input.parent, targetBootLine });
        basis = 'dependencies';
    }

    const findingCounts = input.findingCounts ? countBySeverity(undefined, input.findingCounts) : countBySeverity(analysis);
    if (hasExplicitCounts) basis = 'finding-counts';

    const bootVersion = analysis?.boot.version ?? input.parent?.version ?? null;
    const javaVersion = analysis?.java.version ?? (input.properties?.['java.version'] ? Number.parseInt(String(input.properties['java.version']), 10) : null);

    const breakdown: Array<{ item: string; personDays: number }> = [];
    const add = (item: string, days: number): void => {
        if (days > 0) breakdown.push({ item, personDays: round1(days) });
    };

    add(`Baseline Boot 3.5 -> ${targetBootLine} upgrade (${moduleCount} module(s) x ${BASE_DAYS_PER_MODULE} d)`, moduleCount * BASE_DAYS_PER_MODULE);

    // Findings from the analysed POM apply to every module; later modules benefit from the solved pattern (60% cost).
    const moduleFactor = 1 + (moduleCount - 1) * 0.6;
    const nonInfoDays = (['blocker', 'high', 'medium', 'low'] as Severity[]).reduce((sum, sev) => sum + findingCounts[sev] * SEVERITY_DAYS[sev], 0);
    add(`Findings remediation (${findingCounts.blocker} blocker, ${findingCounts.high} high, ${findingCounts.medium} medium, ${findingCounts.low} low; x${round1(moduleFactor)} module factor)`, nonInfoDays * moduleFactor);

    if (bootVersion && !bootVersion.startsWith('4')) {
        const major = Number.parseInt(bootVersion, 10);
        if (!Number.isNaN(major) && major < 3) {
            add('Pre-upgrade to Boot 3.5 (javax -> jakarta, Java 17 baseline, Boot 2 deprecations)', 2 * moduleCount);
        } else if (!Number.isNaN(major) && major === 3) {
            const minor = Number.parseInt(bootVersion.split('.')[1] ?? '0', 10);
            if (minor < 5) add('Pre-upgrade to Boot 3.5 (deprecation cleanup)', 1 * moduleCount);
        }
    }

    if (javaVersion !== null) {
        for (const bump of JAVA_BUMP_DAYS) {
            if (javaVersion < bump.below) {
                add(`Java ${javaVersion} -> 21/25 toolchain bump (Lombok, Byte Buddy, ASM, JaCoCo, Mockito)`, bump.days * moduleCount);
                break;
            }
        }
    }

    add(`Regression & verification (test coverage: ${testCoverageLevel})`, 2 + moduleCount * 0.5);

    const rawExpected = breakdown.reduce((s, b) => s + b.personDays, 0);
    const expected = round1(rawExpected * COVERAGE_MULTIPLIER[testCoverageLevel]);
    const low = round1(expected * 0.8);
    const high = round1(expected * 1.3);

    // Risk score 0-100
    const factors: Array<{ factor: string; points: number; detail: string }> = [];
    const capped = (label: string, points: number, cap: number, detail: string): void => {
        const applied = Math.min(points, cap);
        if (applied > 0) factors.push({ factor: label, points: applied, detail });
    };
    capped('Blocking findings', findingCounts.blocker * SEVERITY_RISK_POINTS.blocker, SEVERITY_RISK_CAP.blocker, `${findingCounts.blocker} blocker(s) x 15 pts (cap 50)`);
    capped('High findings', findingCounts.high * SEVERITY_RISK_POINTS.high, SEVERITY_RISK_CAP.high, `${findingCounts.high} high x 7 pts (cap 30)`);
    capped('Medium findings', findingCounts.medium * SEVERITY_RISK_POINTS.medium, SEVERITY_RISK_CAP.medium, `${findingCounts.medium} medium x 2 pts (cap 15)`);
    if (testCoverageLevel !== 'high') factors.push({ factor: 'Test coverage', points: COVERAGE_POINTS[testCoverageLevel], detail: `${testCoverageLevel} coverage adds regression risk` });
    if (bootVersion) {
        const major = Number.parseInt(bootVersion, 10);
        const minor = Number.parseInt(bootVersion.split('.')[1] ?? '0', 10);
        if (!Number.isNaN(major) && major < 3) factors.push({ factor: 'Boot 2.x starting point', points: 15, detail: `Boot ${bootVersion}: javax -> jakarta namespace move plus two major upgrades` });
        else if (!Number.isNaN(major) && major === 3 && minor < 5) factors.push({ factor: 'Boot 3.0-3.4 starting point', points: 8, detail: `Boot ${bootVersion}: one intermediate upgrade before 4.x` });
    }
    if (javaVersion !== null && javaVersion < 17) factors.push({ factor: 'Java below 17', points: 10, detail: `Java ${javaVersion} must be raised before Boot 4` });
    if (moduleCount > 5) factors.push({ factor: 'Multi-module coordination', points: Math.min(10, moduleCount), detail: `${moduleCount} modules: build order, shared BOMs, internal starters` });
    const score = Math.max(0, Math.min(100, factors.reduce((s, f) => s + f.points, 0)));
    const level = score >= 60 ? 'critical' : score >= 40 ? 'high' : score >= 20 ? 'medium' : 'low';

    // Waves
    const wavePlan = buildWaves({ expected, moduleCount, findingCounts, bootVersion, javaVersion, testCoverageLevel, targetBootLine });

    const coordinationOverhead = 1 + Math.min(0.5, (teamSize - 1) * 0.15);
    // person-days -> working days per engineer -> weeks (5 working days)
    const elapsedWeeks = (days: number): number => Math.max(0.5, round1((days * coordinationOverhead) / teamSize / 5));

    return {
        inputs: {
            moduleCount,
            testCoverageLevel,
            teamSize,
            targetBootLine,
            findingCounts,
            bootVersion,
            javaVersion,
            basis,
        },
        personDays: { low, expected, high, breakdown },
        calendar: {
            elapsedWeeks: { low: elapsedWeeks(low), expected: elapsedWeeks(expected), high: elapsedWeeks(high) },
            assumptions: [`${teamSize} engineer(s) working in parallel`, `coordination overhead x${round1(coordinationOverhead)}`, '5 working days per week, no holidays'],
        },
        risk: { score, level, factors },
        wavePlan,
        verificationChecklist: buildChecklist(findingCounts, javaVersion, bootVersion),
        assumptions: [
            `Effort is derived from the built-in rule database; findings = ${findingCounts.blocker} blocker / ${findingCounts.high} high / ${findingCounts.medium} medium / ${findingCounts.low} low.`,
            'Per-module baseline of 3 person-days covers the Boot parent/BOM bump, starter renames, property migration and a smoke test.',
            'Later modules reuse patterns at 60% cost; a monorepo with many internal starters will skew higher.',
            `Coverage multiplier ${COVERAGE_MULTIPLIER[testCoverageLevel]} (${testCoverageLevel}) applied to the total.`,
            'Range: low = 80%, high = 130% of the expected value; add 20% for teams new to Boot 4 / Jackson 3.',
        ],
        analysis,
    };
}

function buildWaves(ctx: { expected: number; moduleCount: number; findingCounts: Record<Severity, number>; bootVersion: string | null; javaVersion: number | null; testCoverageLevel: TestCoverageLevel; targetBootLine: string }): Wave[] {
    const waves: Wave[] = [];
    const bootMajor = ctx.bootVersion ? Number.parseInt(ctx.bootVersion, 10) : null;
    const bootMinor = ctx.bootVersion ? Number.parseInt(ctx.bootVersion.split('.')[1] ?? '0', 10) : null;
    const needsPreBoot = bootMajor !== null && (bootMajor < 3 || (bootMajor === 3 && (bootMinor ?? 0) < 5));
    const needsJava = ctx.javaVersion !== null && ctx.javaVersion < 21;
    const javaVersion = ctx.javaVersion;

    let index = 0;
    if (needsPreBoot || needsJava) {
        waves.push({
            index: index++,
            name: 'Wave 0 — Preparation',
            focus: [needsPreBoot ? 'Upgrade to Spring Boot 3.5.x and clear deprecation warnings' : 'Confirm Boot 3.5 baseline', needsJava ? `Raise Java ${javaVersion} to 21 (target 25) and bump Lombok / Byte Buddy / ASM / JaCoCo / Mockito` : 'Confirm Java 21+ toolchain', 'Add spring-boot-properties-migrator', 'Set up CI with -Djdk.tracePinnedThreads=full'],
            personDays: round1(ctx.expected * 0.15),
            exitCriteria: ['Build green on Boot 3.5', 'No deprecation warnings from Spring APIs in the test logs', 'CI runs on the target JDK'],
        });
    }
    waves.push({
        index: index++,
        name: `Wave ${index} — Boot ${ctx.targetBootLine} bump, starters and Jackson 3`,
        focus: [`Move parent/BOM to Boot ${ctx.targetBootLine}`, 'Rename starters (webmvc, jackson, security-*), remove Undertow/Jersey/HATEOAS starters', 'Jackson 2 -> 3: tools.jackson imports, JsonMapper, JacksonJsonHttpMessageConverter, golden JSON contract tests', '-parameters compiler flag'],
        personDays: round1(ctx.expected * (ctx.findingCounts.blocker > 0 ? 0.3 : 0.25)),
        exitCriteria: ['Application context starts', 'All REST endpoints serialise identical JSON (golden files)', 'mvn dependency:tree shows no com.fasterxml.jackson.core:jackson-databind managed by Boot'],
    });
    waves.push({
        index: index++,
        name: `Wave ${index} — Spring Security 7 & data access`,
        focus: ['Lambda DSL SecurityFilterChain, PathPatternRequestMatcher, MockMvc authz matrix', 'Hibernate 7 API cleanup (doWork, ResultTransformer, dialects), Jakarta EE 11 namespaces', 'Third-party lines: Spring Data 2025.1, Spring Cloud 2025.1, springdoc 3.x, SBA 4.x', '@MockBean -> @MockitoBean'],
        personDays: round1(ctx.expected * 0.3),
        exitCriteria: ['Security tests pass for anonymous / authenticated / path variants', 'JPA repository and integration tests green', 'No javax.* artifacts in dependency:tree'],
    });
    waves.push({
        index: index++,
        name: `Wave ${index} — Java 25 virtual threads & runtime hardening`,
        focus: ['Enable spring.threads.virtual.enabled, size HikariCP pool, remove server.tomcat.threads.*', 'Replace synchronized around blocking calls (pre-JDK 24) or confirm JDK 25', 'ThreadLocal / MDC cleanup via TaskDecorator or ScopedValue', 'Actuator module split and health/metrics imports'],
        personDays: round1(ctx.expected * 0.15),
        exitCriteria: ['Load test shows no pinned-thread warnings', 'hikaricp.connections.pending stays near zero under peak', 'Trace/MDC ids present in logs from async work'],
    });
    waves.push({
        index: index++,
        name: `Wave ${index} — Regression, rollout & observability`,
        focus: [`Full regression (coverage ${ctx.testCoverageLevel})`, 'Shadow traffic / canary, rollback runbook', 'Remove spring-boot-properties-migrator, update runbooks and dashboards'],
        personDays: round1(ctx.expected * (ctx.testCoverageLevel === 'low' || ctx.testCoverageLevel === 'none' ? 0.2 : 0.1)),
        exitCriteria: ['Error rate and latency within 5% of the Boot 3.5 baseline for one week', 'Rollback rehearsed'],
    });
    return waves;
}

function buildChecklist(findings: Record<Severity, number>, javaVersion: number | null, bootVersion: string | null): string[] {
    const items = [
        'mvn -B -DskipTests compile test-compile succeeds on the target JDK with zero errors',
        'mvn dependency:tree contains no com.fasterxml.jackson.core:jackson-databind, javax.*, org.hibernate:hibernate-core or org.springframework 6.x artifacts',
        'spring-boot-properties-migrator reports zero property warnings at startup',
        'Golden-file JSON contract tests for every public API response (Jackson 3 sorts properties alphabetically by default)',
        'MockMvc security matrix: anonymous, authenticated, role-restricted, trailing-slash and /api vs /api/** variants',
        'HikariCP pool sized explicitly (minimum-idle = maximum-pool-size) and hikaricp.connections.pending monitored',
        'Test suite executed with -Djdk.tracePinnedThreads=full (JDK < 24) and no "pinned" output',
        'Actuator health, info and metrics endpoints respond after the module split',
        'Canary rollout with rollback runbook rehearsed',
    ];
    if (findings.blocker > 0) items.unshift(`Resolve the ${findings.blocker} blocker finding(s) before touching the Boot version (Undertow/Jersey/HATEOAS starters, legacy javax or org.hibernate artifacts)`);
    if (javaVersion !== null && javaVersion < 21) items.splice(1, 0, `Java ${javaVersion} -> 21/25 toolchain bump verified (Lombok >= 1.18.42, Byte Buddy >= 1.17, ASM >= 9.8, Mockito >= 5.17, JaCoCo >= 0.8.12)`);
    if (bootVersion && Number.parseInt(bootVersion, 10) < 4) items.splice(1, 0, `Intermediate Boot 3.5 release validated in staging before the 4.x bump (current ${bootVersion})`);
    return items;
}
