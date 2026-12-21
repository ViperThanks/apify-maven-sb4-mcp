/**
 * MCP server factory: three high-value, agent-friendly tools with strict Zod schemas.
 *
 *   1. analyze_pom_sb4_readiness        — pom.xml / dependency list vs the Boot 4 compatibility rule database
 *   2. check_virtual_thread_config      — Java 25 virtual-thread pitfalls in application.yml / .properties
 *   3. estimate_sb4_migration_effort    — deterministic effort / risk / wave plan
 *
 * Every tool call is metered (Pay-Per-Event) before the work runs; a failed charge returns an error result.
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { analyzePomModel, type AnalysisResult } from './pom/analyzer.js';
import { checkVirtualThreadConfig } from './vt/checker.js';
import { estimateMigrationEffort } from './estimate/estimator.js';
import { runOnlineLookup, DEFAULT_ONLINE_OPTIONS, type OnlineLookupOptions, type OnlineResult } from './online/lookup.js';
import { createPpeMeter, EVENT_PRICES_USD, PPE_EVENTS, type ChargeOutcome, type PpeMeter } from './billing/ppe.js';
import { AnalyzeInputSchema, AnalyzeOutputSchema, EstimateInputSchema, EstimateOutputSchema, VtCheckInputSchema, VtCheckOutputSchema, type AnalyzeOutput, type EstimateOutput, type VtCheckOutput } from './schemas.js';
import { modelFromStructured, parsePom } from './pom/parser.js';
import { PACKAGE_VERSION, RULES_VERIFIED_ON } from './version.js';
import { logger } from './log.js';
import { compareVersions, versionLine } from './util/versions.js';

export const TOOL_NAMES = {
    analyze: 'analyze_pom_sb4_readiness',
    vt: 'check_virtual_thread_config',
    estimate: 'estimate_sb4_migration_effort',
} as const;

export const TOOL_DESCRIPTIONS = {
    [TOOL_NAMES.analyze]:
        'Analyze a Maven pom.xml (or a dependency GAV list) for Spring Boot 4 migration readiness: Jackson 3 (tools.jackson), Spring Security 7, Hibernate 7, Jakarta EE 11 / javax removal, Boot 4 starter renames and removals (webmvc, jackson, Undertow/Jersey/HATEOAS), Java 25 toolchain minimums (Lombok, Byte Buddy, ASM, Mockito, JaCoCo), Spring Cloud / Data / springdoc lines. ' +
        'Returns ranked findings (blocker/high/medium/low/info) with replacement coordinates and concrete actions, the detected Boot and Java baselines, a verdict (ready | needs-work | blocked) and a next step. ' +
        "onlineLookup=true additionally queries Maven Central (newer releases) and OSV.dev (CVE/GHSA ids for the declared versions) through official public APIs with a hard timeout; failures degrade to a status field, never an error. " +
        'Input: {"pomXml": "<project>...</project>"} or {"dependencies": [{"groupId": "...", "artifactId": "...", "version": "..."}], "properties": {...}, "parent": {...}}. ' +
        "Use for questions like 'is this project ready for Spring Boot 4', 'what breaks when we upgrade to Boot 4', 'which dependencies conflict with Jackson 3 or Security 7', 'javax to jakarta checklist'.",
    [TOOL_NAMES.vt]:
        'Diagnose an application.yml or application.properties for Java 25 virtual-thread production pitfalls (spring.threads.virtual.enabled=true): HikariCP maximum-pool-size becomes the real concurrency ceiling (unset = 10, so the 11th JDBC-bound virtual thread waits connection-timeout and fails), server.tomcat.threads.* and spring.task.*.pool.* are silently ignored, connection-timeout vs spring.mvc.async.request-timeout mismatches, allow-pool-suspension and pre-JDK 24 synchronized pinning (JEP 491), Undertow keys (removed in Boot 4). ' +
        'Returns findings with fixes, the detected pool/container settings, a pool-sizing recommendation (cpu_cores*2+1 bounded by db_max_connections*0.8/instances), the formulas used, and ready-to-paste YAML and .properties snippets. ' +
        'Input: {"config": "<file content>", "dbMaxConnections"?: 100, "appInstanceCount"?: 1, "cpuCores"?: 8, "javaVersion"?: 25}. ' +
        "Use for 'why do we get connection is not available under virtual threads', 'size hikari pool for virtual threads', 'is server.tomcat.threads.max still used'.",
    [TOOL_NAMES.estimate]:
        'Estimate the person-day effort, 0-100 risk score and a phased upgrade wave plan for a Spring Boot 3.x -> 4.x migration. ' +
        'Accepts a raw pom.xml (findings derived automatically), a dependency GAV list, or findingCounts from a previous analyze_pom_sb4_readiness call, plus moduleCount, testCoverageLevel and teamSize. Deterministic: identical inputs always produce identical numbers. ' +
        'Output: personDays {low, expected, high} with a breakdown, calendar weeks, risk score and factors, a 4-5 wave plan (prep, Boot 4 + Jackson 3, Security 7 & data access, virtual threads, regression/rollout) with exit criteria, and a verification checklist. ' +
        "Use for 'how long will the Boot 4 upgrade take', 'budget for Spring Boot 4 migration', 'migration plan for a multi-module Maven project'.",
} as const;

export interface ServerDependencies {
    meter: PpeMeter;
    /** Default for analyze_pom_sb4_readiness.onlineLookup when the caller omits it. */
    onlineLookupDefault?: boolean;
    /** Overrides for the Maven Central / OSV clients (timeouts, base URLs, fetch) — used by tests. */
    onlineOptions?: Partial<OnlineLookupOptions>;
    /** Cap on findings listed in the text summary (structuredContent always has all of them). */
    summaryFindingLimit?: number;
}

export function defaultOnlineLookup(): boolean {
    const explicit = process.env.SB4_MCP_ONLINE_LOOKUP;
    if (explicit === '1' || explicit === 'true') return true;
    if (explicit === '0' || explicit === 'false') return false;
    return process.env.APIFY_IS_AT_HOME === '1' && process.env.SB4_MCP_LIVE !== '0';
}

export function createMcpServer(deps: ServerDependencies): McpServer {
    const onlineDefault = deps.onlineLookupDefault ?? defaultOnlineLookup();
    const onlineOptions: Partial<OnlineLookupOptions> = { ...DEFAULT_ONLINE_OPTIONS, ...(deps.onlineOptions ?? {}) };
    const summaryLimit = deps.summaryFindingLimit ?? 25;

    const server = new McpServer(
        { name: 'maven-sb4-compat-mcp', version: PACKAGE_VERSION },
        {
            capabilities: { tools: {} },
            instructions:
                'Spring Boot 4 readiness toolkit. Start with analyze_pom_sb4_readiness on the raw pom.xml; ' +
                'use check_virtual_thread_config for application.yml/.properties before enabling Java 25 virtual threads; ' +
                'use estimate_sb4_migration_effort for person-days, risk and a wave plan. Results are deterministic JSON in structuredContent.',
        },
    );

    const billingBlock = (outcomes: ChargeOutcome[]): AnalyzeOutput['billing'] => ({
        mode: outcomes[0]?.mode ?? 'dry-run',
        // 只汇总实际计费成功的 outcomes：第二笔扣费失败时如实只记第一笔已扣费用。
        chargedUsd: outcomes.length === 0 ? null : round4(outcomes.reduce((sum, o) => sum + o.chargedCount * (o.eventPriceUsd ?? 0), 0)),
        events: outcomes.map((o) => ({ eventName: o.eventName, count: o.count, chargedCount: o.chargedCount, eventPriceUsd: o.eventPriceUsd })),
    });

    const billingFailure = (outcome: ChargeOutcome): CallToolResult => ({
        isError: true,
        content: [
            {
                type: 'text',
                text: `Billing failed for event "${outcome.eventName}" (${outcome.mode}): ${outcome.error ?? 'charge was not accepted'}. The tool call was not executed; check the Actor's pay-per-event configuration and the caller's budget.`,
            },
        ],
    });

    // ── 1. analyze_pom_sb4_readiness ────────────────────────────────────────────────────────────────────────
    server.registerTool(
        TOOL_NAMES.analyze,
        {
            title: 'Spring Boot 4 readiness check for a Maven POM',
            description: TOOL_DESCRIPTIONS[TOOL_NAMES.analyze],
            inputSchema: AnalyzeInputSchema,
            outputSchema: AnalyzeOutputSchema,
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
        },
        async (args) => {
            const charge = await deps.meter.chargeEvent(PPE_EVENTS.analyzePom);
            if (!charge.ok) return billingFailure(charge);
            const onlineLookup = args.onlineLookup ?? onlineDefault;
            let onlineCharge: ChargeOutcome | undefined;
            if (onlineLookup) {
                // 第二笔在线查询扣费失败时不再丢弃已付费的分析结果，后面降级为仅离线结果。
                onlineCharge = await deps.meter.chargeEvent(PPE_EVENTS.onlineLookup);
            }
            const onlineBillingFailed = onlineLookup && onlineCharge?.ok === false;
            // 计费输出只包含成功扣费的事件；失败的在线查询扣费不计入 billing.events。
            const outcomes = onlineCharge?.ok ? [charge, onlineCharge] : [charge];

            try {
                const target = args.targetBootLine ?? '4.2';
                const pom = args.pomXml ? parsePom(args.pomXml) : modelFromStructured({ dependencies: args.dependencies, properties: args.properties, parent: args.parent });
                const resolved: AnalysisResult = analyzePomModel(pom, target);

                let online: AnalyzeOutput['online'] = null;
                if (onlineBillingFailed) {
                    // 在线查询未扣费成功：仍返回离线分析，并显式标注 skipped/billing，避免调用方付费却无结果。
                    logger.warn('online lookup charge failed; degrading to offline analysis', { error: onlineCharge?.error });
                    online = skippedOnlineSection('billing');
                } else if (onlineLookup) {
                    const lookup = await runOnlineLookup([...pom.dependencies, ...pom.managedDependencies], onlineOptions);
                    online = toOnlineSection(lookup, pom.dependencies);
                }

                const output: AnalyzeOutput = {
                    verdict: resolved.verdict,
                    targetBootLine: resolved.targetBootLine,
                    boot: resolved.boot,
                    java: resolved.java,
                    summary: resolved.summary,
                    totalFindings: resolved.totalFindings,
                    findings: resolved.findings,
                    nextStep: resolved.nextStep,
                    stats: resolved.stats,
                    rulesVerifiedOn: RULES_VERIFIED_ON,
                    online,
                    billing: billingBlock(outcomes),
                };
                return { structuredContent: output, content: [{ type: 'text', text: summarizeAnalysis(output, summaryLimit) }] };
            } catch (error) {
                return toolError(error);
            }
        },
    );

    // ── 2. check_virtual_thread_config ──────────────────────────────────────────────────────────────────────
    server.registerTool(
        TOOL_NAMES.vt,
        {
            title: 'Java 25 virtual-thread config diagnosis',
            description: TOOL_DESCRIPTIONS[TOOL_NAMES.vt],
            inputSchema: VtCheckInputSchema,
            outputSchema: VtCheckOutputSchema,
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
        },
        async (args) => {
            const charge = await deps.meter.chargeEvent(PPE_EVENTS.vtConfig);
            if (!charge.ok) return billingFailure(charge);
            try {
                const result = checkVirtualThreadConfig(args);
                const output: VtCheckOutput = { ...result, billing: billingBlock([charge]) };
                return { structuredContent: output, content: [{ type: 'text', text: summarizeVt(output) }] };
            } catch (error) {
                return toolError(error);
            }
        },
    );

    // ── 3. estimate_sb4_migration_effort ────────────────────────────────────────────────────────────────────
    server.registerTool(
        TOOL_NAMES.estimate,
        {
            title: 'Spring Boot 4 migration effort estimate',
            description: TOOL_DESCRIPTIONS[TOOL_NAMES.estimate],
            inputSchema: EstimateInputSchema,
            outputSchema: EstimateOutputSchema,
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
        },
        async (args) => {
            const charge = await deps.meter.chargeEvent(PPE_EVENTS.estimate);
            if (!charge.ok) return billingFailure(charge);
            try {
                const result = estimateMigrationEffort(args);
                const { analysis, ...rest } = result;
                const output: EstimateOutput = { ...rest, findingsSummary: analysis?.summary ?? null, billing: billingBlock([charge]) };
                return { structuredContent: output, content: [{ type: 'text', text: summarizeEstimate(output) }] };
            } catch (error) {
                return toolError(error);
            }
        },
    );

    return server;
}

/** Convenience for entrypoints: a server wired with a meter created from the environment. */
export function createDefaultMcpServer(overrides: Partial<ServerDependencies> = {}): McpServer {
    const meter = overrides.meter ?? createPpeMeter();
    logger.info('mcp server created', { billingMode: meter.mode, billingLog: meter.logPath, onlineLookupDefault: overrides.onlineLookupDefault ?? defaultOnlineLookup() });
    return createMcpServer({ ...overrides, meter });
}

/** 在线查询因计费失败被跳过时的占位结果，字段口径与 runOnlineLookup 的 skipped 状态保持一致。 */
function skippedOnlineSection(reason: string): NonNullable<AnalyzeOutput['online']> {
    return {
        status: 'skipped',
        reason,
        durationMs: 0,
        mavenCentral: { status: 'skipped', checked: 0, results: [] },
        osv: { status: 'skipped', queried: 0, vulnerabilities: [] },
        updateCandidates: [],
    };
}

function toOnlineSection(lookup: OnlineResult, declared: Array<{ groupId: string; artifactId: string; version?: string }>): NonNullable<AnalyzeOutput['online']> {
    const updateCandidates: NonNullable<AnalyzeOutput['online']>['updateCandidates'] = [];
    for (const result of lookup.mavenCentral.results) {
        if (!result.latestVersion) continue;
        const declaredVersion = declared.find((d) => `${d.groupId}:${d.artifactId}` === result.gav)?.version;
        if (!declaredVersion) continue;
        const newer = (compareVersions(result.latestVersion, declaredVersion) ?? 0) > 0;
        if (!newer) continue;
        const sameLine = versionLine(result.latestVersion) === versionLine(declaredVersion);
        updateCandidates.push({
            gav: result.gav,
            declaredVersion,
            latestVersion: result.latestVersion,
            newerPatchAvailable: sameLine,
            note: sameLine ? 'Newer patch/minor release on the same line — low-risk upgrade' : 'Newer major/minor line available — check the Boot 4 compatibility rules before jumping',
        });
    }
    updateCandidates.sort((a, b) => Number(b.newerPatchAvailable) - Number(a.newerPatchAvailable) || a.gav.localeCompare(b.gav));
    return {
        status: lookup.status,
        reason: lookup.reason,
        durationMs: lookup.durationMs,
        mavenCentral: lookup.mavenCentral,
        osv: lookup.osv,
        updateCandidates,
    };
}

function toolError(error: unknown): CallToolResult {
    const message = error instanceof Error ? error.message : String(error);
    const detail = (error as { detail?: { line?: number; column?: number } }).detail;
    logger.warn('tool call failed', { error: message, detail });
    return {
        isError: true,
        content: [
            {
                type: 'text',
                text: `Analysis failed: ${message}${detail?.line ? ` (line ${detail.line}, column ${detail.column})` : ''}. ` + 'Check the input (pom.xml must be well-formed XML with a <project> root; configuration files must be valid YAML or properties).',
            },
        ],
    };
}

function summarizeAnalysis(output: AnalyzeOutput, limit: number): string {
    const lines: string[] = [];
    lines.push(`Verdict: ${output.verdict.toUpperCase()} — Boot ${output.boot.version ?? 'not detected'} (${output.boot.source}), Java ${output.java.version ?? 'not detected'} (${output.java.source}), target Boot ${output.targetBootLine}.`);
    lines.push(`Findings: ${output.summary.blocker} blocker, ${output.summary.high} high, ${output.summary.medium} medium, ${output.summary.low} low, ${output.summary.info} info (${output.stats.dependenciesEvaluated} dependencies, ${output.stats.rulesInDatabase} rules, verified ${output.rulesVerifiedOn}).`);
    for (const finding of output.findings.slice(0, limit)) {
        lines.push(`- [${finding.severity.toUpperCase()}/${finding.status}] ${finding.title}${finding.artifact ? ` (${finding.artifact})` : ''} → ${finding.action}`);
    }
    if (output.findings.length > limit) lines.push(`… ${output.findings.length - limit} more in structuredContent.findings`);
    if (output.online) {
        lines.push(`Online lookup: ${output.online.status}${output.online.reason ? ` (${output.online.reason})` : ''} — ${output.online.mavenCentral.checked} artifacts on Maven Central, ${output.online.osv.vulnerabilities.length} vulnerability id(s) from OSV, ${output.online.updateCandidates.length} newer release(s).`);
        for (const vuln of output.online.osv.vulnerabilities.slice(0, 10)) {
            const cves = vuln.aliases.filter((a) => /^CVE-/.test(a));
            lines.push(`  ! ${vuln.gav}:${vuln.version} ${vuln.id}${cves.length ? ` (${cves.join(', ')})` : ''}${vuln.fixedIn.length ? ` fixed in ${vuln.fixedIn.join(', ')}` : ''}`);
        }
    }
    lines.push(`Next step: ${output.nextStep}`);
    lines.push(`Billing: ${output.billing.mode}${output.billing.chargedUsd !== null ? ` ($${output.billing.chargedUsd.toFixed(2)})` : ' (no charge)'}`);
    return lines.join('\n');
}

function summarizeVt(output: VtCheckOutput): string {
    const lines: string[] = [];
    lines.push(`Format: ${output.format}, virtual threads ${output.virtualThreadsEnabled ? 'ENABLED' : 'not enabled'}, server: ${output.detected.server}, ${output.keyCount} keys.`);
    lines.push(`HikariCP: maximum-pool-size=${output.detected.hikari.maximumPoolSize ?? 'unset (default 10)'}, minimum-idle=${output.detected.hikari.minimumIdle ?? 'unset'}, connection-timeout=${output.detected.hikari.connectionTimeoutMs ?? 'unset (default 30000ms)'}ms.`);
    lines.push(`Recommended maximum-pool-size: ${output.poolSizing.recommendedMaximumPoolSize} (cpu bound ${output.poolSizing.cpuBasedCeiling}, db bound ${output.poolSizing.dbBasedCeiling}), @Async concurrency-limit ${output.poolSizing.recommendedConcurrencyLimit}.`);
    for (const finding of output.findings) {
        lines.push(`- [${finding.severity.toUpperCase()}/${finding.status}] ${finding.title}${finding.keys.length ? ` {${finding.keys.join(', ')}}` : ''} → ${finding.fix}`);
    }
    lines.push(output.suggestedYaml.trimEnd());
    lines.push(`Billing: ${output.billing.mode}${output.billing.chargedUsd !== null ? ` ($${output.billing.chargedUsd.toFixed(2)})` : ' (no charge)'}`);
    return lines.join('\n');
}

function summarizeEstimate(output: EstimateOutput): string {
    const lines: string[] = [];
    lines.push(`Estimate (basis: ${output.inputs.basis}): ${output.personDays.low}–${output.personDays.high} person-days (expected ${output.personDays.expected}), ${output.calendar.elapsedWeeks.low}–${output.calendar.elapsedWeeks.high} calendar weeks for ${output.inputs.teamSize} engineer(s).`);
    lines.push(`Risk score: ${output.risk.score}/100 (${output.risk.level})` + (output.risk.factors.length ? ` — ${output.risk.factors.map((f) => `${f.factor} +${f.points}`).join(', ')}` : ''));
    for (const item of output.personDays.breakdown) lines.push(`- ${item.item}: ${item.personDays} d`);
    lines.push('Wave plan:');
    for (const wave of output.wavePlan) lines.push(`  ${wave.index}. ${wave.name} — ${wave.personDays} d`);
    lines.push(`Verification checklist: ${output.verificationChecklist.length} items (see structuredContent.verificationChecklist).`);
    lines.push(`Billing: ${output.billing.mode}${output.billing.chargedUsd !== null ? ` ($${output.billing.chargedUsd.toFixed(2)})` : ' (no charge)'}`);
    return lines.join('\n');
}

export { EVENT_PRICES_USD };

function round4(n: number): number {
    return Math.round(n * 1e4) / 1e4;
}
