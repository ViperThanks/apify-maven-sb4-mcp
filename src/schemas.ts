/**
 * Zod contracts for the three MCP tools. Input schemas become the tool's JSON Schema (what agents read to
 * pick the tool); output schemas validate the `structuredContent` returned by every call.
 */

import { z } from 'zod';

export const SEVERITIES = ['blocker', 'high', 'medium', 'low', 'info'] as const;
export const RULE_STATUSES = ['removed', 'renamed', 'replaced', 'needs-upgrade', 'incompatible', 'deprecated', 'attention', 'ok'] as const;
export const RULE_CATEGORIES = ['boot', 'starter', 'jackson', 'security', 'hibernate', 'jakarta', 'java', 'toolchain', 'thirdparty', 'testing', 'build'] as const;
export const BOOT_LINES = ['4.0', '4.1', '4.2'] as const;
export const COVERAGE_LEVELS = ['none', 'low', 'medium', 'high', 'unknown'] as const;

const GavSchema = z.object({
    groupId: z.string().min(1).describe('Maven groupId, e.g. "org.springframework.boot"'),
    artifactId: z.string().min(1).describe('Maven artifactId, e.g. "spring-boot-starter-web"'),
    version: z.string().optional().describe('Declared version; omit when it is managed by a parent or BOM'),
    scope: z.string().optional().describe('Maven scope (compile, runtime, provided, test, import)'),
});

const FindingSchema = z.object({
    ruleId: z.string(),
    category: z.enum(RULE_CATEGORIES),
    severity: z.enum(SEVERITIES),
    status: z.enum(RULE_STATUSES),
    artifact: z.string().optional(),
    version: z.string().nullable().optional(),
    title: z.string(),
    detail: z.string(),
    action: z.string(),
    replacement: z.string().optional(),
    refs: z.array(z.string()).optional(),
});

const BillingEventSchema = z.object({
    eventName: z.string(),
    count: z.number().int(),
    chargedCount: z.number().int(),
    eventPriceUsd: z.number().nullable(),
});

const BillingSchema = z.object({
    mode: z.enum(['apify', 'dry-run']),
    chargedUsd: z.number().nullable(),
    events: z.array(BillingEventSchema),
});

// ── analyze_pom_sb4_readiness ─────────────────────────────────────────────────────────────────────────────────

export const AnalyzeInputSchema = z
    .object({
        pomXml: z
            .string()
            .optional()
            .describe('Raw pom.xml content. Preferred input: parent, properties, dependencyManagement and profiles are all honoured.'),
        dependencies: z
            .array(GavSchema)
            .optional()
            .describe('Alternative to pomXml: the dependency GAV list (direct or from `mvn dependency:list`). Ignored when pomXml is given.'),
        properties: z.record(z.string(), z.union([z.string(), z.number()])).optional().describe('Maven properties for the dependencies[] input, e.g. {"java.version": "21", "spring-boot.version": "3.5.7"}'),
        parent: z.object({ groupId: z.string(), artifactId: z.string(), version: z.string() }).optional().describe('Parent coordinates for the dependencies[] input (e.g. spring-boot-starter-parent).'),
        onlineLookup: z
            .boolean()
            .optional()
            .describe('Query Maven Central (latest versions) and OSV.dev (known vulnerabilities) through their public APIs. Costs one extra pay-per-event. Default: true on the Apify platform, false locally.'),
        targetBootLine: z.enum(BOOT_LINES).optional().describe('Boot line you intend to land on; only affects guidance text. Default "4.2".'),
    })
    .superRefine((value, ctx) => {
        const hasPom = typeof value.pomXml === 'string' && value.pomXml.trim().length > 0;
        const hasDeps = Array.isArray(value.dependencies) && value.dependencies.length > 0;
        if (!hasPom && !hasDeps) {
            ctx.addIssue({ code: 'custom', message: 'Provide either pomXml (raw pom.xml) or a non-empty dependencies[] list.', path: ['pomXml'] });
        }
        if (hasPom && hasDeps) {
            ctx.addIssue({ code: 'custom', message: 'Provide only one of pomXml or dependencies; they cannot be combined.', path: ['dependencies'] });
        }
    });

export type AnalyzeInput = z.infer<typeof AnalyzeInputSchema>;

const OnlineMavenResultSchema = z.object({
    gav: z.string(),
    latestVersion: z.string().nullable(),
    timestamp: z.number().optional(),
    error: z.string().optional(),
});

const OnlineVulnerabilitySchema = z.object({
    gav: z.string(),
    version: z.string(),
    id: z.string(),
    aliases: z.array(z.string()),
    summary: z.string().nullable(),
    fixedIn: z.array(z.string()),
});

const OnlineUpdateSchema = z.object({
    gav: z.string(),
    declaredVersion: z.string(),
    latestVersion: z.string(),
    newerPatchAvailable: z.boolean(),
    note: z.string(),
});

const OnlineSectionSchema = z.object({
    status: z.enum(['ok', 'degraded', 'skipped']),
    reason: z.string().optional(),
    durationMs: z.number().int(),
    mavenCentral: z.object({
        status: z.enum(['ok', 'partial', 'error', 'skipped']),
        checked: z.number().int(),
        error: z.string().optional(),
        results: z.array(OnlineMavenResultSchema),
    }),
    osv: z.object({
        status: z.enum(['ok', 'error', 'skipped']),
        queried: z.number().int(),
        error: z.string().optional(),
        vulnerabilities: z.array(OnlineVulnerabilitySchema),
    }),
    updateCandidates: z.array(OnlineUpdateSchema),
});

export const AnalyzeOutputSchema = z.object({
    verdict: z.enum(['ready', 'needs-work', 'blocked']).describe('blocked = at least one blocker finding; needs-work = upgrade work identified; ready = only informational findings'),
    targetBootLine: z.string(),
    boot: z.object({
        version: z.string().nullable(),
        line: z.string().nullable(),
        source: z.enum(['parent', 'bom', 'property', 'plugin', 'dependency', 'none']),
        artifact: z.string().optional(),
    }),
    java: z.object({
        version: z.number().int().nullable(),
        source: z.string(),
    }),
    summary: z.object({
        blocker: z.number().int(),
        high: z.number().int(),
        medium: z.number().int(),
        low: z.number().int(),
        info: z.number().int(),
    }),
    totalFindings: z.number().int(),
    findings: z.array(FindingSchema),
    nextStep: z.string(),
    stats: z.object({
        dependenciesEvaluated: z.number().int(),
        rulesInDatabase: z.number().int(),
        properties: z.number().int(),
        modules: z.number().int(),
        parseWarnings: z.array(z.string()),
    }),
    rulesVerifiedOn: z.string(),
    online: OnlineSectionSchema.nullable().describe('Present only when onlineLookup was requested'),
    billing: BillingSchema,
});

export type AnalyzeOutput = z.infer<typeof AnalyzeOutputSchema>;

// ── check_virtual_thread_config ──────────────────────────────────────────────────────────────────────────────

export const VtCheckInputSchema = z.object({
    config: z.string().min(1).describe('Raw application.yml / application.yaml or application.properties content (a single Spring profile document or the whole file).'),
    format: z.enum(['yaml', 'properties']).optional().describe('Force the format; auto-detected when omitted.'),
    dbMaxConnections: z.number().int().positive().default(100).describe('Database max_connections shared by all application instances. Default 100.'),
    appInstanceCount: z.number().int().positive().default(1).describe('Number of application instances (replicas) that share the database budget. Default 1.'),
    cpuCores: z.number().int().positive().default(8).describe('CPU cores available to one instance, used by the HikariCP formula cpu_cores * 2 + 1. Default 8.'),
    javaVersion: z.number().int().positive().default(25).describe('Runtime Java version; below 24 adds the synchronized-pinning (JEP 491) warning. Default 25.'),
    datasourceExpected: z.boolean().optional().describe('Run the HikariCP checks even if no spring.datasource.* key is present (datasource from external config).'),
});

export type VtCheckInput = z.infer<typeof VtCheckInputSchema>;

const VtFindingSchema = z.object({
    id: z.string(),
    severity: z.enum(SEVERITIES),
    status: z.enum(['issue', 'attention', 'ok']),
    keys: z.array(z.string()),
    title: z.string(),
    detail: z.string(),
    fix: z.string(),
});

export const VtCheckOutputSchema = z.object({
    format: z.enum(['yaml', 'properties']),
    virtualThreadsEnabled: z.boolean(),
    keyCount: z.number().int(),
    detected: z.object({
        server: z.enum(['tomcat', 'jetty', 'undertow', 'none']),
        datasourceConfigured: z.boolean(),
        hikari: z.object({
            maximumPoolSize: z.number().nullable(),
            minimumIdle: z.number().nullable(),
            connectionTimeoutMs: z.number().nullable(),
            validationTimeoutMs: z.number().nullable(),
            allowPoolSuspension: z.boolean().nullable(),
        }),
        tomcat: z.object({ maxConnections: z.number().nullable(), threadsMax: z.number().nullable() }),
        asyncRequestTimeoutMs: z.number().nullable(),
    }),
    findings: z.array(VtFindingSchema),
    poolSizing: z.object({
        formulaCpuBound: z.string(),
        formulaDbBound: z.string(),
        cpuBasedCeiling: z.number(),
        dbBasedCeiling: z.number(),
        recommendedMaximumPoolSize: z.number(),
        recommendedMinimumIdle: z.number(),
        recommendedConcurrencyLimit: z.number(),
        assumptions: z.array(z.string()),
    }),
    formulas: z.array(z.string()),
    suggestedYaml: z.string(),
    suggestedProperties: z.string(),
    billing: BillingSchema,
});

export type VtCheckOutput = z.infer<typeof VtCheckOutputSchema>;

// ── estimate_sb4_migration_effort ────────────────────────────────────────────────────────────────────────────

export const EstimateInputSchema = z
    .object({
        // pom.xml 原文：未显式给出 findingCounts 时优先从 POM 推导发现项；给出 counts 后不再解析，避免无效 XML 影响整单。
        pomXml: z.string().optional().describe('Raw pom.xml; findings are derived from it (preferred unless findingCounts is provided).'),
        // 依赖 GAV 列表：与 pomXml 互斥，避免同一请求里两套依赖来源产生口径歧义。
        dependencies: z.array(GavSchema).optional().describe('Alternative dependency GAV list (cannot be combined with pomXml).'),
        // 属性表：为 dependencies 输入提供 java.version 等版本口径；显式 counts 场景下仍可用于细化版本风险。
        properties: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
        // parent 坐标：与 AnalyzeInputSchema 对齐并把 version 收紧为必填，确保 Boot 版本来源可追溯。
        parent: z.object({ groupId: z.string(), artifactId: z.string(), version: z.string() }).optional(),
        // 显式发现项计数：优先于 pomXml/dependencies，不解析 POM，inputs.basis 固定为 finding-counts。
        findingCounts: z
            .object({
                blocker: z.number().int().min(0).optional(),
                high: z.number().int().min(0).optional(),
                medium: z.number().int().min(0).optional(),
                low: z.number().int().min(0).optional(),
            })
            .optional()
            .describe('Use counts from a previous analyze_pom_sb4_readiness result. When provided it takes precedence over pomXml/dependencies: the POM is not parsed and inputs.basis is "finding-counts".'),
        moduleCount: z.number().int().min(1).default(1).describe('Number of Maven/Gradle modules to upgrade. Default 1.'),
        testCoverageLevel: z.enum(COVERAGE_LEVELS).default('unknown').describe('Automated test coverage level of the codebase. Default "unknown".'),
        teamSize: z.number().int().min(1).default(2).describe('Engineers working in parallel; only affects the calendar estimate. Default 2.'),
        targetBootLine: z.enum(BOOT_LINES).optional().describe('Target Boot line for the wave plan. Default "4.2".'),
    })
    .superRefine((value, ctx) => {
        const hasPom = typeof value.pomXml === 'string' && value.pomXml.trim().length > 0;
        const hasDeps = Array.isArray(value.dependencies) && value.dependencies.length > 0;
        const hasCounts = value.findingCounts !== undefined;
        // 与 AnalyzeInputSchema 对齐：空输入不应扣费返回默认估值，必须至少提供一种估算依据。
        if (!hasPom && !hasDeps && !hasCounts) {
            ctx.addIssue({ code: 'custom', message: 'Provide pomXml, a non-empty dependencies[] list, or findingCounts.', path: ['pomXml'] });
        }
        if (hasPom && hasDeps) {
            ctx.addIssue({ code: 'custom', message: 'Provide only one of pomXml or dependencies; they cannot be combined.', path: ['dependencies'] });
        }
    });

export type EstimateInput = z.infer<typeof EstimateInputSchema>;

const WaveSchema = z.object({
    index: z.number().int(),
    name: z.string(),
    focus: z.array(z.string()),
    personDays: z.number(),
    exitCriteria: z.array(z.string()),
});

export const EstimateOutputSchema = z.object({
    inputs: z.object({
        moduleCount: z.number().int(),
        testCoverageLevel: z.enum(COVERAGE_LEVELS),
        teamSize: z.number().int(),
        targetBootLine: z.string(),
        findingCounts: z.object({
            blocker: z.number().int(),
            high: z.number().int(),
            medium: z.number().int(),
            low: z.number().int(),
            info: z.number().int(),
        }),
        bootVersion: z.string().nullable(),
        javaVersion: z.number().nullable(),
        basis: z.enum(['pom', 'dependencies', 'finding-counts', 'defaults']),
    }),
    personDays: z.object({
        low: z.number(),
        expected: z.number(),
        high: z.number(),
        breakdown: z.array(z.object({ item: z.string(), personDays: z.number() })),
    }),
    calendar: z.object({
        elapsedWeeks: z.object({ low: z.number(), expected: z.number(), high: z.number() }),
        assumptions: z.array(z.string()),
    }),
    risk: z.object({
        score: z.number().min(0).max(100),
        level: z.enum(['low', 'medium', 'high', 'critical']),
        factors: z.array(z.object({ factor: z.string(), points: z.number(), detail: z.string() })),
    }),
    wavePlan: z.array(WaveSchema),
    verificationChecklist: z.array(z.string()),
    assumptions: z.array(z.string()),
    findingsSummary: z
        .object({
            blocker: z.number().int(),
            high: z.number().int(),
            medium: z.number().int(),
            low: z.number().int(),
            info: z.number().int(),
        })
        .nullable()
        .optional(),
    billing: BillingSchema,
});

export type EstimateOutput = z.infer<typeof EstimateOutputSchema>;
