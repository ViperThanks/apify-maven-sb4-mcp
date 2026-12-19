/**
 * Built-in compatibility rule database for Spring Boot 4.x migrations
 * (Spring Boot 4 / Jackson 3 / Spring Security 7 / Hibernate 7 / Jakarta EE 11 / Java 25).
 *
 * Every rule is matched against Maven coordinates (groupId + artifactId [+ version range]) so the same
 * engine works on a raw pom.xml, a structured dependency list, or an effective-pom export.
 * Facts were last reviewed against the public upstream migration guides listed in `refs`
 * on {@link RULES_VERIFIED_ON}. Rules are pure data: no I/O, no network.
 */

import { isVersionInRange, type VersionRange } from '../util/versions.js';
import { RULES_VERIFIED_ON } from '../version.js';

export type Severity = 'blocker' | 'high' | 'medium' | 'low' | 'info';
export type RuleStatus = 'removed' | 'renamed' | 'replaced' | 'needs-upgrade' | 'incompatible' | 'deprecated' | 'attention' | 'ok';
export type RuleCategory =
    | 'boot'
    | 'starter'
    | 'jackson'
    | 'security'
    | 'hibernate'
    | 'jakarta'
    | 'java'
    | 'toolchain'
    | 'thirdparty'
    | 'testing'
    | 'build';

export const SEVERITY_ORDER: readonly Severity[] = ['blocker', 'high', 'medium', 'low', 'info'];

export interface Replacement {
    /** Maven coordinates of the replacement, e.g. `jakarta.servlet:jakarta.servlet-api`. */
    gav: string;
    /** Minimum version of the replacement that is considered Boot 4 compatible. */
    minVersion?: string;
}

export interface CompatRule {
    /** Stable identifier surfaced in findings, e.g. `JACKSON2-DATABIND`. */
    id: string;
    category: RuleCategory;
    groupId: string;
    /** Exact artifact ids, or `['*']` to match every artifact of the group. */
    artifactIds: readonly string[];
    severity: Severity;
    status: RuleStatus;
    title: string;
    detail: string;
    action: string;
    /** When present, the rule only fires for declared versions inside `[gte, lt)`. */
    range?: VersionRange;
    replacement?: Replacement;
    refs?: readonly string[];
}

/** Version-independent platform facts the rules rely on. */
export const SB4_FACTS = {
    verifiedOn: RULES_VERIFIED_ON,
    boot: {
        lines: ['4.0', '4.1', '4.2'] as const,
        lastBoot3Line: '3.5',
        /** End of OSS support for each 4.x line (community-maintained lines end earlier). */
        ossSupportEnds: { '4.0': '2026-12-31', '4.1': '2027-07-31', '4.2': '2027-12-31' } as Record<string, string>,
    },
    java: {
        minimumRuntime: 17,
        recommendedLts: 25,
        /** JDK in which JEP 491 (synchronized does not pin virtual threads) landed. */
        jep491FixedIn: 24,
    },
    managedByBoot4: {
        springFramework: '7.0',
        springSecurity: '7.0',
        springData: '2025.1 (4.x artifacts)',
        springCloud: '2025.1 (Oakwood)',
        jackson: '3.0 (tools.jackson)',
        hibernate: '7.x',
        tomcat: '11 (Servlet 6.1)',
        jakartaEe: '11 (Validation 3.1, Persistence 3.2)',
    },
} as const;

interface LineRule {
    id: string;
    category: RuleCategory;
    range: VersionRange;
    severity: Severity;
    status: RuleStatus;
    title: string;
    detail: string;
    action: string;
}

/** Spring Boot version lines — applied to whichever artifact the Boot version was detected from. */
export const BOOT_VERSION_LINES: readonly LineRule[] = [
    {
        id: 'BOOT-LINE-PRE-35',
        category: 'boot',
        range: { lt: '3.5.0' },
        severity: 'high',
        status: 'needs-upgrade',
        title: 'Spring Boot older than 3.5',
        detail:
            'Spring Boot 4.0 migration guides assume a 3.5.x starting point. Older 3.x (and all 2.x) lines must first absorb the ' +
            '3.x deprecation removals, Jakarta EE 9+/10 namespace move and the Java 17 baseline before the 4.x recipes are applied.',
        action: 'Upgrade the Boot parent/BOM to the latest 3.5.x first, clear every deprecation warning, then move to 4.x.',
    },
    {
        id: 'BOOT-LINE-35',
        category: 'boot',
        range: { gte: '3.5.0', lt: '4.0.0' },
        severity: 'medium',
        status: 'needs-upgrade',
        title: 'Spring Boot 3.5 (last 3.x line)',
        detail:
            'Boot 3.5 is the recommended intermediate stop, not an end state. It still manages Framework 6.2, Security 6.5, Jackson 2.19 and Hibernate 6.6.',
        action: 'Follow the Spring Boot 4.0 migration guide from here: rename starters, move to Jackson 3, Security 7 lambda DSL, then run the full test suite.',
    },
    {
        id: 'BOOT-LINE-40',
        category: 'boot',
        range: { gte: '4.0.0', lt: '4.1.0' },
        severity: 'low',
        status: 'attention',
        title: 'Spring Boot 4.0 — OSS support ends 2026-12-31',
        detail: 'Boot 4.0 open-source support ends on 2026-12-31; 4.1 and 4.2 are the lines with a remaining support window.',
        action: 'Plan the forward move to 4.1 or 4.2 (smaller delta than 3.5 -> 4.0); review the 4.1 release notes for property renames.',
    },
    {
        id: 'BOOT-LINE-41-PLUS',
        category: 'boot',
        range: { gte: '4.1.0' },
        severity: 'info',
        status: 'ok',
        title: 'Spring Boot 4.1+',
        detail: 'Boot version is on a supported 4.x line with an OSS support window into 2027.',
        action: 'No Boot baseline action required; keep validating third-party artifact compatibility.',
    },
];

/** Java version lines — applied to `java.version` / `maven.compiler.release` / compiler plugin config. */
export const JAVA_VERSION_LINES: readonly LineRule[] = [
    {
        id: 'JAVA-LINE-BELOW-17',
        category: 'java',
        range: { lt: '17' },
        severity: 'blocker',
        status: 'incompatible',
        title: 'Java below 17 is under the Spring Boot 4 baseline',
        detail: 'Spring Boot 4 requires Java 17 or newer at compile and runtime; Framework 7 drops the Java 8-11 code paths.',
        action: 'Raise java.version / maven.compiler.release to at least 17 (21 recommended, 25 LTS for virtual-thread improvements).',
    },
    {
        id: 'JAVA-LINE-17-20',
        category: 'java',
        range: { gte: '17', lt: '21' },
        severity: 'low',
        status: 'attention',
        title: 'Java 17–20',
        detail: 'Supported by Boot 4 but pre-LTS or EOL; Java 21+ gives virtual threads, records, pattern matching and a longer toolchain tail.',
        action: 'Move to Java 21 (minimum) or Java 25 (recommended) to simplify Loom, ScopedValue and JDK 25 toolchain alignment.',
    },
    {
        id: 'JAVA-LINE-21-24',
        category: 'java',
        range: { gte: '21', lt: '25' },
        severity: 'low',
        status: 'attention',
        title: 'Java 21–24',
        detail:
            'Virtual threads are available, but only JDK 24+ contains JEP 491: before it, a virtual thread that blocks inside a synchronized block pins its carrier thread (HikariCP/JDBC drivers are the usual offenders).',
        action: 'Target Java 25 LTS; if staying on 21–23, run tests with -Djdk.tracePinnedThreads=full and replace synchronized around blocking calls with ReentrantLock.',
    },
    {
        id: 'JAVA-LINE-25-PLUS',
        category: 'java',
        range: { gte: '25' },
        severity: 'info',
        status: 'ok',
        title: 'Java 25+',
        detail: 'Java 25 is the current LTS with JEP 491 (no pinning on synchronized) and final ScopedValue (JEP 506).',
        action: 'Verify the toolchain (Lombok, Byte Buddy, ASM, Mockito, JaCoCo) is at Java 25 compatible versions.',
    },
];

const MIGRATION_GUIDE = 'https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-4.0-Migration-Guide';
const SECURITY_7_MIGRATION = 'https://docs.spring.io/spring-security/reference/migration/index.html';
const JACKSON_3_MIGRATION = 'https://github.com/FasterXML/jackson/wiki/Jackson-3.0-Migration-Guide';

const R = (rule: CompatRule): CompatRule => rule;

export const COMPAT_RULES: readonly CompatRule[] = [
    // ── Spring Boot core ───────────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'BOOT-AUTOCONFIG-DIRECT',
        category: 'boot',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-autoconfigure'],
        severity: 'medium',
        status: 'deprecated',
        title: 'Direct dependency on the monolithic spring-boot-autoconfigure',
        detail:
            'Spring Boot 4 split auto-configuration into per-technology modules (spring-boot-jdbc, spring-boot-jackson, spring-boot-security, ...). ' +
            'Relying on the whole module hides which technologies you actually use and defeats the modular classpath; package names moved from ' +
            'org.springframework.boot.autoconfigure.<tech> to org.springframework.boot.<tech>.autoconfigure.',
        action: 'Depend on the specific module (e.g. org.springframework.boot:spring-boot-jdbc) or on the matching starter.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'BOOT-PROPERTIES-MIGRATOR',
        category: 'boot',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-properties-migrator'],
        severity: 'info',
        status: 'ok',
        title: 'spring-boot-properties-migrator present',
        detail: 'Logs diagnostics for deprecated or renamed property keys at startup (e.g. spring.mvc.* -> spring.web.*, spring.resources.* -> spring.web.resources.*).',
        action: 'Keep it during the 4.x migration and remove once the application starts without property warnings.',
    }),

    // ── Starters renamed or removed in Boot 4 ─────────────────────────────────────────────────────────────────
    R({
        id: 'STARTER-WEB-RENAMED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-web'],
        severity: 'medium',
        status: 'renamed',
        title: 'spring-boot-starter-web renamed to spring-boot-starter-webmvc',
        detail: 'Spring Boot 4 renamed the servlet-web starter to make the MVC / WebFlux split explicit; the previous artifact name is deprecated.',
        action: 'Replace spring-boot-starter-web with spring-boot-starter-webmvc.',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-webmvc' },
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-JSON-RENAMED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-json'],
        severity: 'medium',
        status: 'renamed',
        title: 'spring-boot-starter-json renamed to spring-boot-starter-jackson',
        detail: 'Boot 4 ships Jackson 3 as its JSON stack; the starter was renamed accordingly and now brings tools.jackson.* artifacts.',
        action: 'Replace spring-boot-starter-json with spring-boot-starter-jackson.',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-jackson' },
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-OAUTH2-CLIENT-RENAMED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-oauth2-client'],
        severity: 'medium',
        status: 'renamed',
        title: 'spring-boot-starter-oauth2-client renamed to spring-boot-starter-security-oauth2-client',
        detail: 'Security-related starters were grouped under the security- prefix in Boot 4; the old artifact name is deprecated.',
        action: 'Replace with spring-boot-starter-security-oauth2-client.',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-security-oauth2-client' },
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-OAUTH2-RS-RENAMED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-oauth2-resource-server'],
        severity: 'medium',
        status: 'renamed',
        title: 'spring-boot-starter-oauth2-resource-server renamed to spring-boot-starter-security-oauth2-resource-server',
        detail: 'Security-related starters were grouped under the security- prefix in Boot 4; the old artifact name is deprecated.',
        action: 'Replace with spring-boot-starter-security-oauth2-resource-server.',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-security-oauth2-resource-server' },
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-UNDERTOW-REMOVED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-undertow'],
        severity: 'blocker',
        status: 'removed',
        title: 'Undertow support removed in Spring Boot 4',
        detail: 'The Undertow project is unmaintained, so Boot 4 dropped the starter, the server.undertow.* properties and Undertow*Customizer callbacks. Builds referencing it fail to resolve Boot 4 managed dependencies.',
        action: 'Remove spring-boot-starter-undertow and server.undertow.* keys; run on Tomcat (default) or Jetty 12, or pin Boot 3.5 until the container is swapped.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-JERSEY-REMOVED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-jersey'],
        severity: 'blocker',
        status: 'removed',
        title: 'Jersey (JAX-RS server) support removed in Spring Boot 4',
        detail: 'Boot 4 no longer provides auto-configuration or a starter for Jersey-based REST endpoints.',
        action: 'Migrate JAX-RS resources to Spring MVC (@RestController) or WebFlux, or keep Jersey outside Boot auto-configuration.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-HATEOAS-REMOVED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-hateoas'],
        severity: 'blocker',
        status: 'removed',
        title: 'Spring HATEOAS support removed in Spring Boot 4',
        detail: 'Spring HATEOAS and spring-plugin are discontinued; Boot 4 removed the starter and related auto-configuration.',
        action: 'Remove the starter and hand-roll hypermedia links, or generate representations with a library that targets Framework 7.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-ACTUATOR-MODULARIZED',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-actuator'],
        severity: 'info',
        status: 'attention',
        title: 'Actuator was split into modules',
        detail:
            'Health, info, metrics and endpoint infrastructure moved to dedicated modules (spring-boot-health, spring-boot-micrometer, ...). ' +
            'HealthIndicator / InfoContributor types now live under org.springframework.boot.health.contributor, metrics under org.springframework.boot.micrometer.*.',
        action: 'Keep spring-boot-starter-actuator for the endpoints you expose and fix imports in custom HealthIndicator / InfoContributor / MeterBinder classes.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-TEST-MOCKBEAN',
        category: 'testing',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-test'],
        severity: 'info',
        status: 'attention',
        title: '@MockBean / @SpyBean removed — use @MockitoBean',
        detail:
            'org.springframework.boot.test.mock.mockito.MockBean / SpyBean no longer exist in Boot 4; the replacement is Framework 6.2+ bean overriding ' +
            '(org.springframework.test.context.bean.override.mockito.MockitoBean / MockitoSpyBean). If tests rely on com.jayway.jsonPath, declare json-path explicitly.',
        action: 'Replace @MockBean with @MockitoBean and @SpyBean with @MockitoSpyBean; keep JUnit 5 + AssertJ; add com.jayway.jsonpath:json-path if jsonPath() is used.',
        refs: [MIGRATION_GUIDE],
    }),
    R({
        id: 'STARTER-WEBMVC-OK',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-webmvc'],
        severity: 'info',
        status: 'ok',
        title: 'spring-boot-starter-webmvc (Boot 4 starter name)',
        detail: 'Correct Boot 4 starter for servlet MVC applications.',
        action: 'No action.',
    }),
    R({
        id: 'STARTER-JACKSON-OK',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-jackson'],
        severity: 'info',
        status: 'ok',
        title: 'spring-boot-starter-jackson (Jackson 3 starter)',
        detail: 'Boot 4 starter that brings Jackson 3 (tools.jackson) and the JacksonJsonHttpMessageConverter.',
        action: 'No action.',
    }),
    R({
        id: 'STARTER-WEBFLUX-OK',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-webflux', 'spring-boot-starter-reactor-netty'],
        severity: 'info',
        status: 'ok',
        title: 'Reactive starter on Boot 4',
        detail: 'WebFlux and Reactor Netty are supported on Boot 4 (Reactor 2025.0 line managed by the BOM).',
        action: 'No action.',
    }),
    R({
        id: 'STARTER-SECURITY-OK',
        category: 'starter',
        groupId: 'org.springframework.boot',
        artifactIds: ['spring-boot-starter-security', 'spring-boot-starter-security-oauth2-client', 'spring-boot-starter-security-oauth2-resource-server'],
        severity: 'info',
        status: 'ok',
        title: 'Spring Security starter on Boot 4',
        detail: 'Boot 4 starter names for Spring Security 7; the DSL still needs the lambda style (no .and()/authorizeRequests()).',
        action: 'No dependency action; verify SecurityFilterChain beans use the lambda DSL.',
    }),

    // ── Jackson 2 -> 3 ────────────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'JACKSON2-DATABIND',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson.core',
        artifactIds: ['jackson-databind', 'jackson-core'],
        severity: 'high',
        status: 'replaced',
        title: 'Jackson 2 core/databind declared — Boot 4 uses Jackson 3',
        detail:
            'Spring Boot 4 auto-configures Jackson 3 (packages tools.jackson.*, artifacts tools.jackson.core:*). Jackson 2 databind/core are no longer managed by the Boot BOM and ' +
            'Boot no longer creates a Jackson 2 ObjectMapper bean or MappingJackson2HttpMessageConverter; Jackson 2 ObjectMappers continue to work only as hand-built instances.',
        action: 'Move Spring-facing code to tools.jackson.databind.json.JsonMapper and JacksonJsonHttpMessageConverter; keep com.fasterxml.jackson.core:jackson-annotations (shared by both majors).',
        replacement: { gav: 'tools.jackson.core:jackson-databind', minVersion: '3.0.0' },
        refs: [JACKSON_3_MIGRATION, MIGRATION_GUIDE],
    }),
    R({
        id: 'JACKSON2-DATATYPE',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson.datatype',
        artifactIds: ['jackson-datatype-jsr310', 'jackson-datatype-jdk8', 'jackson-datatype-parameter-names', 'jackson-datatype-guava', 'jackson-datatype-joda'],
        severity: 'medium',
        status: 'replaced',
        title: 'Jackson 2 datatype modules are built into Jackson 3',
        detail: 'JSR-310 (java.time), JDK 8 optionals and parameter-names support ship inside jackson-databind 3.x; explicit Jackson 2 datatype modules register against the wrong major.',
        action: 'Remove the Jackson 2 datatype modules (JSR-310 / JDK8 / parameter-names); for Joda or Guava use the tools.jackson equivalents if needed.',
        replacement: { gav: 'tools.jackson.core:jackson-databind', minVersion: '3.0.0' },
        refs: [JACKSON_3_MIGRATION],
    }),
    R({
        id: 'JACKSON2-MODULES',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson.module',
        artifactIds: ['jackson-module-kotlin', 'jackson-module-parameter-names', 'jackson-module-jakarta-xmlbind-annotations', 'jackson-module-blackbird', 'jackson-module-mrbean'],
        severity: 'medium',
        status: 'replaced',
        title: 'Jackson 2 extension modules',
        detail: 'Jackson 3 publishes its own module line under tools.jackson.module (e.g. jackson-module-kotlin); parameter-names and MrBean functionality is built into databind 3.',
        action: 'Replace with the tools.jackson.module artifact of the same name where one exists, otherwise delete the module.',
        replacement: { gav: 'tools.jackson.module:jackson-module-kotlin', minVersion: '3.0.0' },
        refs: [JACKSON_3_MIGRATION],
    }),
    R({
        id: 'JACKSON2-DATAFORMAT',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson.dataformat',
        artifactIds: ['jackson-dataformat-xml', 'jackson-dataformat-yaml', 'jackson-dataformat-csv', 'jackson-dataformat-properties', 'jackson-dataformat-avro', 'jackson-dataformat-cbor', 'jackson-dataformat-smile'],
        severity: 'medium',
        status: 'replaced',
        title: 'Jackson 2 dataformat modules',
        detail: 'Text and binary dataformats for Jackson 3 live under tools.jackson.dataformat; Jackson 2 dataformats only plug into Jackson 2 mappers.',
        action: 'Replace with tools.jackson.dataformat:<same artifactId> 3.x (XML, YAML, CSV, Properties, Avro, CBOR, Smile all have Jackson 3 versions).',
        replacement: { gav: 'tools.jackson.dataformat:jackson-dataformat-xml', minVersion: '3.0.0' },
        refs: [JACKSON_3_MIGRATION],
    }),
    R({
        id: 'JACKSON2-BOM',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson',
        artifactIds: ['jackson-bom'],
        severity: 'high',
        status: 'replaced',
        title: 'Jackson 2 BOM imported',
        detail: 'Importing the Jackson 2 BOM pins com.fasterxml.jackson.* versions that conflict with the Jackson 3 artifacts Boot 4 manages.',
        action: 'Remove the Jackson 2 BOM import, or import tools.jackson.core:jackson-bom (3.x) if you need to override Jackson 3 versions.',
        replacement: { gav: 'tools.jackson.core:jackson-bom', minVersion: '3.0.0' },
        refs: [JACKSON_3_MIGRATION],
    }),
    R({
        id: 'JACKSON3-OK',
        category: 'jackson',
        groupId: 'tools.jackson.core',
        artifactIds: ['*'],
        severity: 'info',
        status: 'ok',
        title: 'Jackson 3 artifacts',
        detail: 'tools.jackson.* artifacts match the Jackson 3 line managed by Boot 4.',
        action: 'No action.',
    }),
    R({
        id: 'JACKSON-ANNOTATIONS-OK',
        category: 'jackson',
        groupId: 'com.fasterxml.jackson.core',
        artifactIds: ['jackson-annotations'],
        severity: 'info',
        status: 'ok',
        title: 'jackson-annotations (shared by Jackson 2 and 3)',
        detail: 'Annotations keep the com.fasterxml.jackson.annotation package in both majors; Boot 4 manages the 3.x annotations line.',
        action: 'No action; just do not pin a 2.x version manually.',
    }),

    // ── Spring Security 7 ─────────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'SECURITY-NEEDS-7',
        category: 'security',
        groupId: 'org.springframework.security',
        artifactIds: ['spring-security-core', 'spring-security-web', 'spring-security-config', 'spring-security-oauth2-client', 'spring-security-oauth2-core', 'spring-security-oauth2-resource-server', 'spring-security-oauth2-jose', 'spring-security-ldap', 'spring-security-messaging', 'spring-security-acl', 'spring-security-crypto', 'spring-security-test', 'spring-security-data'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '7.0.0' },
        title: 'Spring Security 6.x artifacts with Spring Boot 4',
        detail:
            'Boot 4 manages Spring Security 7.0. Security 6.x artifacts are compiled against Framework 6 and are incompatible with Framework 7; Security 7 also removes the deprecated DSL ' +
            '(.and(), authorizeRequests(), antMatchers(), mvcMatchers(), WebSecurityConfigurerAdapter, csrf().disable() chaining) and changes requestMatchers path semantics.',
        action: 'Drop the explicit 6.x version (let the Boot 4 BOM manage 7.0) and rewrite SecurityFilterChain beans with the lambda DSL; use PathPatternRequestMatcher for custom matchers.',
        replacement: { gav: 'org.springframework.security:spring-security-core', minVersion: '7.0.0' },
        refs: [SECURITY_7_MIGRATION],
    }),
    R({
        id: 'SECURITY-7-OK',
        category: 'security',
        groupId: 'org.springframework.security',
        artifactIds: ['*'],
        severity: 'info',
        status: 'ok',
        range: { gte: '7.0.0' },
        title: 'Spring Security 7.x',
        detail: 'Spring Security 7 line matches the version managed by Boot 4.',
        action: 'No dependency action; confirm the lambda DSL and MockitoBean-based security tests.',
    }),
    R({
        id: 'SECURITY-AUTHZ-SERVER-NEEDS-2',
        category: 'security',
        groupId: 'org.springframework.security',
        artifactIds: ['spring-security-oauth2-authorization-server'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '2.0.0' },
        title: 'Spring Authorization Server 1.x with Boot 4',
        detail: 'Boot 4 manages Spring Authorization Server 2.x, which is built for Spring Security 7 / Framework 7.',
        action: 'Remove the explicit 1.x version and rely on the Boot 4 BOM (or set 2.x explicitly).',
        replacement: { gav: 'org.springframework.security:spring-security-oauth2-authorization-server', minVersion: '2.0.0' },
    }),
    R({
        id: 'SECURITY-KEYCLOAK-ADAPTER-DISCONTINUED',
        category: 'security',
        groupId: 'org.keycloak',
        artifactIds: ['keycloak-spring-boot-starter', 'keycloak-spring-boot-2-starter', 'keycloak-spring-security-adapter'],
        severity: 'high',
        status: 'incompatible',
        title: 'Keycloak Spring Boot adapter is discontinued',
        detail: 'The Keycloak Spring Boot/Spring Security adapters are no longer maintained and do not support Boot 3 Jakarta namespaces, Boot 4 or Security 7.',
        action: 'Switch to spring-boot-starter-security-oauth2-resource-server (JWT / JWK set validation) and keep Keycloak as the identity provider.',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-security-oauth2-resource-server' },
    }),

    // ── Hibernate 7 / Jakarta Persistence ────────────────────────────────────────────────────────────────────
    R({
        id: 'HIBERNATE-NEEDS-7',
        category: 'hibernate',
        groupId: 'org.hibernate.orm',
        artifactIds: ['hibernate-core', 'hibernate-entitymanager', 'hibernate-envers', 'hibernate-jpamodelgen'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '7.0.0' },
        title: 'Hibernate ORM 6.x with Spring Boot 4',
        detail:
            'Boot 4 manages Hibernate ORM 7 (JPA 3.2). Hibernate 7 removed Session.doWork / doReturningWork, ResultTransformer (use TupleTransformer + ResultListTransformer), ' +
            'the legacy Criteria API and version-specific dialects; dialect detection is automatic.',
        action: 'Remove the explicit 6.x version and migrate the removed APIs; delete explicit hibernate.dialect settings and @Type(type="...") string forms in favour of @JdbcTypeCode.',
        replacement: { gav: 'org.hibernate.orm:hibernate-core', minVersion: '7.0.0' },
        refs: ['https://docs.jboss.org/hibernate/orm/7.0/migration/html_single/Hibernate_ORM_Migration_Guide.html'],
    }),
    R({
        id: 'HIBERNATE-7-OK',
        category: 'hibernate',
        groupId: 'org.hibernate.orm',
        artifactIds: ['hibernate-core'],
        severity: 'info',
        status: 'ok',
        range: { gte: '7.0.0' },
        title: 'Hibernate ORM 7.x',
        detail: 'Matches the Hibernate line managed by Boot 4.',
        action: 'No dependency action.',
    }),
    R({
        id: 'HIBERNATE-LEGACY-GROUPID',
        category: 'hibernate',
        groupId: 'org.hibernate',
        artifactIds: ['hibernate-core', 'hibernate-entitymanager'],
        severity: 'blocker',
        status: 'replaced',
        title: 'Pre-Hibernate-6 groupId org.hibernate',
        detail: 'Hibernate 6+ is published under org.hibernate.orm; the old coordinates resolve to javax.persistence-era artifacts that cannot coexist with Jakarta Persistence 3.x.',
        action: 'Replace org.hibernate:hibernate-core with org.hibernate.orm:hibernate-core (managed by Boot 4 at 7.x).',
        replacement: { gav: 'org.hibernate.orm:hibernate-core', minVersion: '7.0.0' },
    }),
    R({
        id: 'HIBERNATE-TYPES-LIBRARY',
        category: 'hibernate',
        groupId: 'com.vladmihalcea',
        artifactIds: ['hibernate-types-60', 'hibernate-types-55', 'hibernate-types-5', 'hypersistence-utils-hibernate-60', 'hypersistence-utils-hibernate-62', 'hypersistence-utils-hibernate-63'],
        severity: 'medium',
        status: 'replaced',
        title: 'hibernate-types / hypersistence-utils pinned to an older Hibernate line',
        detail: 'JSON, array and immutable type mappings are natively supported through @JdbcTypeCode(SqlTypes.JSON) since Hibernate 6.2; the third-party Hibernate-6-specific modules are not built for Hibernate 7.',
        action: 'Replace the library usages with @JdbcTypeCode / @ArrayType, or move to the hypersistence-utils artifact that targets Hibernate 7.',
    }),
    R({
        id: 'HIBERNATE-VALIDATOR-NEEDS-9',
        category: 'hibernate',
        groupId: 'org.hibernate.validator',
        artifactIds: ['hibernate-validator'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '9.0.0' },
        title: 'Hibernate Validator 8.x with Jakarta Validation 3.1',
        detail: 'Boot 4 manages Hibernate Validator 9 (Jakarta Validation 3.1, Jakarta EE 11); 8.x targets Jakarta Validation 3.0 and EL 5.',
        action: 'Drop the explicit 8.x version and let the Boot 4 BOM manage Hibernate Validator 9.',
        replacement: { gav: 'org.hibernate.validator:hibernate-validator', minVersion: '9.0.0' },
    }),

    // ── Jakarta EE 11 namespace / legacy javax ────────────────────────────────────────────────────────────────
    R({
        id: 'JAKARTA-SERVLET',
        category: 'jakarta',
        groupId: 'javax.servlet',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.servlet artifacts (pre-Jakarta)',
        detail: 'Boot 4 runs on Servlet 6.1 (Tomcat 11) with the jakarta.servlet namespace; javax.servlet-api cannot be on the classpath together with it.',
        action: 'Replace with jakarta.servlet:jakarta.servlet-api (6.1) or simply the servlet starter.',
        replacement: { gav: 'jakarta.servlet:jakarta.servlet-api', minVersion: '6.1.0' },
    }),
    R({
        id: 'JAKARTA-VALIDATION',
        category: 'jakarta',
        groupId: 'javax.validation',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.validation artifacts (pre-Jakarta)',
        detail: 'Bean Validation moved to jakarta.validation (3.1 in Jakarta EE 11).',
        action: 'Replace with jakarta.validation:jakarta.validation-api (3.1) plus spring-boot-starter-validation.',
        replacement: { gav: 'jakarta.validation:jakarta.validation-api', minVersion: '3.1.0' },
    }),
    R({
        id: 'JAKARTA-ANNOTATION',
        category: 'jakarta',
        groupId: 'javax.annotation',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.annotation-api (pre-Jakarta @PostConstruct / @Resource)',
        detail: 'Common annotations (@PostConstruct, @PreDestroy, @Resource, @Generated) live in jakarta.annotation since Jakarta EE 9; Framework 7 only honours the jakarta namespace.',
        action: 'Replace with jakarta.annotation:jakarta.annotation-api (3.0), usually already pulled by spring-boot-starter.',
        replacement: { gav: 'jakarta.annotation:jakarta.annotation-api', minVersion: '3.0.0' },
    }),
    R({
        id: 'JAKARTA-PERSISTENCE',
        category: 'jakarta',
        groupId: 'javax.persistence',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.persistence (JPA 2.x API)',
        detail: 'JPA 3.2 uses the jakarta.persistence namespace; the javax API cannot be combined with Hibernate ORM 7.',
        action: 'Replace with jakarta.persistence:jakarta.persistence-api (3.2), normally via spring-boot-starter-data-jpa.',
        replacement: { gav: 'jakarta.persistence:jakarta.persistence-api', minVersion: '3.2.0' },
    }),
    R({
        id: 'JAKARTA-TRANSACTION',
        category: 'jakarta',
        groupId: 'javax.transaction',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.transaction-api (JTA 1.x)',
        detail: 'JTA 2.0 moved to jakarta.transaction; Spring Framework 7 transaction abstractions target the jakarta namespace.',
        action: 'Replace with jakarta.transaction:jakarta.transaction-api (2.0).',
        replacement: { gav: 'jakarta.transaction:jakarta.transaction-api', minVersion: '2.0.0' },
    }),
    R({
        id: 'JAKARTA-XMLBIND',
        category: 'jakarta',
        groupId: 'javax.xml.bind',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.xml.bind (JAXB 2.x API)',
        detail: 'JAXB 4 uses jakarta.xml.bind; the javax API is a Jakarta EE 8 artifact and clashes with the runtime Boot 4 manages.',
        action: 'Replace with jakarta.xml.bind:jakarta.xml.bind-api (4.0) and org.glassfish.jaxb:jaxb-runtime (4.x).',
        replacement: { gav: 'jakarta.xml.bind:jakarta.xml.bind-api', minVersion: '4.0.0' },
    }),
    R({
        id: 'JAKARTA-ACTIVATION',
        category: 'jakarta',
        groupId: 'javax.activation',
        artifactIds: ['*'],
        severity: 'blocker',
        status: 'replaced',
        title: 'javax.activation (pre-Jakarta)',
        detail: 'Jakarta Activation 2.1 uses the jakarta.activation namespace; required by JAXB 4 and Jakarta Mail.',
        action: 'Replace with jakarta.activation:jakarta.activation-api (2.1) / org.eclipse.angus:angus-activation.',
        replacement: { gav: 'jakarta.activation:jakarta.activation-api', minVersion: '2.1.0' },
    }),
    R({
        id: 'JAKARTA-MAIL',
        category: 'jakarta',
        groupId: 'javax.mail',
        artifactIds: ['*'],
        severity: 'high',
        status: 'replaced',
        title: 'javax.mail (JavaMail 1.x)',
        detail: 'Boot 4 mail support is built on Jakarta Mail 2.1 (jakarta.mail) with the Angus Mail runtime.',
        action: 'Replace with spring-boot-starter-mail (or jakarta.mail:jakarta.mail-api 2.1 + org.eclipse.angus:angus-mail).',
        replacement: { gav: 'org.springframework.boot:spring-boot-starter-mail' },
    }),
    R({
        id: 'JAKARTA-SERVLET-NEEDS-61',
        category: 'jakarta',
        groupId: 'jakarta.servlet',
        artifactIds: ['jakarta.servlet-api'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '6.1.0' },
        title: 'jakarta.servlet-api below 6.1',
        detail: 'Boot 4 baseline is Servlet 6.1 (Tomcat 11); older API jars hide newer methods such as the updated Cookie handling.',
        action: 'Remove the explicit version and rely on the Boot 4 BOM (6.1).',
        replacement: { gav: 'jakarta.servlet:jakarta.servlet-api', minVersion: '6.1.0' },
    }),
    R({
        id: 'JAKARTA-SERVLET-61-OK',
        category: 'jakarta',
        groupId: 'jakarta.servlet',
        artifactIds: ['jakarta.servlet-api'],
        severity: 'info',
        status: 'ok',
        range: { gte: '6.1.0' },
        title: 'jakarta.servlet-api 6.1+',
        detail: 'Matches the Servlet 6.1 baseline of Boot 4.',
        action: 'No action.',
    }),

    // ── Servlet containers ────────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'TOMCAT-NEEDS-11',
        category: 'jakarta',
        groupId: 'org.apache.tomcat.embed',
        artifactIds: ['tomcat-embed-core', 'tomcat-embed-el', 'tomcat-embed-websocket'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '11.0.0' },
        title: 'Embedded Tomcat 10.x pinned',
        detail: 'Boot 4 manages Tomcat 11 (Servlet 6.1); an explicit 10.x pin breaks the jakarta.servlet 6.1 contract and the virtual-thread protocol handler.',
        action: 'Remove the explicit Tomcat version and let the Boot 4 BOM manage Tomcat 11.',
        replacement: { gav: 'org.apache.tomcat.embed:tomcat-embed-core', minVersion: '11.0.0' },
    }),
    R({
        id: 'JETTY-NEEDS-12',
        category: 'jakarta',
        groupId: 'org.eclipse.jetty',
        artifactIds: ['jetty-server', 'jetty-servlet', 'jetty-webapp'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '12.0.0' },
        title: 'Jetty 11 pinned',
        detail: 'Boot 4 supports Jetty 12 (EE 11 / Servlet 6.1) only.',
        action: 'Remove the explicit Jetty version and use spring-boot-starter-jetty from the Boot 4 BOM.',
        replacement: { gav: 'org.eclipse.jetty:jetty-server', minVersion: '12.0.0' },
    }),

    // ── Spring ecosystem lines ────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'SPRING-FRAMEWORK-NEEDS-7',
        category: 'boot',
        groupId: 'org.springframework',
        artifactIds: ['spring-core', 'spring-web', 'spring-webmvc', 'spring-webflux', 'spring-context', 'spring-beans', 'spring-aop', 'spring-jdbc', 'spring-orm', 'spring-tx', 'spring-test', 'spring-expression', 'spring-jcl', 'spring-messaging', 'spring-websocket'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '7.0.0' },
        title: 'Spring Framework 6.x artifacts pinned',
        detail: 'Boot 4 is built on Spring Framework 7.0; Framework 7 removes deprecated 6.x APIs (LocalVariableTableParameterNameDiscoverer, Netty4ClientHttpRequestFactory, ...) and requires -parameters for parameter name discovery.',
        action: 'Remove the explicit Framework version (managed by the Boot 4 BOM) and ensure maven-compiler-plugin runs with <parameters>true</parameters>.',
        replacement: { gav: 'org.springframework:spring-core', minVersion: '7.0.0' },
    }),
    R({
        id: 'SPRING-FRAMEWORK-7-OK',
        category: 'boot',
        groupId: 'org.springframework',
        artifactIds: ['spring-core', 'spring-web', 'spring-webmvc', 'spring-webflux', 'spring-context', 'spring-beans', 'spring-aop', 'spring-jdbc', 'spring-orm', 'spring-tx', 'spring-test'],
        severity: 'info',
        status: 'ok',
        range: { gte: '7.0.0' },
        title: 'Spring Framework 7.x',
        detail: 'Matches the Framework line Boot 4 manages.',
        action: 'No action.',
    }),
    R({
        id: 'SPRING-DATA-NEEDS-2025-1',
        category: 'boot',
        groupId: 'org.springframework.data',
        artifactIds: ['spring-data-jpa', 'spring-data-commons', 'spring-data-redis', 'spring-data-mongodb', 'spring-data-elasticsearch', 'spring-data-jdbc', 'spring-data-r2dbc', 'spring-data-cassandra', 'spring-data-neo4j'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '4.0.0' },
        title: 'Spring Data 3.x artifacts pinned',
        detail: 'Boot 4 manages the Spring Data 2025.1 release train (4.x artifact versions) built for Framework 7; 3.x artifacts are Framework 6 only.',
        action: 'Remove the explicit Spring Data version and rely on the Boot 4 BOM / spring-data-bom 2025.1.',
        replacement: { gav: 'org.springframework.data:spring-data-jpa', minVersion: '4.0.0' },
    }),
    R({
        id: 'SPRING-CLOUD-NEEDS-2025-1',
        category: 'thirdparty',
        groupId: 'org.springframework.cloud',
        artifactIds: ['*'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '2025.1.0' },
        title: 'Spring Cloud release train before 2025.1',
        detail: 'Spring Cloud 2025.1 (Oakwood) is the first release train compatible with Boot 4 / Framework 7; older trains (2024.0, 2023.x, 2022.x) are Boot 3 or Boot 2 only.',
        action: 'Import spring-cloud-dependencies 2025.1.x and upgrade every spring-cloud-starter-* to that train.',
        replacement: { gav: 'org.springframework.cloud:spring-cloud-dependencies', minVersion: '2025.1.0' },
    }),
    R({
        id: 'SPRING-CLOUD-OK',
        category: 'thirdparty',
        groupId: 'org.springframework.cloud',
        artifactIds: ['*'],
        severity: 'info',
        status: 'ok',
        range: { gte: '2025.1.0' },
        title: 'Spring Cloud 2025.1+',
        detail: 'Matches the Spring Cloud train for Boot 4.',
        action: 'No action.',
    }),

    // ── Third-party libraries with Boot 4 version requirements ───────────────────────────────────────────────
    R({
        id: 'SPRINGDOC-NEEDS-3',
        category: 'thirdparty',
        groupId: 'org.springdoc',
        artifactIds: ['springdoc-openapi-starter-webmvc-ui', 'springdoc-openapi-starter-webmvc-api', 'springdoc-openapi-starter-webflux-ui', 'springdoc-openapi-starter-webflux-api', 'springdoc-openapi-starter-common'],
        severity: 'high',
        status: 'needs-upgrade',
        range: { lt: '3.0.0' },
        title: 'springdoc-openapi 2.x with Boot 4',
        detail: 'springdoc-openapi 2.x targets Boot 3 / Framework 6 and depends on Jackson 2; the 3.x line targets Boot 4 and Jackson 3.',
        action: 'Upgrade springdoc-openapi-starter-* to 3.x.',
        replacement: { gav: 'org.springdoc:springdoc-openapi-starter-webmvc-ui', minVersion: '3.0.0' },
    }),
    R({
        id: 'SPRINGDOC-1X-REMOVED',
        category: 'thirdparty',
        groupId: 'org.springdoc',
        artifactIds: ['springdoc-openapi-ui', 'springdoc-openapi-webmvc-core', 'springdoc-openapi-data-rest', 'springdoc-openapi-kotlin', 'springdoc-openapi-security'],
        severity: 'blocker',
        status: 'removed',
        title: 'springdoc-openapi 1.x artifacts (Boot 2 era)',
        detail: 'The 1.x artifacts target Spring Boot 2 and javax namespaces; they have no Boot 3/4 replacement under the same artifact id.',
        action: 'Replace with springdoc-openapi-starter-webmvc-ui (3.x) or springdoc-openapi-starter-webflux-ui (3.x).',
        replacement: { gav: 'org.springdoc:springdoc-openapi-starter-webmvc-ui', minVersion: '3.0.0' },
    }),
    R({
        id: 'SBA-NEEDS-4',
        category: 'thirdparty',
        groupId: 'de.codecentric',
        artifactIds: ['spring-boot-admin-starter-client', 'spring-boot-admin-starter-server'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '4.0.0' },
        title: 'Spring Boot Admin 3.x with Boot 4',
        detail: 'Spring Boot Admin 4.x is the line that supports Boot 4 / Framework 7 / Security 7.',
        action: 'Upgrade spring-boot-admin-starter-client / -server to 4.x.',
        replacement: { gav: 'de.codecentric:spring-boot-admin-starter-client', minVersion: '4.0.0' },
    }),
    R({
        id: 'MYBATIS-STARTER-ATTENTION',
        category: 'thirdparty',
        groupId: 'org.mybatis.spring.boot',
        artifactIds: ['mybatis-spring-boot-starter', 'mybatis-spring-boot-starter-test'],
        severity: 'low',
        status: 'attention',
        title: 'MyBatis Spring Boot starter — verify Boot 4 line',
        detail: 'The 3.x starter line targets Boot 3 / Framework 6; confirm a release built against Framework 7 and the Boot 4 auto-configuration modules before upgrading.',
        action: 'Check the latest mybatis-spring-boot release notes for Boot 4 support and upgrade accordingly.',
    }),
    R({
        id: 'MYBATIS-PLUS-ATTENTION',
        category: 'thirdparty',
        groupId: 'com.baomidou',
        artifactIds: ['mybatis-plus-boot-starter', 'mybatis-plus-spring-boot3-starter', 'mybatis-plus-boot-starter-test'],
        severity: 'low',
        status: 'attention',
        title: 'MyBatis-Plus — verify Boot 4 line',
        detail: 'MyBatis-Plus ships separate starters per Boot generation; the Boot 3 starter is not validated against Boot 4.',
        action: 'Verify the MyBatis-Plus release notes for Boot 4 / Framework 7 support and switch to the matching starter.',
    }),
    R({
        id: 'REDISSON-ATTENTION',
        category: 'thirdparty',
        groupId: 'org.redisson',
        artifactIds: ['redisson-spring-boot-starter', 'redisson-spring-data-3x', 'redisson-spring-data-3y'],
        severity: 'low',
        status: 'attention',
        title: 'Redisson Spring integration — verify Boot 4 line',
        detail: 'Redisson ships Spring Data Redis module variants per Spring generation (30x/3x for Boot 3); Boot 4 needs a release built against Spring Data 2025.1.',
        action: 'Upgrade Redisson to a release that declares Boot 4 / Spring Data 4 compatibility.',
    }),
    R({
        id: 'FASTJSON-ATTENTION',
        category: 'thirdparty',
        groupId: 'com.alibaba',
        artifactIds: ['fastjson', 'fastjson2', 'fastjson2-extension-spring6'],
        severity: 'low',
        status: 'attention',
        title: 'fastjson / fastjson2 on the classpath',
        detail: 'Boot 4 auto-configures Jackson 3 for HTTP message conversion; custom fastjson HttpMessageConverters or WebMvcConfigurer overrides must be re-validated against Framework 7.',
        action: 'Confirm fastjson is not wired into Spring MVC message conversion, or migrate those endpoints to Jackson 3.',
    }),
    R({
        id: 'AWS-SDK-V1-JACKSON2',
        category: 'thirdparty',
        groupId: 'com.amazonaws',
        artifactIds: ['*'],
        severity: 'low',
        status: 'attention',
        title: 'AWS SDK for Java v1 brings Jackson 2',
        detail: 'AWS SDK v1 depends on Jackson 2 (com.fasterxml) transitively; it coexists with Jackson 3 (different packages) but is not managed by the Boot 4 BOM, so Jackson 2 versions must be pinned explicitly.',
        action: 'Pin com.fasterxml.jackson.core:jackson-databind explicitly (or move to software.amazon.awssdk) and keep Jackson 2 out of Spring MVC converters.',
    }),
    R({
        id: 'SNAKEYAML-1X',
        category: 'thirdparty',
        groupId: 'org.yaml',
        artifactIds: ['snakeyaml'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '2.0.0' },
        title: 'SnakeYAML 1.x pinned',
        detail: 'Boot 3+ and Boot 4 require SnakeYAML 2.x (safe constructor by default); a 1.x pin breaks Boot YAML configuration parsing.',
        action: 'Remove the explicit 1.x version and let the Boot 4 BOM manage SnakeYAML 2.x.',
        replacement: { gav: 'org.yaml:snakeyaml', minVersion: '2.0.0' },
    }),

    // ── JDK 25 toolchain ──────────────────────────────────────────────────────────────────────────────────────
    R({
        id: 'LOMBOK-NEEDS-11842',
        category: 'toolchain',
        groupId: 'org.projectlombok',
        artifactIds: ['lombok'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '1.18.42' },
        title: 'Lombok below 1.18.42',
        detail: 'JDK 25 compilation needs Lombok 1.18.42 or newer; older versions fail with IllegalAccessError / unsupported class file version inside javac.',
        action: 'Upgrade lombok to 1.18.42+ (annotationProcessorPaths too) or drop Lombok for records.',
        replacement: { gav: 'org.projectlombok:lombok', minVersion: '1.18.42' },
    }),
    R({
        id: 'BYTEBUDDY-NEEDS-117',
        category: 'toolchain',
        groupId: 'net.bytebuddy',
        artifactIds: ['*'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '1.17.0' },
        title: 'Byte Buddy below 1.17',
        detail: 'Byte Buddy 1.17 is the first line with JDK 25 class-file support; older lines break Mockito / Hibernate proxies on Java 25.',
        action: 'Upgrade byte-buddy to 1.17.x (Boot 4 manages a Java 25 compatible version).',
        replacement: { gav: 'net.bytebuddy:byte-buddy', minVersion: '1.17.0' },
    }),
    R({
        id: 'ASM-NEEDS-98',
        category: 'toolchain',
        groupId: 'org.ow2.asm',
        artifactIds: ['*'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '9.8' },
        title: 'ASM below 9.8',
        detail: 'ASM 9.8 adds Java 25 (class file 69) support; older ASM versions throw IllegalArgumentException for newer class files.',
        action: 'Upgrade asm to 9.8+.',
        replacement: { gav: 'org.ow2.asm:asm', minVersion: '9.8' },
    }),
    R({
        id: 'MOCKITO-NEEDS-517',
        category: 'toolchain',
        groupId: 'org.mockito',
        artifactIds: ['mockito-core', 'mockito-junit-jupiter', 'mockito-inline'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '5.17.0' },
        title: 'Mockito below 5.17',
        detail: 'Mockito 5.17+ ships the Byte Buddy / JDK 25 combinations needed for inline mocks on Java 25.',
        action: 'Upgrade mockito-core to 5.17+ (or rely on the Boot 4 BOM).',
        replacement: { gav: 'org.mockito:mockito-core', minVersion: '5.17.0' },
    }),
    R({
        id: 'JACOCO-NEEDS-0812',
        category: 'toolchain',
        groupId: 'org.jacoco',
        artifactIds: ['jacoco-maven-plugin', 'org.jacoco.agent', 'org.jacoco.ant', 'org.jacoco.core'],
        severity: 'low',
        status: 'needs-upgrade',
        range: { lt: '0.8.12' },
        title: 'JaCoCo below 0.8.12',
        detail: 'JaCoCo 0.8.12 is required for Java 22+ bytecode instrumentation; older versions skip or crash on newer class files.',
        action: 'Upgrade jacoco-maven-plugin to 0.8.12+.',
        replacement: { gav: 'org.jacoco:jacoco-maven-plugin', minVersion: '0.8.12' },
    }),
    R({
        id: 'JAVASSIST-NEEDS-330',
        category: 'toolchain',
        groupId: 'org.javassist',
        artifactIds: ['javassist'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '3.30.0' },
        title: 'Javassist below 3.30',
        detail: 'Javassist 3.30 adds Java 25 class file support.',
        action: 'Upgrade javassist to 3.30.0+.',
        replacement: { gav: 'org.javassist:javassist', minVersion: '3.30.0' },
    }),
    R({
        id: 'KOTLIN-NEEDS-222',
        category: 'toolchain',
        groupId: 'org.jetbrains.kotlin',
        artifactIds: ['kotlin-stdlib', 'kotlin-maven-plugin', 'kotlin-gradle-plugin', 'kotlin-compiler-embeddable', 'kotlin-maven-allopen', 'kotlin-maven-noarg'],
        severity: 'medium',
        status: 'needs-upgrade',
        range: { lt: '2.2.0' },
        title: 'Kotlin below 2.2',
        detail: 'Kotlin 2.2 is the first stable line with a Java 25 compilation target; the Boot 4 BOM manages Kotlin 2.2.',
        action: 'Upgrade the Kotlin plugin and stdlib to 2.2.x.',
        replacement: { gav: 'org.jetbrains.kotlin:kotlin-stdlib', minVersion: '2.2.0' },
    }),
    R({
        id: 'COMPILER-PLUGIN-PARAMETERS',
        category: 'build',
        groupId: 'org.apache.maven.plugins',
        artifactIds: ['maven-compiler-plugin'],
        severity: 'low',
        status: 'needs-upgrade',
        range: { lt: '3.14.0' },
        title: 'maven-compiler-plugin below 3.14',
        detail: 'Spring Framework 7 needs -parameters to resolve @RequestParam / @PathVariable names; compiler plugin 3.14+ is managed by the Boot 4 parent and sets it by default.',
        action: 'Upgrade maven-compiler-plugin to 3.14+ and set <parameters>true</parameters> when the Boot parent is not inherited.',
        replacement: { gav: 'org.apache.maven.plugins:maven-compiler-plugin', minVersion: '3.14.0' },
    }),
];

const RULE_INDEX: Map<string, CompatRule[]> = (() => {
    const index = new Map<string, CompatRule[]>();
    for (const rule of COMPAT_RULES) {
        const list = index.get(rule.groupId) ?? [];
        list.push(rule);
        index.set(rule.groupId, list);
    }
    return index;
})();

/** Rules that may apply to a given groupId (the caller still filters by artifactId). */
export function rulesForGroup(groupId: string): readonly CompatRule[] {
    return RULE_INDEX.get(groupId) ?? [];
}

/** Rule for an exact (groupId, artifactId, optional version) triple — the first match wins. */
export function findRuleForArtifact(groupId: string, artifactId: string, version?: string | null): CompatRule | null {
    for (const rule of rulesForGroup(groupId)) {
        if (!rule.artifactIds.includes('*') && !rule.artifactIds.includes(artifactId)) continue;
        if (rule.range) {
            const inRange = isVersionInRange(version, rule.range);
            if (inRange !== true) continue;
        }
        return rule;
    }
    return null;
}

export function ruleById(id: string): CompatRule | undefined {
    return COMPAT_RULES.find((rule) => rule.id === id);
}

export const COMPAT_RULES_COUNT = COMPAT_RULES.length;
