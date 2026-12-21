/**
 * Maven pom.xml parser built on fast-xml-parser.
 *
 * Goals:
 *  - Accept raw pom text with or without the `xmlns` namespace (the prefix is stripped).
 *  - Resolve `${property}` interpolation from the POM's own <properties> plus the implicit
 *    project.* / pom.* values; unresolved placeholders are kept verbatim and reported as warnings.
 *  - Expose parent, dependencies, dependencyManagement (BOM imports), plugins and modules in a flat model.
 *  - Fail loudly with a typed error (line/column when available) on malformed XML.
 */

import { XMLParser, XMLValidator } from 'fast-xml-parser';

export interface Gav {
    groupId: string;
    artifactId: string;
    version?: string;
}

export interface Dependency extends Gav {
    scope?: string;
    type?: string;
    classifier?: string;
    optional?: boolean;
    /** Version exactly as written in the POM (before interpolation). */
    rawVersion?: string;
    /** Name of the property that supplied the version, when it came from ${...}. */
    versionProperty?: string;
    /** Where the dependency was declared. */
    declaredIn: 'dependencies' | 'dependencyManagement' | 'profile';
    profileId?: string;
    /** Recursively unresolved `${...}` placeholders found in the version. */
    unresolved?: string[];
}

export interface Plugin {
    groupId?: string;
    artifactId: string;
    version?: string;
    configuration: Record<string, string | true>;
    /** True when the plugin only appears in <pluginManagement> (inherited defaults, not necessarily executed). */
    managedOnly?: boolean;
}

export interface ParentRef extends Gav {
    relativePath?: string;
}

export interface PomModel {
    groupId?: string;
    artifactId?: string;
    version?: string;
    packaging: string;
    parent?: ParentRef;
    properties: Record<string, string>;
    dependencies: Dependency[];
    managedDependencies: Dependency[];
    plugins: Plugin[];
    modules: string[];
    /** Non-fatal notes: unresolved placeholders, odd shapes, ignored sections. */
    warnings: string[];
}

export class PomParseError extends Error {
    readonly code = 'POM_PARSE_ERROR';
    readonly detail: { line?: number; column?: number };

    constructor(message: string, detail: { line?: number; column?: number } = {}) {
        super(message);
        this.name = 'PomParseError';
        this.detail = detail;
    }
}

// Only item tags become arrays; wrapper tags (<dependencies>, <plugins>, ...) stay objects.
const ARRAY_TAGS = new Set([
    'dependency',
    'plugin',
    'module',
    'profile',
    'execution',
    'repository',
    'pluginRepository',
    'include',
    'exclude',
    'path',
    'notifier',
    'exclusion',
]);

const IMPLICIT_PROJECT_KEYS: Record<string, (pom: RawPom) => string | undefined> = {
    'project.groupId': (p) => firstText(p.groupId) ?? firstText((p.parent as RawPom | undefined)?.groupId),
    'project.artifactId': (p) => firstText(p.artifactId),
    'project.version': (p) => firstText(p.version) ?? firstText((p.parent as RawPom | undefined)?.version),
    'project.parent.version': (p) => firstText((p.parent as RawPom | undefined)?.version),
    'project.parent.groupId': (p) => firstText((p.parent as RawPom | undefined)?.groupId),
    'pom.version': (p) => firstText(p.version) ?? firstText((p.parent as RawPom | undefined)?.version),
    'pom.groupId': (p) => firstText(p.groupId) ?? firstText((p.parent as RawPom | undefined)?.groupId),
    'version': (p) => firstText(p.version) ?? firstText((p.parent as RawPom | undefined)?.version),
};

type RawPom = Record<string, unknown>;

function isArrayLike(value: unknown): value is unknown[] {
    return Array.isArray(value);
}

/** fast-xml-parser gives strings for simple leaves, `{ '#text': ... }` when attributes are present, arrays for repeated tags. */
function firstText(value: unknown): string | undefined {
    if (value === undefined || value === null) return undefined;
    if (typeof value === 'string' || typeof value === 'number') return String(value).trim();
    if (isArrayLike(value)) return firstText(value[0]);
    if (typeof value === 'object') {
        const node = value as Record<string, unknown>;
        if (typeof node['#text'] === 'string') return (node['#text'] as string).trim();
        if (node['#text'] !== undefined) return String(node['#text']).trim();
        return undefined;
    }
    return undefined;
}

function asArray<T>(value: unknown): T[] {
    if (value === undefined || value === null) return [];
    return (Array.isArray(value) ? value : [value]) as T[];
}

/** Wrapper tags such as <dependencies> are objects; tolerate an array of wrappers too. */
function unwrap(value: unknown): unknown {
    return Array.isArray(value) ? value[0] : value;
}

function textOf(value: unknown): string {
    return firstText(value) ?? '';
}

function parseBoolean(value: string | undefined): boolean | undefined {
    if (value === undefined) return undefined;
    return value.trim().toLowerCase() === 'true';
}

const PARSER = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    removeNSPrefix: true,
    isArray: (name) => ARRAY_TAGS.has(name),
    parseTagValue: false,
    parseAttributeValue: false,
    trimValues: true,
    processEntities: true,
    commentPropName: undefined,
});

/** Validate XML well-formedness; throws {@link PomParseError} with line/column for malformed input. */
export function assertWellFormed(xml: string): void {
    if (typeof xml !== 'string' || xml.trim().length === 0) {
        throw new PomParseError('pom.xml content is empty');
    }
    const result = XMLValidator.validate(xml);
    if (result === true) return;
    const err = (result as { err: { msg: string; line: number; col: number } }).err;
    throw new PomParseError(`Malformed pom.xml: ${err.msg}`, { line: err.line, column: err.col });
}

interface InterpolationContext {
    properties: Record<string, string>;
    rawPom: RawPom;
    warnings: string[];
}

function interpolate(value: string, ctx: InterpolationContext, depth = 0, seen: Set<string> = new Set()): string {
    if (!value.includes('${') || depth > 16) return value;
    return value.replace(/\$\{([^}]+)\}/g, (match, key: string) => {
        const trimmedKey = key.trim();
        if (seen.has(trimmedKey)) {
            ctx.warnings.push(`Circular property reference \${${trimmedKey}}`);
            return match;
        }
        const implicit = IMPLICIT_PROJECT_KEYS[trimmedKey];
        const replacement = implicit ? implicit(ctx.rawPom) : ctx.properties[trimmedKey];
        if (replacement === undefined || replacement === '') {
            ctx.warnings.push(`Unresolved property \${${trimmedKey}}`);
            return match;
        }
        const next = new Set(seen);
        next.add(trimmedKey);
        return interpolate(replacement, ctx, depth + 1, next);
    });
}

function unresolvedPlaceholders(value: string | undefined): string[] | undefined {
    if (!value) return undefined;
    const matches = [...value.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1]);
    return matches.length > 0 ? matches : undefined;
}

function collectProperties(raw: RawPom, ctx: InterpolationContext): Record<string, string> {
    const props: Record<string, string> = {};
    const block = raw.properties as RawPom | undefined;
    if (block && typeof block === 'object') {
        for (const [key, value] of Object.entries(block)) {
            if (key.startsWith('@_') || key === '#text') continue;
            const text = textOf(value);
            props[key] = interpolate(text, ctx, 0, new Set([key]));
        }
    }
    return props;
}

function toDependency(raw: unknown, declaredIn: Dependency['declaredIn'], ctx: InterpolationContext, profileId?: string): Dependency | null {
    const node = raw as RawPom;
    if (!node || typeof node !== 'object') return null;
    const groupId = interpolate(textOf(node.groupId), ctx);
    const artifactId = interpolate(textOf(node.artifactId), ctx);
    if (!groupId || !artifactId) return null;
    const rawVersion = firstText(node.version);
    const dep: Dependency = {
        groupId,
        artifactId,
        declaredIn,
    };
    if (rawVersion !== undefined) {
        dep.rawVersion = rawVersion;
        dep.version = interpolate(rawVersion, ctx);
        const propMatch = /^\$\{([^}]+)\}$/.exec(rawVersion.trim());
        if (propMatch) dep.versionProperty = propMatch[1];
        const unresolved = unresolvedPlaceholders(dep.version);
        if (unresolved) dep.unresolved = unresolved;
    }
    const scope = firstText(node.scope);
    if (scope) dep.scope = scope;
    const type = firstText(node.type);
    if (type) dep.type = type;
    const classifier = firstText(node.classifier);
    if (classifier) dep.classifier = classifier;
    const optional = parseBoolean(firstText(node.optional));
    if (optional !== undefined) dep.optional = optional;
    if (profileId) dep.profileId = profileId;
    return dep;
}

function toPlugin(raw: unknown, ctx: InterpolationContext): Plugin | null {
    const node = raw as RawPom;
    if (!node || typeof node !== 'object') return null;
    const artifactId = interpolate(textOf(node.artifactId), ctx);
    if (!artifactId) return null;
    const plugin: Plugin = {
        artifactId,
        configuration: {},
    };
    const groupId = interpolate(textOf(node.groupId), ctx);
    plugin.groupId = groupId || 'org.apache.maven.plugins';
    const version = firstText(node.version);
    if (version !== undefined) plugin.version = interpolate(version, ctx);
    const config = node.configuration as RawPom | undefined;
    if (config && typeof config === 'object') {
        for (const [key, value] of Object.entries(config)) {
            if (key.startsWith('@_')) continue;
            const text = firstText(value);
            plugin.configuration[key] = text === undefined || text === '' ? true : interpolate(text, ctx);
        }
    }
    return plugin;
}

function readParent(raw: RawPom, ctx: InterpolationContext): ParentRef | undefined {
    const node = raw.parent as RawPom | undefined;
    if (!node || typeof node !== 'object') return undefined;
    const groupId = interpolate(textOf(node.groupId), ctx);
    const artifactId = interpolate(textOf(node.artifactId), ctx);
    const version = interpolate(firstText(node.version) ?? '', ctx);
    if (!groupId || !artifactId) return undefined;
    const parent: ParentRef = { groupId, artifactId };
    if (version) parent.version = version;
    if (node.relativePath !== undefined) parent.relativePath = firstText(node.relativePath) ?? '';
    return parent;
}

/** Parse raw pom.xml text into a {@link PomModel}. */
export function parsePom(xml: string): PomModel {
    assertWellFormed(xml);
    let parsed: unknown;
    try {
        parsed = PARSER.parse(xml);
    } catch (error) {
        throw new PomParseError(`Malformed pom.xml: ${(error as Error).message}`);
    }
    const root = parsed as RawPom;
    const project = (root.project as RawPom | undefined) ?? root;
    if (!project || typeof project !== 'object' || (firstText(project.artifactId) === undefined && project.parent === undefined)) {
        throw new PomParseError('Malformed pom.xml: <project> root element with <artifactId> or <parent> not found');
    }

    // 第一遍属性解析只用于建立属性表，必须丢弃这一遍的警告：
    // 此时 ctx.properties 还是空表，跨属性引用（如 <b>${a}</b>）会被误判为 Unresolved。
    const firstPassCtx: InterpolationContext = { properties: {}, rawPom: project, warnings: [] };
    const firstPassProperties = collectProperties(project, firstPassCtx);
    const ctx: InterpolationContext = { properties: firstPassProperties, rawPom: project, warnings: [] };

    const model: PomModel = {
        packaging: 'jar',
        properties: ctx.properties,
        dependencies: [],
        managedDependencies: [],
        plugins: [],
        modules: [],
        warnings: ctx.warnings,
    };

    model.groupId = interpolate(firstText(project.groupId) ?? '', ctx) || undefined;
    model.artifactId = interpolate(firstText(project.artifactId) ?? '', ctx) || undefined;
    const version = firstText(project.version);
    if (version !== undefined) model.version = interpolate(version, ctx);
    const packaging = firstText(project.packaging);
    if (packaging) model.packaging = packaging;
    model.parent = readParent(project, ctx);
    if (model.parent && !model.groupId) model.groupId = model.parent.groupId;
    if (model.parent && !model.version) model.version = model.parent.version;

    // 第二遍用第一遍属性表解析跨属性/项目级引用，并只把这一遍真正未解析的占位符记入 ctx.warnings。
    ctx.properties = collectProperties(project, ctx);
    model.properties = ctx.properties;

    const dependencyBlock = unwrap(project.dependencies) as RawPom | undefined;
    for (const raw of asArray<unknown>(dependencyBlock?.dependency)) {
        const dep = toDependency(raw, 'dependencies', ctx);
        if (dep) model.dependencies.push(dep);
    }

    const management = unwrap(project.dependencyManagement) as RawPom | undefined;
    for (const raw of asArray<unknown>((unwrap(management?.dependencies) as RawPom | undefined)?.dependency)) {
        const dep = toDependency(raw, 'dependencyManagement', ctx);
        if (dep) model.managedDependencies.push(dep);
    }

    const build = unwrap(project.build) as RawPom | undefined;
    for (const raw of asArray<unknown>((unwrap(build?.plugins) as RawPom | undefined)?.plugin)) {
        const plugin = toPlugin(raw, ctx);
        if (plugin) model.plugins.push(plugin);
    }
    const pluginManagement = unwrap(build?.pluginManagement) as RawPom | undefined;
    for (const raw of asArray<unknown>((unwrap(pluginManagement?.plugins) as RawPom | undefined)?.plugin)) {
        const plugin = toPlugin(raw, ctx);
        if (plugin && !model.plugins.some((p) => p.groupId === plugin.groupId && p.artifactId === plugin.artifactId)) {
            model.plugins.push({ ...plugin, managedOnly: true });
        }
    }

    for (const module of asArray<unknown>((unwrap(project.modules) as RawPom | undefined)?.module)) {
        const text = textOf(module);
        if (text) model.modules.push(text);
    }

    for (const rawProfile of asArray<unknown>((unwrap(project.profiles) as RawPom | undefined)?.profile)) {
        const profile = unwrap(rawProfile) as RawPom;
        const profileId = firstText(profile.id) ?? 'unknown-profile';
        const profileProps = collectProperties(profile, ctx);
        const profileCtx: InterpolationContext = { properties: { ...ctx.properties, ...profileProps }, rawPom: project, warnings: ctx.warnings };
        for (const raw of asArray<unknown>((unwrap(profile.dependencies) as RawPom | undefined)?.dependency)) {
            const dep = toDependency(raw, 'profile', profileCtx, profileId);
            if (dep) model.dependencies.push(dep);
        }
        const profileBuild = unwrap(profile.build) as RawPom | undefined;
        for (const raw of asArray<unknown>((unwrap(profileBuild?.plugins) as RawPom | undefined)?.plugin)) {
            const plugin = toPlugin(raw, profileCtx);
            if (plugin) model.plugins.push(plugin);
        }
    }

    // Deduplicate warnings while preserving order.
    model.warnings = [...new Set(ctx.warnings)];
    return model;
}

/** Heuristic: text looks like a pom.xml (rather than YAML/JSON/Gradle). */
export function looksLikePom(text: string): boolean {
    return /<project[\s>]/.test(text) && /<artifactId>/s.test(text);
}

/** Build a {@link PomModel} from structured input (dependency GAV list + optional properties/parent). */
export function modelFromStructured(input: {
    dependencies?: Array<{ groupId: string; artifactId: string; version?: string; scope?: string }>;
    properties?: Record<string, string | number>;
    parent?: Gav;
}): PomModel {
    const dependencies: Dependency[] = (input.dependencies ?? []).map((dep) => ({
        groupId: dep.groupId,
        artifactId: dep.artifactId,
        version: dep.version,
        scope: dep.scope,
        declaredIn: 'dependencies',
    }));
    const properties: Record<string, string> = {};
    for (const [key, value] of Object.entries(input.properties ?? {})) {
        properties[key] = String(value);
    }
    return {
        packaging: 'jar',
        properties,
        dependencies,
        managedDependencies: [],
        plugins: [],
        modules: [],
        warnings: [],
        parent: input.parent,
    };
}
