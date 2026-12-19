/**
 * Minimal Maven-aware version comparison.
 *
 * Handles the shapes that matter for dependency rules: `3.5.7`, `4.0.0`, `4.0.0-SNAPSHOT`,
 * `2025.1.0`, `1.18.42`, `9.8`, `6.1.0`, `3.0.0-M1`, `1.0.0.Final`, `2.2.0-RC2`.
 * Non-numeric qualifiers are ordered: snapshot < milestone/alpha < beta/rc < release < sp/patch.
 */

const QUALIFIER_RANK: Array<[RegExp, number]> = [
    [/snapshot/i, 0],
    [/^(m|milestone|alpha|a)/i, 1],
    [/^(b|beta|rc|cr)/i, 2],
    [/^(sp|patch)/i, 4],
];

function qualifierRank(token: string): number {
    if (token === '') return 3;
    for (const [re, rank] of QUALIFIER_RANK) {
        if (re.test(token)) return rank;
    }
    return 3; // release / final / ga / anything else treated as a release
}

export interface ParsedVersion {
    numbers: number[];
    qualifiers: string[];
    raw: string;
}

/** Parse the leading dotted-numeric part of a Maven version string; returns null when there is no numeric core. */
export function parseVersion(version: string | null | undefined): ParsedVersion | null {
    if (!version) return null;
    const trimmed = version.trim();
    const match = /^(\d+(?:\.\d+)*)/.exec(trimmed);
    if (!match) return null;
    const numbers = match[1].split('.').map((n) => Number.parseInt(n, 10));
    const rest = trimmed.slice(match[1].length);
    const qualifiers = rest
        .split(/[-.]/)
        .map((q) => q.trim().toLowerCase())
        .filter((q) => q.length > 0 && !/^\d+$/.test(q));
    return { numbers, qualifiers, raw: trimmed };
}

/** Returns -1 | 0 | 1, or null when either side has no comparable numeric core. */
export function compareVersions(a: string | null | undefined, b: string | null | undefined): number | null {
    const left = parseVersion(a);
    const right = parseVersion(b);
    if (!left || !right) return null;
    const len = Math.max(left.numbers.length, right.numbers.length);
    for (let i = 0; i < len; i++) {
        const l = left.numbers[i] ?? 0;
        const r = right.numbers[i] ?? 0;
        if (l !== r) return l < r ? -1 : 1;
    }
    const lq = left.qualifiers;
    const rq = right.qualifiers;
    const qlen = Math.max(lq.length, rq.length);
    for (let i = 0; i < qlen; i++) {
        const l = i < lq.length ? qualifierRank(lq[i]) : 3;
        const r = i < rq.length ? qualifierRank(rq[i]) : 3;
        if (l !== r) return l < r ? -1 : 1;
    }
    return 0;
}

export interface VersionRange {
    /** Inclusive lower bound. */
    gte?: string;
    /** Exclusive upper bound. */
    lt?: string;
}

/** True when `version` lies within [gte, lt). Unknown bounds are open-ended. */
export function isVersionInRange(version: string | null | undefined, range: VersionRange): boolean | null {
    const v = parseVersion(version);
    if (!v) return null;
    if (range.gte !== undefined) {
        const cmp = compareVersions(version, range.gte);
        if (cmp === null || cmp < 0) return false;
    }
    if (range.lt !== undefined) {
        const cmp = compareVersions(version, range.lt);
        if (cmp === null || cmp >= 0) return false;
    }
    return true;
}

/** Extract a major Java release from strings like `17`, `1.8`, `21`, `25`, `${java.version}` (already resolved). */
export function javaMajor(version: string | null | undefined): number | null {
    const parsed = parseVersion(version);
    if (!parsed) return null;
    const [first, second] = parsed.numbers;
    if (first === undefined) return null;
    if (first === 1 && second !== undefined) return second; // legacy 1.8 style
    return first;
}

/** Major.minor line of a version, e.g. `4.0.3` -> `4.0`, `3.5` -> `3.5`, `5` -> `5.0`. */
export function versionLine(version: string | null | undefined): string | null {
    const parsed = parseVersion(version);
    if (!parsed) return null;
    return `${parsed.numbers[0] ?? 0}.${parsed.numbers[1] ?? 0}`;
}
