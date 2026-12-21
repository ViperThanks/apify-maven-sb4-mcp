#!/usr/bin/env node
/**
 * Privacy / leak audit over the repository tree (source, tests, packaging, docs).
 *
 * Scans every tracked-area file except build output, dependencies and the lock file.
 * Checks for personal home paths, non-public IP addresses, private machine/internet
 * hostnames, secret/token patterns and personal e-mail addresses.
 * Findings are printed as `file:line` with the matched value redacted; exits 1 on any finding.
 * No external dependencies: runs with plain Node.js (>= 22) in CI without `npm ci`.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SELF = fileURLToPath(import.meta.url);
const SKIP_DIRS = new Set([
    '.git',
    'node_modules',
    'dist',
    'build',
    'target',
    'coverage',
    'logs',
    '.local',
    'apify_storage',
    '.orca',
]);
const SKIP_FILES = new Set(['package-lock.json', 'billing-dryrun.jsonl']);
const BINARY_EXT = /\.(png|jpe?g|gif|ico|webp|bmp|pdf|zip|gz|tgz|woff2?|ttf|eot|jar|class)$/i;

function walk(dir, out = []) {
    for (const entry of readdirSync(dir)) {
        if (SKIP_DIRS.has(entry)) continue;
        const full = join(dir, entry);
        const stat = statSync(full);
        if (stat.isDirectory()) walk(full, out);
        else if (
            !SKIP_FILES.has(entry) &&
            !entry.endsWith('.tsbuildinfo') &&
            full !== SELF &&
            !BINARY_EXT.test(entry)
        ) {
            out.push(full);
        }
    }
    return out;
}

const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g;
const SECRET_PATTERNS = [
    /\bapify_api_[A-Za-z0-9]{10,}\b/,
    /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/,
    /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
    /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
    /\bAIza[0-9A-Za-z_-]{35}\b/,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\bBearer\s+(?!APIFY_TOKEN\b)[A-Za-z0-9._~+/-]{20,}/,
    /(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9._~+/-]{8,}/i,
];
const EMAIL = /\b[A-Za-z0-9._%+-]+@(?:gmail|qq|163|126|outlook|hotmail|icloud|foxmail)\.com\b/gi;
const INTERNAL_HOSTS = [
    /\bviperthanks\b/gi,
    /\bvipermac-mini\b/gi,
    /\b[a-z0-9-]+\.ts\.net\b/gi,
    /(?<![a-z0-9.-])(?!(?:db\.example\.internal)\b)[a-z0-9-]+\.(?:internal|corp|lan|local)\b/gi,
];

const CHECKS = [
    {
        category: 'home-paths',
        description: 'personal absolute paths (/Users/<name>, /home/<name>)',
        match(line) {
            return line.match(/\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+/g) ?? [];
        },
    },
    {
        category: 'private-ips',
        description: 'IPv4 addresses other than loopback (127.0.0.1) / unspecified (0.0.0.0)',
        match(line) {
            const found = [];
            for (const raw of line.match(IPV4) ?? []) {
                const octets = raw.split('.').map(Number);
                if (octets.some((n) => n > 255)) continue;
                if (raw === '127.0.0.1' || raw === '0.0.0.0') continue;
                found.push(raw);
            }
            return found;
        },
    },
    {
        category: 'secret-tokens',
        description: 'API keys, tokens, private keys and credential assignments',
        match(line) {
            const found = [];
            for (const re of SECRET_PATTERNS) {
                const hits = line.match(new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`));
                if (hits) found.push(...hits);
            }
            return found;
        },
    },
    {
        category: 'emails',
        description: 'personal e-mail addresses',
        match(line) {
            return line.match(EMAIL) ?? [];
        },
    },
    {
        category: 'internal-hostnames',
        description: 'private machine names, Tailscale *.ts.net hosts and internal-only hostnames',
        match(line) {
            const found = [];
            for (const re of INTERNAL_HOSTS) {
                const hits = line.match(new RegExp(re.source, re.flags));
                if (hits) found.push(...hits);
            }
            return found;
        },
    },
];

const files = walk(ROOT).sort();
let hits = 0;
console.log(`Privacy audit over ${files.length} files in ${relative(process.cwd(), ROOT) || '.'}`);
for (const check of CHECKS) {
    const matches = [];
    for (const file of files) {
        const lines = readFileSync(file, 'utf8').split('\n');
        lines.forEach((line, index) => {
            const found = check.match(line);
            if (found.length === 0) return;
            // Never print the matched secret/PII itself: only location, category and count.
            matches.push(
                `    ${relative(ROOT, file)}:${index + 1}: [${check.category}] ${found.length} match(es), redacted`,
            );
        });
    }
    if (matches.length > 0) {
        hits += matches.length;
        console.log(`[LEAK] ${check.category} — ${check.description}`);
        console.log(matches.join('\n'));
    } else {
        console.log(`[ok]   ${check.category} — ${check.description}`);
    }
}
console.log('');
if (hits === 0) {
    console.log('PRIVACY AUDIT: 0 leaks');
} else {
    console.log(`PRIVACY AUDIT: ${hits} leak(s) found`);
    process.exit(1);
}
