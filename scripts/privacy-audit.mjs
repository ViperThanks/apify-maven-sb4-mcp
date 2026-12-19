#!/usr/bin/env node
/**
 * Privacy / leak audit over the repository tree (source, tests, packaging, docs).
 * Scans every file except build output, dependencies and the lock file; exits 1 on any finding.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SKIP_DIRS = new Set(['node_modules', 'dist', '.git', '.local', 'apify_storage']);
const SKIP_FILES = new Set(['package-lock.json', 'billing-dryrun.jsonl']);

function walk(dir, out = []) {
    for (const entry of readdirSync(dir)) {
        if (SKIP_DIRS.has(entry)) continue;
        const full = join(dir, entry);
        const stat = statSync(full);
        if (stat.isDirectory()) walk(full, out);
        else if (!SKIP_FILES.has(entry) && !entry.endsWith('.tsbuildinfo') && full !== fileURLToPath(import.meta.url)) out.push(full);
    }
    return out;
}

const files = walk(ROOT).sort();
const textFiles = files.filter((f) => !/\.(png|jpg|gif|ico|woff2?|ttf|zip|gz)$/.test(f));

const CHECKS = [
    { category: 'home-paths', description: 'absolute /Users or /home paths', re: /\/Users\/|\/home\/[A-Za-z0-9_]+\//g },
    { category: 'private-ips', description: 'IP addresses other than loopback/unspecified', re: /(?<![\w.])(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)(?:\d{1,3}\.){3}\d{1,3}\b/g },
    { category: 'secrets', description: 'API keys / tokens / passwords (non-placeholder)', re: /apify_api_[a-z0-9]{10,}|\bsk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*[^$\s{<]{4,}/gi },
    { category: 'emails', description: 'personal e-mail addresses', re: /[A-Za-z0-9._%+-]+@(?:gmail|qq|163|126|outlook|hotmail|icloud|foxmail)\.com/g },
    { category: 'internal-hosts', description: 'real internal hostnames (non-example domains)', re: /(?<![a-z0-9.-])(?!(?:db\.example\.internal|client\.example|localhost)\b)[a-z0-9-]+\.(?:internal|corp|lan|local)\b/g },
];

let hits = 0;
console.log(`Privacy audit over ${textFiles.length} files in ${relative(process.cwd(), ROOT) || '.'}`);
for (const check of CHECKS) {
    const matches = [];
    for (const file of textFiles) {
        const text = readFileSync(file, 'utf8');
        const lines = text.split('\n');
        lines.forEach((line, index) => {
            check.re.lastIndex = 0;
            if (check.re.test(line)) {
                check.re.lastIndex = 0;
                matches.push(`    ${relative(ROOT, file)}:${index + 1}: ${line.trim().slice(0, 140)}`);
            }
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
