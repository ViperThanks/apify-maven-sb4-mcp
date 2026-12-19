#!/usr/bin/env node
/**
 * Local stdio MCP entrypoint — for Claude Desktop, Cursor, Antigravity, Claude Code and CI agents.
 *
 *   node dist/stdio.js            (or npx apify-maven-sb4-mcp once published)
 *
 * Environment:
 *   SB4_MCP_ONLINE_LOOKUP=1     default `onlineLookup` to true for analyze_pom_sb4_readiness (off by default locally)
 *   SB4_MCP_BILLING_LOG=<path>   JSON-Lines dry-run billing telemetry (default: <os tmpdir>/apify-maven-sb4-mcp/billing-dryrun.jsonl)
 *   SB4_MCP_LOG_LEVEL=debug|info|warn|error
 *
 * stdout carries MCP traffic only; all diagnostics go to stderr.
 */

import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createDefaultMcpServer } from './server.js';
import { logger } from './log.js';
import { isMain } from './util/main.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

export async function runStdio(): Promise<void> {
    const server = createDefaultMcpServer();
    const transport = new StdioServerTransport();
    transport.onerror = (error) => logger.error('stdio transport error', { error: error.message });
    transport.onclose = () => {
        logger.info('stdin closed, exiting');
        process.exit(0);
    };
    await server.connect(transport);
    logger.info(`${PACKAGE_NAME} ${PACKAGE_VERSION} ready on stdio`);
    const shutdown = async (signal: string) => {
        logger.info('shutting down', { signal });
        await server.close().catch(() => undefined);
        process.exit(0);
    };
    process.on('SIGINT', () => void shutdown('SIGINT'));
    process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

if (isMain(import.meta.url)) {
    runStdio().catch((error) => {
        logger.error('fatal', { error: error instanceof Error ? error.stack ?? error.message : String(error) });
        process.exit(1);
    });
}
