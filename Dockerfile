# syntax=docker/dockerfile:1.7
# Lean multi-stage build for the Apify Standby-mode MCP server (Node 22, no browser, no native deps).

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
# devDependencies (typescript) are required for the build; pruned below
RUN npm ci --include=dev --no-fund --no-audit
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production \
    ACTOR_WEB_SERVER_PORT=3000 \
    SB4_MCP_HOST=0.0.0.0 \
    SB4_MCP_LOG_LEVEL=info
LABEL org.opencontainers.image.title="maven-sb4-compat-mcp" \
      org.opencontainers.image.description="Spring Boot 4 readiness MCP server (Apify Standby + stdio)" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY .actor ./.actor
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD wget -qO- http://127.0.0.1:${ACTOR_WEB_SERVER_PORT}/health || exit 1
CMD ["node", "dist/http-standby.js"]
