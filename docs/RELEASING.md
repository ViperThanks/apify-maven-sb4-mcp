# Releasing

This document describes the release conventions for `apify-maven-sb4-mcp`. It covers versioning,
changelog synchronization, and which existing scripts perform packaging and verification. There is
no release automation script in this repository yet; release steps below are manual and must be run
by a maintainer.

## Versioning (SemVer)

- Versions follow Semantic Versioning and are tagged in git as `vMAJOR.MINOR.PATCH` (for example
  `v0.1.0`), always with the `v` prefix.
- The tag version must exactly match `version` in `package.json` and the top entry in `CHANGELOG.md`.
- While the project is `0.x`, treat the minor number as the compatibility boundary:
  - **MAJOR**: breaking changes to MCP tool names, input/output schemas, pricing event names, or
    removal of supported transports.
  - **MINOR**: backwards-compatible additions such as new tools, new compatibility rules, new input
    fields, or new online lookup providers.
  - **PATCH**: backwards-compatible bug fixes, documentation updates, dependency bumps without
    behaviour changes.
- Never rewrite or delete an existing release tag; publish a new patch/minor release instead.

## Release checklist

1. Ensure the working tree is clean and up to date with `main`.
2. Move the `Unreleased` section of `CHANGELOG.md` under a new `## [X.Y.Z] - YYYY-MM-DD` heading
   (Keep a Changelog format: Added / Changed / Fixed / Infrastructure).
3. Bump `version` in `package.json` and refresh `package-lock.json` with `npm install --package-lock-only`.
4. Run the same gates as CI locally:
   ```bash
   npm ci
   npm run typecheck
   npm test
   npm run privacy-audit
   ```
5. Commit the release prep (`chore(release): vX.Y.Z`), then create an annotated tag:
   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```
6. Publish the GitHub Release from the pushed tag. Release notes categories are configured in
   `.github/release.yml` (Features, Bug Fixes, Documentation, Maintenance, Other Changes).

## Packaging and signing

Existing repository scripts and packaging inputs (no new release logic is introduced here):

| Artifact | How it is produced / verified | Notes |
|---|---|---|
| npm package | `npm run build`, then `npm pack` | `package.json` `files` ships `dist`, `README.md`, `LICENSE`; bin entry `dist/stdio.js`. Publishing (`npm publish`) is manual and only for tagged releases. |
| Docker / Apify image | `Dockerfile` (authoritative build), verified by `scripts/docker-smoke.mjs` via `npm run smoke:docker` or the CI `docker-smoke` job | `scripts/docker-smoke.mjs` builds the image, starts the container, exercises readiness/health/initialize/tools and adversarial inputs, then removes container and image. |
| Apify Actor | `apify push` from a maintainer account | Reads `.actor/` metadata (`actor.json`, `input_schema.json`, `pay_per_event.json`) and `Dockerfile`. |
| Privacy gate | `npm run privacy-audit` (`scripts/privacy-audit.mjs`) | Dependency-free static scan; run in the dedicated CI `privacy-audit` job and before every tag. |

Signing status: there is currently **no signing script** for npm tarballs, git tags, or container
images in this repository. Do not claim signed artifacts; if signing (for example npm provenance or
a signed git tag) is required, add it as a separate, reviewed change with its own documentation.

## Version history

See `CHANGELOG.md` for all released versions.
