## Summary

<!-- One or two sentences describing the change and why it is needed. -->

## Changes

<!-- List the files/areas changed and the intent of each change. -->

- 

## Verification

- [ ] `npm run typecheck`
- [ ] `npm test`
- [ ] `npm run privacy-audit` (must print `PRIVACY AUDIT: 0 leaks`)

Commands run and results:

```text
<paste relevant output summary>
```

## Checklist

- [ ] No credentials, tokens, personal absolute paths, internal IPs or hostnames in code, docs or fixtures.
- [ ] `src/`, `.actor/` or `Dockerfile` not changed in a docs/infrastructure-only change (or the change is
      explicitly scoped to them).
- [ ] Version number unchanged (release bumps are handled in `docs/RELEASING.md` process).
- [ ] `CHANGELOG.md` updated when behaviour or tooling changes.
