# pdf-rfc3161

Pure-JS RFC 3161 PDF timestamping library. Monorepo with edge-runtime support (no native deps).

`AGENTS.md` is the single canonical project-instructions file (works for Codex, Cursor, Jules CLI, etc.). Do not add a `CLAUDE.md` copy or symlink.

## Commands

```bash
pnpm install            # uses pnpm workspaces — npm/yarn won't work
pnpm build              # builds all packages (tsup → ESM + CJS dual) and the demo
pnpm build:packages     # library and CLI only; enough for tests, lint and type checks
pnpm test               # needs a current build first (see below); about 2940 passed, 51 skipped, 2 todo
pnpm typecheck          # tsc --noEmit, all packages
pnpm lint               # eslint --fix, all packages
pnpm cli <args>         # run CLI from source (tsx)
pnpm test:full          # workspace tests, corpus robustness (missing/empty/all-skipped corpus fails), packed consumer, then demo E2E

# Filtered:
pnpm --filter pdf-rfc3161-tests test
pnpm --filter pdf-rfc3161-tests test:integration   # needs LIVE_TSA_TESTS=true
pnpm --filter pdf-rfc3161-tests benchmark          # CPU and peak memory by hand, needs `pnpm build`
pnpm --filter pdf-rfc3161-demo dev                 # Vite dev server
```

## Architecture

```
packages/
  core/   # pdf-rfc3161 — the library
    src/
      index.ts             # public API: timestampPdf, timestampPdfMultiple, KNOWN_TSA_URLS
      session.ts           # TimestampSession — step-by-step API
      constants.ts         # MAX_PDF_SIZE, DEFAULT_SIGNATURE_SIZE, LTV_SIGNATURE_SIZE
      tsa/                 # request/response/client (RFC 3161 protocol)
      pdf/                 # prepare, embed, extract, ltv, archive (PDF I/O)
      pki/                 # cert/ocsp/crl clients, validation-session, trust-store
      utils/               # logger (pluggable), circuit-breaker, fetchers
  cli/    # pdf-rfc3161-cli — published binary
  tests/  # pdf-rfc3161-tests — private; aliases pdf-rfc3161 → ../core/src
  demo/   # pdf-rfc3161-demo — private; Vite + React 19 + Playwright e2e
```

**PDF I/O quirk:** Uses `@cantoo/pdf-lib`, pinned exactly, because vanilla `pdf-lib` cannot append updates and would destroy existing signatures. Never call its `load`, `save` or `saveIncremental` in core: read with `loadPdfDocument()` and write with `appendUpdate()`. The guards in `parser-guards.ts` replace private methods of its parser. Read `docs/pdf-library-limitations.md` before changing the version.

**Module-level singletons:** OCSP/CRL/cert clients use shared `CircuitBreaker` instances. Serverless cold starts reset them; long-lived processes share state across calls. Tests must call `reset*Circuits()` between cases.

**Test imports point at source, not dist:** `packages/tests/vitest.config.ts` aliases `pdf-rfc3161` → `../core/src/index.ts`, so library changes need no rebuild to be tested, and type errors in core surface only via `pnpm typecheck`. **But `pnpm test` as a whole does require a current build:** the CLI suites run the real `packages/cli/dist/cli.cjs` and throw at collection (`missing build`/`missing build manifest`/`stale build: run \`pnpm build\``) when it is absent or was built from different `packages/cli/src` or `packages/core/src` sources. Run `pnpm build:packages` first, and again after editing core or CLI sources.

## Code style

- TypeScript strict + `noUncheckedIndexedAccess` + `noUnusedLocals/Parameters`
- Prettier: 4-space indent, double quotes, semicolons, 100-col, `"endOfLine":"lf"`
- ESLint: `typescript-eslint/strict-type-checked` + `eslint-plugin-security`
    - `security/detect-unsafe-regex` is **error** — use bounded quantifiers (`\s{1,100}` not `\s+`) for any regex over untrusted input (PDF bytes)
    - `security/detect-non-literal-regexp` is **warn** — add `// eslint-disable-next-line` only when length is bounded by code, not input
- `console.warn/error` allowed by lint; prefer `getLogger()` in library code (no offenders: `archive.ts` uses `getLogger().warn`; the only `console.*` calls are inside `utils/logger.ts` itself)
- ASCII-only in source files (historical commit: `use ASCII only characters in source`)

## Known issues (do not regress)

- **H3 — Default trust store is empty.** `packages/core/src/pki/default-trust-store.ts:BUNDLED_ROOT_CERTS_BASE64` is an empty array. `getDefaultTrustStore()` throws `STATE_ERROR` until a maintainer with network access and trust-anchor verification authority populates the curated root list. The procedure lives in `docs/maintain-trust-store.md`. Until then, callers must either pass a custom `SimpleTrustStore` with pinned roots, or `{ trustStore: null }` to skip chain validation explicitly.

For the full history of issues fixed across 0.1.x and the unreleased next-major work,
see `CHANGELOG.md`.

When fixing a regression, add a test in `packages/tests/test/unit/`.

## Jules sessions

`mingulov/pdf-rfc3161` has weekly automated review sessions (~45 over ~3 months) on 4 themes: Security / Performance / Testing / Code-Health. Patches are **suggestions**, not auto-merged.

```bash
jules remote list --session
jules remote pull --session <id>            # show diff
jules remote pull --session <id> --apply    # apply locally
jules teleport <id>                         # clone+branch+apply
```

When reviewing a Jules patch: check whether it touches files listed in "Known issues" above — those are pre-existing and may need a different fix than the one Jules proposed.

## Gotchas

- Some focused retry tests use **real** `setTimeout`/`AbortSignal.timeout`. Don't add global `vi.useFakeTimers()` — it breaks fetcher tests. Per-test fake timers are fine (see `tests/test/unit/tsa-client.test.ts`); the full suite takes about a minute on a busy machine.
- `tsconfig.base.json` sets `preserveSymlinks: true`.
- Integration job only runs on `main` (TSAs rate-limit), and so does the macOS 15 reader check. Don't expect them on PRs.
- A new push to a PR cancels its older CI run. `test/unit/ci-workflow-policy.test.ts` pins what each CI job must keep checking.
- Per-package `CHANGELOG.md` is gitignored; only root `CHANGELOG.md` is canonical.
- A time limit in a test goes through `expectQuick` (`tests/test/utils/time-limit.ts`): CI also runs the suite with coverage, whose counters make tight loops up to 24 times slower. Run `pnpm --filter pdf-rfc3161-tests test:coverage` before pushing such a test.
- `packages/core/src/utils.ts` (legacy top-level helpers) and `packages/core/src/utils/` (newer subdir) both exist — new code goes into `utils/`.
- `KNOWN_TSA_URLS` is a const object — adding a TSA there is the right way to expose it; don't hardcode TSA URLs elsewhere.
