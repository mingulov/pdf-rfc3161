# Contributing to pdf-rfc3161

Thanks for your interest! This is a pnpm monorepo targeting Node 22.18.0+.

## Setup

```bash
git clone https://github.com/mingulov/pdf-rfc3161.git
cd pdf-rfc3161
pnpm install
pnpm -r build
pnpm test
```

Use Node 26 (`.nvmrc`) for development, or a tsup-compatible runtime (Node 22.18.0+, Node 24.11.0+, or Node 26+) and pnpm (version pinned by the root `packageManager`).
TypeScript 7 runs `tsc`; the aliased TypeScript 6 package is the temporary compiler-API bridge
for lint and declaration tooling.

## Project structure

```
pdf-rfc3161/
|-- packages/
|   |-- core/    # pdf-rfc3161 — the library
|   |-- cli/     # pdf-rfc3161-cli — published binary
|   |-- tests/   # private; aliases pdf-rfc3161 -> ../core/src
|   `-- demo/    # private; Vite + React 19 + Playwright
|-- docs/              # maintainer docs
`-- .changeset/        # pending changesets
```

## Commands

| Command                                                | What it does                                     |
| ------------------------------------------------------ | ------------------------------------------------ |
| `pnpm test`                                            | Full unit suite across all packages              |
| `pnpm typecheck`                                       | `tsc --noEmit` on every workspace package        |
| `pnpm lint`                                            | ESLint `--fix` on every workspace package        |
| `pnpm format`                                          | Prettier `--write` on every workspace package    |
| `pnpm -r build`                                        | tsup builds for core + cli; Vite build for demo  |
| `pnpm --filter pdf-rfc3161-tests run test:integration` | Hits live TSAs — set `LIVE_TSA_TESTS=true` first |
| `pnpm --filter pdf-rfc3161-tests run test:robustness`  | Long-running adversarial suite                   |
| `pnpm --filter pdf-rfc3161-tests run test:coverage`    | v8 coverage report                               |
| `pnpm --filter pdf-rfc3161-demo dev`                   | Vite dev server for the demo app                 |
| `pnpm cli <args>`                                      | Run the CLI from source via tsx                  |

## Before opening a PR

1. **Add a changeset** describing user-visible changes:

    ```bash
    pnpm changeset
    ```

    Pick affected packages and bump type. Commit the generated `.changeset/*.md` along with your code. Skip the changeset only for internal-only edits (tests, docs, CI, examples that don't affect published output).

2. **Run the full check**: `pnpm test && pnpm typecheck && pnpm lint`.

3. **Network-touching changes** (TSA / OCSP / CRL / cert client, verify logic): also run the integration tests. They hit live TSA endpoints, so don't loop them — they're rate-limited.

4. **Security-relevant changes**: confirm the threat model was considered. The PR template has a section for this. If you're unsure, ask in the PR description.

## Updating dependencies

One pull request updates everything together. Each version is written down in one place:

| What                    | Where                                                                                           |
| ----------------------- | ----------------------------------------------------------------------------------------------- |
| npm packages and pnpm   | `pnpm update -r --latest`; pnpm skips versions that are less than a day old                     |
| GitHub Actions          | `.github/workflows` and `.github/actions`, always a full commit hash with the version behind it |
| Node.js for development | `.nvmrc` and `.github/actions/setup/action.yml`                                                 |
| uv and its checksum     | `.github/actions/pades-tools/action.yml`                                                        |
| Python                  | `packages/tests/python/.python-version`                                                         |
| pyHanko                 | `packages/tests/python/requirements.in`, then run the command at the top of `requirements.lock` |
| EU DSS                  | `packages/tests/dss-oracle/pom.xml`                                                             |
| qpdf and OpenSSL        | `packages/tests/scripts/pades-oracles.ts`, see `docs/pades-oracle-tools.md`                     |

1. Remove the entries under `overrides` in `pnpm-workspace.yaml` and run `pnpm install` and
   `pnpm audit --audit-level=moderate`. Put back only what the audit still needs.
2. Read the changelog of each runtime dependency of `packages/core`. The PDF library is pinned
   exactly, because we rely on some of its internals. `docs/pdf-library-limitations.md` has the
   steps for a new version. They end with a look at the output in Adobe Acrobat Reader.
3. Run `pnpm build`, `pnpm typecheck`, `pnpm lint` and `pnpm test:full`. CI adds the PAdES tools,
   the browsers, macOS and Windows.

Dependabot alerts and security updates are switched on in the repository settings and must stay
on: GitHub stops the weekly audit and fuzz runs after 60 days without a commit.

Dates to keep in mind:

- 30 April 2027: Node.js 22, the lowest supported version, reaches its end of life.
- 29 November 2027: GitHub removes the macOS 15 runner, used in `ci.yml`.
- October 2028: Python 3.12 reaches its end of life. The Ubuntu snapshot behind the pinned qpdf
  and OpenSSL packages is kept for at least two years.

## Releasing

Publishing uses npm staged publishing. The `Release` GitHub Actions workflow verifies and
stages `pdf-rfc3161` and `pdf-rfc3161-cli`, but it cannot make either package public. A
maintainer must inspect and approve each staged package with npm 2FA.

### One-time npm setup

For both npm packages, configure the GitHub Actions trusted publisher with:

- Organization or user: `mingulov`
- Repository: `pdf-rfc3161`
- Workflow filename: `release.yml`
- Allowed actions: `npm stage publish` only (disable direct `npm publish`)

Under each package's **Settings -> Publishing access**, select **Require two-factor
authentication and disallow tokens**. The workflow uses GitHub OIDC and has no `NPM_TOKEN`
secret.

### Stage a release

1. Merge all intended changes and their changesets into `main`.
2. Run `pnpm changeset version`, finalize the root `CHANGELOG.md`, and commit the release
   versions to `main`. The two public packages are a fixed Changesets group and release at
   the same version.
3. Wait for the normal `main` CI workflow to pass. The Release workflow refuses a commit
   without a successful CI run. A cancelled job, for example without a free macOS runner,
   has to be run again first.
4. In GitHub Actions, select **Release**, choose `main`, enter the package version without a
   `v` prefix (for example, `0.2.0`), and click **Run workflow**. The equivalent GitHub CLI
   commands are:

    ```bash
    gh workflow run release.yml --ref main -f version=0.2.0
    gh run watch
    ```

5. Wait for **Verify and package**, **Stage pdf-rfc3161@VERSION on npm**, and **Stage
   pdf-rfc3161-cli@VERSION on npm** to pass.

Before retrying a failed staging job, use `npm stage list <package>` and `npm stage view
<stage-id>` to check whether npm reserved that version despite a lost response. Rerun failed
jobs only when the failed package has no stage. If a failed core job did create a stage,
reject that core stage before rerunning failed jobs so the CLI dependency chain can proceed.
If a failed CLI job did create its stage, both packages are ready for review and no rerun is
needed.

The workflow confirms that CI passed on this commit, that the requested version matches both
package manifests, and that the changelog has notes for it. It builds, typechecks, lints,
runs the unit and offline PAdES interoperability suites, checks a packed consumer, and
audits the files and dependencies of both tarballs (`packages/tests/scripts/audit-packages.ts`). The downloadable `npm-packages` GitHub
artifact contains the exact tarballs sent to npm.

### Review and approve

Use Node 22.14.0 or newer, npm CLI 11.15.0 or newer, and an npm account with package access
and 2FA. GitHub CLI can start and watch the workflow, but approval belongs to npm and
cannot be done with `gh`.

```bash
npm stage list pdf-rfc3161
npm stage list pdf-rfc3161-cli
npm stage view <core-stage-id>
npm stage view <cli-stage-id>
```

Download both staged tarballs into an empty temporary directory. Compare each downloaded
tarball's SHA-256/SHA-512 digest with the recorded digest in the workflow's **Audited release
artifacts** summary before installing anything. Then install both downloaded tarballs together
and exercise the packaged CLI:

```bash
review_dir=$(mktemp -d)
cd "$review_dir"
npm stage download <core-stage-id>
npm stage download <cli-stage-id>
sha256sum ./pdf-rfc3161-0.2.0-*.tgz ./pdf-rfc3161-cli-0.2.0-*.tgz
sha512sum ./pdf-rfc3161-0.2.0-*.tgz ./pdf-rfc3161-cli-0.2.0-*.tgz
npm init -y
npm install ./pdf-rfc3161-0.2.0-*.tgz ./pdf-rfc3161-cli-0.2.0-*.tgz
test "$(./node_modules/.bin/pdf-rfc3161 --version)" = "0.2.0"
./node_modules/.bin/pdf-rfc3161 --help
```

After review, approve core first and CLI second. Each command prompts for 2FA and makes that
package public:

```bash
npm stage approve <core-stage-id>
npm stage approve <cli-stage-id>
```

You can instead approve from the **Staged Packages** tab on npmjs.com. To discard a bad
stage, use `npm stage reject <stage-id>`; rejection also requires 2FA. Finally, confirm both
live versions:

```bash
npm view pdf-rfc3161 version
npm view pdf-rfc3161-cli version
```

### Finalize the GitHub release

After both npm approvals are visible on the public registry, run the **Finalize Release**
workflow on `main`. Supply the version and the numeric run ID of the successful Release run:

```bash
gh workflow run finalize-release.yml --ref main \
  -f version=0.2.0 \
  -f release_run_id=<successful-release-run-id>
gh run watch
```

The finalizer verifies that both package manifests and the release's changelog section match the
requested version, an `Unreleased` section, if present, is empty, the referenced Release run
succeeded for a commit on `main`, and both npm packages are public. It then creates
`v0.2.0` at the released commit and publishes the GitHub Release using the
`0.2.0` changelog section. It cannot stage, approve, or publish npm packages.

Do not create a release tag before npm approval. Merging to `main` in the meantime does no
harm: npm provenance, the Git tag, and the GitHub Release all identify the released commit.

## Code style

- TypeScript strict + `noUncheckedIndexedAccess` enabled.
- Prettier: 4-space indent, double quotes, semicolons, 100-col width, LF line endings (see `.editorconfig`).
- ESLint with `eslint-plugin-security`. ReDoS-prone unbounded regex quantifiers (`\s+`, `\d+`) are flagged — use bounded forms (`\s{1,N}`).
- Source files are **ASCII-only**, enforced by `packages/tests/test/unit/ascii.test.ts`. Use `--` instead of em-dash, `Sec.` instead of section sign, etc.

## Tests

Tests live in `packages/tests/test/{unit,integration,fixtures,utils}/`. The Vitest config aliases `pdf-rfc3161` → `../core/src/index.ts`, so tests import from source directly and don't require a built `dist/`.

Test files share a worker, and with it the loaded library and its circuit breakers. Files that replace modules (`vi.mock`, `vi.resetModules` and similar) get one of their own; `vitest.config.ts` finds them by itself. `generateRSAKeyPair()` hands out keys that are created once per run.

Per-test fake timers are encouraged for retry/backoff logic — see `packages/tests/test/unit/cert-client.test.ts` for the canonical pattern. Do **not** introduce a top-of-file `vi.useFakeTimers()` — that has historically broken fetcher tests.

## Reporting bugs

Use the GitHub issue template: <https://github.com/mingulov/pdf-rfc3161/issues/new/choose>. Include the pdf-rfc3161 version, Node version, runtime (Node / Workers / Deno / Browser), and a minimal reproduction.

## Security issues

Please do **not** file public issues for security problems. See `SECURITY.md` for the disclosure procedure.

## License

By contributing you agree your work is MIT-licensed (see `LICENSE`).
