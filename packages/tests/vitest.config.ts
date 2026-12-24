import { defineConfig } from "vitest/config";
import { globSync, readFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const cliPackageJson = JSON.parse(
    readFileSync(join(__dirname, "../cli/package.json"), "utf-8")
);

const coreSrc = resolve(__dirname, "../core/src");

// Files that replace modules or globals need a module registry of their own.
// All others share one per worker, which saves loading the library every time.
// Vitest matches only patterns with "/", also on Windows.
const testFiles = globSync("test/**/*.test.ts", { cwd: __dirname }).map((file) =>
    file.replaceAll("\\", "/")
);
const replacesModules = (file: string): boolean =>
    /\bvi\.(?:mock|doMock|hoisted|resetModules)\(|^vi\.stubGlobal\(/m.test(
        readFileSync(join(__dirname, file), "utf8")
    );
const isolatedFiles = testFiles.filter(replacesModules);
const sharedFiles = testFiles.filter((file) => !isolatedFiles.includes(file));

export default defineConfig({
    test: {
        globals: true,
        environment: "node",
        globalSetup: ["./test/key-pool.ts"],
        projects: [
            { extends: true, test: { name: "isolated", include: isolatedFiles } },
            {
                extends: true,
                test: {
                    name: "shared",
                    include: sharedFiles,
                    isolate: false,
                    restoreMocks: true,
                    unstubEnvs: true,
                    unstubGlobals: true,
                },
            },
        ],
        setupFiles: ["./test/setup.ts"],
        // The counters make tight loops up to 24 times slower, see test/utils/time-limit.ts.
        env: process.argv.some((argument) => argument.startsWith("--coverage"))
            ? { COUNTS_COVERAGE: "true" }
            : {},
        alias: {
            "pdf-rfc3161/internals": resolve(coreSrc, "internals.ts"),
            "pdf-rfc3161/advanced": resolve(coreSrc, "advanced.ts"),
            "pdf-rfc3161/rfcs/rfc5544": resolve(coreSrc, "rfcs/rfc5544.ts"),
            "pdf-rfc3161/rfcs/rfc8933": resolve(coreSrc, "rfcs/rfc8933.ts"),
            "pdf-rfc3161": resolve(coreSrc, "index.ts"),
            // Another build of the PDF library, to test it before an update:
            // PDF_LIBRARY=/path/to/node_modules/@cantoo/pdf-lib/es/index.js
            ...(process.env.PDF_LIBRARY && { "@cantoo/pdf-lib": process.env.PDF_LIBRARY }),
        },
        coverage: {
            provider: "v8",
            include: [`${coreSrc}/**/*.ts`],
            exclude: [
                `${coreSrc}/**/*.d.ts`,
                `${coreSrc}/**/*.test.ts`,
                // This module contains TypeScript interfaces only; V8 cannot remap it as JavaScript.
                `${coreSrc}/pki/validation-types.ts`,
            ],
            all: true,
            allowExternal: true,
            reporter: ["text", "html", "lcov"],
            reportsDirectory: "./coverage",
            // T13 floors: fail when coverage drops below the freshly
            // measured post-T12 baseline. Baseline 2026-10-03, vitest
            // 5.0.2 + @vitest/coverage-v8 5.0.2 on Node 24.21.0, suite
            // 2100 passed / 51 skipped / 2 todo: statements 90.25
            // (5418/6003), branches 85.39 (3882/4546), functions 96.72
            // (621/642), lines 92.24 (5055/5480); validation-session
            // lines 90.72 (225/248) / branches 87.64 (149/170); main
            // index branches 93.87 (46/49). Glob keys are matched
            // against paths relative to this directory. Later work
            // must keep the suite above these floors (R7): raise them
            // when coverage improves, never lower them to fit a drop.
            // T19: the one-call code (and its 46/49 branches) moved
            // from index.ts to timestamp-pdf.ts (audit S1); the
            // per-file floor follows the code at the same value.
            // index.ts is now a branchless barrel and needs no pin.
            // sol-pr85 fix round 2026-10-03, vitest 5.0.2 on Node
            // 24.21.0, suite 2146 passed / 51 skipped / 2 todo:
            // statements 90.33, branches 85.52, functions 96.73,
            // lines 92.31; validation-session lines 90.9 / branches
            // 88.06; timestamp-pdf branches unchanged at 93.87.
            thresholds: {
                statements: 90.33,
                branches: 85.52,
                functions: 96.73,
                lines: 92.31,
                "../core/src/pki/validation-session.ts": {
                    lines: 90.9,
                    branches: 88.06,
                },
                "../core/src/timestamp-pdf.ts": {
                    branches: 93.87,
                },
            },
        },
        testTimeout: 30000, // TSA requests can be slow
    },
    define: {
        VERSION: JSON.stringify(cliPackageJson.version),
    },
});
