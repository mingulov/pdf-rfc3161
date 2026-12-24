import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const read = (path: string): string => readFileSync(resolve(ROOT, path), "utf8");
const ci = read(".github/workflows/ci.yml");

function job(name: string, next: string): string {
    const start = ci.indexOf(`\n  ${name}:`);
    const end = ci.indexOf(`\n  ${next}:`);
    expect(start, `${name} must exist`).toBeGreaterThan(-1);
    expect(end, `${next} must follow ${name}`).toBeGreaterThan(start);
    return ci.slice(start, end);
}

describe("CI workflow policy", () => {
    it("cancels outdated pull request runs but never a run on main", () => {
        for (const workflow of [ci, read(".github/workflows/security.yml")]) {
            const header = workflow.split("\njobs:", 1)[0] ?? "";
            expect(header).toContain(
                "group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
            );
            expect(header).toContain("cancel-in-progress: true");
        }
    });

    it("runs the whole suite once per Node version, with coverage floors on Node 24", () => {
        const test = job("test", "lint");
        expect(test).toMatch(/name: Run tests\n\s{1,20}if: matrix\.node != '24'\n\s{1,20}run: pnpm test\n/);
        expect(test).toMatch(
            /name: Run tests with coverage\n\s{1,20}if: matrix\.node == '24'\n\s{1,20}run: pnpm --filter pdf-rfc3161-tests run test:coverage\n/
        );
        // The LTS consumer check exists nowhere else.
        expect(test).toMatch(
            /name: Verify packed consumer\n\s{1,20}if: matrix\.node == '24'\n\s{1,20}run: pnpm --filter pdf-rfc3161-tests test:package\n/
        );
    });

    it("keeps the signing gate on every browser engine and builds the demo there", () => {
        const browsers = ci.slice(ci.indexOf("\n  browser-matrix:"));
        expect(browsers).toContain("run: pnpm build\n");
        expect(browsers).toContain("playwright install --with-deps chromium firefox webkit");
        expect(browsers).toContain("test:browser:package -- --engine all");
    });

    it("tests every native reader on main and skips only macOS 15 on pull requests", () => {
        const native = job("native-pdf-compatibility", "integration");
        expect(native).toContain(
            `os: \${{ fromJSON(github.event_name == 'pull_request' && '["macos-26","windows-2025"]' || '["macos-15","macos-26","windows-2025"]') }}`
        );
    });

    it("type-checks and builds every package outside the Node matrix", () => {
        const lint = job("lint", "package-gates");
        expect(lint).toContain("run: pnpm typecheck\n");
        expect(lint).toContain("run: git diff --exit-code");
        const manifest = JSON.parse(read("package.json")) as { scripts: Record<string, string> };
        expect(manifest.scripts["build:packages"]).toBe(
            "pnpm --filter pdf-rfc3161 --filter pdf-rfc3161-cli run build"
        );
    });
});
