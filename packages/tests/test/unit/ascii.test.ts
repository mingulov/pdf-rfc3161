import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "vitest";

const ROOT = resolve(__dirname, "../../../..");
const SOURCE_FILE = /\.(?:ts|tsx|js|cjs|mjs|json|md|css|html|yml)$/;

/** Everything in the packages that is committed, or would be. */
function sourceFiles(): string[] {
    const listed = execFileSync(
        "git",
        ["ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate", "packages", ".github"],
        { cwd: ROOT, encoding: "utf8" }
    );
    const deleted = execFileSync("git", ["ls-files", "--deleted"], { cwd: ROOT, encoding: "utf8" });
    const gone = new Set(deleted.split("\n"));
    return listed.split("\n").filter((file) => SOURCE_FILE.test(file) && !gone.has(file));
}

// Emojis, typographic quotes and long dashes are easy to add by accident.
test("source files of all packages contain only ASCII characters", () => {
    const files = sourceFiles();
    expect(files).toContain("packages/core/src/index.ts");
    expect(files).toContain("packages/cli/src/cli.ts");

    const violations = files.flatMap((file) =>
        readFileSync(join(ROOT, file), "utf8")
            .split("\n")
            .flatMap((line, index) => {
                const character = /[^\x20-\x7E\t\r]/.exec(line)?.[0];
                return character === undefined
                    ? []
                    : [`${file}:${String(index + 1)} contains ${JSON.stringify(character)}`];
            })
    );
    expect(violations).toEqual([]);
});
