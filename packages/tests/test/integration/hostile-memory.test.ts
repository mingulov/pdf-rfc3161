import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runCli } from "../utils/cli-process.js";
import { HOSTILE_PDFS } from "../utils/hostile-pdfs.js";

/** The library alone needs 400 MB to 2.7 GB for these files of about 9 KB; Node itself 90 MB. */
const MAX_MEGABYTES = 300;

// Only a process of its own shows how much memory a file needs. The heap limit
// makes Node clean up early; it does not count the contents of streams.
const PRINT_MEMORY = `process.on("exit", () => {
    console.error("megabytes:", process.resourceUsage().maxRSS / 1024);
});`;

describe("memory for small hostile files", () => {
    let folder = "";
    beforeAll(() => {
        folder = mkdtempSync(join(tmpdir(), "pdf-rfc3161-hostile-"));
        writeFileSync(join(folder, "print-memory.cjs"), PRINT_MEMORY);
    });
    afterAll(() => {
        rmSync(folder, { recursive: true, force: true });
    });

    it.each([
        ["a compressed string", "none"],
        ["a compressed hexadecimal string", "none"],
        ["a compressed name", "PDF_ERROR"],
        ["a stream that all entries of an object stream share", "none"],
    ])("reads %s with little memory", async (name, expected) => {
        const { build, size } = HOSTILE_PDFS[name] ?? { build: () => new Uint8Array(), size: 0 };
        writeFileSync(join(folder, "hostile.pdf"), build(size));
        // Quoted, because a folder may have a space or a backslash in its name.
        const { code, stdout, stderr } = await runCli(
            ["verify", join(folder, "hostile.pdf"), "--json"],
            {
                NODE_OPTIONS: `--max-old-space-size=120 --require=${JSON.stringify(join(folder, "print-memory.cjs"))}`,
            }
        );
        // Without enough memory, Node ends with a signal and prints no JSON.
        expect(code).toBe(1);
        const report = JSON.parse(stdout) as { result?: string; error?: { code: string } };
        expect(report.error?.code ?? report.result).toBe(expected);
        const megabytes = Number(/megabytes: ([\d.]{1,20})/.exec(stderr)?.[1]);
        expect(megabytes).toBeLessThan(MAX_MEGABYTES);
    });
});
