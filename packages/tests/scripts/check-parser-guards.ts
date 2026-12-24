// Which guards against hostile PDFs does the installed PDF library still need?
//
//   pnpm --filter pdf-rfc3161-tests check:parser-guards [path to another build]
//
// Reads every hostile sample with the library alone, in a process with little
// time and memory. It only reports: a guard that is no longer needed costs
// almost nothing, so an update of the library never has to wait for this.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { HOSTILE_PDFS } from "../test/utils/hostile-pdfs";

const MAX_SECONDS = 1;
/** For the whole process; Node itself needs about 90. */
const MAX_MEGABYTES = 300;

const library =
    process.argv[2] === undefined
        ? createRequire(import.meta.url).resolve("@cantoo/pdf-lib")
        : resolve(process.argv[2]);
const READ = `
    const { PDFDocument } = await import(process.argv[1]);
    const { readFileSync } = await import("node:fs");
    console.warn = () => {};
    const bytes = new Uint8Array(readFileSync(process.argv[2]));
    const started = performance.now();
    await PDFDocument.load(bytes, { updateMetadata: false }).catch(() => {});
    const megabytes = process.resourceUsage().maxRSS / 1024;
    console.log(((performance.now() - started) / 1000).toFixed(2), megabytes.toFixed(0));
`;

const print = (line: string): void => {
    process.stdout.write(`${line}\n`);
};

const folder = mkdtempSync(join(tmpdir(), "pdf-rfc3161-guards-"));
const needed = new Map<string, boolean>();
try {
    print(`Library: ${library}`);
    for (const [name, { guard, build, size, notBefore }] of Object.entries(HOSTILE_PDFS)) {
        const path = join(folder, "sample.pdf");
        const pdf = build(size);
        writeFileSync(path, pdf);
        const { status, signal, stdout } = spawnSync(
            process.execPath,
            [
                `--max-old-space-size=${String(MAX_MEGABYTES)}`,
                "--input-type=module",
                "--eval",
                READ,
                pathToFileURL(library).href,
                path,
            ],
            { encoding: "utf8", timeout: MAX_SECONDS * 5000, stdio: ["ignore", "pipe", "ignore"] }
        );
        const [seconds = 0, megabytes = 0] = stdout.split(" ").map(Number);
        const isFine = status === 0 && seconds <= MAX_SECONDS && megabytes <= MAX_MEGABYTES;
        const result =
            status === 0
                ? `${seconds.toFixed(2)} s, ${String(megabytes)} MB`
                : signal === "SIGTERM"
                  ? `over ${String(MAX_SECONDS * 5)} s`
                  : `over ${String(MAX_MEGABYTES)} MB`;
        const note = isFine && notBefore !== undefined ? ` (needed after ${notBefore})` : "";
        print(
            `${isFine ? "fine  " : "NEEDED"} ${guard.padEnd(24)} ${result.padEnd(15)} ${name}, ${String(Math.ceil(pdf.length / 1024))} KB${note}`
        );
        needed.set(guard, (needed.get(guard) ?? false) || !isFine || notBefore !== undefined);
    }
    const unneeded = [...needed].filter(([, isNeeded]) => !isNeeded).map(([guard]) => guard);
    print(
        unneeded.length === 0
            ? "All guards are still needed."
            : `No longer needed: ${unneeded.join(", ")}. See docs/pdf-library-limitations.md.`
    );
} finally {
    rmSync(folder, { recursive: true, force: true });
}
