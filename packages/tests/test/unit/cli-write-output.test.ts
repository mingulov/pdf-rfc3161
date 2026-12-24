import { spawn, spawnSync } from "node:child_process";
import {
    chmodSync,
    chownSync,
    linkSync,
    lstatSync,
    mkdtempSync,
    readdirSync,
    readFileSync,
    rmSync,
    statSync,
    symlinkSync,
    writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isReplaceable, writeOutput } from "../../../cli/src/write-output.js";

const MODULE_URL = new URL("../../../cli/src/write-output.ts", import.meta.url).href;
const OLD = "the existing good file";
const posix = it.skipIf(process.platform === "win32");

describe("CLI output file", () => {
    let folder: string;
    let output: string;

    beforeEach(() => {
        folder = mkdtempSync(join(tmpdir(), "pdf-rfc3161-output-"));
        output = join(folder, "out.pdf");
    });

    afterEach(() => {
        rmSync(folder, { recursive: true, force: true });
    });

    /** Arguments that write `size` bytes to the output in another process. */
    const writer = (size: number) => [
        "--input-type=module",
        "-e",
        `import { writeOutput } from ${JSON.stringify(MODULE_URL)};
         await writeOutput(process.argv[1], new Uint8Array(${String(size)}));`,
        output,
    ];

    it("creates and replaces a file without leaving anything else behind", async () => {
        await writeOutput(output, Buffer.from("first"));
        expect(readFileSync(output, "utf8")).toBe("first");
        await writeOutput(output, Buffer.from("second"));
        expect(readFileSync(output, "utf8")).toBe("second");
        expect(readdirSync(folder)).toEqual(["out.pdf"]);
    });

    posix("keeps the existing file when the disk is full", () => {
        writeFileSync(output, OLD);
        // A file size limit fails in the middle of the write, like a full disk.
        const result = spawnSync("sh", [
            "-c",
            'ulimit -f 16; exec "$0" "$@"',
            process.execPath,
            ...writer(5_000_000),
        ]);
        expect(result.status).not.toBe(0);
        expect(statSync(output).size).toBe(OLD.length);
        expect(readdirSync(folder)).toEqual(["out.pdf"]);
    });

    posix.each(["SIGINT", "SIGTERM"] as const)(
        "keeps the existing file when %s stops the run",
        async (signal) => {
            writeFileSync(output, OLD);
            const size = 400_000_000;
            const child = spawn(process.execPath, writer(size), { stdio: "ignore" });
            const exited = new Promise<NodeJS.Signals | null>((resolve) => {
                child.once("exit", (_code, by) => {
                    resolve(by);
                });
            });
            const started = () =>
                readdirSync(folder).length > 1 || statSync(output).size !== OLD.length;
            while (child.exitCode === null && !started()) {
                await new Promise((resolve) => setTimeout(resolve, 1));
            }
            child.kill(signal);
            // A very fast disk may finish first; then the new file must be complete.
            const stopped = (await exited) === signal;
            expect(statSync(output).size).toBe(stopped ? OLD.length : size);
            expect(readdirSync(folder)).toEqual(["out.pdf"]);
        }
    );

    posix("keeps the file mode, symbolic links and hard links", async () => {
        writeFileSync(output, OLD);
        chmodSync(output, 0o660);
        const symbolic = join(folder, "symbolic.pdf");
        symlinkSync("out.pdf", symbolic);
        await writeOutput(symbolic, Buffer.from("new"));
        expect(lstatSync(symbolic).isSymbolicLink()).toBe(true);
        expect(readFileSync(output, "utf8")).toBe("new");
        expect(statSync(output).mode & 0o777).toBe(0o660);

        const hard = join(folder, "hard.pdf");
        linkSync(output, hard);
        await writeOutput(output, Buffer.from("newer"));
        expect(readFileSync(hard, "utf8")).toBe("newer");

        const dangling = join(folder, "dangling.pdf");
        symlinkSync("created.pdf", dangling);
        await writeOutput(dangling, Buffer.from("created"));
        expect(readFileSync(join(folder, "created.pdf"), "utf8")).toBe("created");
    });

    it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
        "respects a read-only file and works in a read-only folder",
        async () => {
            writeFileSync(output, OLD);
            chmodSync(output, 0o444);
            await expect(writeOutput(output, Buffer.from("new"))).rejects.toMatchObject({
                code: "EACCES",
            });
            expect(readFileSync(output, "utf8")).toBe(OLD);

            chmodSync(output, 0o644);
            chmodSync(folder, 0o555);
            try {
                await writeOutput(output, Buffer.from("new"));
            } finally {
                chmodSync(folder, 0o755);
            }
            expect(readFileSync(output, "utf8")).toBe("new");
        }
    );

    // A new file gets the group of the user or of the folder, and loses access
    // control lists. With rights for a group, that could let others read it.
    it.each([
        ["no special rights for the group", { mode: 0o644, gid: 50 }, true],
        ["only the owner may read", { mode: 0o600, gid: 50 }, true],
        ["the private group of the user", { mode: 0o664, gid: 1000 }, true],
        ["rights for a shared group", { mode: 0o640, gid: 50 }, false],
        ["write access for a shared group", { mode: 0o664, gid: 50 }, false],
        ["another owner", { mode: 0o644, gid: 1000, uid: 1001 }, false],
        ["several hard links", { mode: 0o644, gid: 1000, nlink: 2 }, false],
    ])("decides whether to replace a file: %s", (_, properties, expected) => {
        const existing = { isFile: () => true, uid: 1000, nlink: 1, ...properties };
        expect(isReplaceable(existing, 1000)).toBe(expected);
    });

    const otherGroup = process.getgroups?.().find((gid) => gid !== process.getegid?.());
    it.skipIf(process.platform === "win32" || otherGroup === undefined).each([0o644, 0o660])(
        "keeps another group and the mode %o",
        async (mode) => {
            writeFileSync(output, OLD);
            chownSync(output, -1, otherGroup ?? -1);
            chmodSync(output, mode);
            await writeOutput(output, Buffer.from("new"));
            expect(readFileSync(output, "utf8")).toBe("new");
            expect(statSync(output)).toMatchObject({ gid: otherGroup });
            expect(statSync(output).mode & 0o777).toBe(mode);
            expect(readdirSync(folder)).toEqual(["out.pdf"]);
        }
    );

    posix("writes to a device", async () => {
        await expect(writeOutput("/dev/null", Buffer.from("new"))).resolves.toBeUndefined();
        expect(statSync("/dev/null").isCharacterDevice()).toBe(true);
    });
});
