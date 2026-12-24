import {
    accessSync,
    closeSync,
    constants,
    openSync,
    readSync,
    realpathSync,
    statSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { MAX_PDF_SIZE } from "pdf-rfc3161";
import { usageError } from "./arguments.js";

const MIB = 1024 * 1024;

const statOrUndefined = (path: string): ReturnType<typeof statSync> | undefined =>
    statSync(path, { throwIfNoEntry: false });

/** Refuses a file that the library would refuse, before it is read. */
export function assertInputSize(inputFile: string): void {
    const size = Number(statOrUndefined(inputFile)?.size ?? 0);
    if (size > MAX_PDF_SIZE) {
        throw usageError(
            `${inputFile} has ${String(Math.ceil(size / MIB))} MiB, ` +
                `but the limit is ${String(MAX_PDF_SIZE / MIB)} MiB`
        );
    }
}

/**
 * Finds out before the first request whether the result can be written, and
 * whether it would replace something that the command did not make.
 */
export function assertUsableOutput(inputFile: string, outputFile: string, force: boolean): void {
    assertOutputNotInput(inputFile, outputFile);
    const existing = statOrUndefined(outputFile);
    if (existing === undefined) {
        const folder = dirname(outputFile);
        if (statOrUndefined(folder)?.isDirectory() !== true) {
            throw usageError(`Cannot write ${outputFile}: there is no folder ${folder}`);
        }
        assertWritable(folder, outputFile);
        return;
    }
    if (existing.isDirectory()) {
        throw usageError(`Cannot write ${outputFile}: it is a folder`);
    }
    assertWritable(outputFile, outputFile);
    // Pipes and devices keep nothing.
    if (force || !existing.isFile() || Number(existing.size) === 0) return;
    if (!isResultOf(outputFile, inputFile)) {
        throw usageError(
            `${outputFile} exists, and it is not an earlier result for this PDF. ` +
                "Choose another name, or use --force to replace it."
        );
    }
}

function assertWritable(path: string, outputFile: string): void {
    try {
        accessSync(path, constants.W_OK);
    } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw usageError(`Cannot write ${outputFile}: ${reason}`);
    }
}

/**
 * A result begins with all bytes of its input, because the library only appends.
 * It leaves out text before the header, which versions before 0.5.0 kept.
 */
function isResultOf(outputFile: string, inputFile: string): boolean {
    const start = Buffer.alloc(1024);
    const file = openSync(inputFile, "r");
    try {
        readSync(file, start, 0, start.length, 0);
    } finally {
        closeSync(file);
    }
    const header = start.indexOf("%PDF-");
    return (
        startsWith(outputFile, inputFile, 0) ||
        (header > 0 && startsWith(outputFile, inputFile, header))
    );
}

/** Whether a file starts with all bytes that the other one has from `offset` on. */
function startsWith(longFile: string, shortFile: string, offset: number): boolean {
    const files = [openSync(longFile, "r")];
    try {
        files.push(openSync(shortFile, "r"));
        const [long = 0, short = 0] = files;
        const expected = Buffer.alloc(MIB);
        const actual = Buffer.alloc(MIB);
        for (let position = 0; ;) {
            const length = readSync(short, expected, 0, MIB, offset + position);
            if (length === 0) return true;
            let read = 0;
            while (read < length) {
                const count = readSync(long, actual, read, length - read, position + read);
                if (count === 0) return false;
                read += count;
            }
            if (!expected.subarray(0, length).equals(actual.subarray(0, length))) return false;
            position += length;
        }
    } finally {
        files.forEach(closeSync);
    }
}

/**
 * Resolve a path for same-file comparison: canonicalize through the
 * filesystem when the path exists (follows symlinks, normalizes case on
 * macOS/Windows tmpdirs), otherwise fall back to absolute resolution so a
 * not-yet-created output still compares correctly against the input.
 */
function resolveSameFileCandidate(candidate: string): string {
    try {
        return realpathSync(candidate);
    } catch {
        return resolve(candidate);
    }
}

/**
 * Filesystem identity of an existing path. statSync follows symlinks, so
 * this catches same-path, symlink, hardlink, and case-variant aliases of
 * one file. Returns null when the path cannot be stated (missing file).
 */
function fileIdentity(candidate: string): string | null {
    try {
        const stats = statSync(candidate);
        return `${stats.dev.toString()}:${stats.ino.toString()}`;
    } catch {
        return null;
    }
}

/**
 * Refuse to write the output over the input file. (A local hardlink swap
 * between this check and the write remains theoretically possible; this
 * guard targets operator error, not a hostile filesystem.)
 */
function assertOutputNotInput(inputFile: string, outputFile: string): void {
    const inputId = fileIdentity(inputFile);
    const outputId = fileIdentity(outputFile);
    const sameFile =
        (inputId !== null && inputId === outputId) ||
        resolveSameFileCandidate(outputFile) === resolveSameFileCandidate(inputFile);
    if (sameFile) {
        throw usageError(
            `Refusing to overwrite the input file (output "${outputFile}" is the same file as the input). Choose a different output path.`
        );
    }
}

export function generateOutputFilename(inputFile: string): string {
    const dir = dirname(inputFile);
    const base = basename(inputFile);
    const dotIndex = base.lastIndexOf(".");

    if (dotIndex > 0) {
        const name = base.slice(0, dotIndex);
        const ext = base.slice(dotIndex);
        return join(dir, `${name}-timestamped${ext}`);
    }

    return join(dir, `${base}-timestamped`);
}
