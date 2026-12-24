import { constants, rmSync, writeFileSync, type Stats } from "node:fs";
import { access, lstat, open, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

const STOP_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

/**
 * Errors that mean "no new file in this folder", not "this data cannot be
 * stored". Writing in place then works or names the right file in its error.
 */
const FOLDER_ERRORS = new Set(["EACCES", "EPERM", "EROFS", "EBUSY", "ENOENT"]);

function errorCode(error: unknown): string | undefined {
    return error instanceof Error ? (error as NodeJS.ErrnoException).code : undefined;
}

type FileIdentity = Pick<Stats, "mode" | "uid" | "gid" | "nlink"> & { isFile(): boolean };

/**
 * True when a new file can take the place of this one and nobody gains access.
 * Devices, pipes, files with several hard links and files of another owner have
 * to be written in place. So do files with rights for a shared group: Node
 * cannot copy access control lists, which hide behind these rights. A group
 * with the number of the user is the private group of that user.
 */
export function isReplaceable(
    existing: FileIdentity,
    user: number | undefined = process.getuid?.()
): boolean {
    if (!existing.isFile() || existing.nlink !== 1) return false;
    if (user === undefined) return true;
    const groupRights = (existing.mode >> 3) & 7;
    const everyoneRights = existing.mode & 7;
    const onlyForGroup = (groupRights & ~everyoneRights) !== 0;
    return existing.uid === user && (!onlyForGroup || existing.gid === user);
}

/**
 * Writes a new file next to the target and then gives it the target's name.
 * Returns false, without a change, when the new file would get another group.
 */
async function replaceFile(
    target: string,
    data: Uint8Array,
    existing: Stats | undefined
): Promise<boolean> {
    const temporary = join(
        dirname(target),
        `.${basename(target)}.${String(process.pid)}-${String(Date.now())}.tmp`
    );
    const stopListening = (): void => {
        for (const name of STOP_SIGNALS) process.removeListener(name, stop);
    };
    const stop = (signal: NodeJS.Signals): void => {
        stopListening();
        try {
            rmSync(temporary, { force: true });
        } finally {
            process.kill(process.pid, signal);
        }
    };
    // No signal is handled between these lines, so the file always gets removed.
    for (const name of STOP_SIGNALS) process.once(name, stop);
    try {
        writeFileSync(temporary, "", { flag: "wx", mode: existing ? 0o600 : 0o666 });
        const file = await open(temporary, "r+");
        try {
            if (existing !== undefined) {
                if ((await file.stat()).gid !== existing.gid) return false;
                await file.chmod(existing.mode & 0o777);
            }
            await file.writeFile(data);
            await file.sync();
        } finally {
            await file.close();
        }
        await rename(temporary, target);
        return true;
    } finally {
        // After the rename there is nothing left to remove.
        await rm(temporary, { force: true });
        stopListening();
    }
}

interface OutputTarget {
    path: string;
    existing?: Stats;
    replaceable: boolean;
}

/** Follows symbolic links to the file that has to be written. */
async function resolveTarget(path: string): Promise<OutputTarget> {
    try {
        const target = await realpath(path);
        const existing = await stat(target);
        // Replacing a file needs no write permission for it, so check that here.
        await access(target, constants.W_OK);
        return { path: target, existing, replaceable: isReplaceable(existing) };
    } catch (error) {
        if (errorCode(error) !== "ENOENT") throw error;
    }
    // A link to a missing file: write through it, so that the link stays.
    const isLink = await lstat(path).then(
        () => true,
        () => false
    );
    return { path, replaceable: !isLink };
}

/**
 * Writes the whole file or leaves an existing one as it was, also when the run
 * is stopped, the disk is full, or two runs write the same file. Files that
 * cannot be replaced safely are written in place, without this protection.
 */
export async function writeOutput(path: string, data: Uint8Array): Promise<void> {
    const target = await resolveTarget(path);
    if (target.replaceable) {
        try {
            if (await replaceFile(target.path, data, target.existing)) return;
        } catch (error) {
            if (!FOLDER_ERRORS.has(errorCode(error) ?? "")) throw error;
        }
    }
    await writeFile(path, data);
}
