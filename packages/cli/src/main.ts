import { handleError, program } from "./cli.js";

// The published command. Tests import cli.ts, which starts nothing by itself.
//
// Await async actions without CJS top-level await. The last-resort catch
// reports an escaping rejection through the standard error path (exit 1, clean
// stderr) instead of crashing unhandled; it never throws itself, so error
// reporting cannot produce a second rejection.
void program.parseAsync().catch((error: unknown) => {
    try {
        handleError(error, process.argv.includes("--verbose") || process.argv.includes("-v"));
    } catch {
        process.exitCode = 1;
    }
});
