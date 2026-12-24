import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Checks what npm would publish: every file the manifest names, nothing else,
// and only dependencies that users can install. CI and the Release workflow run
//   audit-packages.ts <core.tgz> <cli.tgz> [version]

const DEPENDENCY_KINDS = ["dependencies", "optionalDependencies", "peerDependencies"] as const;

interface Manifest extends Partial<
    Record<(typeof DEPENDENCY_KINDS)[number], Record<string, string>>
> {
    name?: string;
    version?: string;
    main?: string;
    module?: string;
    types?: string;
    exports?: unknown;
}

export interface PackedPackage {
    /** Paths in the tarball, for example `package/dist/index.js`. */
    entries: string[];
    manifest: Manifest;
}

const COMMON_FILES = ["package/LICENSE", "package/README.md", "package/package.json"];
/** Shared code that the bundler puts into files with a hash in their name. */
const CHUNK = /^package\/dist\/[a-z][a-z0-9-]{0,63}-[A-Za-z0-9_-]{8}\.(?:js|cjs|d\.ts|d\.cts)$/;
const PLAIN_VERSION = /^[~^]?\d{1,5}\.\d{1,5}\.\d{1,5}$/;

/** Every file path in a manifest field, however deeply `exports` is nested. */
function filesIn(value: unknown): string[] {
    if (typeof value === "string") return [value.replace(/^\.\//, "package/")];
    if (typeof value !== "object" || value === null) return [];
    return Object.values(value).flatMap(filesIn);
}

export function packageProblems(
    core: PackedPackage,
    cli: PackedPackage,
    version: string
): string[] {
    const { exports, main, module, types } = core.manifest;
    const expected = [
        {
            name: "pdf-rfc3161",
            packed: core,
            files: [...COMMON_FILES, ...filesIn([exports, main, module, types])],
        },
        {
            name: "pdf-rfc3161-cli",
            packed: cli,
            files: [...COMMON_FILES, "package/dist/cli.cjs"],
        },
    ];

    const problems: string[] = [];
    for (const { name, packed, files } of expected) {
        const { entries, manifest } = packed;
        for (const file of new Set(files)) {
            if (!entries.includes(file)) problems.push(`${name}: ${file} is missing`);
        }
        for (const file of entries) {
            const isChunk = packed === core && CHUNK.test(file);
            if (!files.includes(file) && !isChunk) problems.push(`${name}: ${file} is unexpected`);
        }
        if (manifest.name !== name) {
            problems.push(`${name}: the package is named ${String(manifest.name)}`);
        }
        if (manifest.version !== version) {
            problems.push(`${name}: version ${String(manifest.version)} instead of ${version}`);
        }
        for (const kind of DEPENDENCY_KINDS) {
            for (const [dependency, spec] of Object.entries(manifest[kind] ?? {})) {
                if (PLAIN_VERSION.test(spec)) continue;
                problems.push(`${name}: dependency ${dependency} is not a plain version: ${spec}`);
            }
        }
    }

    const library = cli.manifest.dependencies?.["pdf-rfc3161"];
    if (library !== version) {
        problems.push(
            `pdf-rfc3161-cli: needs pdf-rfc3161 ${String(library)} instead of ${version}`
        );
    }
    return problems;
}

function tar(...args: string[]): string {
    const { error, status, stderr, stdout } = spawnSync("tar", args, { encoding: "utf8" });
    if (error !== undefined || status !== 0) {
        throw new Error(`tar ${args.join(" ")} failed: ${error?.message ?? stderr}`);
    }
    return stdout;
}

function readPackage(tarball: string): PackedPackage {
    return {
        entries: tar("-tzf", tarball).trimEnd().split("\n"),
        manifest: JSON.parse(tar("-xOzf", tarball, "package/package.json")) as Manifest,
    };
}

function main(): void {
    const [coreTarball, cliTarball, requestedVersion] = process.argv
        .slice(2)
        .filter((argument) => argument !== "--");
    if (coreTarball === undefined || cliTarball === undefined) {
        throw new Error("Usage: audit-packages.ts <core.tgz> <cli.tgz> [version]");
    }
    const coreManifest = resolve(
        dirname(fileURLToPath(import.meta.url)),
        "../../core/package.json"
    );
    const version =
        requestedVersion ??
        String((JSON.parse(readFileSync(coreManifest, "utf8")) as Manifest).version);

    const core = readPackage(coreTarball);
    const cli = readPackage(cliTarball);
    const problems = packageProblems(core, cli, version);
    if (problems.length > 0) throw new Error(problems.join("\n"));
    process.stdout.write(
        `Packages for ${version} are complete: ${String(core.entries.length)} and ` +
            `${String(cli.entries.length)} files\n`
    );
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
    try {
        main();
    } catch (error) {
        process.stderr.write((error instanceof Error ? error.message : String(error)) + "\n");
        process.exitCode = 1;
    }
}
