// Packs the public packages, installs them into a throwaway consumer, and
// checks the published contract end to end: tarball contents, ESM/CJS/type
// resolution, a browser bundle, the CLI binary, one real timestamping call,
// one real archive renewal through each entry load order, and a tree-shaken
// bundle that timestamps and verifies while dropping unused APIs.
//
// Usage: test:package [-- <core.tgz> <cli.tgz>] [--receipt <path>]. Without
// tarball arguments both packages are packed fresh; with them, the exact
// supplied bytes are exercised (T13: the same tarballs feed attw, publint
// and the browser consumer). --receipt writes a JSON receipt recording the
// tarball paths, versions, SHA-256 hashes and per-check outcomes.
//
// External tools:
//   - pnpm, tar, tsc, vite  -- required everywhere.
//   - OpenSSL WITH the `ts` subcommand -- required for the timestamp-behavior
//     check only. Stock macOS ships LibreSSL, which has no `ts` app, so that
//     one check is skipped (loudly) on such machines while every
//     openssl-independent check still runs. Under CI it stays a hard
//     requirement: every CI job runs on ubuntu-24.04 with full OpenSSL, so a
//     missing `ts` there means a broken runner, not an unsupported laptop.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
    existsSync,
    mkdtempSync,
    mkdirSync,
    readFileSync,
    readdirSync,
    realpathSync,
    rmSync,
    writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { PDFDocument } from "pdf-lib-incremental-save";
import { lastXrefFormat, xrefSections } from "../test/utils/xref-format";
import { createLocalTsa } from "./local-tsa-fixture";
import { writeConsumerWorkspace } from "./packed-consumer-config";
import {
    commandOutput,
    commandSucceeded,
    installConsumer,
    packPackage,
    run,
    runPnpm,
    tarballFiles,
} from "./packed-consumer-spawn";

const SCRIPT_DIRECTORY = dirname(fileURLToPath(import.meta.url));
const REPOSITORY_ROOT = resolve(SCRIPT_DIRECTORY, "../../..");
const CORE_DIRECTORY = resolve(SCRIPT_DIRECTORY, "../../core");
const CLI_DIRECTORY = resolve(SCRIPT_DIRECTORY, "../../cli");
const rootPackage = JSON.parse(
    readFileSync(join(REPOSITORY_ROOT, "package.json"), "utf8")
) as { packageManager?: unknown };
const packageManager = rootPackage.packageManager;
if (typeof packageManager !== "string" || !packageManager.startsWith("pnpm@")) {
    throw new Error("root package.json packageManager must be a pnpm version");
}
const ROOT_PNPM_VERSION = packageManager.slice("pnpm@".length);
function requirePnpmEntrypoint(): string {
    const entrypoint = process.env.npm_execpath;
    if (!entrypoint) throw new Error("Run this check through pnpm run test:package");
    return entrypoint;
}
const PNPM_ENTRYPOINT = requirePnpmEntrypoint();
const CORE_EXPORTS = [
    ["pdf-rfc3161", "timestampPdf"],
    ["pdf-rfc3161/advanced", "ValidationSession"],
    ["pdf-rfc3161/internals", "addVRIForSignature"],
    ["pdf-rfc3161/rfcs/rfc5544", "createTimeStampedData"],
    ["pdf-rfc3161/rfcs/rfc8933", "validateRFC8933Compliance"],
] as const;

interface PackedArtifacts {
    coreTarballPath: string;
    cliTarballPath: string;
}

interface ParsedArguments {
    coreTarball: string | undefined;
    cliTarball: string | undefined;
    receiptPath: string | undefined;
}

interface InstalledVersions {
    coreVersion: string;
    cliVersion: string;
    timestampBehavior: string;
    archiveBothOrders: string;
    treeShake: string;
}

interface PackageManifest {
    bin?: unknown;
    dependencies?: Record<string, string>;
    exports?: unknown;
    version?: unknown;
}

const RUNNING_IN_CI = (process.env.CI ?? "") !== "";

/**
 * Whether this machine's `openssl` has the `ts` application. LibreSSL (the
 * stock macOS build) does not: it exits nonzero with "'ts' is an invalid
 * command". OpenSSL prints the usage summary and exits 0, so the exit status is
 * the primary signal; the usage text is accepted as well because a few older
 * OpenSSL builds print help and still exit nonzero.
 */
function opensslTimestampAvailable(): boolean {
    const probe = spawnSync("openssl", ["ts", "-help"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
    });
    if (probe.error) return false;
    return probe.status === 0 || commandOutput(probe).includes("-queryfile");
}

function parseArguments(): ParsedArguments {
    const raw = process.argv.slice(2).filter((argument) => argument !== "--");
    let receiptPath: string | undefined;
    const positional: string[] = [];
    for (let index = 0; index < raw.length; index++) {
        const argument = raw[index];
        if (argument === "--receipt") {
            receiptPath = raw[index + 1];
            assert.ok(
                receiptPath !== undefined && !receiptPath.startsWith("--"),
                "--receipt requires a path"
            );
            index++;
        } else if (argument !== undefined && !argument.startsWith("--")) {
            positional.push(argument);
        } else {
            throw new Error(`unknown argument: ${argument ?? ""}`);
        }
    }
    assert(
        positional.length === 0 || positional.length === 2,
        "test:package accepts either no tarballs or exact core and CLI tarball paths"
    );
    return {
        coreTarball: positional[0],
        cliTarball: positional[1],
        receiptPath: receiptPath === undefined ? undefined : resolve(receiptPath),
    };
}

function sha256File(path: string): string {
    return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function packedArtifacts(temporaryDirectory: string, parsed: ParsedArguments): PackedArtifacts {
    if (parsed.coreTarball !== undefined && parsed.cliTarball !== undefined) {
        const coreTarballPath = resolve(parsed.coreTarball);
        const cliTarballPath = resolve(parsed.cliTarball);
        assert(existsSync(coreTarballPath), "core tarball does not exist: " + coreTarballPath);
        assert(existsSync(cliTarballPath), "CLI tarball does not exist: " + cliTarballPath);
        return { coreTarballPath, cliTarballPath };
    }
    const packRoot = join(temporaryDirectory, "pack");
    return {
        coreTarballPath: packPackage(PNPM_ENTRYPOINT, CORE_DIRECTORY, packRoot),
        cliTarballPath: packPackage(PNPM_ENTRYPOINT, CLI_DIRECTORY, packRoot),
    };
}

function manifest(packageDirectory: string): PackageManifest {
    return JSON.parse(
        readFileSync(join(packageDirectory, "package.json"), "utf8")
    ) as PackageManifest;
}

function manifestVersion(packageDirectory: string): string {
    const version = manifest(packageDirectory).version;
    if (typeof version !== "string" || version.length === 0) {
        throw new Error(join(packageDirectory, "package.json") + " has no string version");
    }
    return version;
}

function declaredExportFiles(value: unknown, files: Set<string>): void {
    if (typeof value === "string") {
        files.add(value.replace(/^\.\//, ""));
    } else if (typeof value === "object" && value !== null) {
        for (const child of Object.values(value)) {
            declaredExportFiles(child, files);
        }
    }
}

function packageContract(artifacts: PackedArtifacts): string[] {
    const failures: string[] = [];
    const coreFiles = tarballFiles(artifacts.coreTarballPath);
    for (const requiredFile of ["README.md", "LICENSE", "package.json"]) {
        if (!coreFiles.includes(requiredFile)) {
            failures.push("core tarball is missing " + requiredFile);
        }
    }
    if (coreFiles.some((file) => file.endsWith(".map"))) {
        failures.push("core tarball contains a source map");
    }

    const cliFiles = tarballFiles(artifacts.cliTarballPath);
    const expectedCliFiles = ["LICENSE", "README.md", "dist/cli.cjs", "package.json"];
    if (JSON.stringify(cliFiles) !== JSON.stringify(expectedCliFiles)) {
        failures.push(
            "CLI tarball files must be " +
                JSON.stringify(expectedCliFiles) +
                ", received " +
                JSON.stringify(cliFiles)
        );
    }
    return failures;
}

function lowestDependencyVersions(): Record<string, string> {
    const { dependencies } = JSON.parse(
        readFileSync(join(CORE_DIRECTORY, "package.json"), "utf8")
    ) as { dependencies: Record<string, string> };
    return Object.fromEntries(
        Object.entries(dependencies).map(([name, range]) => [name, range.replace(/^\^/, "")])
    );
}

/** The versions the repository itself is tested with, from its lockfile. */
function installedVersions(workspacePackage: string, names: string[]): Record<string, string> {
    return Object.fromEntries(
        names.map((name) => {
            const manifest = join(
                REPOSITORY_ROOT,
                "packages",
                workspacePackage,
                "node_modules",
                name,
                "package.json"
            );
            const { version } = JSON.parse(readFileSync(manifest, "utf8")) as { version: string };
            return [name, version];
        })
    );
}

function writeConsumerPackage(consumerDirectory: string, artifacts: PackedArtifacts): void {
    writeFileSync(
        join(consumerDirectory, "package.json"),
        JSON.stringify(
            {
                name: "pdf-rfc3161-packed-consumer",
                private: true,
                type: "module",
                packageManager: packageManager,
                dependencies: {
                    "pdf-rfc3161": "file:" + artifacts.coreTarballPath,
                    "pdf-rfc3161-cli": "file:" + artifacts.cliTarballPath,
                    // The tree-shaken bundles keep the library's runtime
                    // dependencies external (TREE_SHAKE_EXTERNALS), so the
                    // consumer must resolve them from its own root: pnpm
                    // isolation hides transitive copies installed under
                    // pdf-rfc3161/node_modules. These are the lowest
                    // versions that the library promises to work with.
                    ...lowestDependencyVersions(),
                },
                devDependencies: {
                    ...installedVersions("core", ["@types/node"]),
                    ...installedVersions("tests", ["esbuild"]),
                    ...installedVersions("demo", ["vite"]),
                    // Older than ours on purpose: users with this compiler
                    // must be able to read the published types.
                    typescript: "5.9.3",
                },
            },
            null,
            4
        ) + "\n",
        "utf8"
    );
}

type EntryPoint = Record<string, (...args: unknown[]) => unknown>;

/**
 * All entry points must share their classes and state: `instanceof` with the
 * `TimestampError` of the main entry, and `setLogger` for all of them. Runs in
 * the consumer, so it may use nothing from this module.
 */
async function checkSharedState(load: (specifier: string) => Promise<EntryPoint>): Promise<void> {
    const main = await load("pdf-rfc3161");
    const advanced = await load("pdf-rfc3161/advanced");
    const internals = await load("pdf-rfc3161/internals");
    const rfc5544 = await load("pdf-rfc3161/rfcs/rfc5544");
    const noPdf = new Uint8Array(3);

    const failures: Record<string, () => unknown> = {
        advanced: () =>
            Reflect.construct(advanced.ValidationSession as never, [{ checkDate: new Date(NaN) }]),
        internals: () => internals.addDSS?.(noPdf, { certificates: [], crls: [], ocspResponses: [] }),
        rfc5544: () => rfc5544.parseTimeStampedData?.(noPdf),
    };
    for (const [entry, fail] of Object.entries(failures)) {
        let error: unknown;
        try {
            await fail();
        } catch (caught) {
            error = caught;
        }
        if (!(error instanceof (main.TimestampError as never))) {
            throw new Error(`${entry} throws an error of another class: ${String(error)}`);
        }
    }

    const messages: unknown[] = [];
    const add = (message: unknown) => void messages.push(message);
    main.setLogger?.({ debug: add, info: add, warn: add, error: add });
    // An unreadable extension is logged.
    internals.getCaIssuers?.({ extensions: [{ extnID: "1.3.6.1.5.5.7.1.1", extnValue: {} }] });
    if (messages.length === 0) throw new Error("setLogger does not reach internals");
}

function writeChecks(consumerDirectory: string): { cjsPath: string; esmPath: string } {
    const esmPath = join(consumerDirectory, "check-esm.mjs");
    writeFileSync(
        esmPath,
        [
            'import { createRequire } from "node:module";',
            'import { realpathSync } from "node:fs";',
            'import { isAbsolute, relative, sep } from "node:path";',
            'import { fileURLToPath } from "node:url";',
            "",
            "const require = createRequire(import.meta.url);",
            "const consumerRoot = realpathSync(process.env.CONSUMER_ROOT);",
            "const assertResolvedInsideConsumer = (path) => {",
            "    const relativePath = relative(consumerRoot, realpathSync(path));",
            '    if (isAbsolute(relativePath) || relativePath === ".." || relativePath.startsWith(".." + sep)) {',
            '        throw new Error("resolved module is outside temporary consumer: " + path);',
            "    }",
            "};",
            "for (const [specifier, exportName] of " + JSON.stringify(CORE_EXPORTS) + ") {",
            "    const exported = await import(specifier);",
            '    if (typeof exported[exportName] !== "function") throw new Error("missing ESM export " + exportName);',
            "    assertResolvedInsideConsumer(fileURLToPath(import.meta.resolve(specifier)));",
            "    assertResolvedInsideConsumer(require.resolve(specifier));",
            "}",
            // tsx wraps inner functions in this helper.
            "const __name = (value) => value;",
            String(checkSharedState),
            "await checkSharedState((specifier) => import(specifier));",
        ].join("\n"),
        "utf8"
    );

    const cjsPath = join(consumerDirectory, "check-cjs.cjs");
    writeFileSync(
        cjsPath,
        [
            'const { realpathSync } = require("node:fs");',
            'const { isAbsolute, relative, sep } = require("node:path");',
            "const consumerRoot = realpathSync(process.env.CONSUMER_ROOT);",
            "const assertResolvedInsideConsumer = (path) => {",
            "    const relativePath = relative(consumerRoot, realpathSync(path));",
            '    if (isAbsolute(relativePath) || relativePath === ".." || relativePath.startsWith(".." + sep)) {',
            '        throw new Error("resolved module is outside temporary consumer: " + path);',
            "    }",
            "};",
            "for (const [specifier, exportName] of " + JSON.stringify(CORE_EXPORTS) + ") {",
            "    const exported = require(specifier);",
            '    if (typeof exported[exportName] !== "function") throw new Error("missing CJS export " + exportName);',
            "    assertResolvedInsideConsumer(require.resolve(specifier));",
            "}",
            // tsx wraps inner functions in this helper.
            "const __name = (value) => value;",
            String(checkSharedState),
            "checkSharedState(async (specifier) => require(specifier)).catch((error) => {",
            "    console.error(error);",
            "    process.exitCode = 1;",
            "});",
        ].join("\n"),
        "utf8"
    );
    return { cjsPath, esmPath };
}

function writeTypeChecks(consumerDirectory: string): { ctsPath: string; mtsPath: string } {
    const mtsPath = join(consumerDirectory, "check-types.mts");
    writeFileSync(
        mtsPath,
        [
            'import { timestampPdf } from "pdf-rfc3161";',
            'import { ValidationSession } from "pdf-rfc3161/advanced";',
            'import { addVRIForSignature } from "pdf-rfc3161/internals";',
            'import { createTimeStampedData } from "pdf-rfc3161/rfcs/rfc5544";',
            'import { validateRFC8933Compliance } from "pdf-rfc3161/rfcs/rfc8933";',
            "void [timestampPdf, ValidationSession, addVRIForSignature, createTimeStampedData, validateRFC8933Compliance];",
            // Results go straight into web APIs, without copies or casts.
            'import { archiveTimestamp, createTimestampRequest, extractTimestamps, parseTimestampResponse, timestampPdfMultiple, TimestampSession } from "pdf-rfc3161";',
            'import type { PrepareOptions, TimestampStatus, TrustStore } from "pdf-rfc3161";',
            'import { addDSS, fetchCRL } from "pdf-rfc3161/internals";',
            "export async function useResults(file: File, signal: AbortSignal) {",
            "    const pdf = await file.arrayBuffer();",
            '    const tsa = { url: "https://tsa.example/" };',
            "    const session = new TimestampSession(pdf);",
            "    const { request, nonce } = await session.createTimestampRequest();",
            '    await fetch(tsa.url, { method: "POST", body: request });',
            '    await fetch(tsa.url, { method: "POST", body: (await createTimestampRequest(pdf)).request });',
            "    const [timestamp] = await extractTimestamps(pdf);",
            "    const data = { certificates: [], crls: [], ocspResponses: [] };",
            "    const parts: BlobPart[] = [",
            "        nonce,",
            "        (await timestampPdf({ pdf, tsa, signal })).pdf,",
            "        (await timestampPdfMultiple({ pdf, tsaList: [tsa] })).pdf,",
            "        (await archiveTimestamp({ pdf, tsa })).pdf,",
            "        await session.embedTimestampToken(pdf),",
            "        parseTimestampResponse(request).token,",
            "        await addDSS(pdf, data),",
            '        await fetchCRL("https://ca.example/ca.crl", { signal }),',
            "        ...(timestamp ? [timestamp.token] : []),",
            "    ];",
            "    return new Response(new Blob(parts));",
            "}",
            "export const store: TrustStore = { verifyChain: async () => true };",
            'export const options: PrepareOptions = { reason: "x" };',
            "export const word = (status: TimestampStatus): string => {",
            "    switch (status) {",
            '        case "unchecked": case "invalid": case "untrusted": case "valid": case "trusted": return status;',
            "    }",
            "};",
            "",
        ].join("\n"),
        "utf8"
    );
    const ctsPath = join(consumerDirectory, "check-types.cts");
    writeFileSync(
        ctsPath,
        [
            'import core = require("pdf-rfc3161");',
            'import advanced = require("pdf-rfc3161/advanced");',
            'import internals = require("pdf-rfc3161/internals");',
            'import rfc5544 = require("pdf-rfc3161/rfcs/rfc5544");',
            'import rfc8933 = require("pdf-rfc3161/rfcs/rfc8933");',
            "void [core.timestampPdf, advanced.ValidationSession, internals.addVRIForSignature, rfc5544.createTimeStampedData, rfc8933.validateRFC8933Compliance];",
            "",
        ].join("\n"),
        "utf8"
    );
    return { ctsPath, mtsPath };
}

function writeViteEntry(consumerDirectory: string): string {
    const sourceDirectory = join(consumerDirectory, "src");
    const entryPath = join(sourceDirectory, "main.js");
    mkdirSync(sourceDirectory, { recursive: true });
    writeFileSync(
        join(consumerDirectory, "index.html"),
        '<!doctype html>\n<html><body><script type="module" src="/src/main.js"></script></body></html>\n',
        "utf8"
    );
    writeFileSync(
        entryPath,
        'import { preparePdfForTimestamp } from "pdf-rfc3161/internals";\n' +
            'if (typeof preparePdfForTimestamp !== "function") throw new Error("missing browser export");\n',
        "utf8"
    );
    return entryPath;
}

/**
 * Builds the smallest PDF that pdf-lib writes with a cross-reference stream
 * (its default). Timestamping such a file is the packaging-sensitive path: the
 * signature dictionary must stay out of object streams for the raw
 * /ByteRange//Contents placeholder bytes to keep physical file offsets, and
 * that must hold for the published tarball, whose pdf-lib-incremental-save
 * copy is installed straight from the registry.
 */
async function writeXrefStreamInput(consumerDirectory: string): Promise<string> {
    const document = await PDFDocument.create();
    document.addPage([200, 200]);
    const inputPath = join(consumerDirectory, "xref-stream-input.pdf");
    writeFileSync(inputPath, await document.save({ useObjectStreams: true }));
    return inputPath;
}

/**
 * Serializes one of the shared cross-reference helpers into the generated
 * check script. The generated file cannot import from this repository -- it
 * runs inside the temporary consumer, whose only dependency is the packed
 * tarball -- so the classifier is emitted from its single source of truth in
 * `test/utils/xref-format.ts` rather than hand-copied into a string literal
 * that can drift away from the suites that assert the same property.
 *
 * Both helpers are transpiled to plain function declarations, and
 * `lastXrefFormat` calls `xrefSections` by name, so emitting both in order
 * reproduces the module scope they rely on. The name check makes a transpiler
 * that ever wraps or renames them fail here, with an explanation, rather than
 * inside the generated script.
 */
function emitFunction(fn: (bytes: Uint8Array) => unknown, name: string): string {
    const source = String(fn);
    assert(
        source.startsWith("function " + name + "("),
        "expected " + name + " to transpile to a plain function declaration, got: " + source
    );
    return source;
}

/**
 * Writes the consumer-side timestamp check. It runs inside the temporary
 * consumer so it exercises the installed tarball, and it answers the library's
 * TSA request from the OpenSSL fixture TSA instead of the network.
 */
function writeTimestampCheck(consumerDirectory: string, inputPath: string): string {
    const checkPath = join(consumerDirectory, "check-timestamp.mjs");
    writeFileSync(
        checkPath,
        [
            'import { spawnSync } from "node:child_process";',
            'import { readFileSync, writeFileSync } from "node:fs";',
            'import { join } from "node:path";',
            'import { timestampPdf } from "pdf-rfc3161";',
            "",
            "const tsaDirectory = process.env.TSA_DIRECTORY;",
            "const tsaConfig = process.env.TSA_CONFIG;",
            "const input = new Uint8Array(readFileSync(" + JSON.stringify(inputPath) + "));",
            "",
            "// Format of the section the last startxref points at: a classic table",
            '// starts with the "xref" keyword, a cross-reference stream with an',
            "// indirect object header. Emitted from test/utils/xref-format.ts.",
            emitFunction(xrefSections, "xrefSections"),
            emitFunction(lastXrefFormat, "lastXrefFormat"),
            "",
            'if (lastXrefFormat(input) !== "stream") {',
            '    throw new Error("fixture input is not a cross-reference-stream PDF");',
            "}",
            "",
            "globalThis.fetch = async (_url, options) => {",
            "    if (!(options?.body instanceof ArrayBuffer)) {",
            '        throw new Error("expected the TSA request as an ArrayBuffer");',
            "    }",
            '    const requestPath = join(tsaDirectory, "packed-consumer.tsq");',
            '    const responsePath = join(tsaDirectory, "packed-consumer.tsr");',
            "    writeFileSync(requestPath, new Uint8Array(options.body));",
            "    const reply = spawnSync(",
            '        "openssl",',
            '        ["ts", "-reply", "-queryfile", requestPath, "-config", tsaConfig, "-out", responsePath],',
            '        { encoding: "utf8" }',
            "    );",
            "    if (reply.status !== 0) {",
            '        throw new Error("openssl ts -reply failed: " + (reply.stderr ?? reply.error?.message));',
            "    }",
            "    return new Response(new Uint8Array(readFileSync(responsePath)), {",
            '        headers: { "content-type": "application/timestamp-reply" },',
            "    });",
            "};",
            "",
            "const result = await timestampPdf({",
            "    pdf: input,",
            '    tsa: { url: "http://tsa.invalid/packed-consumer", retry: 0 },',
            "    enableLTV: false,",
            "});",
            "",
            "if (!(result.pdf instanceof Uint8Array) || result.pdf.length <= input.length) {",
            '    throw new Error("timestampPdf did not append a revision");',
            "}",
            'if (lastXrefFormat(result.pdf) !== "stream") {',
            "    throw new Error(",
            '        "timestamped output ends with a " + lastXrefFormat(result.pdf) + " cross-reference section, expected a stream"',
            "    );",
            "}",
        ].join("\n"),
        "utf8"
    );
    return checkPath;
}

/**
 * Writes the consumer-side archive check. It runs inside the temporary
 * consumer so it exercises the installed tarball, timestamping once and
 * then renewing via `archiveTimestamp` -- the audit-S1 path that used to
 * close the index <-> archive value cycle.
 *
 * ARCHIVE_ORDER selects which entry format loads first in the process:
 * "esm-first" imports `pdf-rfc3161` before requiring it, "cjs-first"
 * requires before importing. The behavior flow runs through the
 * first-loaded namespace while both namespaces are asserted usable, so
 * the two orders together prove packed ESM/CJS cycle safety.
 */
function writeArchiveCheck(consumerDirectory: string, inputPath: string): string {
    const checkPath = join(consumerDirectory, "check-archive.mjs");
    writeFileSync(
        checkPath,
        [
            'import assert from "node:assert/strict";',
            'import { spawnSync } from "node:child_process";',
            'import { readFileSync, writeFileSync } from "node:fs";',
            'import { join } from "node:path";',
            'import { PDFDocument, PDFName } from "pdf-lib-incremental-save";',
            "",
            "const tsaDirectory = process.env.TSA_DIRECTORY;",
            "const tsaConfig = process.env.TSA_CONFIG;",
            "const order = process.env.ARCHIVE_ORDER;",
            "const input = new Uint8Array(readFileSync(" + JSON.stringify(inputPath) + "));",
            "",
            "let api;",
            'if (order === "esm-first") {',
            '    const esm = await import("pdf-rfc3161");',
            '    const { createRequire } = await import("node:module");',
            '    const cjs = createRequire(import.meta.url)("pdf-rfc3161");',
            '    if (typeof cjs.archiveTimestamp !== "function") {',
            '        throw new Error("CJS namespace unusable after ESM-first load");',
            "    }",
            "    api = esm;",
            '} else if (order === "cjs-first") {',
            '    const { createRequire } = await import("node:module");',
            '    const cjs = createRequire(import.meta.url)("pdf-rfc3161");',
            '    const esm = await import("pdf-rfc3161");',
            '    if (typeof esm.archiveTimestamp !== "function") {',
            '        throw new Error("ESM namespace unusable after CJS-first load");',
            "    }",
            "    api = cjs;",
            "} else {",
            '    throw new Error("ARCHIVE_ORDER must be esm-first or cjs-first");',
            "}",
            'if (typeof api.archiveTimestamp !== "function") {',
            '    throw new Error("first-loaded namespace has no archiveTimestamp");',
            "}",
            "",
            "globalThis.fetch = async (_url, options) => {",
            "    if (!(options?.body instanceof ArrayBuffer)) {",
            '        throw new Error("expected the TSA request as an ArrayBuffer");',
            "    }",
            '    const requestPath = join(tsaDirectory, "packed-consumer-archive.tsq");',
            '    const responsePath = join(tsaDirectory, "packed-consumer-archive.tsr");',
            "    writeFileSync(requestPath, new Uint8Array(options.body));",
            "    const reply = spawnSync(",
            '        "openssl",',
            '        ["ts", "-reply", "-queryfile", requestPath, "-config", tsaConfig, "-out", responsePath],',
            '        { encoding: "utf8" }',
            "    );",
            "    if (reply.status !== 0) {",
            '        throw new Error("openssl ts -reply failed: " + (reply.stderr ?? reply.error?.message));',
            "    }",
            "    return new Response(new Uint8Array(readFileSync(responsePath)), {",
            '        headers: { "content-type": "application/timestamp-reply" },',
            "    });",
            "};",
            "",
            'const tsa = { url: "http://tsa.invalid/packed-consumer", retry: 0 };',
            "const first = await api.timestampPdf({ pdf: input, tsa, enableLTV: false });",
            "if (!(first.pdf instanceof Uint8Array) || first.pdf.length <= input.length) {",
            '    throw new Error("timestampPdf did not append a revision");',
            "}",
            "// Reuse the actual installed format's returned result across trust policies.",
            "const [extracted] = await api.extractTimestamps(first.pdf);",
            'assert.ok(extracted, "timestamped PDF has no extracted timestamp");',
            "const denied = Object.freeze(await api.verifyTimestamp(extracted, {",
            "    pdf: first.pdf,",
            "    trustStore: { addCertificate() {}, verifyChain: async () => false },",
            "}));",
            "assert.equal(denied.verified, false);",
            'assert.equal(denied.verificationErrorCode, "VERIFICATION_FAILED");',
            "assert.ok(denied.certificates.length > 0);",
            "const accepted = Object.freeze(await api.verifyTimestamp(denied, {",
            "    pdf: first.pdf,",
            "    trustStore: { addCertificate() {}, verifyChain: async () => true },",
            "}));",
            "assert.equal(accepted.verified, true);",
            "assert.notEqual(accepted, denied);",
            'assert.equal(Object.hasOwn(accepted, "verificationError"), false);',
            'assert.equal(Object.hasOwn(accepted, "verificationErrorCode"), false);',
            "assert.equal(accepted.crlCount, 0);",
            "assert.equal(accepted.ocspCount, 0);",
            "assert.ok(accepted.certificates.length > 0);",
            "assert.equal(accepted.token, denied.token);",
            "assert.equal(accepted.contentsValueBytes, denied.contentsValueBytes);",
            "assert.equal(denied.verified, false);",
            'assert.equal(denied.verificationError, "Certificate chain not trusted");',
            "const malformed = Object.freeze({ ...accepted, token: new Uint8Array([0x30, 0x01]) });",
            "const failed = await api.verifyTimestamp(malformed);",
            "assert.equal(failed.verified, false);",
            'assert.equal(failed.verificationErrorCode, "INVALID_RESPONSE");',
            'for (const key of ["certificates", "crlCount", "ocspCount"]) {',
            "    assert.equal(Object.hasOwn(failed, key), false);",
            "}",
            "assert.equal(accepted.verified, true);",
            "",
            "const renewed = await api.archiveTimestamp({ pdf: first.pdf, tsa });",
            "if (!(renewed.pdf instanceof Uint8Array) || renewed.pdf.length <= first.pdf.length) {",
            '    throw new Error("archiveTimestamp did not append a revision");',
            "}",
            "const found = await api.extractTimestamps(renewed.pdf);",
            "if (!Array.isArray(found) || found.length < 2) {",
            '    throw new Error("renewed PDF does not carry both timestamps");',
            "}",
            'if (!found.some((entry) => entry.fieldName === "ArchiveTimestamp")) {',
            '    throw new Error("renewed PDF has no ArchiveTimestamp field");',
            "}",
            "",
            "// Diagnostic /Encrypt marker only: no content encryption or password claim.",
            "const flaggedDocument = await PDFDocument.create();",
            "flaggedDocument.addPage([200, 200]);",
            "flaggedDocument.context.trailerInfo.Encrypt = flaggedDocument.context.register(",
            '    flaggedDocument.context.obj({ Filter: PDFName.of("Standard"), V: 1, R: 2 })',
            ");",
            "const flagged = await flaggedDocument.save({ useObjectStreams: false });",
            "await assert.rejects(PDFDocument.load(flagged), /encrypted/);",
            'await assert.rejects(api.timestampPdf({ pdf: flagged, tsa }), { code: "PDF_ERROR" });',
            "for (const enableLTV of [false, true]) {",
            "    const multiple = await api.timestampPdfMultiple({",
            "        pdf: flagged, tsaList: [tsa, tsa], enableLTV, ignoreEncryption: true,",
            "        revocationData: { ocspResponses: [Uint8Array.of(0x30, 0x00)] },",
            "    });",
            "    const verified = await api.verifyPdfTimestamps(multiple.pdf, {",
            "        ignoreEncryption: true, trustStore: null,",
            "    });",
            "    assert.equal(verified.length, 2);",
            "    assert.ok(verified.every((timestamp) => timestamp.verified));",
            "    const loaded = await PDFDocument.load(multiple.pdf, { ignoreEncryption: true });",
            "    assert.ok(loaded.context.trailerInfo.Encrypt);",
            '    assert.equal(Boolean(loaded.catalog.get(PDFName.of("DSS"))), enableLTV);',
            "    const renewedFlagged = await api.archiveTimestamp({",
            "        pdf: multiple.pdf, tsa, enableLTV, ignoreEncryption: true,",
            "        strictExistingVerification: true,",
            "        existingTimestampVerifyOptions: { trustStore: null },",
            "    });",
            "    const renewedVerified = await api.verifyPdfTimestamps(renewedFlagged.pdf, {",
            "        ignoreEncryption: true, trustStore: null,",
            "    });",
            "    assert.equal(renewedVerified.length, 3);",
            "    assert.ok(renewedVerified.every((timestamp) => timestamp.verified));",
            "}",
        ].join("\n"),
        "utf8"
    );
    return checkPath;
}

const TREE_SHAKE_EXTERNALS = ["pdf-lib-incremental-save", "pkijs", "asn1js"];

// Identifiers that must be absent from a bundle importing only
// `verifyPdfTimestamps`: archive renewal, the one-call/session signing
// path, DSS collection, placeholder preparation, the TSA client, and the
// TimeStampedData envelope API.
const VERIFY_PROBE_ABSENT = [
    "ArchiveTimestamp",
    "calculateOptimalSize",
    "completeLTVData",
    "preparePdfForTimestamp",
    "optimizePlaceholder",
    "sendTimestampRequest",
    "createTimeStampedData",
    "TimestampSession",
];

// Identifiers that must be absent from a bundle importing only
// `timestampPdf` + `verifyPdfTimestamps`: renewal, the envelope and CMS
// profile APIs, and the multi-TSA wrapper.
const EXECUTABLE_PROBE_ABSENT = [
    "ArchiveTimestamp",
    "createTimeStampedData",
    "validateRFC8933Compliance",
    "timestampPdfMultiple",
];

/**
 * Writes the verify-only tree-shaking probe entry. Bundling it must drop
 * every signing/renewal/envelope code path from the main entry while
 * keeping verification working.
 */
function writeTreeShakeProbe(consumerDirectory: string): string {
    const entryPath = join(consumerDirectory, "treeshake-probe.mjs");
    writeFileSync(
        entryPath,
        [
            'import { verifyPdfTimestamps } from "pdf-rfc3161";',
            'if (typeof verifyPdfTimestamps !== "function") throw new Error("missing verify export");',
            "",
        ].join("\n"),
        "utf8"
    );
    return entryPath;
}

/**
 * Writes the executable tree-shaken entry: it timestamps the input PDF
 * against the fixture TSA and verifies the result. A bundle that cannot
 * do both end to end proves nothing about the `sideEffects` claim.
 */
function writeTreeShakeRun(consumerDirectory: string): string {
    const entryPath = join(consumerDirectory, "treeshake-run.mjs");
    writeFileSync(
        entryPath,
        [
            'import { spawnSync } from "node:child_process";',
            'import { readFileSync, writeFileSync } from "node:fs";',
            'import { join } from "node:path";',
            'import { timestampPdf, verifyPdfTimestamps } from "pdf-rfc3161";',
            "",
            "const tsaDirectory = process.env.TSA_DIRECTORY;",
            "const tsaConfig = process.env.TSA_CONFIG;",
            "const input = new Uint8Array(readFileSync(process.env.INPUT_PDF));",
            "",
            "globalThis.fetch = async (_url, options) => {",
            "    if (!(options?.body instanceof ArrayBuffer)) {",
            '        throw new Error("expected the TSA request as an ArrayBuffer");',
            "    }",
            '    const requestPath = join(tsaDirectory, "packed-consumer-shake.tsq");',
            '    const responsePath = join(tsaDirectory, "packed-consumer-shake.tsr");',
            "    writeFileSync(requestPath, new Uint8Array(options.body));",
            "    const reply = spawnSync(",
            '        "openssl",',
            '        ["ts", "-reply", "-queryfile", requestPath, "-config", tsaConfig, "-out", responsePath],',
            '        { encoding: "utf8" }',
            "    );",
            "    if (reply.status !== 0) {",
            '        throw new Error("openssl ts -reply failed: " + (reply.stderr ?? reply.error?.message));',
            "    }",
            "    return new Response(new Uint8Array(readFileSync(responsePath)), {",
            '        headers: { "content-type": "application/timestamp-reply" },',
            "    });",
            "};",
            "",
            "const out = await timestampPdf({",
            "    pdf: input,",
            '    tsa: { url: "http://tsa.invalid/packed-consumer", retry: 0 },',
            "    enableLTV: false,",
            "});",
            "const found = await verifyPdfTimestamps(out.pdf);",
            "const first = found[0];",
            'console.log("TREESHAKE_OK count=" + found.length + " verified=" + String(first?.verified));',
        ].join("\n"),
        "utf8"
    );
    return entryPath;
}

function bundleTreeShakeEntry(
    consumerDirectory: string,
    entryPath: string,
    bundleName: string
): string {
    const bundlePath = join(consumerDirectory, bundleName);
    commandSucceeded(
        runPnpm(
            PNPM_ENTRYPOINT,
            [
                "exec",
                "esbuild",
                entryPath,
                "--bundle",
                "--platform=node",
                "--format=esm",
                ...TREE_SHAKE_EXTERNALS.map((external) => "--external:" + external),
                "--outfile=" + bundlePath,
            ],
            consumerDirectory
        )
    );
    return bundlePath;
}

function assertTreeShaken(
    bundlePath: string,
    fullBytes: number,
    absent: readonly string[],
    present: readonly string[]
): void {
    const bundleBytes = readFileSync(bundlePath);
    const text = bundleBytes.toString("utf8");
    assert.ok(
        bundleBytes.length < fullBytes,
        bundlePath +
            " is " +
            bundleBytes.length.toString() +
            " bytes, expected fewer than the full entry (" +
            fullBytes.toString() +
            ")"
    );
    for (const marker of absent) {
        assert.ok(
            !text.includes(marker),
            `shaken bundle ${bundlePath} retains unused API marker ${marker}`
        );
    }
    for (const marker of present) {
        assert.ok(
            text.includes(marker),
            `shaken bundle ${bundlePath} dropped used API marker ${marker}`
        );
    }
}

function assertResolvedInsideConsumer(consumerDirectory: string, resolvedPath: string): void {
    const consumerRoot = realpathSync(consumerDirectory);
    const relativePath = relative(consumerRoot, realpathSync(resolvedPath));
    assert(
        relativePath === "" ||
            (!isAbsolute(relativePath) &&
                relativePath !== ".." &&
                !relativePath.startsWith(".." + sep)),
        "resolved path is outside temporary consumer: " + resolvedPath
    );
}

async function checkInstalledConsumer(
    consumerDirectory: string,
    temporaryDirectory: string,
    artifacts: PackedArtifacts,
    failures: string[]
): Promise<InstalledVersions> {
    const coreDirectory = join(consumerDirectory, "node_modules", "pdf-rfc3161");
    const cliDirectory = join(consumerDirectory, "node_modules", "pdf-rfc3161-cli");
    const env = { ...process.env, CONSUMER_ROOT: consumerDirectory };
    for (const path of Object.values(writeChecks(consumerDirectory))) {
        commandSucceeded(run(process.execPath, [path], consumerDirectory, env));
    }

    // Behavioral check: the packed library must timestamp a cross-reference
    // stream PDF. Only an end-to-end call through the installed tarball proves
    // it, because the mechanism that keeps the signature dictionary out of
    // object streams has to live in shipped library code, not in repo-local
    // install configuration such as a pnpm patch.
    //
    // It needs a TSA, and the fixture TSA is `openssl ts`. Where that
    // subcommand does not exist -- stock macOS, whose LibreSSL has no `ts` app
    // -- skip this one check rather than failing the documented `pnpm
    // test:full` on the very platform the xref fix targets. Never skip in CI.
    let timestampBehavior = "skipped: openssl has no ts subcommand";
    let archiveBothOrders = "skipped: openssl has no ts subcommand";
    let treeShake = "skipped: openssl has no ts subcommand";
    if (opensslTimestampAvailable()) {
        const tsaDirectory = join(temporaryDirectory, "tsa");
        mkdirSync(tsaDirectory, { recursive: true });
        const tsa = createLocalTsa(tsaDirectory);
        const tsaEnv = {
            ...env,
            TSA_DIRECTORY: tsaDirectory,
            TSA_CONFIG: tsa.config,
        };
        const inputPath = await writeXrefStreamInput(consumerDirectory);
        const timestampCheck = writeTimestampCheck(consumerDirectory, inputPath);
        commandSucceeded(run(process.execPath, [timestampCheck], consumerDirectory, tsaEnv));
        timestampBehavior = "passed";
        // S1 cycle safety: the same archive renewal through the packed
        // entry with each module format loading first.
        const archiveCheck = writeArchiveCheck(consumerDirectory, inputPath);
        for (const order of ["esm-first", "cjs-first"]) {
            commandSucceeded(
                run(process.execPath, [archiveCheck], consumerDirectory, {
                    ...tsaEnv,
                    ARCHIVE_ORDER: order,
                })
            );
        }
        archiveBothOrders = "passed";
        // S12 tree-shaking proof: a verify-only bundle must drop every
        // unused main-entry API, and a timestamp+verify bundle must both
        // drop its unused APIs and execute end to end.
        const everythingPath = join(consumerDirectory, "treeshake-all.mjs");
        writeFileSync(everythingPath, 'export * from "pdf-rfc3161";\n', "utf8");
        const fullEntryBytes = readFileSync(
            bundleTreeShakeEntry(consumerDirectory, everythingPath, "treeshake-all.bundle.mjs")
        ).length;
        const verifyBundle = bundleTreeShakeEntry(
            consumerDirectory,
            writeTreeShakeProbe(consumerDirectory),
            "treeshake-probe.bundle.mjs"
        );
        assertTreeShaken(verifyBundle, fullEntryBytes, VERIFY_PROBE_ABSENT, [
            "verifyPdfTimestamps",
        ]);
        const executableBundle = bundleTreeShakeEntry(
            consumerDirectory,
            writeTreeShakeRun(consumerDirectory),
            "treeshake-run.bundle.mjs"
        );
        assertTreeShaken(executableBundle, fullEntryBytes, EXECUTABLE_PROBE_ABSENT, [
            "timestampPdf",
            "verifyPdfTimestamps",
            "TimestampSession",
        ]);
        const shakenRun = run(process.execPath, [executableBundle], consumerDirectory, {
            ...tsaEnv,
            INPUT_PDF: inputPath,
        });
        commandSucceeded(shakenRun);
        assert.ok(
            commandOutput(shakenRun.result).includes("TREESHAKE_OK count=1 verified=true"),
            "tree-shaken bundle did not timestamp and verify: " + commandOutput(shakenRun.result)
        );
        treeShake = "passed";
    } else if (RUNNING_IN_CI) {
        timestampBehavior = "failed: openssl ts subcommand missing in CI";
        archiveBothOrders = "failed: openssl ts subcommand missing in CI";
        treeShake = "failed: openssl ts subcommand missing in CI";
        failures.push(
            "openssl is missing the `ts` subcommand: the packed-consumer timestamp, archive, " +
                "and tree-shake checks cannot run, and CI must not skip them (all CI jobs " +
                "are ubuntu-24.04 with full OpenSSL)"
        );
    } else {
        process.stdout.write(
            "SKIPPED: packed-consumer timestamp behavior check (timestampPdf against the local " +
                "fixture TSA, and the cross-reference format of its output).\n" +
                "Reason: this machine's `openssl` has no `ts` subcommand -- stock macOS ships " +
                "LibreSSL, which does not implement RFC 3161 timestamping.\n" +
                "Every packaging check that does not need a TSA still ran. Install OpenSSL " +
                "(for example `brew install openssl@3` and put it first on PATH) for full " +
                "coverage.\n"
        );
    }
    const typeChecks = writeTypeChecks(consumerDirectory);
    commandSucceeded(
        runPnpm(
            PNPM_ENTRYPOINT,
            [
                "exec",
                "tsc",
                "--noEmit",
                "--module",
                "NodeNext",
                "--moduleResolution",
                "NodeNext",
                "--target",
                "ES2022",
                typeChecks.mtsPath,
                typeChecks.ctsPath,
            ],
            consumerDirectory
        )
    );
    const viteEntry = writeViteEntry(consumerDirectory);
    assert(existsSync(viteEntry), "Vite entry does not exist: " + viteEntry);
    commandSucceeded(
        runPnpm(
            PNPM_ENTRYPOINT,
            ["exec", "vite", "build", "--outDir", join(consumerDirectory, "vite-dist")],
            consumerDirectory
        )
    );

    const cliManifest = manifest(cliDirectory);
    const coreExportFiles = new Set<string>();
    declaredExportFiles(manifest(coreDirectory).exports, coreExportFiles);
    const coreTarballFiles = tarballFiles(artifacts.coreTarballPath);
    for (const exportFile of coreExportFiles) {
        if (!coreTarballFiles.includes(exportFile)) {
            failures.push("core tarball is missing declared export " + exportFile);
        }
    }
    if (JSON.stringify(cliManifest.bin) !== JSON.stringify({ "pdf-rfc3161": "dist/cli.cjs" })) {
        failures.push("CLI bin must map pdf-rfc3161 to dist/cli.cjs");
    }
    const expectedCoreVersion = manifestVersion(CORE_DIRECTORY);
    if (cliManifest.dependencies?.["pdf-rfc3161"] !== expectedCoreVersion) {
        failures.push("CLI dependency pdf-rfc3161 must be " + expectedCoreVersion);
    }
    const cliBundle = readFileSync(join(cliDirectory, "dist", "cli.cjs"), "utf8");
    const cliBundlePath = join(cliDirectory, "dist", "cli.cjs");
    const cliRequire = createRequire(realpathSync(cliBundlePath));
    assert.equal(
        realpathSync(cliRequire.resolve("pdf-rfc3161")),
        realpathSync(createRequire(join(consumerDirectory, "package.json")).resolve("pdf-rfc3161")),
        "CLI must resolve the same candidate core artifact as the consumer"
    );
    assertResolvedInsideConsumer(consumerDirectory, cliBundlePath);
    assertResolvedInsideConsumer(consumerDirectory, cliRequire.resolve("commander"));
    if (!/require\(["']commander["']\)/.test(cliBundle)) {
        failures.push('CLI bundle must retain external require("commander")');
    }

    for (const packageDirectory of [coreDirectory, cliDirectory]) {
        const runtimeFiles = readdirSync(join(packageDirectory, "dist"), { recursive: true })
            .filter((file): file is string => typeof file === "string")
            .filter((file) => file.endsWith(".cjs") || file.endsWith(".js"));
        for (const runtimeFile of runtimeFiles) {
            const runtimePath = join(packageDirectory, "dist", runtimeFile);
            if (readFileSync(runtimePath, "utf8").includes("sourceMappingURL")) {
                failures.push(
                    relative(consumerDirectory, runtimePath) +
                        " must not contain source-map references"
                );
            }
        }
    }

    const executable = join(
        consumerDirectory,
        "node_modules",
        ".bin",
        process.platform === "win32" ? "pdf-rfc3161.cmd" : "pdf-rfc3161"
    );
    assert(existsSync(executable), "installed CLI executable does not exist: " + executable);
    const version = runPnpm(
        PNPM_ENTRYPOINT,
        ["exec", "pdf-rfc3161", "--version"],
        consumerDirectory,
        env
    );
    commandSucceeded(version);
    assert.equal(
        commandOutput(version.result).trim(),
        manifestVersion(CLI_DIRECTORY),
        "installed CLI version output"
    );
    const help = runPnpm(
        PNPM_ENTRYPOINT,
        ["exec", "pdf-rfc3161", "--help"],
        consumerDirectory,
        env
    );
    commandSucceeded(help);
    assert.match(commandOutput(help.result), /Usage: pdf-rfc3161/, "installed CLI help output");
    return {
        coreVersion: manifestVersion(coreDirectory),
        cliVersion: manifestVersion(cliDirectory),
        timestampBehavior,
        archiveBothOrders,
        treeShake,
    };
}

async function main(): Promise<void> {
    let temporaryDirectory: string | undefined;
    try {
        const pnpmVersion = runPnpm(PNPM_ENTRYPOINT, ["--version"], REPOSITORY_ROOT);
        commandSucceeded(pnpmVersion);
        assert.equal(
            commandOutput(pnpmVersion.result).trim(),
            ROOT_PNPM_VERSION,
            "pnpm version must match root packageManager"
        );
        temporaryDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-packed-consumer-"));
        const consumerDirectory = join(temporaryDirectory, "consumer");
        mkdirSync(consumerDirectory, { recursive: true });
        const parsed = parseArguments();
        const artifacts = packedArtifacts(temporaryDirectory, parsed);
        const failures = packageContract(artifacts);
        writeConsumerPackage(consumerDirectory, artifacts);
        writeConsumerWorkspace(consumerDirectory, artifacts.coreTarballPath);
        const consumerPnpmVersion = runPnpm(PNPM_ENTRYPOINT, ["--version"], consumerDirectory);
        commandSucceeded(consumerPnpmVersion);
        assert.equal(
            commandOutput(consumerPnpmVersion.result).trim(),
            ROOT_PNPM_VERSION,
            "consumer pnpm version must match root packageManager"
        );
        installConsumer(PNPM_ENTRYPOINT, consumerDirectory);
        const installed = await checkInstalledConsumer(
            consumerDirectory,
            temporaryDirectory,
            artifacts,
            failures
        );
        assert.equal(
            failures.length,
            0,
            "Published artifact contract failed:\n" + failures.join("\n")
        );
        // T13 receipt: the exact bytes exercised, with ESM/CJS outcomes
        // for the C01/C04 downstream targets. Every check above either
        // threw or pushed a failure, so reaching here means each entry
        // below passed (or explicitly skipped for the TSA behavior
        // check on machines without `openssl ts`).
        const receipt = {
            gate: "packed-consumer",
            result: "passed",
            node: process.version,
            pnpm: ROOT_PNPM_VERSION,
            core: {
                tarball: artifacts.coreTarballPath,
                sha256: sha256File(artifacts.coreTarballPath),
                version: installed.coreVersion,
            },
            cli: {
                tarball: artifacts.cliTarballPath,
                sha256: sha256File(artifacts.cliTarballPath),
                version: installed.cliVersion,
            },
            checks: {
                esmExports: "passed",
                cjsExports: "passed",
                typesNodeNext: "passed",
                viteBuild: "passed",
                cliResolvesCandidateCore: "passed",
                cliVersion: "passed",
                cliHelp: "passed",
                timestampBehavior: installed.timestampBehavior,
                archiveBothOrders: installed.archiveBothOrders,
                treeShake: installed.treeShake,
            },
        };
        if (parsed.receiptPath !== undefined) {
            writeFileSync(parsed.receiptPath, JSON.stringify(receipt, null, 4) + "\n", "utf8");
        }
        process.stdout.write(
            "Packed consumer checks passed for " +
                artifacts.coreTarballPath +
                " and " +
                artifacts.cliTarballPath +
                "\nInstalled packages resolved under " +
                realpathSync(consumerDirectory) +
                (parsed.receiptPath !== undefined ? "\nReceipt: " + parsed.receiptPath : "") +
                "\n"
        );
    } finally {
        if (temporaryDirectory) {
            rmSync(temporaryDirectory, { force: true, recursive: true });
        }
    }
}

main().catch((error: unknown) => {
    console.error("Packed consumer test failed:", error);
    process.exitCode = 1;
});
