import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PDFArray, PDFDict, PDFDocument, PDFName, PDFRef } from "pdf-lib-incremental-save";
import { extractTimestamps } from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { assertCliDistIsFresh, CLI_DIST_PATH } from "../utils/cli-dist.js";

const TEST_DIRECTORY = dirname(fileURLToPath(import.meta.url));
const REPOSITORY_ROOT = resolve(TEST_DIRECTORY, "../../../..");
const CLI_PATH = CLI_DIST_PATH;
// These cases run the built bundle, so a stale dist would test old code.
assertCliDistIsFresh();
const OMIT_M_CASES: [string, string[]][] = [
    ["default", []],
    ["--omit-m", ["--omit-m"]],
];

interface CliResult {
    code: number;
    stdout: string;
    stderr: string;
}

function runCli(args: string[]): Promise<CliResult> {
    return new Promise((resolveResult) => {
        const child = spawn(process.execPath, [CLI_PATH, ...args], {
            cwd: REPOSITORY_ROOT,
            env: {
                ...process.env,
                // The CLI child can only find Node itself. A regression that
                // starts an ambient `openssl` executable fails immediately.
                PATH: dirname(process.execPath),
                OPENSSL: "/nonexistent/pdf-rfc3161-openssl",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (data: Buffer) => {
            stdout += data.toString();
        });
        child.stderr.on("data", (data: Buffer) => {
            stderr += data.toString();
        });
        child.on("close", (code) => {
            resolveResult({ code: code ?? 1, stdout, stderr });
        });
        child.on("error", (error) => {
            resolveResult({ code: 1, stdout, stderr: error.message });
        });
    });
}

function toPem(certificate: Uint8Array): string {
    const base64 = Buffer.from(certificate).toString("base64");
    return `-----BEGIN CERTIFICATE-----\n${base64}\n-----END CERTIFICATE-----\n`;
}

async function signatureDictionary(path: string): Promise<PDFDict> {
    const document = await PDFDocument.load(readFileSync(path), { updateMetadata: false });
    const acroForm = document.catalog.lookup(PDFName.of("AcroForm"), PDFDict);
    const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);
    const fieldRef = fields.get(0);
    if (!(fieldRef instanceof PDFRef)) throw new Error("Timestamp field must be indirect");
    const field = document.context.lookup(fieldRef, PDFDict);
    const signatureRef = field.get(PDFName.of("V"));
    if (!(signatureRef instanceof PDFRef)) throw new Error("Timestamp value must be indirect");
    return document.context.lookup(signatureRef, PDFDict);
}

describe("CLI PAdES safety", { concurrent: false }, () => {
    let server: Server;
    let tsaUrl: string;
    let directory: string;
    let rootCertificatePath: string;
    let inputPdf: Uint8Array;

    const writeInputPdf = (path: string): void => {
        writeFileSync(path, inputPdf);
    };

    beforeAll(async () => {
        directory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-cli-pades-"));
        rootCertificatePath = join(directory, "root.pem");
        const document = await PDFDocument.create();
        document.addPage();
        inputPdf = await document.save();
        server = createServer((request, response) => {
            if (request.method !== "POST") {
                response.writeHead(405).end();
                return;
            }
            const chunks: Buffer[] = [];
            request.on("data", (chunk: Buffer) => chunks.push(chunk));
            request.on("end", () => {
                void answer(new Uint8Array(Buffer.concat(chunks))).then(
                    (body) => {
                        response.writeHead(200, { "content-type": "application/timestamp-reply" });
                        response.end(body);
                    },
                    (error: unknown) => response.writeHead(500).end(String(error))
                );
            });
        });
        await new Promise<void>((resolveServer, rejectServer) => {
            server.once("error", rejectServer);
            server.listen(0, "::1", () => {
                server.off("error", rejectServer);
                resolveServer();
            });
        });
        const address = server.address();
        if (!address || typeof address === "string") throw new Error("Local TSA has no TCP address");
        // Loopback mock TSA: reachable only through the documented
        // --allow-private-urls opt-out, like an on-premise TSA.
        tsaUrl = `http://tsa.localhost:${String(address.port)}/tsr`;
    });

    /** Signs any request, so the test does not depend on exact PDF bytes. */
    async function answer(request: Uint8Array): Promise<Uint8Array> {
        const { response, rootCertificate } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
            issuedByRoot: true,
            signerValidityDates: {
                notBefore: "2025-01-01T00:00:00Z",
                notAfter: "2049-01-01T00:00:00Z",
            },
        });
        if (rootCertificate === undefined) throw new Error("Fixture has no root certificate");
        writeFileSync(rootCertificatePath, toPem(rootCertificate));
        return response;
    }

    afterAll(async () => {
        await new Promise<void>((resolveServer) => server.close(() => resolveServer()));
        rmSync(directory, { force: true, recursive: true });
    });

    it.each(OMIT_M_CASES)("omits /M from real timestamp output by %s", async (_: string, flags: string[]) => {
        const input = join(directory, `input-${flags.length.toString()}.pdf`);
        const output = join(directory, `output-${flags.length.toString()}.pdf`);
        writeInputPdf(input);

        const result = await runCli([
            "timestamp",
            tsaUrl,
            input,
            output,
            "--no-ltv",
            "--allow-private-urls",
            ...flags,
        ]);

        expect(result).toMatchObject({ code: 0, stderr: "" });
        expect(result.stdout).toContain("SUCCESS: Timestamp added successfully!");
        expect((await signatureDictionary(output)).get(PDFName.of("M"))).toBeUndefined();
        const timestamps = await extractTimestamps(readFileSync(output));
        expect(timestamps).toHaveLength(1);
        expect(result.stdout).toContain(timestamps[0]?.info.genTime.toISOString());
    });

    it("states the trust boundary accurately and does not mislabel certificate order", async () => {
        const input = join(directory, "verify-input.pdf");
        const output = join(directory, "verify-output.pdf");
        writeInputPdf(input);
        const timestamped = await runCli([
            "timestamp",
            tsaUrl,
            input,
            output,
            "--no-ltv",
            "--allow-private-urls",
        ]);
        expect(timestamped).toMatchObject({ code: 0, stderr: "" });

        const withoutTrust = await runCli(["verify", output]);
        expect(withoutTrust).toMatchObject({ code: 2, stderr: "" });
        expect(withoutTrust.stdout).toContain("Cryptographically consistent; TSA trust NOT EVALUATED");
        expect(withoutTrust.stdout).not.toContain("[OK] Verified");
        expect(withoutTrust.stdout).not.toContain("TSA Name:");
        expect(withoutTrust.stdout).toContain("Certificates:");

        const withTrust = await runCli(["verify", output, "--trust-store", rootCertificatePath]);
        expect(withTrust).toMatchObject({ code: 0, stderr: "" });
        expect(withTrust.stdout).toContain("trusted under supplied policy");

        const derPath = join(directory, "root.cer");
        const pem = readFileSync(rootCertificatePath, "utf8");
        writeFileSync(derPath, Buffer.from(pem.replace(/-----[A-Z ]{1,40}-----/g, ""), "base64"));
        const withDer = await runCli(["verify", output, "--trust-store", derPath]);
        expect(withDer).toMatchObject({ code: 0, stderr: "" });
        expect(withDer.stdout).toContain("trusted under supplied policy");

        // Not a certificate file: the reason and the file are named, and nothing is verified.
        const withPdf = await runCli(["verify", output, "--trust-store", input]);
        expect(withPdf.code).toBe(1);
        expect(withPdf.stderr).toContain(`Cannot use ${input} as trust store`);
        expect(withPdf.stdout).not.toContain("trusted under supplied policy");
    });
});
