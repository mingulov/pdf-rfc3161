import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PDFArray, PDFDict, PDFDocument, PDFName, PDFRef } from "pdf-lib-incremental-save";
import { extractTimestamps } from "pdf-rfc3161";
import { assertCliDistIsFresh } from "../utils/cli-dist.js";
import { runCli, startLocalTsa, type LocalTsa } from "../utils/cli-process.js";

// These cases run the built bundle, so a stale dist would test old code.
assertCliDistIsFresh();
const OMIT_M_CASES: [string, string[]][] = [
    ["default", []],
    ["--omit-m", ["--omit-m"]],
];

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
    let tsa: LocalTsa;
    let tsaUrl: string;
    let directory: string;
    let rootCertificatePath: string;
    let inputPdf: Uint8Array;

    const writeInputPdf = (path: string): void => {
        writeFileSync(path, inputPdf);
    };

    beforeAll(async () => {
        directory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-cli-pades-"));
        const document = await PDFDocument.create();
        document.addPage();
        inputPdf = await document.save();
        tsa = await startLocalTsa(directory);
        tsaUrl = tsa.url("/tsr");
        rootCertificatePath = tsa.rootCertificatePath;
    });

    afterAll(async () => {
        await tsa.close();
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
