import {
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    readdirSync,
    rmSync,
    truncateSync,
    writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { extractTimestamps, verifyPdfTimestamps } from "pdf-rfc3161";
import { encryptedPdf } from "../fixtures/encrypted-pdfs.js";
import { assertCliDistIsFresh } from "../utils/cli-dist.js";
import { runCli, startLocalTsa, type CliResult, type LocalTsa } from "../utils/cli-process.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

assertCliDistIsFresh();

const SECRET = "Bearer top-secret";
/** Valid at the time of the fixture's timestamps, but expired since. */
const EXPIRED = {
    signerValidityDates: { notBefore: "2026-01-01T00:00:00Z", notAfter: "2026-10-01T00:00:00Z" },
};

/** A self-signed certificate that signed nothing here. */
const OTHER_ROOT = `-----BEGIN CERTIFICATE-----
MIIBjDCCATGgAwIBAgIUbx3Pc0s/ZWFt27wgKsqgapS4QPwwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPU29tZSBvdGhlciByb290MCAXDTI2MTIyNDE3MDIzNFoYDzIx
MjYxMTMwMTcwMjM0WjAaMRgwFgYDVQQDDA9Tb21lIG90aGVyIHJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAARTzcqqTbekNFY4Xq9lAXzqwsx14U3cMlRtSatb
jYxxjD/KA0xz6EGSyL+0P09+Niwxs0tYcWqW7yUP9BrLP4hXo1MwUTAdBgNVHQ4E
FgQUWst3223Iw0FrnBWXG/vVTstKylIwHwYDVR0jBBgwFoAUWst3223Iw0FrnBWX
G/vVTstKylIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEA7WrP
/ZY8nrT1hajjJdakc0UZJTEzL+ksh3HQs7VJjcMCIQDNeJvTGJec26cFDixj2VaT
nWdAmIG4ijOBWO8wbm/IWg==
-----END CERTIFICATE-----
`;

// Every test has its own folder and its own path at the TSA.
describe.concurrent("CLI options", () => {
    let tsa: LocalTsa;
    let suiteDirectory: string;
    let plainPdf: Uint8Array;
    let cases = 0;

    beforeAll(async () => {
        suiteDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-cli-options-"));
        plainPdf = await makeInput(true);
        tsa = await startLocalTsa(suiteDirectory, (path, count) => {
            if (path.startsWith("/busy-later") && count > 1) return "busy";
            if (path.startsWith("/expired")) return EXPIRED;
            // A self-signed certificate needs no issuer and no revocation data.
            return path.startsWith("/self-signed") ? { issuedByRoot: false } : {};
        });
    });

    afterAll(async () => {
        await tsa.close();
        rmSync(suiteDirectory, { recursive: true, force: true });
    });

    interface Case {
        directory: string;
        input: string;
        output: string;
        path: string;
        run: (
            command: string,
            options?: string[],
            env?: Record<string, string>
        ) => Promise<CliResult>;
        requestCount: () => number;
    }

    function newCase(pdf: Uint8Array = plainPdf, kind = "/tsr"): Case {
        const path = `${kind}-${String(++cases)}`;
        const directory = mkdtempSync(join(suiteDirectory, "case-"));
        const input = join(directory, "input.pdf");
        const output = join(directory, "output.pdf");
        writeFileSync(input, pdf);
        return {
            directory,
            input,
            output,
            path,
            run: (command, options = [], env) =>
                runCli(
                    [
                        command,
                        tsa.url(path),
                        input,
                        output,
                        "--allow-private-urls",
                        "--retry",
                        "0",
                        ...options,
                    ],
                    env
                ),
            requestCount: () => tsa.requests(path).length,
        };
    }

    function parse(result: CliResult): Record<string, unknown> {
        return JSON.parse(result.stdout) as Record<string, unknown>;
    }

    describe("mistakes that are found before the first request", () => {
        it("names the TSAs that it knows if the first argument is none", async () => {
            const { input } = newCase();
            const { code, stderr } = await runCli(["timestamp", "DIGICERTT", input]);
            expect(code).toBe(1);
            expect(stderr).toContain('"DIGICERTT" is neither the address of a TSA');
            expect(stderr).toContain("DIGICERT, SECTIGO");
        });

        it("notices swapped arguments", async () => {
            const { input, path } = newCase();
            const { code, stderr } = await runCli(["timestamp", input, tsa.url(path)]);
            expect(code).toBe(1);
            expect(stderr).toContain("The TSA comes first, then the PDF");
        });

        it.each(["timestamp", "archive"])(
            "%s refuses an output folder that is missing",
            async (command) => {
                const { directory, input, path, requestCount } = newCase();
                const output = join(directory, "missing", "output.pdf");
                const { code, stderr } = await runCli([
                    command,
                    tsa.url(path),
                    input,
                    output,
                    "--allow-private-urls",
                ]);
                expect(code).toBe(1);
                expect(stderr).toContain(`Cannot write ${output}: there is no folder`);
                expect(requestCount()).toBe(0);
            }
        );

        it("refuses a folder as output", async () => {
            const { output, run, requestCount } = newCase();
            mkdirSync(output);
            const { code, stderr } = await run("timestamp");
            expect(code).toBe(1);
            expect(stderr).toContain(`Cannot write ${output}: it is a folder`);
            expect(requestCount()).toBe(0);
        });

        it("refuses an input that is too large without reading it", async () => {
            const { input, run, requestCount } = newCase();
            truncateSync(input, 3 * 1024 ** 3);
            const { code, stderr } = await run("timestamp");
            expect(code).toBe(1);
            expect(stderr).toContain("has 3072 MiB, but the limit is 250 MiB");
            expect(requestCount()).toBe(0);
        });
    });

    describe("an existing output file", () => {
        it("is kept if it is another document", async () => {
            const { output, run, requestCount } = newCase();
            writeFileSync(output, "%PDF-1.7 another document, which is longer than nothing");
            const { code, stderr } = await run("timestamp");
            expect(code).toBe(1);
            expect(stderr).toContain("--force");
            expect(readFileSync(output, "utf8")).toContain("another document");
            expect(requestCount()).toBe(0);
        });

        it("is replaced with --force", async () => {
            const { output, run } = newCase();
            writeFileSync(output, "%PDF-1.7 another document");
            expect(await run("timestamp", ["--force"])).toMatchObject({ code: 0 });
            expect(await extractTimestamps(readFileSync(output))).toHaveLength(1);
        });

        it("is replaced if it is empty, or an earlier result of the same input", async () => {
            const { output, run } = newCase();
            writeFileSync(output, "");
            expect(await run("timestamp")).toMatchObject({ code: 0 });
            const first = readFileSync(output);
            expect(await run("timestamp")).toMatchObject({ code: 0 });
            expect(readFileSync(output).equals(first)).toBe(false);
        });

        it("is replaced if the input has text before its header", async () => {
            const { output, run } = newCase(
                Buffer.concat([Buffer.from("X-Mailer: a\n"), plainPdf])
            );
            const first = await run("timestamp");
            expect(first.code).toBe(0);
            expect(first.stderr).toContain("Ignored 12 bytes of text");
            expect(readFileSync(output).subarray(0, plainPdf.length).equals(plainPdf)).toBe(true);
            expect(await run("timestamp")).toMatchObject({ code: 0 });
        });

        it("is never the input, not even with --force", async () => {
            const { input, path } = newCase();
            const { code, stderr } = await runCli([
                "timestamp",
                tsa.url(path),
                input,
                input,
                "--force",
            ]);
            expect(code).toBe(1);
            expect(stderr).toContain("Refusing to overwrite the input file");
        });
    });

    describe("the password of an encrypted PDF", () => {
        it("comes from a variable or a file, for every command", async () => {
            const { directory, output, path, run } = newCase(
                encryptedPdf("aes-256-text"),
                "/self-signed"
            );
            const file = join(directory, "password.txt");
            writeFileSync(file, "p\u00e4ssw\u00f6rt\u20ac\r\n");

            const signed = await run("timestamp", ["--password", `file:${file}`]);
            expect(signed).toMatchObject({ code: 0, stderr: "" });
            const renewed = join(directory, "renewed.pdf");
            const archived = await runCli(
                [
                    "archive",
                    tsa.url(path),
                    output,
                    renewed,
                    "--allow-private-urls",
                    "--password",
                    "env:PDF_PASSWORD",
                ],
                { PDF_PASSWORD: "owner" }
            );
            expect(archived).toMatchObject({ code: 0 });
            expect(archived.stdout).toContain("renewed");

            const verified = await runCli(["verify", renewed, "--password", "env:PDF_PASSWORD"], {
                PDF_PASSWORD: "owner",
            });
            expect(verified.code).toBe(2);
            expect(verified.stdout).toContain("Found 2 timestamp(s)");
        });

        it("is asked for, and the message says how to give it", async () => {
            const { run, requestCount } = newCase(encryptedPdf("aes-256"));
            const { code, stderr } = await run("timestamp");
            expect(code).toBe(1);
            expect(stderr).toContain("PDF is encrypted and needs a password");
            expect(stderr).toContain("--password env:NAME or --password file:PATH");
            expect(requestCount()).toBe(0);
        });

        it("is not accepted as plain text, and not repeated", async () => {
            const { run } = newCase(encryptedPdf("aes-256"));
            const { code, stderr } = await run("timestamp", ["--password", "hunter2"]);
            expect(code).toBe(1);
            expect(stderr).toContain("env:NAME or file:PATH");
            expect(stderr).not.toContain("hunter2");
        });

        it("names a variable or a file that does not exist", async () => {
            const { directory, run } = newCase(encryptedPdf("aes-256"));
            const variable = await run("timestamp", ["--password", "env:NOT_SET_ANYWHERE"]);
            expect(variable.stderr).toContain("the variable NOT_SET_ANYWHERE is not set");
            const missing = join(directory, "missing.txt");
            const file = await run("timestamp", ["--password", `file:${missing}`]);
            expect(file.stderr).toContain(missing);
        });
    });

    describe("headers for the TSA", () => {
        it("come from a variable or a file", async () => {
            const { directory, path, run } = newCase();
            const file = join(directory, "headers.txt");
            writeFileSync(file, `Authorization: ${SECRET}\n\nX-Client: a: b\n`);
            expect(
                await run("timestamp", ["--no-ltv", "--tsa-headers", `file:${file}`])
            ).toMatchObject({
                code: 0,
            });
            expect(tsa.requests(path)[0]).toMatchObject({
                authorization: SECRET,
                "x-client": "a: b",
            });

            const other = newCase();
            await other.run("archive", ["--tsa-headers", "env:TSA_HEADERS"], {
                TSA_HEADERS: `Authorization: ${SECRET}`,
            });
            expect(tsa.requests(other.path)[0]).toMatchObject({ authorization: SECRET });
        });

        it.each(["Authorization Bearer top-secret", "Bad Name: top-secret", "A: top-secret\u20ac"])(
            "names the line of a wrong header, but not the text: %s",
            async (line) => {
                const { run, requestCount } = newCase();
                const { code, stderr } = await run(
                    "timestamp",
                    ["--tsa-headers", "env:TSA_HEADERS"],
                    {
                        TSA_HEADERS: `X-Good: 1\n${line}`,
                    }
                );
                expect(code).toBe(1);
                expect(stderr).toContain("line 2");
                expect(stderr).not.toContain("top-secret");
                expect(requestCount()).toBe(0);
            }
        );
    });

    describe("requests with special demands", () => {
        it("asks for a policy", async () => {
            const { output, run } = newCase();
            const result = await run("timestamp", ["--no-ltv", "--policy", "1.2.3.4.99", "--json"]);
            expect(result.code).toBe(0);
            const [timestamp] = await extractTimestamps(readFileSync(output));
            expect(timestamp?.info.policy).toBe("1.2.3.4.99");
            expect(parse(result)).toMatchObject({ timestamp: { policy: "1.2.3.4.99" } });
        });

        it("refuses a policy that is no object identifier", async () => {
            const { run, requestCount } = newCase();
            const { code, stderr } = await run("timestamp", ["--policy", "gold"]);
            expect(code).toBe(1);
            expect(stderr).toContain("--policy");
            expect(requestCount()).toBe(0);
        });

        it("writes nothing with --require-ltv if the LTV data is not complete", async () => {
            const { directory, output, run } = newCase(plainPdf, "/busy-later");
            const { code, stderr } = await run("timestamp", ["--require-ltv"]);
            expect(code).toBe(1);
            expect(stderr).toContain("No file was written, because the LTV data is not complete");
            expect(stderr).toContain("LTV data was not embedded");
            expect(existsSync(output)).toBe(false);
            expect(readdirSync(directory)).toEqual(["input.pdf"]);
        });

        it("accepts complete LTV data with --require-ltv", async () => {
            const { run, requestCount } = newCase(plainPdf, "/self-signed");
            expect(await run("timestamp", ["--require-ltv"])).toMatchObject({ code: 0 });
            expect(requestCount()).toBe(2);
        });

        it("does not accept --require-ltv together with --no-ltv", async () => {
            const { run, requestCount } = newCase();
            const { code, stderr } = await run("timestamp", ["--require-ltv", "--no-ltv"]);
            expect(code).toBe(1);
            expect(stderr).toContain("--no-ltv");
            expect(requestCount()).toBe(0);
        });
    });

    describe("archive", () => {
        it("does not say that it renewed a PDF without a timestamp", async () => {
            const { output, run } = newCase();
            const { code, stdout, stderr } = await run("archive");
            expect(code).toBe(0);
            expect(stdout).not.toMatch(/renewed/i);
            expect(stderr).toContain("no valid earlier timestamp");
            expect(await extractTimestamps(readFileSync(output))).toHaveLength(1);
        });

        it("writes the metadata, and counts what it renewed", async () => {
            const { directory, output, path, run } = newCase();
            await run("timestamp");
            const renewed = join(directory, "renewed.pdf");
            const result = await runCli([
                "archive",
                tsa.url(path),
                output,
                renewed,
                "--allow-private-urls",
                "--json",
                "--reason",
                "Renewal 2026",
                "--location",
                "Archive",
                "--contact-info",
                "archive@example.test",
            ]);
            expect(result.code).toBe(0);
            expect(parse(result)).toMatchObject({ output: renewed, renewedTimestamps: 1 });
            expect((await extractTimestamps(readFileSync(renewed)))[1]).toMatchObject({
                reason: "Renewal 2026",
                location: "Archive",
                contactInfo: "archive@example.test",
            });
        });

        it("renews only trusted timestamps with --trust-store", async () => {
            const { directory, output, path, run } = newCase();
            await run("timestamp");
            const archive = (trustStore: string): Promise<CliResult> =>
                runCli([
                    "archive",
                    tsa.url(path),
                    output,
                    join(directory, "renewed.pdf"),
                    "--allow-private-urls",
                    "--trust-store",
                    trustStore,
                ]);

            const other = join(directory, "other.pem");
            writeFileSync(other, OTHER_ROOT);
            const refused = await archive(other);
            expect(refused.code).toBe(1);
            expect(refused.stderr).toContain("Certificate chain not trusted");
            expect(existsSync(join(directory, "renewed.pdf"))).toBe(false);

            expect(await archive(tsa.rootCertificatePath)).toMatchObject({ code: 0 });
        });
    });

    describe("verify", () => {
        async function signed(kind?: string): Promise<string> {
            const { output, run } = newCase(plainPdf, kind);
            expect(await run("timestamp", ["--no-ltv"])).toMatchObject({ code: 0 });
            return output;
        }

        it("reports everything as JSON", async () => {
            const file = await signed();
            const result = await runCli([
                "verify",
                file,
                "--json",
                "--rfc8933",
                "--trust-store",
                tsa.rootCertificatePath,
            ]);
            expect(result).toMatchObject({ code: 0, stderr: "" });
            const [timestamp] = await verifyPdfTimestamps(readFileSync(file));
            expect(parse(result)).toEqual({
                file,
                result: "trusted",
                timestamps: [
                    {
                        fieldName: "Timestamp",
                        status: "trusted",
                        genTime: timestamp?.info.genTime.toISOString(),
                        policy: timestamp?.info.policy,
                        serialNumber: timestamp?.info.serialNumber,
                        hashAlgorithm: "SHA-256",
                        messageDigest: timestamp?.info.messageDigest,
                        coversWholeDocument: true,
                        certificates: [
                            {
                                subject: "RFC3161 Fixture Signer",
                                issuer: expect.any(String) as string,
                                serialNumber: "65",
                                notBefore: "2025-01-01T00:00:00.000Z",
                                notAfter: "2049-01-01T00:00:00.000Z",
                            },
                        ],
                        rfc8933: { compliant: true, issues: [] },
                    },
                ],
                unreadable: [],
                ltv: null,
            });
        });

        it("has the same exit codes with --json", async () => {
            const file = await signed();
            const untested = await runCli(["verify", file, "--json"]);
            expect(untested.code).toBe(2);
            expect(parse(untested)).toMatchObject({ result: "valid" });

            const none = await runCli(["verify", newCase().input, "--json"]);
            expect(none.code).toBe(1);
            expect(parse(none)).toMatchObject({ result: "none", timestamps: [] });

            const missing = await runCli(["verify", join(suiteDirectory, "missing.pdf"), "--json"]);
            expect(missing.code).toBe(1);
            expect(parse(missing)).toMatchObject({ error: { code: "ENOENT" } });
        });

        it("tells an untrusted timestamp from a changed document", async () => {
            const { directory, output, run } = newCase(await makeInput(false));
            await run("timestamp", ["--no-ltv"]);
            const root = join(directory, "other.pem");
            writeFileSync(root, OTHER_ROOT);
            const untrusted = await runCli(["verify", output, "--trust-store", root]);
            expect(untrusted.code).toBe(1);
            expect(untrusted.stdout).toContain("[FAIL] Consistent, but the TSA is not trusted");

            const bytes = readFileSync(output);
            bytes.write("9", bytes.indexOf("/MediaBox") + 14);
            writeFileSync(output, bytes);
            const changed = await runCli(["verify", output, "--json"]);
            expect(changed.code).toBe(1);
            expect(parse(changed)).toMatchObject({
                result: "failed",
                timestamps: [{ status: "invalid", verificationErrorCode: "VERIFICATION_FAILED" }],
            });
        });

        it("checks the certificates at another time with --validation-time", async () => {
            const file = await signed("/expired");
            const verify = (...time: string[]): Promise<CliResult> =>
                runCli(["verify", file, "--trust-store", tsa.rootCertificatePath, ...time]);

            const now = await verify();
            expect(now.code).toBe(1);
            expect(now.stdout).toContain("--validation-time");
            for (const time of ["genTime", "2026-09-30", "2026-09-30T12:00:00+02:00"]) {
                expect(await verify("--validation-time", time)).toMatchObject({ code: 0 });
            }
            for (const time of ["current", "2026-10-02"]) {
                expect(await verify("--validation-time", time)).toMatchObject({ code: 1 });
            }
        });

        it.each(["yesterday", "2026-02-31", "2026-09-30T12:00:00", "20260930"])(
            "refuses the time %s",
            async (time) => {
                const { stderr, code } = await runCli([
                    "verify",
                    newCase().input,
                    "--validation-time",
                    time,
                ]);
                expect(code).toBe(1);
                expect(stderr).toContain("--validation-time");
            }
        );

        it("does not accept --validation-time without a trust store", async () => {
            const { stderr, code } = await runCli([
                "verify",
                newCase().input,
                "--validation-time",
                "genTime",
            ]);
            expect(code).toBe(1);
            expect(stderr).toContain("--trust-store");
        });
    });

    it("reports a result and an error of timestamp as JSON", async () => {
        const { output, run } = newCase(plainPdf, "/self-signed");
        const result = await run("timestamp", ["--ltv", "--json", "--verbose"]);
        expect(result.code).toBe(0);
        const [timestamp] = await extractTimestamps(readFileSync(output));
        expect(parse(result)).toEqual({
            output,
            timestamp: {
                genTime: timestamp?.info.genTime.toISOString(),
                policy: timestamp?.info.policy,
                serialNumber: timestamp?.info.serialNumber,
                hashAlgorithm: "SHA-256",
                messageDigest: timestamp?.info.messageDigest,
            },
            ltv: { certificates: 1, crls: 0, ocspResponses: 0 },
            ltvErrors: [],
        });

        writeFileSync(output, "something else");
        const failed = await run("timestamp", ["--json"]);
        expect(failed.code).toBe(1);
        expect(parse(failed)).toEqual({
            error: {
                code: "INVALID_ARGUMENT",
                message: expect.stringContaining("--force") as string,
            },
        });
        expect(failed.stderr).toContain("--force");
    });

    it("shows the new names in the help", async () => {
        for (const command of ["timestamp", "archive"]) {
            const { stdout } = await runCli([command, "--help"]);
            expect(stdout).toContain("[output]");
            expect(stdout).not.toContain("bucket");
        }
    });
});
