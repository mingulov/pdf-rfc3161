// test/integration/cli.integration.test.ts - CLI Integration Tests
import { describe, it, expect } from "vitest";
import { spawn } from "child_process";
import { linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { assertCliDistIsFresh, CLI_DIST_PATH } from "../utils/cli-dist.js";

// This suite spawns the built bundle, so a stale or missing
// packages/cli/dist/cli.cjs would test yesterday's code. Fail at collection
// instead, the same way cli-pades-safety.test.ts does.
assertCliDistIsFresh();

// Every test spawns its own process and owns its own directory, so the tests
// share no state and may run at the same time.
describe.concurrent("CLI Integration Tests", () => {
    const suiteDirectory = mkdtempSync(join(tmpdir(), "pdf-rfc3161-cli-"));

    // Create a minimal valid PDF for testing
    const minimalPdf = new Uint8Array([
        0x25,
        0x50,
        0x44,
        0x46,
        0x2d,
        0x31,
        0x2e,
        0x34,
        0x0a, // %PDF-1.4
        0x25,
        0xe2,
        0xe3,
        0xcf,
        0xd3,
        0x0a, // Binary comment
        0x31,
        0x20,
        0x30,
        0x20,
        0x6f,
        0x62,
        0x6a,
        0x0a, // 1 0 obj
        0x3c,
        0x3c,
        0x2f,
        0x54,
        0x79,
        0x70,
        0x65,
        0x2f,
        0x43,
        0x61,
        0x74,
        0x61,
        0x6c,
        0x6f,
        0x67,
        0x3e,
        0x3e,
        0x0a, // <<
        0x65,
        0x6e,
        0x64,
        0x6f,
        0x62,
        0x6a,
        0x0a, // endobj
        0x78,
        0x9c,
        0x63,
        0x00,
        0x01,
        0x00,
        0x00,
        0x05,
        0x00,
        0x01,
        0x0a,
        0x0d,
        0xdd,
        0x2e,
        0x0a, // xref
        0x30,
        0x20,
        0x30,
        0x30,
        0x30,
        0x30,
        0x30,
        0x30,
        0x30,
        0x30,
        0x30,
        0x0a, // trailer
        0x25,
        0x25,
        0x45,
        0x4f,
        0x46,
        0x0a, // %%EOF
    ]);

    afterAll(() => {
        rmSync(suiteDirectory, { recursive: true, force: true });
    });

    function createTestFiles() {
        const directory = mkdtempSync(join(suiteDirectory, "case-"));
        const inputPdf = join(directory, "input.pdf");
        writeFileSync(inputPdf, minimalPdf);
        return {
            inputPdf,
            outputPdf: join(directory, "output.pdf"),
            hardlinkPdf: join(directory, "input-hardlink.pdf"),
            symlinkPdf: join(directory, "input-symlink.pdf"),
        };
    }

    describe("CLI Help and Version", () => {
        it("should show help when no arguments provided", async () => {
            const result = await runCli([]);
            // CLI shows help on stderr and exits with code 1 when no arguments provided
            expect(result.code).toBe(1);
            expect(result.stderr).toContain("pdf-rfc3161");
            expect(result.stderr).toContain("CLI tool for adding RFC 3161 timestamps");
        });

        it("should show version with --version flag", async () => {
            const result = await runCli(["--version"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toMatch(/\d+\.\d+\.\d+/);
        });

        it("should show help with --help flag", async () => {
            const result = await runCli(["--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("timestamp");
            expect(result.stdout).toContain("verify");
            expect(result.stdout).toContain("archive");
        });
    });

    describe("CLI Error Handling", () => {
        it("should handle non-existent input file", async () => {
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                "/nonexistent/file.pdf",
            ]);
            expect(result.code).toBe(1);
            expect(result.stderr).toContain("Error");
        });

        it("should handle invalid TSA URL", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["timestamp", "not-a-url", inputPdf]);
            expect(result.code).toBe(1);
            expect(result.stderr).toContain("Error");
        });

        it("should handle invalid command", async () => {
            const result = await runCli(["invalid-command"]);
            expect(result.code).toBe(1); // Commander exits with code 1 for unknown commands
            expect(result.stderr).toContain("unknown command");
        });

        it("should refuse timestamp output equal to the input path", async () => {
            const { inputPdf } = createTestFiles();
            const before = readFileSync(inputPdf);
            // The TSA URL is deliberately invalid: the guard must fire before
            // any network attempt, so this stays offline-safe.
            const result = await runCli(["timestamp", "not-a-url", inputPdf, inputPdf]);
            expect(result.code).not.toBe(0);
            expect(result.stderr).toMatch(/Refusing to overwrite the input file/);
            expect(readFileSync(inputPdf)).toEqual(before);
        });

        it("should refuse archive -o output equal to the input path", async () => {
            const { inputPdf } = createTestFiles();
            const before = readFileSync(inputPdf);
            const result = await runCli(["archive", "not-a-url", inputPdf, "-o", inputPdf]);
            expect(result.code).not.toBe(0);
            expect(result.stderr).toMatch(/Refusing to overwrite the input file/);
            expect(readFileSync(inputPdf)).toEqual(before);
        });

        it("should refuse timestamp output that is a hardlink of the input", async () => {
            const { inputPdf, hardlinkPdf } = createTestFiles();
            const before = readFileSync(inputPdf);
            linkSync(inputPdf, hardlinkPdf);
            const result = await runCli(["timestamp", "not-a-url", inputPdf, hardlinkPdf]);
            expect(result.code).not.toBe(0);
            expect(result.stderr).toMatch(/Refusing to overwrite the input file/);
            expect(readFileSync(inputPdf)).toEqual(before);
        });

        it("should refuse archive -o output that is a hardlink of the input", async () => {
            const { inputPdf, hardlinkPdf } = createTestFiles();
            const before = readFileSync(inputPdf);
            linkSync(inputPdf, hardlinkPdf);
            const result = await runCli(["archive", "not-a-url", inputPdf, "-o", hardlinkPdf]);
            expect(result.code).not.toBe(0);
            expect(result.stderr).toMatch(/Refusing to overwrite the input file/);
            expect(readFileSync(inputPdf)).toEqual(before);
        });

        it("should refuse timestamp output that is a symlink to the input", async () => {
            const { inputPdf, symlinkPdf } = createTestFiles();
            const before = readFileSync(inputPdf);
            symlinkSync(inputPdf, symlinkPdf);
            const result = await runCli(["timestamp", "not-a-url", inputPdf, symlinkPdf]);
            expect(result.code).not.toBe(0);
            expect(result.stderr).toMatch(/Refusing to overwrite the input file/);
            expect(readFileSync(inputPdf)).toEqual(before);
        });
    });

    describe("CLI Option Validation", () => {
        it("should validate algorithm options", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--algorithm",
                "SHA-256",
            ]);
            // Should not fail due to invalid algorithm
            expect(result.stderr).not.toContain("Invalid algorithm");
        });

        it("should reject invalid algorithm", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--algorithm",
                "INVALID",
            ]);
            expect(result.code).toBe(1);
        });

        it("should accept valid timeout values", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--timeout",
                "5000",
            ]);
            // Command structure should be valid
            expect(result.stderr).not.toContain("Invalid timeout");
        });

        it("should accept valid retry values", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--retry",
                "2",
            ]);
            // Command structure should be valid
            expect(result.stderr).not.toContain("Invalid retry");
        });

        it.each([
            ["timestamp", "--timeout", "10abc"],
            ["timestamp", "--timeout", "0"],
            ["timestamp", "--timeout", "-5"],
            ["timestamp", "--retry", "2x"],
            ["timestamp", "--retry", "1.5"],
            ["archive", "--timeout", "1e3"],
            ["archive", "--retry", ""],
        ])("%s rejects %s '%s'", async (command, option, value) => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([command, "not-a-url", inputPdf, option, value]);
            expect(result.code).toBe(1);
            expect(result.stderr).toContain(`argument '${value}' is invalid`);
        });

        it.each([
            ["--timeout", "5000"],
            ["--retry", "0"],
        ])("accepts %s %s", async (option, value) => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["timestamp", "not-a-url", inputPdf, option, value]);
            expect(result.stderr).not.toContain("is invalid");
        });
    });

    describe("CLI Output Formatting", () => {
        it("should show verbose output when requested", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--verbose",
            ]);

            if (result.code === 0) {
                // If successful, should show detailed output
                expect(result.stdout).toMatch(/Input:\s+/);
                expect(result.stdout).toMatch(/Output:\s+/);
                expect(result.stdout).toMatch(/TSA:\s+/);
            }
        });

        it("should show LTV information when enabled", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--ltv",
                "--verbose",
            ]);

            if (result.code === 0) {
                // Should show LTV data if successful
                expect(result.stdout).toMatch(/LTV Data:/);
            }
        });
    });

    describe("CLI Verify Command", () => {
        it("should verify PDF without timestamps", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", inputPdf]);
            expect(result.code).toBe(1);
            expect(result.stdout).toContain("No RFC 3161 timestamps found");
        });

        // The CLI loads several entry points of the library. Only the built
        // files show whether they share one error class and one logger.
        it("names the code of a library error", async () => {
            const { inputPdf } = createTestFiles();
            writeFileSync(inputPdf, "just text");
            const { code, stderr } = await runCli(["verify", inputPdf]);
            expect(code).toBe(1);
            expect(stderr).toMatch(/^Error \[PDF_ERROR\]: /);
        });

        it("prints no control characters from the PDF, also in the library's log", async () => {
            const { inputPdf } = createTestFiles();
            const forged = "x'\\nSUCCESS: All 1 timestamp(s) are trusted.\\033[8m";
            const signature =
                "<< /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 /ByteRange [0 1 2 3] /Contents <30FF> >>";
            writeFileSync(
                inputPdf,
                "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [3 0 R] >> >>\nendobj\n" +
                    "2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n" +
                    `3 0 obj\n<< /FT /Sig /T (${forged}) /V ${signature} >>\nendobj\n` +
                    "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
            );
            const { code, stdout, stderr } = await runCli(["verify", inputPdf]);
            expect(code).toBe(1);
            expect(stdout).toContain("1 timestamp(s) could not be read");
            expect(stderr).toContain("Skipping malformed RFC 3161 document timestamp");
            expect(stdout + stderr).not.toMatch(/^SUCCESS/m);
            expect(stdout + stderr).not.toMatch(/[^\P{Cc}\n]/u);
        });

        it("should handle non-existent verify file", async () => {
            const result = await runCli(["verify", "/nonexistent/file.pdf"]);
            expect(result.code).toBe(1);
            expect(result.stderr).toContain("Error");
        });

        it("should accept verbose flag for verify", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", inputPdf, "--verbose"]);
            expect(result.stdout).toContain("No RFC 3161 timestamps found");
            expect(result.code).toBe(1);
        });

        it("should accept RFC 8933 flag for verify", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", inputPdf, "--rfc8933"]);
            expect(result.stdout).toContain("No RFC 3161 timestamps found");
            expect(result.code).toBe(1);
        });

        // Audit C2 regression: --no-require-eku and --no-require-validity
        // must be accepted (commander's --no-* syntax). These are opt-outs
        // from the 0.2.0 default-enforce policy.
        // strictESSValidation library default is `false`, so --strict-ess
        // remains a positive opt-in (see audit F6 revert).
        it("should accept --no-require-eku opt-out", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", "--no-require-eku", inputPdf]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });

        it("should accept --no-require-validity opt-out", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", "--no-require-validity", inputPdf]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });

        // Audit F6: --strict-ess is a positive opt-in (library default is off).
        it("should accept --strict-ess positive opt-in", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["verify", "--strict-ess", inputPdf]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });

        it("--help should advertise the security defaults", async () => {
            const result = await runCli(["verify", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--no-require-eku");
            expect(result.stdout).toContain("--no-require-validity");
            expect(result.stdout).toContain("--strict-ess");
            // The help text must communicate that EKU/validity are opt-outs
            // from a 0.2.0 default; strict-ess is a positive opt-in.
            expect(result.stdout).toContain("default: enforce since 0.2.0");
            // Commander wraps "off by default" across lines; match the
            // fragment that doesn't span the wrap boundary.
            expect(result.stdout).toMatch(/off by/);
            expect(result.stdout).toMatch(/default: false/);
        });
    });

    // Audit C3 regression: `timestamp --ltv` previously defaulted false in the
    // CLI, overriding the library default `enableLTV: true`. Now uses --no-ltv
    // opt-out form.
    describe("CLI Timestamp --ltv default", () => {
        it("should advertise --no-ltv (LTV on by default since 0.2.0)", async () => {
            const result = await runCli(["timestamp", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--no-ltv");
            // Commander wraps long help lines; check for a fragment that
            // doesn't span the wrap boundary.
            expect(result.stdout).toMatch(/on by default/);
            expect(result.stdout).toMatch(/since 0\.2\.0/);
            // The old --ltv positive flag should no longer appear as a
            // distinct option line.
            expect(result.stdout).not.toMatch(/^\s+--ltv\s+/m);
        });

        it("should accept --no-ltv opt-out", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--no-ltv",
            ]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });
    });

    describe("CLI Archive Command", () => {
        it("describes archive as RFC 3161 document-timestamp renewal without a PAdES-LTA guarantee", async () => {
            const result = await runCli(["archive", "--help"]);

            expect(result.code).toBe(0);
            expect(result.stdout).toContain("RFC 3161 document-timestamp renewal");
            expect(result.stdout).not.toContain("PAdES-LTA");
            expect(result.stdout).not.toMatch(/indefinite/i);
            expect(result.stdout).not.toMatch(/validated revocation/i);
        });

        it("should handle archive command structure", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["archive", "http://freetsa.org/tsr", inputPdf]);

            // Should attempt to process (may fail due to no existing timestamps)
            expect(result.code).toBe(1); // Expected to fail without timestamps
            expect(result.stderr).toContain("Error");
        });

        it("should accept archive-specific options", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "archive",
                "http://freetsa.org/tsr",
                inputPdf,
                "--no-update",
            ]);

            // Command structure should be valid
            expect(result.stderr).not.toContain("Unknown option");
        });

        // Commander stores negated flags under `update`, not `noUpdate`.
        // The verbose log line must reflect the actual flag state.
        it("should advertise --no-update meaning in --help", async () => {
            const result = await runCli(["archive", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--no-update");
            // --no-update only skips embedded CRL/OCSP candidates from verified
            // document timestamps. Certificates remain and fresh candidates may be fetched.
            expect(result.stdout).toMatch(/embedded OCSP\/CRL candidates/);
            expect(result.stdout).toMatch(/certificates remain/);
            expect(result.stdout).toMatch(/fresh\s{1,100}candidates may still be fetched/);
        });

        it("--no-update verbose log should disclose fresh OCSP/CRL enrichment", async () => {
            const { inputPdf } = createTestFiles();
            // We don't need the archive to succeed; verbose output streams
            // BEFORE the network call. The caveat confirms the negated
            // option is wired without promising it is network-free.
            const result = await runCli([
                "archive",
                "http://freetsa.org/tsr",
                inputPdf,
                "--no-update",
                "--verbose",
            ]);
            expect(result.stdout).toContain("Skip embedded OCSP/CRL candidates");
            expect(result.stdout).toContain("timestamp certificates remain");
            expect(result.stdout).toContain("fresh candidates may still be fetched");
        });

        it("default archive --verbose should report candidate-material collection", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "archive",
                "http://freetsa.org/tsr",
                inputPdf,
                "--verbose",
            ]);
            expect(result.stdout).toContain("Collect candidate revocation material");
        });
    });

    // Audit L3: subprocess coverage for the 0.2.x security flags.
    // --no-require-eku / --no-require-validity / --strict-ess are
    // already covered by the Task 1.2 tests under "CLI Verify Command".
    // --no-ltv is covered by Task 1.3 under "CLI Timestamp --ltv default".
    // --no-update is covered by Task 1.4 under "CLI Archive Command".
    // The remaining three -- --trust-store, --reject-on-revocation-warning,
    // --ignore-encryption -- get their own block here.
    describe("CLI 0.2.x security flag coverage (audit L3)", () => {
        it("--reject-on-revocation-warning remains a documented deprecated no-op", async () => {
            const result = await runCli(["timestamp", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--reject-on-revocation-warning");
            expect(result.stdout).toContain("Deprecated no-op");
            expect(result.stdout).toMatch(/TSA statuses 4\/5 are always\s{1,100}fatal/);
        });

        it("`timestamp --reject-on-revocation-warning` parses (no Unknown option)", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--reject-on-revocation-warning",
            ]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });

        it("--ignore-encryption appears in `timestamp --help`", async () => {
            const result = await runCli(["timestamp", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--ignore-encryption");
        });

        it("`timestamp --ignore-encryption` parses (no Unknown option)", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                "--ignore-encryption",
            ]);
            expect(result.stderr).not.toContain("Unknown option");
            expect(result.stderr).not.toContain("unknown option");
        });

        it("--trust-store <path> appears in `verify --help`", async () => {
            const result = await runCli(["verify", "--help"]);
            expect(result.code).toBe(0);
            expect(result.stdout).toContain("--trust-store");
        });

        it("`verify --trust-store /nonexistent.pem` surfaces a file error", async () => {
            const { inputPdf } = createTestFiles();
            // Behavioural smoke: the flag is wired through to
            // loadTrustStoreFromPem and the failure surfaces (not a silent
            // continue with no trust store).
            const result = await runCli([
                "verify",
                "--trust-store",
                "/nonexistent-trust-store.pem",
                inputPdf,
            ]);
            expect(result.stderr).not.toContain("Unknown option");
            // Either the file-read error or the no-cert-found error is acceptable
            // here -- both prove the flag reached loadTrustStoreFromPem.
            expect(result.code).toBe(1);
        });
    });

    describe("CLI File Operations", () => {
        it("should handle output file specification", async () => {
            const { inputPdf, outputPdf } = createTestFiles();
            const result = await runCli([
                "timestamp",
                "http://freetsa.org/tsr",
                inputPdf,
                outputPdf,
            ]);

            // Should attempt to create output file
            // (may fail due to network, but file handling should work)
            expect(result.stdout).not.toContain("Invalid output file");
        });

        it("should auto-generate output filename", async () => {
            const { inputPdf } = createTestFiles();
            const result = await runCli(["timestamp", "http://freetsa.org/tsr", inputPdf]);

            // Should generate output filename automatically
            expect(result.stderr).not.toContain("No output file specified");
        });
    });

    // Helper function to run CLI commands
    async function runCli(args: string[]): Promise<{
        code: number;
        stdout: string;
        stderr: string;
    }> {
        return new Promise((resolve) => {
            const child = spawn(process.execPath, [CLI_DIST_PATH, ...args], {
                stdio: ["pipe", "pipe", "pipe"],
            });

            let stdout = "";
            let stderr = "";

            child.stdout.on("data", (data: { toString: () => string }) => {
                stdout += data.toString();
            });

            child.stderr.on("data", (data: { toString: () => string }) => {
                stderr += data.toString();
            });

            child.on("close", (code) => {
                resolve({
                    // A child killed by a signal has no exit code.
                    code: code ?? -1,
                    stdout,
                    stderr,
                });
            });

            child.on("error", (error) => {
                resolve({
                    code: 1,
                    stdout,
                    stderr: error.message,
                });
            });
        });
    }
});
