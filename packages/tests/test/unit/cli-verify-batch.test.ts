import { beforeEach, describe, expect, it, vi } from "vitest";

const originalCliTestMode = process.env.CLI_TEST_MODE;
process.env.CLI_TEST_MODE = "true";

vi.mock("../../../core/src/index.js", () => ({
    timestampPdf: vi.fn(),
    archiveTimestamp: vi.fn(),
    extractTimestamps: vi.fn(),
    verifyTimestamp: vi.fn(),
    verifyPdfTimestamps: vi.fn(),
    inspectPdfTimestamps: vi.fn(),
    validateTimestampTokenRFC8933Compliance: vi.fn(),
    KNOWN_TSA_URLS: {},
    // The command's own error handling checks for this class.
    TimestampError: class extends Error {},
    setLogger: vi.fn(),
}));

vi.mock("node:fs/promises", () => ({
    readFile: vi.fn(),
    writeFile: vi.fn(),
}));

const { program } = await import("../../../cli/src/cli");
const { inspectPdfTimestamps } = await import("../../../core/src/index.js");
const { readFile } = await import("node:fs/promises");

function timestamp(fieldName: string) {
    return {
        fieldName,
        info: {
            genTime: new Date("2024-01-01T00:00:00Z"),
            policy: "1.2.3.4.5",
            serialNumber: fieldName,
            hashAlgorithm: "SHA-256" as const,
            messageDigest: "00",
            hasCertificate: true,
            hashAlgorithmOID: "2.16.840.1.101.3.4.2.1",
        },
        token: Uint8Array.of(0x30, 0x00),
        contentsValueBytes: Uint8Array.of(0x30, 0x00),
        coversWholeDocument: true,
        verified: true,
        byteRange: [0, 1, 2, 3] as [number, number, number, number],
    };
}

describe("CLI verify batch routing", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.mocked(readFile).mockResolvedValue(Buffer.from([0x25, 0x50, 0x44, 0x46]));
        inspection([timestamp("First"), timestamp("Second")]);
    });

    it("verifies all timestamp fields through one PDF-level batch call", async () => {
        const output: string[] = [];
        const log = vi.spyOn(console, "log").mockImplementation((message?: unknown) => {
            output.push(String(message));
        });
        const exit = stubProcessExit();

        try {
            await program.parseAsync(["node", "pdf-rfc3161", "verify", "input.pdf"], {
                from: "node",
            });

            expect(vi.mocked(inspectPdfTimestamps)).toHaveBeenCalledTimes(1);
            expect(output.join("\n")).toContain("Found 2 timestamp(s)");
            expect(output.join("\n")).toContain("Timestamp 1:");
            expect(output.join("\n")).toContain("Timestamp 2:");
            expect(exit).toHaveBeenCalledWith(2);
        } finally {
            log.mockRestore();
            exit.mockRestore();
        }
    });

    it("forwards verify --ignore-encryption to the inspection", async () => {
        const { exit } = await verify("--ignore-encryption");
        expect(vi.mocked(inspectPdfTimestamps)).toHaveBeenCalledWith(
            expect.any(Uint8Array),
            expect.objectContaining({ ignoreEncryption: true })
        );
        expect(exit).toEqual([2]);
    });

    it("exits 1 when only some timestamps verify", async () => {
        inspection([timestamp("First"), { ...timestamp("Second"), verified: false }]);
        const { exit, output } = await verify();
        expect(output).toContain("WARN: 1/2 timestamp(s) verified.");
        expect(exit).toEqual([1]);
    });

    it("exits 1 and never reports success when a timestamp could not be read", async () => {
        inspection([timestamp("First")], { unreadable: [{ fieldName: "Second", reason: "too short" }] });
        const { exit, output } = await verify();
        expect(output).toContain("WARN: 1 timestamp(s) could not be read: 'Second' (too short)");
        expect(output).toContain("WARN: 1/2 timestamp(s) verified.");
        expect(output).not.toContain("SUCCESS");
        expect(exit).toEqual([1]);
    });

    it("exits 1 when the only timestamp could not be read, without claiming there is none", async () => {
        inspection([], { unreadable: [{ fieldName: "Only", reason: "too short" }] });
        const { exit, output } = await verify();
        expect(output).toContain("WARN: 1 timestamp(s) could not be read: 'Only' (too short)");
        expect(output).not.toContain("No RFC 3161 timestamps found");
        expect(output).not.toContain("SUCCESS");
        expect(exit).toEqual([1]);
    });

    it("shows control characters from the PDF instead of sending them to the terminal", async () => {
        // Colors, a rewritten line, a forged extra line, reversed text.
        const forged = "x\u001b[2K\r\nSUCCESS: All 1\u202e\u2028\u009b1m";
        const shown = "x\\u001b[2K\\u000d\\u000aSUCCESS: All 1\\u202e\\u2028\\u009b1m";
        inspection(
            [
                {
                    ...timestamp(forged),
                    reason: forged,
                    location: forged,
                    contactInfo: forged,
                    verified: false,
                    verificationError: forged,
                },
            ],
            { unreadable: [{ fieldName: forged, reason: forged }] }
        );

        const { output } = await verify();

        expect(output.split(shown)).toHaveLength(8);
        expect(output).not.toMatch(/[^\P{Cc}\n]|[\u202e\u2028]/u);
        expect(output).not.toMatch(/^SUCCESS/m);
    });

    it("exits 1 when there is no timestamp", async () => {
        inspection([]);
        const { exit, output } = await verify();
        expect(output).toContain("No RFC 3161 timestamps found in this PDF.");
        expect(exit).toEqual([1]);
    });

    it("warns, without --verbose, when the file was extended after its newest timestamp", async () => {
        inspection([{ ...timestamp("First"), coversWholeDocument: false }]);
        const { exit, output } = await verify();
        expect(output).toContain("WARN: This PDF was extended after its newest timestamp");
        // Files of 0.2.0 to 0.4.2 have LTV data there, so the code stays.
        expect(exit).toEqual([2]);
    });

    it("does not warn when an older timestamp is followed by one that covers the file", async () => {
        inspection([{ ...timestamp("First"), coversWholeDocument: false }, timestamp("Second")]);
        expect((await verify()).output).not.toContain("WARN");
    });
});

type Inspection = Awaited<ReturnType<typeof inspectPdfTimestamps>>;

function inspection(
    timestamps: Inspection["timestamps"],
    rest: Partial<Omit<Inspection, "timestamps">> = {}
): void {
    vi.mocked(inspectPdfTimestamps).mockResolvedValue({
        timestamps,
        unreadable: [],
        dss: null,
        ...rest,
    });
}

class ProcessExit extends Error {}

/** Runs the command; like the real process, it stops at the first exit. */
async function verify(...options: string[]): Promise<{ exit: number[]; output: string }> {
    const lines: string[] = [];
    const codes: number[] = [];
    const log = vi.spyOn(console, "log").mockImplementation((message?: unknown) => {
        lines.push(String(message));
    });
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const exit = vi.spyOn(process, "exit").mockImplementation((code) => {
        codes.push(Number(code));
        throw new ProcessExit();
    });
    try {
        await program.parseAsync(["node", "pdf-rfc3161", "verify", "input.pdf", ...options], {
            from: "node",
        });
    } catch (thrown) {
        if (!(thrown instanceof ProcessExit)) throw thrown;
    } finally {
        log.mockRestore();
        error.mockRestore();
        exit.mockRestore();
    }
    // The action's own catch block sees the thrown marker and exits again.
    return { exit: codes.slice(0, 1), output: lines.join("\n") };
}

function stubProcessExit() {
    // Record the code without terminating the runner: the exit call is the
    // last statement of its branch, so swallowing it is faithful.
    return vi.spyOn(process, "exit").mockImplementation((() => undefined) as () => never);
}

process.env.CLI_TEST_MODE = originalCliTestMode;
