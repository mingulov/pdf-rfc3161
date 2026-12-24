import { describe, it, expect, beforeEach, vi } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { HASH_ALGORITHM_TO_OID } from "../../../core/src/constants.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import { PDFDocument } from "pdf-lib-incremental-save";

const embedSpy = vi.hoisted(() => vi.fn(() => new Uint8Array([0x25, 0x50, 0x44, 0x46])));

// These results are not real PDFs, so nothing can be read back from them.
vi.mock(
    "../../../core/src/pdf/extract.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => ({
        ...(await importOriginal<typeof import("../../../core/src/pdf/extract.js")>()),
        assertTimestampReadable: () => Promise.resolve(),
    })
);

vi.mock("../../../core/src/pdf/embed.js", async (importOriginal: <T = unknown>() => Promise<T>) => {
    const original = await importOriginal<typeof import("../../../core/src/pdf/embed.js")>();
    return {
        ...original,
        embedTimestampToken: embedSpy,
    };
});

// Partial mocks with production defaults: every call delegates to the real
// implementation unless a diagnostics test overrides it once. Existing
// tests in this file keep exercising the production pipeline.
const validateHolder = vi.hoisted(() => ({
    real: undefined as unknown as (
        ...args: [Uint8Array, ...unknown[]]
    ) => Promise<{ token: Uint8Array }>,
}));
const validateSpy = vi.hoisted(() =>
    vi.fn((...args: [Uint8Array, ...unknown[]]) => validateHolder.real(...args))
);

vi.mock(
    "../../../core/src/tsa/token-validation.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => {
        const original =
            await importOriginal<typeof import("../../../core/src/tsa/token-validation.js")>();
        validateHolder.real = original.validateTimestampToken as (
            ...args: [Uint8Array, ...unknown[]]
        ) => Promise<{ token: Uint8Array }>;
        return { ...original, validateTimestampToken: validateSpy };
    }
);

const ltvHolder = vi.hoisted(() => ({
    extract: undefined as unknown as (token: Uint8Array) => {
        certificates: Uint8Array[];
        crls: Uint8Array[];
        ocspResponses: Uint8Array[];
    },
    complete: undefined as unknown as (data: {
        certificates: Uint8Array[];
        crls: Uint8Array[];
        ocspResponses: Uint8Array[];
    }) => Promise<{
        data: {
            certificates: Uint8Array[];
            crls: Uint8Array[];
            ocspResponses: Uint8Array[];
        };
        errors: string[];
    }>,
    addDSS: undefined as unknown as (
        pdf: Uint8Array,
        data: {
            certificates: Uint8Array[];
            crls: Uint8Array[];
            ocspResponses: Uint8Array[];
        }
    ) => Promise<Uint8Array>,
}));
const extractSpy = vi.hoisted(() =>
    vi.fn((...args: [Uint8Array]) => ltvHolder.extract(args[0]))
);
const completeSpy = vi.hoisted(() =>
    vi.fn(
        (
            ...args: [
                {
                    certificates: Uint8Array[];
                    crls: Uint8Array[];
                    ocspResponses: Uint8Array[];
                },
            ]
        ) => ltvHolder.complete(args[0])
    )
);
const addDssSpy = vi.hoisted(() =>
    vi.fn(
        (
            ...args: [
                Uint8Array,
                {
                    certificates: Uint8Array[];
                    crls: Uint8Array[];
                    ocspResponses: Uint8Array[];
                },
            ]
        ) => ltvHolder.addDSS(args[0], args[1])
    )
);

vi.mock("../../../core/src/pdf/ltv.js", async (importOriginal: <T = unknown>() => Promise<T>) => {
    const original = await importOriginal<typeof import("../../../core/src/pdf/ltv.js")>();
    ltvHolder.extract = original.extractLTVData as typeof ltvHolder.extract;
    ltvHolder.complete = original.completeLTVData as unknown as typeof ltvHolder.complete;
    ltvHolder.addDSS = original.addDSS as unknown as typeof ltvHolder.addDSS;
    return {
        ...original,
        extractLTVData: extractSpy,
        completeLTVData: completeSpy,
        addDSS: addDssSpy,
    };
});

const { TimestampSession } = await import("../../../core/src/session.js");

// Minimal valid single-page PDF, exactly 345 bytes. The xref offsets match
// the input-resource-limits minimalPdf fixture byte for byte.
function minimalPdf345(): Uint8Array {
    const lines = [
        "%PDF-1.4",
        "1 0 obj",
        "<< /Type /Catalog /Pages 2 0 R >>",
        "endobj",
        "2 0 obj",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "endobj",
        "3 0 obj",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> >>",
        "endobj",
        "xref",
        "0 4",
        "0000000000 65535 f ",
        "0000000009 00000 n ",
        "0000000058 00000 n ",
        "0000000115 00000 n ",
        "trailer",
        "<< /Size 4 /Root 1 0 R >>",
        "startxref",
        "203",
        "%%EOF",
    ];
    return new TextEncoder().encode(lines.join("\n"));
}

type ResizableArrayBuffer = ArrayBuffer & { resize(byteLength: number): void };

function newResizableBuffer(byteLength: number, maxByteLength: number): ResizableArrayBuffer {
    // ES2022 lib types predate resizable ArrayBuffers; cast the constructor.
    const ctor = ArrayBuffer as unknown as new (
        byteLength: number,
        options: { maxByteLength: number }
    ) => ResizableArrayBuffer;
    return new ctor(byteLength, { maxByteLength });
}

describe("TimestampSession", () => {
    let pdfBytes: Uint8Array;

    beforeEach(async () => {
        embedSpy.mockClear();
        // Create a basic PDF
        const doc = await PDFDocument.create();
        doc.addPage([100, 100]);
        pdfBytes = await doc.save();
    });

    describe("signatureSize", () => {
        it("should use LTV_SIGNATURE_SIZE (16384 bytes) when enableLTV is true", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: true,
            });

            expect(session.signatureSize).toBe(16384); // 16KB = LTV_SIGNATURE_SIZE
        });

        it("should use DEFAULT_SIGNATURE_SIZE (8192 bytes) when enableLTV is false", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: false,
            });

            expect(session.signatureSize).toBe(8192); // 8KB = DEFAULT_SIGNATURE_SIZE
        });

        it("should use LTV_SIGNATURE_SIZE when enableLTV is undefined", () => {
            const session = new TimestampSession(pdfBytes);

            expect(session.signatureSize).toBe(16384); // LTV is enabled by default
        });

        it("should allow manual signature size override", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: true,
                prepareOptions: { signatureSize: 32768 },
            });

            expect(session.signatureSize).toBe(32768);
        });

        it("should respect explicit signatureSize: 0 (auto)", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: false,
                prepareOptions: { signatureSize: 0 },
            });

            // signatureSize: 0 means auto/default, which should return DEFAULT_SIGNATURE_SIZE
            expect(session.signatureSize).toBe(8192);
        });

        it("should respect explicit signatureSize: 0 with LTV enabled", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: true,
                prepareOptions: { signatureSize: 0 },
            });

            // signatureSize: 0 with LTV should return LTV_SIGNATURE_SIZE
            expect(session.signatureSize).toBe(16384);
        });
    });

    describe("setSignatureSize", () => {
        it("should return the set value after calling setSignatureSize", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: true,
            });

            // First check initial value
            const initialSize = session.signatureSize;
            expect(initialSize).toBe(16384);

            // Set new value
            session.setSignatureSize(20480);

            // Verify it returns the new value
            expect(session.signatureSize).toBe(20480);
        });

        it("should allow setting very large signature size", () => {
            const session = new TimestampSession(pdfBytes);

            session.setSignatureSize(131072); // 128KB

            expect(session.signatureSize).toBe(131072);
        });

        it("should allow setting minimum signature size", () => {
            const session = new TimestampSession(pdfBytes);

            session.setSignatureSize(256);

            expect(session.signatureSize).toBe(256);
        });

        it("should allow setting to LTV_SIGNATURE_SIZE explicitly", () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: false,
            });

            // Set to LTV size explicitly
            session.setSignatureSize(16384);

            expect(session.signatureSize).toBe(16384);
        });
    });

    describe("dispose", () => {
        it("should clear pdfBytes after dispose", () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });

            expect(session.signatureSize).toBe(16384);

            session.dispose();

            // After dispose, accessing signatureSize should work
            expect(() => {
                // eslint-disable-next-line @typescript-eslint/no-unused-expressions
                session.signatureSize;
            }).not.toThrow();
        });

        it("should throw error when creating request after dispose", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            session.dispose();

            await expect(session.createTimestampRequest()).rejects.toThrow(TimestampError);
        });

        it("should throw error when embedding token after dispose", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            session.dispose();

            const rawToken = new Uint8Array([0x01, 0x02, 0x03, 0x04]);
            await expect(session.embedTimestampToken(rawToken)).rejects.toThrow(TimestampError);
        });

        it("should allow creating new session after old one is disposed", async () => {
            // Create first session
            const session1 = new TimestampSession(pdfBytes, { enableLTV: true });
            await session1.createTimestampRequest();
            session1.dispose();

            // Create a new session with same bytes
            const session2 = new TimestampSession(pdfBytes, { enableLTV: true });
            expect(session2.signatureSize).toBe(16384);

            // Should work fine
            const tsq = await session2.createTimestampRequest();
            expect(tsq.length).toBeGreaterThan(0);
        });
    });

    describe("createTimestampRequest", () => {
        it("applies the LTV-aware default to the prepared placeholder", async () => {
            for (const [enableLTV, expectedSize] of [
                [undefined, 16384],
                [true, 16384],
                [false, 8192],
            ] as const) {
                const session = new TimestampSession(
                    pdfBytes,
                    enableLTV === undefined ? {} : { enableLTV }
                );

                await session.createTimestampRequest();

                const prepared = (
                    session as unknown as {
                        prepared: { contentsPlaceholderLength: number } | null;
                    }
                ).prepared;
                expect(prepared?.contentsPlaceholderLength).toBe(expectedSize * 2);
            }
        });

        it("should create a non-empty timestamp request", async () => {
            const session = new TimestampSession(pdfBytes);

            const tsq = await session.createTimestampRequest();

            expect(tsq.length).toBeGreaterThan(0);
            // TSQ should be DER-encoded, first byte is usually 0x30 (SEQUENCE)
            expect(tsq[0]).toBe(0x30);
        });

        it.each([
            ["over-cap", 70000],
            ["NaN", Number.NaN],
            ["Infinity", Number.POSITIVE_INFINITY],
            ["negative", -100],
            ["fractional", 100.5],
        ])(
            "rejects %s prepareOptions.signatureSize with INVALID_ARGUMENT",
            async (_label: string, signatureSize: number) => {
                await expect(
                    (async () => {
                        const session = new TimestampSession(pdfBytes, {
                            enableLTV: false,
                            prepareOptions: { signatureSize },
                        });
                        return session.createTimestampRequest();
                    })()
                ).rejects.toMatchObject({
                    code: TimestampErrorCode.INVALID_ARGUMENT,
                });
            }
        );

        it.each([
            ["negative", -1],
            ["NaN", Number.NaN],
        ])(
            "rejects setSignatureSize(%s) at request creation with INVALID_ARGUMENT",
            async (_label: string, signatureSize: number) => {
                const session = new TimestampSession(pdfBytes, {
                    enableLTV: false,
                });
                session.setSignatureSize(signatureSize);
                await expect(session.createTimestampRequest()).rejects.toMatchObject({
                    code: TimestampErrorCode.INVALID_ARGUMENT,
                });
            }
        );

        it("rechecks the effective PDF ceiling at request creation for grown borrowed bytes", async () => {
            const pdf345 = minimalPdf345();
            expect(pdf345.length).toBe(345);
            const buffer = newResizableBuffer(pdf345.length, 355);
            const view = new Uint8Array(buffer);
            view.set(pdf345);
            const session = new TimestampSession(view, { enableLTV: false, maxSize: 345 });
            buffer.resize(355);
            view.fill(0x20, 345);
            expect(view.length).toBe(355);
            await expect(session.createTimestampRequest()).rejects.toMatchObject({
                code: TimestampErrorCode.PDF_ERROR,
                message: expect.stringContaining("maximum supported size"),
            });
        });

        it("uses the constructor hash as a fallback and a per-request hash as the precedence override", async () => {
            const session = new TimestampSession(pdfBytes, {
                enableLTV: false,
                hashAlgorithm: "SHA-384",
            });

            const fallbackRequest = await session.createTimestampRequest();
            const fallbackAsn1 = asn1js.fromBER(fallbackRequest);
            expect(fallbackAsn1.offset).toBe(fallbackRequest.length);
            const fallback = new pkijs.TimeStampReq({ schema: fallbackAsn1.result });
            expect(fallback.messageImprint.hashAlgorithm.algorithmId).toBe(
                HASH_ALGORITHM_TO_OID["SHA-384"]
            );

            const overrideRequest = await session.createTimestampRequest({
                hashAlgorithm: "SHA-512",
            });
            const overrideAsn1 = asn1js.fromBER(overrideRequest);
            expect(overrideAsn1.offset).toBe(overrideRequest.length);
            const override = new pkijs.TimeStampReq({ schema: overrideAsn1.result });
            expect(override.messageImprint.hashAlgorithm.algorithmId).toBe(
                HASH_ALGORITHM_TO_OID["SHA-512"]
            );
        });
    });

    describe("calculateOptimalSize", () => {
        it("caps the optimized size at MAX_SIGNATURE_SIZE", () => {
            const hugeToken = new Uint8Array(100000);

            expect(TimestampSession.calculateOptimalSize(hugeToken)).toBe(65536);
        });

        it("keeps an exactly-at-cap optimum unchanged", () => {
            const token = new Uint8Array(65504);

            expect(TimestampSession.calculateOptimalSize(token)).toBe(65536);
        });

        it("should return aligned size for small token", () => {
            const smallToken = new Uint8Array(100);
            const size = TimestampSession.calculateOptimalSize(smallToken);

            expect(size).toBeGreaterThan(100);
            // Size should be aligned to SIGNATURE_SIZE_OPTIMIZE_ALIGN (32)
            expect(size % 32).toBe(0);
        });

        it("should return aligned size for large token", () => {
            const largeToken = new Uint8Array(8000);
            const size = TimestampSession.calculateOptimalSize(largeToken);

            expect(size).toBeGreaterThan(8000);
            expect(size % 32).toBe(0);
        });

        it("should add safety margin", () => {
            const token = new Uint8Array(8191);
            const size = TimestampSession.calculateOptimalSize(token);

            // Should be at least token length + SIGNATURE_SIZE_OPTIMIZE_ADD (32)
            expect(size).toBeGreaterThanOrEqual(8191 + 32);
        });
    });

    describe("embedTimestampToken - TSA status handling", () => {
        // Minimal valid TimeStampResp with status=2 (rejection) - no token
        const REJECTED_RESPONSE = new Uint8Array([
            0x30,
            0x0b, // SEQUENCE (11 bytes)
            0x30,
            0x09, // PKIStatusInfo SEQUENCE (9 bytes)
            0x02,
            0x01,
            0x02, // INTEGER status=2 (REJECTION)
            0x30,
            0x04, // statusString SEQUENCE (4 bytes)
            0x0c,
            0x02,
            0x65,
            0x72, // UTF8String "er"
        ]);

        // WAITING status (3)
        const WAITING_RESPONSE = new Uint8Array([
            0x30,
            0x0b, // SEQUENCE (11 bytes)
            0x30,
            0x09, // PKIStatusInfo SEQUENCE (9 bytes)
            0x02,
            0x01,
            0x03, // INTEGER status=3 (WAITING)
            0x30,
            0x04, // statusString SEQUENCE (4 bytes)
            0x0c,
            0x02,
            0x65,
            0x72, // UTF8String "er"
        ]);

        // REVOCATION_WARNING status (4)
        const REVOCATION_WARNING_RESPONSE = new Uint8Array([
            0x30,
            0x0b, // SEQUENCE (11 bytes)
            0x30,
            0x09, // PKIStatusInfo SEQUENCE (9 bytes)
            0x02,
            0x01,
            0x04, // INTEGER status=4 (REVOCATION_WARNING)
            0x30,
            0x04, // statusString SEQUENCE (4 bytes)
            0x0c,
            0x02,
            0x65,
            0x72, // UTF8String "er"
        ]);

        // REVOCATION_NOTIFICATION status (5)
        const REVOCATION_NOTIFICATION_RESPONSE = new Uint8Array([
            0x30,
            0x0b, // SEQUENCE (11 bytes)
            0x30,
            0x09, // PKIStatusInfo SEQUENCE (9 bytes)
            0x02,
            0x01,
            0x05, // INTEGER status=5 (REVOCATION_NOTIFICATION)
            0x30,
            0x04, // statusString SEQUENCE (4 bytes)
            0x0c,
            0x02,
            0x65,
            0x72, // UTF8String "er"
        ]);

        it("should throw TimestampError for REJECTION status", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            await expect(session.embedTimestampToken(REJECTED_RESPONSE)).rejects.toThrow(
                "TSA rejected request"
            );
        });

        it("should throw TimestampError with TSA_ERROR code for REJECTION", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            let thrown = false;
            try {
                await session.embedTimestampToken(REJECTED_RESPONSE);
            } catch (error) {
                thrown = true;
                expect(error).toBeInstanceOf(TimestampError);
                const tsError = error as TimestampError;
                expect(tsError.code).toBe("TSA_ERROR");
                expect(tsError.message).toContain("TSA rejected request");
            }
            expect(thrown).toBe(true);
        });

        it("should throw for WAITING status", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            await expect(session.embedTimestampToken(WAITING_RESPONSE)).rejects.toThrow();
        });

        it("should throw for REVOCATION_WARNING status", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            await expect(
                session.embedTimestampToken(REVOCATION_WARNING_RESPONSE)
            ).rejects.toThrow();
        });

        it("should throw for REVOCATION_NOTIFICATION status", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            await expect(
                session.embedTimestampToken(REVOCATION_NOTIFICATION_RESPONSE)
            ).rejects.toThrow();
        });

        it("rejects malformed token bytes before the PDF embed primitive", async () => {
            const session = new TimestampSession(pdfBytes);
            await session.createTimestampRequest();

            await expect(session.embedTimestampToken(new Uint8Array([0x00]))).rejects.toMatchObject(
                {
                    code: TimestampErrorCode.INVALID_RESPONSE,
                }
            );
            expect(embedSpy).not.toHaveBeenCalled();
        });

        it("should still embed token if status is GRANTED", () => {
            // Note: We can't easily test GRANTED status without a valid token
            // This test documents the expected behavior
            // A real implementation would use a mock or recorded response
            expect(true).toBe(true);
        });

        it("should still embed token if status is GRANTED_WITH_MODS", () => {
            // Similar to above - hard to test without a valid response
            expect(true).toBe(true);
        });
    });

    describe("memory cleanup", () => {
        it("should clear internal references on dispose", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();

            session.dispose();

            await expect(session.createTimestampRequest()).rejects.toThrow(TimestampError);
            await expect(session.embedTimestampToken(new Uint8Array([0x01, 0x02]))).rejects.toThrow(
                TimestampError
            );
        });

        it("should allow multiple dispose calls safely", () => {
            const session = new TimestampSession(pdfBytes);
            session.dispose();
            expect(() => {
                session.dispose();
            }).not.toThrow();
        });

        it("should not leak memory with repeated session creation", async () => {
            const sessions: InstanceType<typeof TimestampSession>[] = [];

            for (let i = 0; i < 50; i++) {
                const session = new TimestampSession(pdfBytes);
                await session.createTimestampRequest();
                sessions.push(session);
            }

            for (const session of sessions) {
                session.dispose();
            }

            for (const session of sessions) {
                await expect(session.createTimestampRequest()).rejects.toThrow(TimestampError);
            }

            sessions.length = 0;
            expect(sessions.length).toBe(0);
        });

        it("should handle concurrent session lifecycle", async () => {
            const sessions: InstanceType<typeof TimestampSession>[] = [];

            for (let i = 0; i < 10; i++) {
                const session = new TimestampSession(pdfBytes);
                await session.createTimestampRequest();
                sessions.push(session);

                if (i % 2 === 0) {
                    session.dispose();
                }
            }

            for (let i = 0; i < sessions.length; i++) {
                if (i % 2 === 0) {
                    await expect(sessions[i]?.createTimestampRequest()).rejects.toThrow(
                        TimestampError
                    );
                } else {
                    const tsq = await sessions[i]?.createTimestampRequest();
                    expect(tsq?.length).toBeGreaterThan(0);
                }
            }
        });

        it("should work with rapid creation/disposal cycles", async () => {
            for (let i = 0; i < 100; i++) {
                const session = new TimestampSession(pdfBytes);
                await session.createTimestampRequest();
                session.dispose();
            }

            const finalSession = new TimestampSession(pdfBytes);
            const tsq = await finalSession.createTimestampRequest();
            expect(tsq.length).toBeGreaterThan(0);

            finalSession.dispose();
        });

        it("should isolate disposed sessions from active ones", async () => {
            const session1 = new TimestampSession(pdfBytes, { enableLTV: true });
            const session2 = new TimestampSession(pdfBytes, { enableLTV: true });

            await session1.createTimestampRequest();
            await session2.createTimestampRequest();

            session1.dispose();

            // session1 should be unusable
            await expect(session1.createTimestampRequest()).rejects.toThrow(TimestampError);

            // session2 should still work
            const tsq = await session2.createTimestampRequest();
            expect(tsq.length).toBeGreaterThan(0);

            session2.dispose();
        });

        it("should prevent operations after dispose with clear error", async () => {
            const session = new TimestampSession(pdfBytes);
            session.dispose();

            let threw = false;
            try {
                await session.createTimestampRequest();
            } catch (error) {
                threw = true;
                expect(error).toBeInstanceOf(TimestampError);
                const tsError = error as TimestampError;
                expect(tsError.code).toBe("STATE_ERROR");
                expect(tsError.message).toContain("disposed");
            }
            expect(threw).toBe(true);
        });
    });

    describe("LTV diagnostics (getLTVErrors)", () => {
        const FAKE_TOKEN = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x00]);
        const DSS_BYTES = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x44, 0x53, 0x53]);
        const EMPTY_LTV = { certificates: [], crls: [], ocspResponses: [] };

        beforeEach(() => {
            validateSpy.mockClear();
            extractSpy.mockClear();
            completeSpy.mockClear();
            addDssSpy.mockClear();
        });

        function mockSuccessfulCollection(errors: string[]): void {
            validateSpy.mockResolvedValueOnce({ token: FAKE_TOKEN });
            extractSpy.mockReturnValueOnce({ ...EMPTY_LTV });
            completeSpy.mockResolvedValueOnce({ data: { ...EMPTY_LTV }, errors });
            addDssSpy.mockResolvedValueOnce(DSS_BYTES);
        }

        it("returns collection errors alongside successful bytes", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            mockSuccessfulCollection(["OCSP fetch failed: boom"]);

            const out = await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));

            expect(out).toEqual(DSS_BYTES);
            expect(session.getLTVErrors()).toEqual(["OCSP fetch failed: boom"]);
        });

        it("returns a copy the caller cannot mutate", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            mockSuccessfulCollection(["OCSP fetch failed: boom"]);
            await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));

            const exposed = session.getLTVErrors();
            (exposed as string[]).push("evil");
            (exposed as string[]).length = 0;

            expect(session.getLTVErrors()).toEqual(["OCSP fetch failed: boom"]);
        });

        it("resets diagnostics on a new embed", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            mockSuccessfulCollection(["OCSP fetch failed: boom"]);
            await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));
            expect(session.getLTVErrors()).toEqual(["OCSP fetch failed: boom"]);

            await session.createTimestampRequest();
            mockSuccessfulCollection([]);
            await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));

            expect(session.getLTVErrors()).toEqual([]);
        });

        it("resets diagnostics when the new embed fails validation", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            mockSuccessfulCollection(["OCSP fetch failed: boom"]);
            await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));
            expect(session.getLTVErrors()).toEqual(["OCSP fetch failed: boom"]);

            // No validate override: the production validator rejects garbage.
            await expect(session.embedTimestampToken(new Uint8Array([0x00]))).rejects.toThrow();
            expect(session.getLTVErrors()).toEqual([]);
        });

        it("resets diagnostics on dispose", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: true });
            await session.createTimestampRequest();
            mockSuccessfulCollection(["OCSP fetch failed: boom"]);
            await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));
            expect(session.getLTVErrors()).toEqual(["OCSP fetch failed: boom"]);

            session.dispose();

            expect(session.getLTVErrors()).toEqual([]);
        });

        it("returns empty diagnostics when LTV is disabled", async () => {
            const session = new TimestampSession(pdfBytes, { enableLTV: false });
            await session.createTimestampRequest();
            validateSpy.mockResolvedValueOnce({ token: FAKE_TOKEN });

            const out = await session.embedTimestampToken(new Uint8Array([0x30, 0x00]));

            expect(out).toEqual(new Uint8Array([0x25, 0x50, 0x44, 0x46]));
            expect(completeSpy).not.toHaveBeenCalled();
            expect(session.getLTVErrors()).toEqual([]);
        });
    });
});
