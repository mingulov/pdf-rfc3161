import { describe, it, expect, vi, beforeEach } from "vitest";
import {
    archiveTimestamp,
    timestampPdfLTA,
    type ArchiveTimestampOptions,
} from "../../../core/src/pdf/archive.js";
import { TimestampError, TimestampErrorCode } from "../../../core/src/types.js";
import type { TimestampResult } from "../../../core/src/types.js";
import type { LTVData } from "../../../core/src/pdf/ltv.js";

// Mock dependencies -- these tests cover wrapper-layer wiring only.
// The real-PDF preservation boundary is exercised in archive-validation.test.ts.
// These tests cover archive wiring only.
vi.mock(
    "../../../core/src/pdf/extract.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => {
        const actual =
            await importOriginal<typeof import("../../../core/src/pdf/extract.js")>();
        const extractTimestamps = vi.fn();
        const verifyTimestamp = vi.fn();
        return {
            extractTimestamps,
            discoverArchiveTimestamps: vi.fn(async (pdf: Uint8Array, options: unknown) => ({
                timestamps: await extractTimestamps(pdf, options),
                malformedFieldNames: [],
            })),
            verifyTimestamp,
            // The real entry freeze: archive wiring tests must exercise the
            // production snapshot, not a stub.
            freezeValidationTime: actual.freezeValidationTime,
            // The real preserving clone: archive wiring tests must forward
            // the production options object, not a stub.
            withOwn: actual.withOwn,
            verifyTimestampList: vi.fn(
                async (timestamps: unknown[], options: unknown) =>
                    Promise.all(
                        timestamps.map((timestamp) => verifyTimestamp(timestamp, options))
                    )
            ),
        };
    }
);

vi.mock("../../../core/src/pdf/ltv.js", () => ({
    addDSS: vi.fn(),
    extractLTVData: vi.fn(),
    completeLTVData: vi.fn(),
}));

vi.mock("../../../core/src/timestamp-pdf.js", () => ({
    timestampPdf: vi.fn(),
}));

// Mock the logger so we can assert warn() was called on the verify-failure
// path without polluting test output.
const warnSpy = vi.fn();
vi.mock("../../../core/src/utils/logger.js", async (importOriginal: <T = unknown>() => Promise<T>) => {
    const mod = await importOriginal<typeof import("../../../core/src/utils/logger.js")>();
    return {
        ...mod,
        getLogger: () => ({
            debug: vi.fn(),
            info: vi.fn(),
            warn: warnSpy,
            error: vi.fn(),
        }),
    };
});

import {
    discoverArchiveTimestamps,
    extractTimestamps,
    verifyTimestamp,
    verifyTimestampList,
} from "../../../core/src/pdf/extract.js";
import { addDSS, completeLTVData, extractLTVData } from "../../../core/src/pdf/ltv.js";
import { timestampPdf } from "../../../core/src/timestamp-pdf.js";

describe("RFC 3161 document-timestamp renewal -- wrapper wiring", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        warnSpy.mockClear();

        vi.mocked(completeLTVData).mockResolvedValue({
            data: {
                certificates: [],
                crls: [],
                ocspResponses: [],
            },
            errors: [],
        });
        vi.mocked(extractLTVData).mockReturnValue({
            certificates: [],
            crls: [],
            ocspResponses: [],
        });
        vi.mocked(addDSS).mockResolvedValue(
            new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x44, 0x53, 0x53])
        );
    });

    const mockPdf = new Uint8Array([0x25, 0x50, 0x44, 0x46]);
    const mockTsaConfig = {
        url: "https://tsa.example.com",
        hashAlgorithm: "SHA-256" as const,
    };

    const mockTimestampResult: TimestampResult = {
        pdf: new Uint8Array([...mockPdf, 0x01, 0x02]),
        timestamp: {
            genTime: new Date("2024-01-01T00:00:00Z"),
            policy: "1.2.3.4.5",
            serialNumber: "12345",
            hashAlgorithm: "SHA-256",
            messageDigest: "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
            hasCertificate: true,
            hashAlgorithmOID: "2.16.840.1.101.3.4.2.1",
        },
        ltvData: {
            certificates: [new Uint8Array([0x30, 0x01])],
            crls: [new Uint8Array([0x30, 0x02])],
            ocspResponses: [new Uint8Array([0x30, 0x03])],
        },
    };

    it("combines archive collection diagnostics with final timestamp diagnostics", async () => {
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(completeLTVData).mockResolvedValue({
            data: { certificates: [], crls: [], ocspResponses: [] },
            errors: ["archive collection: boom"],
        });
        vi.mocked(timestampPdf).mockResolvedValue({
            ...mockTimestampResult,
            ltvErrors: ["final collection: bang"],
        });

        const result = await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

        expect(result.pdf).toEqual(mockTimestampResult.pdf);
        expect(result.ltvErrors).toEqual(["archive collection: boom", "final collection: bang"]);
    });

    it("returns the LTV data that it wrote", async () => {
        const data = {
            certificates: [Uint8Array.of(0x30, 0x01)],
            crls: [Uint8Array.of(0x30, 0x02)],
            ocspResponses: [],
        };
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(completeLTVData).mockResolvedValue({ data, errors: [] });
        // Like the real call: the archive asks it to write no LTV data.
        const { pdf, timestamp } = mockTimestampResult;
        vi.mocked(timestampPdf).mockResolvedValue({ pdf, timestamp });

        const result = await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

        expect(result.ltvData).toEqual(data);
    });

    it("omits ltvErrors when neither archive nor final collection reports errors", async () => {
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(timestampPdf).mockResolvedValue({ ...mockTimestampResult });

        const result = await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

        expect(result.pdf).toEqual(mockTimestampResult.pdf);
        expect("ltvErrors" in result).toBe(false);
    });

    it("merges global DSS once and timestamps the returned DSS bytes without automatic LTV", async () => {
        const dssResult = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x44, 0x53, 0x53]);
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(addDSS).mockResolvedValue(dssResult);
        vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

        await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

        expect(vi.mocked(addDSS)).toHaveBeenCalledTimes(1);
        expect(vi.mocked(addDSS)).toHaveBeenCalledWith(mockPdf, {
            certificates: [],
            crls: [],
            ocspResponses: [],
        }, { ignoreEncryption: undefined });
        expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
            expect.objectContaining({ pdf: dssResult, enableLTV: false })
        );
    });

    it("merges caller-supplied revocation bytes as caller-responsible candidate material", async () => {
        const callerData = {
            certificates: [Uint8Array.of(0x30, 0x01, 0x04)],
            crls: [Uint8Array.of(0x30, 0x01, 0x05)],
            ocspResponses: [Uint8Array.of(0x30, 0x01, 0x06)],
        };
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(completeLTVData).mockImplementation(async (data: LTVData) => ({ data, errors: [] }));
        vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

        await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig, revocationData: callerData });

        expect(vi.mocked(addDSS)).toHaveBeenCalledWith(mockPdf, callerData, {
            ignoreEncryption: undefined,
        });
    });

    it("forwards ignoreEncryption to the one global DSS update", async () => {
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

        await archiveTimestamp({
            pdf: mockPdf,
            tsa: mockTsaConfig,
            ignoreEncryption: true,
        });

        expect(vi.mocked(addDSS)).toHaveBeenCalledWith(
            mockPdf,
            { certificates: [], crls: [], ocspResponses: [] },
            { ignoreEncryption: true }
        );
    });

    it("should forward signatureFieldName through to timestampPdf", async () => {
        vi.mocked(extractTimestamps).mockResolvedValue([]);
        vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

        const customFieldName = "CustomArchiveTimestamp";
        const options: ArchiveTimestampOptions = {
            pdf: mockPdf,
            tsa: mockTsaConfig,
            signatureFieldName: customFieldName,
        };

        await archiveTimestamp(options);

        expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
            expect.objectContaining({
                signatureFieldName: customFieldName,
            })
        );
    });

    it("should propagate errors from timestampPdf", async () => {
        vi.mocked(extractTimestamps).mockResolvedValue([]);

        const mockError = new Error("TSA request failed");
        vi.mocked(timestampPdf).mockRejectedValue(mockError);

        const options: ArchiveTimestampOptions = {
            pdf: mockPdf,
            tsa: mockTsaConfig,
        };

        await expect(archiveTimestamp(options)).rejects.toThrow("TSA request failed");
    });

    it("should propagate errors from extractTimestamps", async () => {
        const mockError = new Error("Failed to extract timestamps");
        vi.mocked(extractTimestamps).mockRejectedValue(mockError);

        const options: ArchiveTimestampOptions = {
            pdf: mockPdf,
            tsa: mockTsaConfig,
        };

        await expect(archiveTimestamp(options)).rejects.toThrow("Failed to extract timestamps");
    });

    it("should propagate errors from verifyTimestamp on existing-signature paths", async () => {
        const mockExistingTimestamp = {
            fieldName: "Timestamp1",
            info: {
                genTime: new Date(),
                policy: "1.2.3.4.1",
                serialNumber: "67890",
                hashAlgorithm: "SHA-256",
                messageDigest:
                    "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
                hasCertificate: true,
                hashAlgorithmOID: "2.16.840.1.101.3.4.2.1",
            },
            token: new Uint8Array([0x30, 0x10]),
            contentsValueBytes: new Uint8Array([0x30, 0x10]),
            coversWholeDocument: true,
            status: "valid" as const, verified: true,
            byteRange: [0, 100, 200, 50] as [number, number, number, number],
        };

        vi.mocked(extractTimestamps).mockResolvedValue([mockExistingTimestamp]);

        const mockError = new Error("Verification failed");
        vi.mocked(verifyTimestamp).mockRejectedValue(mockError);

        const options: ArchiveTimestampOptions = {
            pdf: mockPdf,
            tsa: mockTsaConfig,
        };

        await expect(archiveTimestamp(options)).rejects.toThrow("Verification failed");
    });

    it("shares strict discovery binding and collects a shared value's LTV material once", async () => {
        const sharedValue = {
            info: {
                genTime: new Date("2024-01-01T00:00:00Z"),
                policy: "1.2.3.4.5",
                serialNumber: "01",
                hashAlgorithm: "SHA-256" as const,
                messageDigest: "00",
                hasCertificate: true,
                hashAlgorithmOID: "2.16.840.1.101.3.4.2.1",
            },
            token: Uint8Array.of(0x30, 0x10),
            contentsValueBytes: Uint8Array.of(0x30, 0x10),
            coversWholeDocument: true,
            status: "invalid" as const, verified: false,
            byteRange: [0, 100, 200, 50] as [number, number, number, number],
        };
        const first = { ...sharedValue, fieldName: "First" };
        const second = { ...sharedValue, fieldName: "Second", token: Uint8Array.of(0x30, 0x10) };
        const certificate = {
            toSchema: () => ({ toBER: () => Uint8Array.of(0x30, 0x01, 0x01).buffer }),
        };
        vi.mocked(discoverArchiveTimestamps).mockResolvedValueOnce({
            timestamps: [first, second],
            malformedFieldNames: [],
            unreadable: [],
            dss: null,
        });
        vi.mocked(verifyTimestampList).mockResolvedValueOnce([
            { ...first, status: "valid" as const, verified: true, certificates: [certificate] as never },
            { ...second, status: "valid" as const, verified: true, certificates: [certificate] as never },
        ]);
        vi.mocked(extractLTVData).mockReturnValue({
            certificates: [],
            crls: [Uint8Array.of(0x30, 0x01, 0x02)],
            ocspResponses: [Uint8Array.of(0x30, 0x01, 0x03)],
        });
        vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

        await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

        expect(vi.mocked(verifyTimestampList)).toHaveBeenCalledWith(
            [first, second],
            { pdf: mockPdf }
        );
        expect(vi.mocked(extractLTVData)).toHaveBeenCalledTimes(1);
    });

    // Audit H1: existing timestamps that fail verifyTimestamp (e.g. legacy
    // tokens without the id-kp-timeStamping EKU under the 0.2.0 G1/G2
    // defaults) previously had their material silently collected. Now:
    // default = warn + continue; strictExistingVerification = throw.
    describe("audit H1: existing-timestamp verify failures", () => {
        const failedVerification = {
            fieldName: "LegacyTimestamp1",
            info: {
                genTime: new Date("2020-01-01T00:00:00Z"),
                policy: "1.2.3.4.1",
                serialNumber: "67890",
                hashAlgorithm: "SHA-256" as const,
                messageDigest:
                    "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
                hasCertificate: true,
                hashAlgorithmOID: "2.16.840.1.101.3.4.2.1",
            },
            token: new Uint8Array([0x30, 0x10]),
            contentsValueBytes: new Uint8Array([0x30, 0x10]),
            coversWholeDocument: true,
            status: "invalid" as const, verified: false,
            verificationError: "Signing certificate is missing id-kp-timeStamping",
            byteRange: [0, 100, 200, 50] as [number, number, number, number],
        };

        it("default: warns but does not throw on failed-verify existing timestamps", async () => {
            vi.mocked(extractTimestamps).mockResolvedValue([failedVerification]);
            vi.mocked(verifyTimestamp).mockResolvedValue(failedVerification);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            const result = await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(result).toEqual(mockTimestampResult);
            expect(warnSpy).toHaveBeenCalledWith(
                expect.stringContaining("LegacyTimestamp1")
            );
            expect(warnSpy).toHaveBeenCalledWith(
                expect.stringContaining("Signing certificate is missing id-kp-timeStamping")
            );
        });

        it("does not merge certificates or revocation bytes from failed timestamps", async () => {
            const candidateCertificate = {
                toSchema: () => ({ toBER: () => Uint8Array.of(0x30, 0x01, 0x01).buffer }),
            };
            const failedWithMaterial = {
                ...failedVerification,
                certificates: [candidateCertificate] as never,
            };
            vi.mocked(extractTimestamps).mockResolvedValue([failedWithMaterial]);
            vi.mocked(verifyTimestamp).mockResolvedValue(failedWithMaterial);
            vi.mocked(extractLTVData).mockReturnValue({
                certificates: [],
                crls: [Uint8Array.of(0x30, 0x01, 0x02)],
                ocspResponses: [Uint8Array.of(0x30, 0x01, 0x03)],
            });
            vi.mocked(completeLTVData).mockImplementation(async (data: LTVData) => ({ data, errors: [] }));
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(vi.mocked(addDSS)).toHaveBeenCalledWith(mockPdf, {
                certificates: [],
                crls: [],
                ocspResponses: [],
            }, { ignoreEncryption: undefined });
        });

        it("strictExistingVerification: true throws on first failed verify", async () => {
            vi.mocked(extractTimestamps).mockResolvedValue([failedVerification]);
            vi.mocked(verifyTimestamp).mockResolvedValue(failedVerification);

            let caught: unknown;
            try {
                await archiveTimestamp({
                    pdf: mockPdf,
                    tsa: mockTsaConfig,
                    strictExistingVerification: true,
                });
            } catch (e) {
                caught = e;
            }

            expect(caught).toBeInstanceOf(TimestampError);
            expect((caught as TimestampError).code).toBe(
                TimestampErrorCode.VERIFICATION_FAILED
            );
            expect((caught as TimestampError).message).toContain("LegacyTimestamp1");
            // timestampPdf should NOT have been reached.
            expect(vi.mocked(timestampPdf)).not.toHaveBeenCalled();
        });

        // T09b-F2: a coded INVALID_ARGUMENT failure means the renewal
        // REQUEST itself is malformed (e.g. a historical chainValidationTime
        // against an incapable store), not that an existing timestamp fails
        // its checks. The permissive default policy must not renew over it,
        // and strict mode must surface the argument failure as-is.
        it("default: throws INVALID_ARGUMENT without renewal on coded request failures", async () => {
            const codedFailure = {
                ...failedVerification,
                verificationError: "trust store does not support verifyChainAtTime",
                verificationErrorCode: TimestampErrorCode.INVALID_ARGUMENT,
            };
            vi.mocked(extractTimestamps).mockResolvedValue([codedFailure]);
            vi.mocked(verifyTimestamp).mockResolvedValue(codedFailure);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            let caught: unknown;
            try {
                await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });
            } catch (e) {
                caught = e;
            }

            expect(caught).toBeInstanceOf(TimestampError);
            expect((caught as TimestampError).code).toBe(TimestampErrorCode.INVALID_ARGUMENT);
            expect(vi.mocked(timestampPdf)).not.toHaveBeenCalled();
        });

        it("strict: throws INVALID_ARGUMENT (not VERIFICATION_FAILED) on coded request failures", async () => {
            const codedFailure = {
                ...failedVerification,
                verificationError: "chainValidationTime must be a finite date",
                verificationErrorCode: TimestampErrorCode.INVALID_ARGUMENT,
            };
            vi.mocked(extractTimestamps).mockResolvedValue([codedFailure]);
            vi.mocked(verifyTimestamp).mockResolvedValue(codedFailure);

            let caught: unknown;
            try {
                await archiveTimestamp({
                    pdf: mockPdf,
                    tsa: mockTsaConfig,
                    strictExistingVerification: true,
                });
            } catch (e) {
                caught = e;
            }

            expect(caught).toBeInstanceOf(TimestampError);
            expect((caught as TimestampError).code).toBe(TimestampErrorCode.INVALID_ARGUMENT);
            expect(vi.mocked(timestampPdf)).not.toHaveBeenCalled();
        });

        it("does not warn when existing timestamps verify cleanly", async () => {
            const cleanTimestamp = { ...failedVerification, status: "valid" as const, verified: true, verificationError: undefined };
            vi.mocked(extractTimestamps).mockResolvedValue([cleanTimestamp]);
            vi.mocked(verifyTimestamp).mockResolvedValue(cleanTimestamp);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(warnSpy).not.toHaveBeenCalledWith(
                expect.stringContaining("failed verification")
            );
        });

        // Audit F7: existing-timestamp verify previously called
        // verifyTimestamp(ts) with no options, skipping the document-hash
        // check and chain validation. A tampered PDF whose timestamp signed
        // an earlier revision would still report verified=true. The fix
        // always forwards `pdf` and lets callers pass
        // `existingTimestampVerifyOptions` for trustStore / opt-outs.
        it("forwards pdf bytes to verifyTimestamp for document-hash check (F7)", async () => {
            const clean = { ...failedVerification, status: "valid" as const, verified: true, verificationError: undefined };
            vi.mocked(extractTimestamps).mockResolvedValue([clean]);
            vi.mocked(verifyTimestamp).mockResolvedValue(clean);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(vi.mocked(verifyTimestamp)).toHaveBeenCalledWith(
                clean,
                expect.objectContaining({ pdf: mockPdf })
            );
        });

        it("forwards existingTimestampVerifyOptions through to verifyTimestamp (F7)", async () => {
            const clean = { ...failedVerification, status: "valid" as const, verified: true, verificationError: undefined };
            vi.mocked(extractTimestamps).mockResolvedValue([clean]);
            vi.mocked(verifyTimestamp).mockResolvedValue(clean);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            const trustStore = { verifyChain: vi.fn() } as never;

            await archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                existingTimestampVerifyOptions: {
                    trustStore,
                    requireTimestampingEKU: false,
                },
            });

            expect(vi.mocked(verifyTimestamp)).toHaveBeenCalledWith(
                clean,
                expect.objectContaining({
                    pdf: mockPdf,
                    trustStore,
                    requireTimestampingEKU: false,
                })
            );
        });

        // T09b-F1 round 3: archiveTimestamp freezes the caller-owned
        // chainValidationTime synchronously at entry, before discovery
        // awaits. A synchronous post-call mutation must not reach the
        // forwarded options, and the forwarded Date is a fresh copy.
        it("freezes existingTimestampVerifyOptions.chainValidationTime at entry", async () => {
            const clean = { ...failedVerification, status: "valid" as const, verified: true, verificationError: undefined };
            vi.mocked(extractTimestamps).mockResolvedValue([clean]);
            vi.mocked(verifyTimestamp).mockResolvedValue(clean);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            const checkDate = new Date("2026-03-01T12:00:00Z");
            const pending = archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                existingTimestampVerifyOptions: { chainValidationTime: checkDate },
            });
            checkDate.setTime(Date.parse("2035-01-01T00:00:00Z"));
            await pending;

            const forwarded = vi.mocked(verifyTimestampList).mock.calls[0]?.[1] as
                | { chainValidationTime?: unknown }
                | undefined;
            const frozen = forwarded?.chainValidationTime;
            expect(frozen).toBeInstanceOf(Date);
            expect((frozen as Date).getTime()).toBe(Date.parse("2026-03-01T12:00:00Z"));
            expect(frozen).not.toBe(checkDate);
        });
    });

    // Audit M9: ArchiveTimestampOptions extends TimestampOptions, so the type
    // accepts every TimestampOption field. Previously only 5 were forwarded
    // to the inner timestampPdf call; the rest were silently dropped. Now we
    // forward every applicable field, with explicit carve-outs for fields
    // archive owns (enableLTV) or doesn't make sense for (revocationData).
    describe("audit M9: ArchiveTimestampOptions field forwarding", () => {
        beforeEach(() => {
            vi.mocked(extractTimestamps).mockResolvedValue([]);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);
        });

        it("forwards reason / location / contactInfo to timestampPdf", async () => {
            await archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                reason: "Test reason",
                location: "Test location",
                contactInfo: "Test contact",
            });

            expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
                expect.objectContaining({
                    reason: "Test reason",
                    location: "Test location",
                    contactInfo: "Test contact",
                })
            );
        });

        it("forwards omitModificationTime and optimizePlaceholder, but not the input size limit", async () => {
            await archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                omitModificationTime: true,
                maxSize: 1024 * 1024,
                optimizePlaceholder: true,
            });

            expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
                expect.objectContaining({
                    omitModificationTime: true,
                    optimizePlaceholder: true,
                })
            );
            // The LTV data has already made the PDF larger than the input.
            expect(vi.mocked(timestampPdf).mock.calls[0]?.[0]).not.toHaveProperty("maxSize");
        });

        it("forwards rejectOnRevocationWarning", async () => {
            await archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                // eslint-disable-next-line @typescript-eslint/no-deprecated -- compatibility coverage
                rejectOnRevocationWarning: true,
            });

            expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
                expect.objectContaining({ rejectOnRevocationWarning: true })
            );
        });

        it("always forces enableLTV: false (archive owns LTV)", async () => {
            await archiveTimestamp({
                pdf: mockPdf,
                tsa: mockTsaConfig,
                enableLTV: true, // caller request -- should be overridden
            });

            expect(vi.mocked(timestampPdf)).toHaveBeenCalledWith(
                expect.objectContaining({ enableLTV: false })
            );
            // And the override is announced so callers know it's not honoured.
            expect(warnSpy).toHaveBeenCalledWith(
                expect.stringContaining("enableLTV: true` is ignored")
            );
        });

        it("does not warn about enableLTV when caller omits it", async () => {
            await archiveTimestamp({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(warnSpy).not.toHaveBeenCalledWith(
                expect.stringContaining("enableLTV")
            );
        });
    });

    // `timestampPdfLTA` is the deprecated historical name for
    // document-timestamp renewal. It must retain the same call shape. If the
    // alias line in archive.ts (`export const timestampPdfLTA = archiveTimestamp`)
    // is ever removed or mistyped, deep imports that still use the old name
    // would silently fail. This identity check catches that.
    describe("audit L6: timestampPdfLTA deprecated alias", () => {
         
        it("timestampPdfLTA === archiveTimestamp", () => {
            // eslint-disable-next-line @typescript-eslint/no-deprecated
            expect(timestampPdfLTA).toBe(archiveTimestamp);
        });

         
        it("calling timestampPdfLTA exercises the same archive flow", async () => {
            vi.mocked(extractTimestamps).mockResolvedValue([]);
            vi.mocked(timestampPdf).mockResolvedValue(mockTimestampResult);

            // eslint-disable-next-line @typescript-eslint/no-deprecated
            const result = await timestampPdfLTA({ pdf: mockPdf, tsa: mockTsaConfig });

            expect(result).toEqual(mockTimestampResult);
            expect(vi.mocked(timestampPdf)).toHaveBeenCalledTimes(1);
        });
    });
});
