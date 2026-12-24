/* eslint-disable @typescript-eslint/no-deprecated -- the old prepareOptions still work. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PDFDocument } from "pdf-lib-incremental-save";
import {
    archiveTimestamp,
    extractTimestamps,
    TimestampErrorCode,
    TimestampSession,
    timestampPdf,
    timestampPdfMultiple,
    verifyTimestamp,
    type TimestampOptions,
    type TimestampSessionOptions,
} from "../../../core/src/index.js";
import * as ltv from "../../../core/src/pdf/ltv.js";
import * as prepare from "../../../core/src/pdf/prepare.js";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { pauseAfter } from "../utils/deferred.js";
import { makeEncryptFlaggedInput, stubTsaFetch } from "../utils/timestamp-fixtures.js";

const tsa = { url: "https://timestamp.mock.test", retry: 0 };
const tsaList = [tsa, { url: "https://second-timestamp.mock.test", retry: 0 }];

async function signSession(pdf: Uint8Array, options: TimestampSessionOptions): Promise<Uint8Array> {
    const session = new TimestampSession(pdf, options);
    try {
        const request = (await session.createTimestampRequest()).request;
        const fixture = await createRFC3161TokenFixtureFromRequest(request);
        return await session.embedTimestampToken(fixture.input);
    } finally {
        session.dispose();
    }
}

async function expectValidTimestamps(
    pdf: Uint8Array,
    count: number,
    ignoreEncryption = false
): Promise<void> {
    const timestamps = await extractTimestamps(pdf, { ignoreEncryption });
    expect(timestamps).toHaveLength(count);
    for (const timestamp of timestamps) {
        const verified = await verifyTimestamp(timestamp, { pdf, trustStore: null });
        expect(verified.verificationError).toBeUndefined();
        expect(verified.verified).toBe(true);
    }
}

beforeEach(() => stubTsaFetch());
afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});

describe("diagnostic Encrypt-flagged PDFs through signing and DSS loads", () => {
    it("requires parser opt-in on a real trailer Encrypt marker", async () => {
        const input = await makeEncryptFlaggedInput();
        await expect(PDFDocument.load(input)).rejects.toThrow(/encrypted/);
        const document = await PDFDocument.load(input, { ignoreEncryption: true });
        expect(document.context.trailerInfo.Encrypt).toBeDefined();
        expect(document.getPageCount()).toBe(1);
    });

    for (const path of ["session", "one-call", "multiple", "archive"] as const) {
        for (const enableLTV of [false, true]) {
            async function run(pdf: Uint8Array, ignoreEncryption?: boolean): Promise<Uint8Array> {
                if (path === "session") {
                    return signSession(pdf, {
                        enableLTV,
                        // Exercise the effective nested setting, not just the top-level alias.
                        prepareOptions: { ignoreEncryption },
                    });
                }
                if (path === "one-call") {
                    return (await timestampPdf({ pdf, tsa, enableLTV, ignoreEncryption })).pdf;
                }
                if (path === "multiple") {
                    return (
                        await timestampPdfMultiple({ pdf, tsaList, enableLTV, ignoreEncryption })
                    ).pdf;
                }
                return (
                    await archiveTimestamp({
                        pdf,
                        tsa,
                        enableLTV,
                        ignoreEncryption,
                        strictExistingVerification: true,
                        existingTimestampVerifyOptions: { trustStore: null },
                    })
                ).pdf;
            }

            async function input(): Promise<Uint8Array> {
                const pdf = await makeEncryptFlaggedInput();
                // Renewal must discover and preserve an earlier real signature.
                return path === "archive"
                    ? signSession(pdf, { enableLTV: false, ignoreEncryption: true })
                    : pdf;
            }

            it(`${path} rejects without opt-in with enableLTV=${String(enableLTV)}`, async () => {
                await expect(run(await input())).rejects.toMatchObject({
                    code: TimestampErrorCode.PDF_ERROR,
                });
            });

            it(`${path} retains the flag through real loads with enableLTV=${String(enableLTV)}`, async () => {
                const pdf = await run(await input(), true);
                await expect(PDFDocument.load(pdf)).rejects.toThrow(/encrypted/);
                const loaded = await PDFDocument.load(pdf, { ignoreEncryption: true });
                expect(loaded.context.trailerInfo.Encrypt).toBeDefined();
                await expectValidTimestamps(
                    pdf,
                    path === "multiple" || path === "archive" ? 2 : 1,
                    true
                );
                const dss = await ltv.getDSSInfo(pdf, { ignoreEncryption: true });
                if (enableLTV || path === "archive") {
                    // Archive owns collection even when the final timestamp disables LTV.
                    expect(dss?.certs).toBeGreaterThan(0);
                } else {
                    expect(dss).toBeNull();
                }
            });
        }
    }

    it("honors a top-level false over nested true", async () => {
        await expect(
            signSession(await makeEncryptFlaggedInput(), {
                ignoreEncryption: false,
                prepareOptions: { ignoreEncryption: true },
            })
        ).rejects.toMatchObject({ code: TimestampErrorCode.PDF_ERROR });
    });

    it("honors top-level true over nested false during LTV embedding", async () => {
        const pdf = await signSession(await makeEncryptFlaggedInput(), {
            enableLTV: true,
            ignoreEncryption: true,
            prepareOptions: { ignoreEncryption: false },
        });
        await expectValidTimestamps(pdf, 1, true);
        expect((await ltv.getDSSInfo(pdf, { ignoreEncryption: true }))?.certs).toBeGreaterThan(0);
    });

    it("captures one-call parser opt-in before optional collection yields", async () => {
        const options: TimestampOptions = {
            pdf: await makeEncryptFlaggedInput(),
            tsa,
            ignoreEncryption: true,
        };
        const boundary = pauseAfter(ltv.completeLTVData);
        vi.spyOn(ltv, "completeLTVData").mockImplementationOnce(boundary.run);
        const pending = timestampPdf(options);
        await boundary.entered;
        options.ignoreEncryption = false;
        boundary.resume.resolve(undefined);
        await expectValidTimestamps((await pending).pdf, 1, true);
    });

    it("captures one-call preparation options before the optimization probe yields", async () => {
        const options: TimestampOptions = {
            pdf: await makeEncryptFlaggedInput(),
            tsa,
            optimizePlaceholder: true,
            ignoreEncryption: true,
        };
        const boundary = pauseAfter(prepare.preparePdfForTimestamp);
        vi.spyOn(prepare, "preparePdfForTimestamp").mockImplementationOnce(boundary.run);
        const pending = timestampPdf(options);
        await boundary.entered;
        options.ignoreEncryption = false;
        boundary.resume.resolve(undefined);
        await expectValidTimestamps((await pending).pdf, 1, true);
    });
});
