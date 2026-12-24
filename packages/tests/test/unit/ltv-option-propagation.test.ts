/* eslint-disable @typescript-eslint/no-deprecated -- the old prepareOptions still work. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PDFDocument } from "@cantoo/pdf-lib";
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
import { encryptedPdf } from "../fixtures/encrypted-pdfs.js";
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
    password?: string
): Promise<void> {
    const timestamps = await extractTimestamps(pdf, { password });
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

const PASSWORD = "user";

describe("the password of an encrypted PDF on every way of signing", () => {
    it("refuses a PDF whose encryption is damaged", async () => {
        const pdf = await makeEncryptFlaggedInput();
        const failure = {
            code: TimestampErrorCode.PDF_ERROR,
            message: expect.stringContaining("damaged encryption entry") as string,
        };
        for (const ignoreEncryption of [false, true]) {
            await expect(timestampPdf({ pdf, tsa, ignoreEncryption })).rejects.toMatchObject(
                failure
            );
        }
        expect(await extractTimestamps(pdf, { ignoreEncryption: true })).toEqual([]);
        expect(fetch).not.toHaveBeenCalled();
    });

    for (const path of ["session", "one-call", "multiple", "archive"] as const) {
        for (const enableLTV of [false, true]) {
            async function run(pdf: Uint8Array, password?: string): Promise<Uint8Array> {
                if (path === "session") {
                    return signSession(pdf, {
                        enableLTV,
                        // The nested place of the option, not the usual one.
                        prepareOptions: { password },
                    });
                }
                if (path === "one-call") {
                    return (await timestampPdf({ pdf, tsa, enableLTV, password })).pdf;
                }
                if (path === "multiple") {
                    return (await timestampPdfMultiple({ pdf, tsaList, enableLTV, password })).pdf;
                }
                return (
                    await archiveTimestamp({
                        pdf,
                        tsa,
                        enableLTV,
                        password,
                        strictExistingVerification: true,
                        existingTimestampVerifyOptions: { trustStore: null },
                    })
                ).pdf;
            }

            async function input(): Promise<Uint8Array> {
                const pdf = encryptedPdf("aes-256");
                // Renewal must discover and preserve an earlier real signature.
                return path === "archive"
                    ? signSession(pdf, { enableLTV: false, password: PASSWORD })
                    : pdf;
            }

            it(`${path} asks for it with enableLTV=${String(enableLTV)}`, async () => {
                await expect(run(await input())).rejects.toMatchObject({
                    code: TimestampErrorCode.PASSWORD_ERROR,
                });
            });

            it(`${path} uses it in every step with enableLTV=${String(enableLTV)}`, async () => {
                const pdf = await run(await input(), PASSWORD);
                await expect(PDFDocument.load(pdf)).rejects.toThrow(/encrypted/);
                await expectValidTimestamps(
                    pdf,
                    path === "multiple" || path === "archive" ? 2 : 1,
                    PASSWORD
                );
                const dss = await ltv.getDSSInfo(pdf, { password: PASSWORD });
                if (enableLTV || path === "archive") {
                    // Archive owns collection even when the final timestamp disables LTV.
                    expect(dss?.certs).toBeGreaterThan(0);
                } else {
                    expect(dss).toBeNull();
                }
            });
        }
    }

    it("prefers the direct option of a session to the nested one", async () => {
        const pdf = encryptedPdf("aes-256");
        await expect(
            signSession(pdf, { password: "wrong", prepareOptions: { password: PASSWORD } })
        ).rejects.toMatchObject({ code: TimestampErrorCode.PASSWORD_ERROR });

        const signed = await signSession(pdf, {
            enableLTV: true,
            password: PASSWORD,
            prepareOptions: { password: "wrong" },
        });
        await expectValidTimestamps(signed, 1, PASSWORD);
    });

    it.each([
        ["the collection of LTV data", {}, ltv, "completeLTVData"],
        [
            "the optimization probe",
            { optimizePlaceholder: true },
            prepare,
            "preparePdfForTimestamp",
        ],
    ] as const)("keeps the password that it had before %s", async (_, extra, module, name) => {
        const options: TimestampOptions = {
            pdf: encryptedPdf("aes-256"),
            tsa,
            password: PASSWORD,
            enableLTV: true,
            ...extra,
        };
        const original = (module as unknown as Record<string, () => Promise<unknown>>)[name];
        if (original === undefined) throw new Error("no such function");
        const boundary = pauseAfter(original);
        vi.spyOn(
            module as unknown as Record<string, () => Promise<unknown>>,
            name
        ).mockImplementationOnce(boundary.run);
        const pending = timestampPdf(options);
        await boundary.entered;
        options.password = "wrong";
        boundary.resume.resolve(undefined);
        await expectValidTimestamps((await pending).pdf, 1, PASSWORD);
    });
});
