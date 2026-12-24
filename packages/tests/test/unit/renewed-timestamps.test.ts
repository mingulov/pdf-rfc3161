import { beforeAll, describe, expect, it } from "vitest";
import {
    archiveTimestamp,
    SimpleTrustStore,
    TimestampSession,
    verifyPdfTimestamps,
    type TrustStore,
    type VerificationOptions,
} from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { makeInput, stubTsaFetch } from "../utils/timestamp-fixtures.js";

// A timestamp outlives the certificate of its TSA only if the file gets a new
// timestamp in time. Then the old certificate counts as it was at that moment.

interface Stamp {
    /** When the timestamp was made. */
    at: string;
    /** When the certificate of the TSA expires. */
    until: string;
    /** False for a TSA that the caller does not trust. */
    trusted?: boolean;
}

const EXPIRED: Stamp = { at: "2025-03-01T00:00:00Z", until: "2025-06-01T00:00:00Z" };
const IN_TIME: Stamp = { at: "2025-05-01T00:00:00Z", until: "2049-01-01T00:00:00Z" };
const TOO_LATE: Stamp = { at: "2025-07-01T00:00:00Z", until: "2049-01-01T00:00:00Z" };

describe("a PDF with several timestamps", () => {
    let input: Uint8Array;
    beforeAll(async () => {
        input = await makeInput(false);
    });

    /** Adds the timestamps one after the other; returns the PDF and the TSA certificates. */
    async function timestamped(stamps: Stamp[]) {
        let pdf = input;
        const trustStore = new SimpleTrustStore();
        for (const { at, until, trusted = true } of stamps) {
            const session = new TimestampSession(pdf, {
                enableLTV: false,
                signatureSize: 4096,
            });
            const request = (await session.createTimestampRequest({ hashAlgorithm: "SHA-256" }))
                .request;
            const token = await createRFC3161TokenFixtureFromRequest(request, {
                form: "raw",
                issuedByRoot: trusted,
                genTime: at,
                signerValidityDates: { notBefore: "2025-01-01T00:00:00Z", notAfter: until },
            });
            pdf = await session.embedTimestampToken(token.rawToken);
            if (token.rootCertificate) trustStore.addCertificate(token.rootCertificate);
        }
        return { pdf, trustStore };
    }

    async function verdicts(stamps: Stamp[], options: VerificationOptions = {}) {
        const { pdf, trustStore } = await timestamped(stamps);
        return (await verifyPdfTimestamps(pdf, { trustStore, ...options })).map(
            ({ verified }) => verified
        );
    }

    it("is valid when it was renewed before the certificate expired", async () => {
        expect(await verdicts([EXPIRED, IN_TIME])).toEqual([true, true]);
    });

    it("is not valid when it was renewed after the certificate had expired", async () => {
        expect(await verdicts([EXPIRED, TOO_LATE])).toEqual([false, true]);
    });

    it("is not valid without a renewal", async () => {
        expect(await verdicts([EXPIRED])).toEqual([false]);
    });

    it.each([
        ["no earlier timestamp", [], 0],
        ["two earlier timestamps", [IN_TIME, TOO_LATE], 2],
        ["one that is trusted and one that is not", [{ ...IN_TIME, trusted: false }, TOO_LATE], 1],
    ])("reports what was renewed: %s", async (_, stamps, renewedTimestamps) => {
        stubTsaFetch();
        const { pdf, trustStore } = await timestamped(stamps);
        const result = await archiveTimestamp({
            pdf,
            tsa: { url: "https://timestamp.mock.test/", retry: 0 },
            existingTimestampVerifyOptions: { trustStore },
        });
        expect(result.renewedTimestamps).toBe(renewedTimestamps);
    });

    it("needs a chain of renewals up to today", async () => {
        const second = { at: "2025-05-01T00:00:00Z", until: "2025-08-01T00:00:00Z" };
        const third = { at: "2025-07-01T00:00:00Z", until: "2049-01-01T00:00:00Z" };

        expect(await verdicts([EXPIRED, second, third])).toEqual([true, true, true]);
        expect(await verdicts([EXPIRED, second])).toEqual([false, false]);
    });

    it("does not count a renewal by a TSA that is not trusted", async () => {
        expect(await verdicts([EXPIRED, { ...IN_TIME, trusted: false }])).toEqual([false, false]);
    });

    it("can still check every timestamp at the current time", async () => {
        expect(await verdicts([EXPIRED, IN_TIME], { chainValidationTime: "current" })).toEqual([
            false,
            true,
        ]);
    });

    it("asks a trust store that knows only the current time for the current time", async () => {
        const { pdf } = await timestamped([EXPIRED, IN_TIME]);
        let calls = 0;
        const trustStore: TrustStore = {
            addCertificate: () => undefined,
            verifyChain: () => {
                calls++;
                return Promise.resolve(true);
            },
        };

        const results = await verifyPdfTimestamps(pdf, { trustStore });

        expect(results.map(({ verified }) => verified)).toEqual([true, true]);
        expect(calls).toBe(2);
    });
});
