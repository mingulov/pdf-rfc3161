import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TimestampSession, verifyPdfTimestamps, type TimestampSessionOptions } from "pdf-rfc3161";
import { getDSSInfo } from "../../../core/src/pdf/ltv.js";
import {
    createRFC3161TokenFixtureFromRequest,
    type RFC3161TokenFixtureOptions,
} from "../fixtures/rfc3161-token.js";
import { acrobatProblems } from "../utils/acrobat-rules.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

// Acrobat shows a timestamp as invalid when anything follows it, so a session
// gets the LTV data into the PDF before the final timestamp.

describe("LTV data in a TimestampSession", () => {
    beforeEach(() => void vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline"))));
    afterEach(() => vi.unstubAllGlobals());

    const answer = async (request: Uint8Array, options: RFC3161TokenFixtureOptions = {}) =>
        (await createRFC3161TokenFixtureFromRequest(request, { form: "response", ...options }))
            .response;

    async function openSession(options?: TimestampSessionOptions) {
        const session = new TimestampSession(await makeInput(false), options);
        return {
            session,
            response: await answer((await session.createTimestampRequest()).request),
        };
    }

    it("is written before the final timestamp", async () => {
        const { session } = await openSession();
        const signer = { issuedByRoot: true };
        const response = await answer((await session.createTimestampRequest()).request, signer);

        const { data, errors } = await session.addLTVData(response);
        const pdf = await session.embedTimestampToken(
            await answer((await session.createTimestampRequest()).request, signer)
        );

        expect(await acrobatProblems(pdf)).toEqual([]);
        expect(data.certificates).toHaveLength(1);
        expect(await getDSSInfo(pdf)).toEqual({ certs: 1, crls: 0, ocsps: 0 });
        expect(await verifyPdfTimestamps(pdf)).toMatchObject([
            { verified: true, coversWholeDocument: true },
        ]);
        // The fixture certificate contains no addresses.
        expect(errors).toEqual([
            expect.stringMatching(/^The issuer of .* is missing/),
            expect.stringMatching(/^No revocation data/),
        ]);
        expect(session.getLTVErrors()).toEqual(errors);
    });

    it("reports a TSA that signs the timestamp with another certificate", async () => {
        const { session, response } = await openSession();
        const { errors } = await session.addLTVData(response);
        const other = await answer((await session.createTimestampRequest()).request, {
            signerValidityDates: {
                notBefore: "2020-01-01T00:00:00Z",
                notAfter: "2035-01-01T00:00:00Z",
            },
        });

        // Embedding again must not repeat the message.
        await session.embedTimestampToken(other);
        await session.embedTimestampToken(other);

        expect(session.getLTVErrors()).toEqual([
            ...errors,
            "The TSA sent other certificates with the final timestamp than those the LTV data was collected for",
        ]);
    });

    it("is not written behind the timestamp by default", async () => {
        const { session, response } = await openSession();

        const pdf = await session.embedTimestampToken(response);

        expect(await acrobatProblems(pdf)).toEqual([]);
        expect(await getDSSInfo(pdf)).toBeNull();
        expect(session.getLTVErrors()).toEqual([]);
    });

    it("still follows the timestamp when the caller asks for it", async () => {
        const { session, response } = await openSession({ enableLTV: true });

        const pdf = await session.embedTimestampToken(response);

        expect(await getDSSInfo(pdf)).toMatchObject({ certs: 1 });
        expect(await acrobatProblems(pdf)).toEqual(["something follows the newest signature"]);
    });

    it("is not written twice when enableLTV is set as well", async () => {
        const { session, response } = await openSession({ enableLTV: true });

        await session.addLTVData(response);
        const pdf = await session.embedTimestampToken(
            await answer((await session.createTimestampRequest()).request)
        );

        expect(await acrobatProblems(pdf)).toEqual([]);
        expect(await getDSSInfo(pdf)).toMatchObject({ certs: 1 });
    });

    it("needs a new request, because the document has changed", async () => {
        const { session, response } = await openSession();

        await session.addLTVData(response);

        await expect(session.embedTimestampToken(response)).rejects.toMatchObject({
            code: "STATE_ERROR",
        });
    });

    it("comes only from a valid response to the last request", async () => {
        const { session } = await openSession();
        const foreign = (await openSession()).response;

        await expect(session.addLTVData(foreign)).rejects.toMatchObject({
            code: "VERIFICATION_FAILED",
        });

        // The session goes on as if nothing had happened.
        const pdf = await session.embedTimestampToken(
            await answer((await session.createTimestampRequest()).request)
        );
        expect(await getDSSInfo(pdf)).toBeNull();
    });

    it("needs a request first", async () => {
        const { response } = await openSession();
        const session = new TimestampSession(await makeInput(false));

        await expect(session.addLTVData(response)).rejects.toMatchObject({ code: "STATE_ERROR" });
    });

    it("contains the certificate of the caller when the response has none", async () => {
        const session = new TimestampSession(await makeInput(false));
        const request = (await session.createTimestampRequest({ requestCertificate: false }))
            .request;
        const { response, signerCertificate } = await createRFC3161TokenFixtureFromRequest(
            request,
            { form: "response", certificates: "none" }
        );

        const { data } = await session.addLTVData(response, {
            signerCertificates: [signerCertificate],
        });

        expect(data.certificates).toEqual([signerCertificate]);
    });

    it("may make the document larger than the limit for the input", async () => {
        const input = await makeInput(false);
        const session = new TimestampSession(input, { maxSize: input.length });

        await session.addLTVData(await answer((await session.createTimestampRequest()).request));
        const pdf = await session.embedTimestampToken(
            await answer((await session.createTimestampRequest()).request)
        );

        expect(await acrobatProblems(pdf)).toEqual([]);
    });

    it("takes the settings for the downloads", async () => {
        const { session } = await openSession();
        const response = await answer((await session.createTimestampRequest()).request);

        const { errors } = await session.addLTVData(response, { budget: { maxCertificates: 0 } });

        expect(errors).toEqual([expect.stringContaining("certificate limit (0)")]);
    });
});
