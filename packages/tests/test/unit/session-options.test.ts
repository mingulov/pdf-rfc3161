/* eslint-disable @typescript-eslint/no-deprecated -- deprecated names must keep working. */
import { beforeAll, describe, expect, it } from "vitest";
import {
    createTimestampRequest,
    extractTimestamps,
    TimestampSession,
    type TimestampSessionOptions,
} from "pdf-rfc3161";
import { createRFC3161TokenFixtureFromRequest } from "../fixtures/rfc3161-token.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

let pdf: Uint8Array;
beforeAll(async () => {
    pdf = await makeInput(false);
});

async function sign(options: TimestampSessionOptions) {
    const session = new TimestampSession(pdf, options);
    const { request } = await session.createTimestampRequest();
    const { response } = await createRFC3161TokenFixtureFromRequest(request, { form: "response" });
    const [timestamp] = await extractTimestamps(await session.embedTimestampToken(response));
    if (!timestamp) throw new Error("no timestamp");
    return timestamp;
}

const metadata = {
    signatureSize: 9000,
    reason: "Archive",
    location: "Helsinki",
    contactInfo: "archive@example.com",
    signatureFieldName: "Seal",
    omitModificationTime: false,
};
const expected = {
    reason: "Archive",
    location: "Helsinki",
    contactInfo: "archive@example.com",
    fieldName: "Seal",
    m: expect.any(Date) as Date,
};

describe("TimestampSession takes the same options as timestampPdf", () => {
    it("reads them from the options themselves", async () => {
        const timestamp = await sign(metadata);
        expect(timestamp).toMatchObject(expected);
        expect(timestamp.contentsValueBytes).toHaveLength(9000);
    });

    it("still reads them from prepareOptions", async () => {
        const timestamp = await sign({ prepareOptions: metadata });
        expect(timestamp).toMatchObject(expected);
        expect(timestamp.contentsValueBytes).toHaveLength(9000);
    });

    it("prefers the new place", async () => {
        const timestamp = await sign({
            prepareOptions: { ...metadata, reason: "old" },
            reason: "new",
            location: undefined,
        });
        expect(timestamp).toMatchObject({ ...expected, reason: "new" });
    });

    it.each([
        ["the options", { signatureSize: -1 }],
        ["prepareOptions", { prepareOptions: { signatureSize: -1 } }],
    ])("refuses an impossible size in %s at once", (_, options) => {
        expect(() => new TimestampSession(pdf, options)).toThrow(
            expect.objectContaining({ code: "INVALID_ARGUMENT" }) as Error
        );
    });

    it("returns the request and its nonce, like createTimestampRequest", async () => {
        const fromSession = await new TimestampSession(pdf).createTimestampRequest();
        const standalone = await createTimestampRequest(pdf);
        expect(Object.keys(fromSession).sort()).toEqual(Object.keys(standalone).sort());
        expect(fromSession.request).toBeInstanceOf(Uint8Array);
        expect(fromSession.nonce).toHaveLength(8);
        expect(Buffer.from(fromSession.request).includes(fromSession.nonce)).toBe(true);
    });

    it("does not let the caller change the nonce that the response is checked against", async () => {
        const session = new TimestampSession(pdf);
        const { request, nonce } = await session.createTimestampRequest();
        const { response } = await createRFC3161TokenFixtureFromRequest(request, {
            form: "response",
        });
        nonce.fill(0);
        await expect(session.embedTimestampToken(response)).resolves.toBeInstanceOf(Uint8Array);
    });
});
