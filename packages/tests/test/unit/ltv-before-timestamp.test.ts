/**
 * Adobe Acrobat reports a document timestamp as invalid ("document modified")
 * when anything follows it, including the DSS that carries its LTV data. pyHanko,
 * qpdf and this library's own verifier accept such files, so these tests pin the
 * structure instead: the last timestamp covers the whole file, DSS included.
 * See docs/superpowers/specs/2026-12-17-ltv-before-timestamp-design.md.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    archiveTimestamp,
    extractTimestamps,
    timestampPdf,
    timestampPdfMultiple,
    verifyTimestamp,
} from "../../../core/src/index.js";
import * as ltv from "../../../core/src/pdf/ltv.js";
import {
    createRFC3161TokenFixtureFromRequest,
    type RFC3161TokenFixtureOptions,
} from "../fixtures/rfc3161-token.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

const tsa = { url: "https://timestamp.mock.test", retry: 0 };
const otherTsa = { url: "https://second-timestamp.mock.test", retry: 0 };
const OCSP = Uint8Array.of(0x30, 0x03, 0x0a, 0x01, 0x00);

type Answer = RFC3161TokenFixtureOptions | "http-500" | "garbage";
let answers: Answer[];
/** Runs while the first request is pending, like a caller that reuses its buffers. */
let duringFirstRequest: (() => void) | undefined;
let requestedUrls: string[];
let requestHeaders: Headers[];

/** Every answer is served once, in order; later requests get a valid token. */
async function answerTsaRequest(url: string | URL | Request, init?: RequestInit) {
    if (!(init?.body instanceof ArrayBuffer)) throw new Error("Expected a TSA request");
    requestedUrls.push(url instanceof Request ? url.url : url.toString());
    requestHeaders.push(new Headers(init.headers));
    duringFirstRequest?.();
    duringFirstRequest = undefined;
    const answer = answers.shift() ?? {};
    if (answer === "http-500") return new Response("busy", { status: 500 });
    const headers = { "content-type": "application/timestamp-reply" };
    if (answer === "garbage") return new Response(Uint8Array.of(1, 2, 3), { headers });
    const fixture = await createRFC3161TokenFixtureFromRequest(new Uint8Array(init.body), {
        ...answer,
        form: "response",
    });
    return new Response(new Uint8Array(fixture.response).buffer, { headers });
}

async function expectSealed(pdf: Uint8Array, count: number): Promise<void> {
    const timestamps = await extractTimestamps(pdf);
    expect(timestamps).toHaveLength(count);
    for (const timestamp of timestamps) {
        const result = await verifyTimestamp(timestamp, { pdf, trustStore: null });
        expect(result.verificationError).toBeUndefined();
        expect(result.verified).toBe(true);
    }
    const ends = timestamps.map(({ byteRange }) => byteRange[2] + byteRange[3]);
    expect(Math.max(...ends)).toBe(pdf.length);
}

const startsWith = (pdf: Uint8Array, prefix: Uint8Array): boolean =>
    Buffer.compare(pdf.subarray(0, prefix.length), prefix) === 0;

beforeEach(() => {
    answers = [];
    requestedUrls = [];
    requestHeaders = [];
    duringFirstRequest = undefined;
    vi.stubGlobal("fetch", vi.fn(answerTsaRequest));
});
afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});

describe("LTV data is written before the last timestamp", () => {
    it.each([
        ["cross-reference streams", true],
        ["a classic table", false],
    ])("for a PDF with %s", async (_: string, streams: boolean) => {
        const pdf = await makeInput(streams);
        const result = await timestampPdf({ pdf, tsa, enableLTV: true });

        await expectSealed(result.pdf, 1);
        expect(startsWith(result.pdf, pdf)).toBe(true);
        expect((await ltv.getDSSInfo(result.pdf))?.certs).toBeGreaterThan(0);
        expect(result.ltvData?.certificates.length).toBeGreaterThan(0);
        expect(result.ltvErrors).toBeUndefined();
        expect(requestedUrls).toHaveLength(2);

        const [embedded] = await extractTimestamps(result.pdf);
        expect(embedded?.info.messageDigest).toBe(result.timestamp.messageDigest);
    });

    // Some TSAs charge for every request.
    it.each([
        ["by default", {}],
        ["when LTV is off", { enableLTV: false }],
        ["when LTV is off, but revocationData is given", { enableLTV: false, revocationData: {} }],
    ])("sends one request and adds no DSS %s", async (_, options) => {
        const result = await timestampPdf({ pdf: await makeInput(true), tsa, ...options });

        await expectSealed(result.pdf, 1);
        expect(await ltv.getDSSInfo(result.pdf)).toBeNull();
        expect(result).not.toHaveProperty("ltvData");
        expect(result).not.toHaveProperty("ltvErrors");
        expect(requestedUrls).toHaveLength(1);
    });

    it("sizes an optimized placeholder from the first response", async () => {
        const pdf = await makeInput(true);
        const plain = await timestampPdf({ pdf, tsa, enableLTV: true });
        requestedUrls = [];
        const result = await timestampPdf({
            pdf,
            tsa,
            enableLTV: true,
            optimizePlaceholder: true,
        });

        await expectSealed(result.pdf, 1);
        expect(result.pdf.length).toBeLessThan(plain.pdf.length);
        expect(requestedUrls).toHaveLength(2);
    });

    it("still signs when the size probe fails", async () => {
        answers = ["http-500"];
        const result = await timestampPdf({
            pdf: await makeInput(true),
            tsa,
            enableLTV: false,
            optimizePlaceholder: true,
        });

        await expectSealed(result.pdf, 1);
        expect(requestedUrls).toHaveLength(2);
    });

    it("grows a too-small placeholder once, not once per signing", async () => {
        const result = await timestampPdf({
            pdf: await makeInput(true),
            tsa,
            enableLTV: true,
            signatureSize: 64,
        });

        await expectSealed(result.pdf, 1);
        expect(requestedUrls).toHaveLength(3);
    });

    it("needs one request when the caller supplies the LTV data", async () => {
        const collect = vi.spyOn(ltv, "completeLTVData");
        const result = await timestampPdf({
            pdf: await makeInput(true),
            tsa,
            revocationData: { ocspResponses: [OCSP] },
        });

        await expectSealed(result.pdf, 1);
        expect(await ltv.getDSSInfo(result.pdf)).toMatchObject({ certs: 0, ocsps: 1 });
        expect(result.ltvData).toEqual({ certificates: [], crls: [], ocspResponses: [OCSP] });
        expect(collect).not.toHaveBeenCalled();
        expect(requestedUrls).toHaveLength(1);
    });

    it("embeds and returns the same supplied LTV data when the caller changes it", async () => {
        const supplied = { ocspResponses: [OCSP.slice()] };
        duringFirstRequest = () => {
            supplied.ocspResponses[0]?.fill(0);
            supplied.ocspResponses.push(OCSP);
        };
        const result = await timestampPdf({
            pdf: await makeInput(true),
            tsa,
            revocationData: supplied,
        });

        expect(result.ltvData?.ocspResponses).toEqual([OCSP]);
        expect((await ltv.getDSSInfo(result.pdf))?.ocsps).toBe(1);
    });

    it("adds no DSS for empty supplied LTV data and says so", async () => {
        const result = await timestampPdf({
            pdf: await makeInput(true),
            tsa,
            revocationData: {},
        });

        await expectSealed(result.pdf, 1);
        expect(await ltv.getDSSInfo(result.pdf)).toBeNull();
        expect(result.ltvData).toBeUndefined();
        expect(result.ltvErrors).toEqual(["LTV data was not embedded: revocationData is empty"]);
    });

    it("rejects an invalid signatureSize before parsing the PDF", async () => {
        await expect(
            timestampPdf({
                pdf: Uint8Array.of(1, 2, 3),
                tsa,
                signatureSize: -1,
                revocationData: { ocspResponses: [OCSP] },
            })
        ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    });

    it("accepts a document exactly as large as maxSize", async () => {
        const pdf = await makeInput(true);
        const result = await timestampPdf({ pdf, tsa, maxSize: pdf.length, enableLTV: true });
        await expectSealed(result.pdf, 1);
    });
});

it("lets archiveTimestamp add the LTV data later", async () => {
    const { pdf } = await timestampPdf({ pdf: await makeInput(true), tsa });
    const later = await archiveTimestamp({ pdf, tsa });

    await expectSealed(later.pdf, 2);
    expect((await ltv.getDSSInfo(later.pdf))?.certs).toBeGreaterThan(0);
    expect(requestedUrls).toHaveLength(2);
});

describe("the second signing", () => {
    it("falls back to the first timestamp when the TSA is unavailable", async () => {
        answers = [{}, "http-500"];
        const result = await timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true });

        await expectSealed(result.pdf, 1);
        expect(await ltv.getDSSInfo(result.pdf)).toBeNull();
        expect(result.ltvData).toBeUndefined();
        expect(result.ltvErrors?.at(-1)).toMatch(/^LTV data was not embedded: /);
        expect(requestedUrls).toHaveLength(2);
    });

    // An answer that arrives but is wrong is a failed signing, not an outage.
    it.each<[string, Answer, string]>([
        ["a rejection", { status: 2, includeToken: false }, "TSA_ERROR"],
        ["a malformed response", "garbage", "INVALID_RESPONSE"],
        ["a token for another document", { imprint: "mismatch" }, "VERIFICATION_FAILED"],
        ["an invalid signature", { corruptSignature: true }, "VERIFICATION_FAILED"],
    ])("fails on %s", async (_: string, answer: Answer, code: string) => {
        answers = [{}, answer];
        await expect(
            timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true })
        ).rejects.toMatchObject({
            code,
        });
        expect(requestedUrls).toHaveLength(2);
    });

    it("signs the original input when the caller changes it meanwhile", async () => {
        const pdf = await makeInput(true);
        const original = pdf.slice();
        const config = { ...tsa, headers: { "x-api-key": "original" } };
        duringFirstRequest = () => {
            pdf.fill(0x20, 20);
            config.url = "https://changed.mock.test";
            config.headers["x-api-key"] = "changed";
        };
        const result = await timestampPdf({ pdf, tsa: config, enableLTV: true });

        await expectSealed(result.pdf, 1);
        expect(startsWith(result.pdf, original)).toBe(true);
        expect(requestedUrls.map((url) => new URL(url).host)).toEqual([
            "timestamp.mock.test",
            "timestamp.mock.test",
        ]);
        expect(requestHeaders.map((headers) => headers.get("x-api-key"))).toEqual([
            "original",
            "original",
        ]);
    });

    it("keeps inherited TSA settings", async () => {
        const inherited = { hashAlgorithm: "SHA-512", policy: "1.2.3.4" };
        const config = Object.assign(Object.create(inherited) as object, tsa);
        const pdf = await makeInput(true);
        const single = await timestampPdf({ pdf, tsa: config, enableLTV: true });
        const multiple = await timestampPdfMultiple({ pdf, tsaList: [config], enableLTV: true });

        for (const timestamp of [single.timestamp, ...multiple.timestamps]) {
            expect(timestamp).toMatchObject({ hashAlgorithm: "SHA-512", policy: "1.2.3.4" });
        }
    });

    it("still fails when the first signing fails", async () => {
        answers = ["http-500"];
        await expect(
            timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true })
        ).rejects.toMatchObject({
            code: "NETWORK_ERROR",
        });
        expect(requestedUrls).toHaveLength(1);
    });

    it("reports a TSA that switched its certificate", async () => {
        const dates = { notBefore: "2020-01-01T00:00:00Z", notAfter: "2035-01-01T00:00:00Z" };
        answers = [{}, { signerValidityDates: dates }];
        const result = await timestampPdf({ pdf: await makeInput(true), tsa, enableLTV: true });

        await expectSealed(result.pdf, 1);
        expect(result.ltvData).toBeDefined();
        expect(result.ltvErrors).toEqual([
            "The TSA sent other certificates with the final timestamp than those the LTV data was collected for",
        ]);
        expect(requestedUrls).toHaveLength(2);
    });
});

describe("timestampPdfMultiple", () => {
    it("asks only the last TSA twice", async () => {
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList: [tsa, otherTsa],
            enableLTV: true,
        });

        await expectSealed(result.pdf, 2);
        expect(result.timestamps).toHaveLength(2);
        expect(result.ltvData).toHaveLength(2);
        expect(result.ltvErrors).toBeUndefined();
        expect(requestedUrls.map((url) => new URL(url).host)).toEqual([
            "timestamp.mock.test",
            "second-timestamp.mock.test",
            "second-timestamp.mock.test",
        ]);
    });

    it("ends with a timestamp when the caller shortens tsaList meanwhile", async () => {
        const tsaList = [tsa, otherTsa];
        duringFirstRequest = () => {
            tsaList.pop();
        };
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList,
            enableLTV: true,
        });

        await expectSealed(result.pdf, 2);
    });

    it("reports LTV data that could not be embedded", async () => {
        answers = [{}, {}, "http-500"];
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList: [tsa, otherTsa],
            enableLTV: true,
        });

        await expectSealed(result.pdf, 2);
        expect(result.ltvData).toHaveLength(1);
        expect(result.ltvErrors?.at(-1)).toMatch(/^LTV data was not embedded: /);
    });

    it("sends one request per TSA when the caller supplies the LTV data", async () => {
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList: [tsa, otherTsa],
            revocationData: { ocspResponses: [OCSP] },
        });

        await expectSealed(result.pdf, 2);
        expect((await ltv.getDSSInfo(result.pdf))?.ocsps).toBe(1);
        expect(result.ltvData).toHaveLength(2);
        expect(requestedUrls).toHaveLength(2);
    });

    it("does not read supplied LTV data when LTV is off", async () => {
        const detached = OCSP.slice();
        structuredClone(detached.buffer, { transfer: [detached.buffer] });
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList: [tsa],
            enableLTV: false,
            revocationData: { ocspResponses: [detached] },
        });
        await expectSealed(result.pdf, 1);
    });

    it.each([
        ["by default", {}],
        ["when LTV is off", { enableLTV: false }],
    ])("sends one request per TSA %s", async (_, options) => {
        const result = await timestampPdfMultiple({
            pdf: await makeInput(true),
            tsaList: [tsa, otherTsa],
            ...options,
        });

        await expectSealed(result.pdf, 2);
        expect(result.ltvData).toBeUndefined();
        expect(requestedUrls).toHaveLength(2);
    });
});
