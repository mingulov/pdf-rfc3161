import { generateKeyPairSync } from "node:crypto";
import { runInNewContext } from "node:vm";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
    archiveTimestamp,
    createTimestampRequest,
    extractTimestamps,
    inspectPdfTimestamps,
    timestampPdf,
    timestampPdfMultiple,
    TimestampSession,
    verifyPdfTimestamps,
    verifyTimestamp,
    type HashAlgorithm,
    type TimestampOptions,
} from "pdf-rfc3161";
import { addDSS, getDSSInfo } from "pdf-rfc3161/internals";
import { loadPdfDocument } from "../../../core/src/pdf/load.js";
import {
    parseTimestampToken,
    verifyTimestampCmsSignature,
} from "../../../core/src/tsa/token-validation.js";
import {
    createRFC3161TokenFixture,
    createRFC3161TokenFixtureFromRequest,
} from "../fixtures/rfc3161-token.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

const tsa = { url: "https://timestamp.mock.test/", retry: 0 };

const answer = async (request: Uint8Array) =>
    (await createRFC3161TokenFixtureFromRequest(request, { form: "response" })).response;

const fetchMock = vi.fn(
    async (_url: unknown, init?: RequestInit) =>
        new Response((await answer(new Uint8Array(init?.body as ArrayBuffer))).slice(), {
            headers: { "content-type": "application/timestamp-reply" },
        })
);

let pdf: Uint8Array;
let signed: Uint8Array;

beforeAll(async () => {
    vi.stubGlobal("fetch", fetchMock);
    pdf = await makeInput(false);
    signed = (await timestampPdf({ pdf, tsa, enableLTV: false })).pdf;
});
beforeEach(() => {
    fetchMock.mockClear();
    vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

/** Every function that takes a PDF. */
const functions: Record<string, (pdf: Uint8Array | ArrayBuffer) => Promise<unknown>> = {
    timestampPdf: (pdf) => timestampPdf({ pdf, tsa, enableLTV: false }),
    timestampPdfMultiple: (pdf) => timestampPdfMultiple({ pdf, tsaList: [tsa], enableLTV: false }),
    archiveTimestamp: (pdf) => archiveTimestamp({ pdf, tsa }),
    TimestampSession: async (pdf) => {
        const session = new TimestampSession(pdf);
        const response = await answer((await session.createTimestampRequest()).request);
        return session.embedTimestampToken(new Uint8Array(response).buffer);
    },
    extractTimestamps,
    verifyPdfTimestamps,
    inspectPdfTimestamps: async (pdf) => (await inspectPdfTimestamps(pdf)).timestamps,
    verifyTimestamp: async (pdf) => {
        const [timestamp] = await extractTimestamps(signed);
        if (!timestamp) throw new Error("no timestamp");
        return [await verifyTimestamp(timestamp, { pdf })];
    },
    getDSSInfo,
    addDSS: (pdf) => addDSS(pdf, { certificates: [], crls: [], ocspResponses: [] }),
};
const reading = [
    "extractTimestamps",
    "verifyPdfTimestamps",
    "inspectPdfTimestamps",
    "verifyTimestamp",
];

describe("bytes from the caller", () => {
    it.each(Object.entries(functions))("%s accepts an ArrayBuffer", async (name, call) => {
        const result = await call(new Uint8Array(signed).buffer);
        if (reading.includes(name)) expect(result).toHaveLength(1);
        if (name.startsWith("verify")) expect(result).toMatchObject([{ verified: true }]);
    });

    it("accepts bytes from another realm, such as a test environment or an iframe", async () => {
        const foreign = runInNewContext("Uint8Array.from(bytes)", {
            bytes: [...signed],
        }) as Uint8Array;
        expect(foreign).not.toBeInstanceOf(Uint8Array);
        await expect(verifyPdfTimestamps(foreign)).resolves.toMatchObject([{ verified: true }]);
    });

    it("reads only the visible part of a larger buffer", async () => {
        const padded = new Uint8Array(signed.length + 20);
        padded.set(signed, 10);
        const view = padded.subarray(10, 10 + signed.length);
        await expect(verifyPdfTimestamps(view)).resolves.toMatchObject([
            { verified: true, coversWholeDocument: true },
        ]);
    });

    const refusing = Object.entries(functions).filter(([name]) => name !== "verifyTimestamp");
    describe.each(refusing)("%s refuses", (_, call) => {
        it.each([
            ["a file name", "document.pdf", "a string"],
            ["nothing", undefined, "undefined"],
            ["null", null, "null"],
            ["an array", [0x25, 0x50], "an array"],
            ["an object", { data: [] }, "an object"],
        ])("%s", async (_, value, description) => {
            await expect(
                (async () => call(value as unknown as Uint8Array))()
            ).rejects.toMatchObject({
                code: "INVALID_ARGUMENT",
                message: `pdf must be a Uint8Array or an ArrayBuffer, not ${description}`,
            });
            expect(fetchMock).not.toHaveBeenCalled();
        });
    });

    it("verifyTimestamp reports a PDF of the wrong type in its result", async () => {
        const [timestamp] = await extractTimestamps(signed);
        if (!timestamp) throw new Error("no timestamp");
        const document = "document.pdf" as unknown as Uint8Array;
        await expect(verifyTimestamp(timestamp, { pdf: document })).resolves.toMatchObject({
            verified: false,
            verificationErrorCode: "INVALID_ARGUMENT",
            verificationError: "pdf must be a Uint8Array or an ArrayBuffer, not a string",
        });
    });

    it("refuses a response of the wrong type", async () => {
        const session = new TimestampSession(pdf);
        await session.createTimestampRequest();
        const response = new Response("x") as unknown as Uint8Array;
        for (const call of [
            () => session.embedTimestampToken(response),
            () => session.addLTVData(response),
        ]) {
            await expect(call()).rejects.toMatchObject({
                code: "INVALID_ARGUMENT",
                message: "response must be a Uint8Array or an ArrayBuffer, not an object",
            });
        }
    });

    // Without a length, the parser searched for the end of the file forever.
    it("the loader refuses objects without a length", async () => {
        await expect(
            loadPdfDocument({ data: [] } as unknown as Uint8Array, { ignoreEncryption: false })
        ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    });

    it("refuses to hash text", async () => {
        await expect(createTimestampRequest("text" as unknown as Uint8Array)).rejects.toMatchObject(
            {
                code: "INVALID_ARGUMENT",
            }
        );
    });
});

describe("missing or misplaced options", () => {
    const call = timestampPdf as (options?: unknown) => Promise<unknown>;
    const callMultiple = timestampPdfMultiple as (options?: unknown) => Promise<unknown>;

    it.each<[string, () => Promise<unknown>, string]>([
        ["no options", () => call(), "options"],
        ["a PDF instead of the options", () => call(pdf), "pdf"],
        ["no TSA", () => call({ pdf }), "tsa"],
        ["only the address of the TSA", () => call({ pdf, tsa: tsa.url }), "tsa"],
        ["a TSA without an address", () => call({ pdf, tsa: {} }), "tsa"],
        ["no list of TSAs", () => callMultiple({ pdf }), "tsaList"],
        ["one TSA instead of a list", () => callMultiple({ pdf, tsaList: tsa }), "tsaList"],
        ["an empty list", () => callMultiple({ pdf, tsaList: [] }), "At least one TSA"],
        ["archiving without options", () => (archiveTimestamp as typeof call)(), "options"],
        ["archiving without a TSA", () => (archiveTimestamp as typeof call)({ pdf }), "tsa"],
    ])("%s", async (_, run, message) => {
        await expect(run()).rejects.toMatchObject({
            code: "INVALID_ARGUMENT",
            message: expect.stringContaining(message) as string,
        });
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it.each([
        ["Bad Name", "secret"],
        ["", "secret"],
        ["Authorization", "Bearer secret\nX-Other: 1"],
        ["Authorization", "Bearer secret\u20ac"],
        ["Authorization", undefined],
    ])(
        "refuses the header %j: %j without a request, and does not repeat it",
        async (name, value) => {
            const headers = { "X-Good": "1", [name]: value } as Record<string, string>;
            const error = await timestampPdf({ pdf, tsa: { ...tsa, headers } }).catch(
                (reason: unknown) => reason
            );
            expect(error).toMatchObject({
                code: "INVALID_ARGUMENT",
                message: expect.stringContaining("tsa.headers") as string,
            });
            expect(String(error)).not.toContain("secret");
            expect(fetchMock).not.toHaveBeenCalled();
        }
    );

    it.each(["gold", "", "1", "1.2.", "3.1.2", "1.02.3"])(
        "refuses the policy %j without a request",
        async (policy) => {
            await expect(timestampPdf({ pdf, tsa: { ...tsa, policy } })).rejects.toMatchObject({
                code: "INVALID_ARGUMENT",
                message: expect.stringContaining("tsa.policy") as string,
            });
            await expect(createTimestampRequest(pdf, { policy })).rejects.toMatchObject({
                code: "INVALID_ARGUMENT",
            });
            expect(fetchMock).not.toHaveBeenCalled();
        }
    );

    it("names the supported hash algorithms", async () => {
        const hashAlgorithm = "SHA256" as HashAlgorithm;
        const options: TimestampOptions = { pdf, tsa: { ...tsa, hashAlgorithm } };
        for (const run of [
            () => timestampPdf(options),
            () => timestampPdf({ pdf, tsa, fallbackTsas: [options.tsa] }),
            () => new TimestampSession(pdf, { hashAlgorithm }).createTimestampRequest(),
            () => createTimestampRequest(pdf, { hashAlgorithm }),
        ]) {
            await expect(run()).rejects.toMatchObject({
                code: "UNSUPPORTED_ALGORITHM",
                message:
                    'Unsupported hash algorithm: SHA256. Use "SHA-256", "SHA-384" or "SHA-512"',
            });
        }
        expect(fetchMock).not.toHaveBeenCalled();
    });
});

describe("a page without Web Crypto", () => {
    // Browsers hide crypto.subtle from pages that are loaded over plain HTTP.
    it.each(
        Object.entries(functions)
            .slice(0, 8)
            .filter(([name]) => name !== "extractTimestamps")
    )("%s says what is missing instead of reporting a bad document", async (_, call) => {
        const getRandomValues = crypto.getRandomValues.bind(crypto);
        vi.stubGlobal("crypto", { getRandomValues });
        await expect(call(signed)).rejects.toMatchObject({
            code: "STATE_ERROR",
            message: expect.stringMatching(/crypto\.subtle.*HTTPS/) as string,
        });
        expect(fetchMock).not.toHaveBeenCalled();
    });
});

describe("reasons that used to be lost", () => {
    it("keeps the cause of an unreadable PDF", async () => {
        const error: unknown = await extractTimestamps(Uint8Array.of(1, 2, 3)).catch(
            (reason: unknown) => reason
        );
        expect(error).toMatchObject({ code: "PDF_ERROR" });
        expect((error as Error).cause).toBeInstanceOf(Error);
    });

    it.each([
        ["brainpoolP256r1", "brainpoolP256r1"],
        ["secp256k1", "1.3.132.0.10"],
    ])("names the elliptic curve %s that Web Crypto does not support", async (namedCurve, name) => {
        const { rawToken } = await createRFC3161TokenFixture();
        const { signedData, signerInfo } = parseTimestampToken(rawToken);
        const certificate = signedData.certificates?.[0] as pkijs.Certificate;
        const { publicKey } = generateKeyPairSync("ec", { namedCurve });
        const key = asn1js.fromBER(publicKey.export({ format: "der", type: "spki" }));
        certificate.subjectPublicKeyInfo = new pkijs.PublicKeyInfo({ schema: key.result });
        signerInfo.signatureAlgorithm = new pkijs.AlgorithmIdentifier({
            algorithmId: "1.2.840.10045.4.3.2",
        });

        await expect(
            verifyTimestampCmsSignature(signedData, signerInfo, certificate)
        ).rejects.toMatchObject({
            code: "UNSUPPORTED_ALGORITHM",
            message: expect.stringContaining(name) as string,
        });
    });
});
