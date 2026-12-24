import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
    extractTimestamps,
    inspectPdfTimestamps,
    SimpleTrustStore,
    timestampPdf,
    verifyPdfTimestamps,
    verifyTimestamp,
    type ExtractedTimestamp,
    type TrustStore,
    type VerificationOptions,
} from "pdf-rfc3161";
import { parseTimestampResponse } from "../../../core/src/tsa/response.js";
import {
    createRFC3161TokenFixture,
    createRFC3161TokenFixtureFromRequest,
    type RFC3161TokenFixtureOptions,
} from "../fixtures/rfc3161-token.js";
import { makeInput } from "../utils/timestamp-fixtures.js";

/** Signs a small PDF with a new TSA; returns it with the certificates of that TSA. */
async function sign(tokenOptions: RFC3161TokenFixtureOptions = {}) {
    let signer: Uint8Array | undefined;
    let root: Uint8Array | undefined;
    vi.stubGlobal("fetch", async (_url: unknown, init?: RequestInit) => {
        const fixture = await createRFC3161TokenFixtureFromRequest(
            new Uint8Array(init?.body as ArrayBuffer),
            { ...tokenOptions, form: "response" }
        );
        signer = fixture.signerCertificate;
        root = fixture.rootCertificate;
        return new Response(fixture.response.slice(), {
            headers: { "content-type": "application/timestamp-reply" },
        });
    });
    const { pdf } = await timestampPdf({
        pdf: await makeInput(false),
        tsa: { url: "https://timestamp.mock.test/", retry: 0 },
        enableLTV: false,
    });
    if (!signer) throw new Error("the TSA was not asked");
    return { pdf, signer, root };
}

const pem = (der: Uint8Array) =>
    `-----BEGIN CERTIFICATE-----\n${Buffer.from(der)
        .toString("base64")
        .replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`;

function storeOf(...certificates: Parameters<TrustStore["verifyChain"]>[0]): SimpleTrustStore {
    const store = new SimpleTrustStore();
    for (const certificate of certificates) store.addCertificate(certificate);
    return store;
}

let selfSigned: Awaited<ReturnType<typeof sign>>;
let issued: Awaited<ReturnType<typeof sign>> & { root: Uint8Array };

beforeAll(async () => {
    selfSigned = await sign();
    const { root, ...rest } = await sign({ issuedByRoot: true });
    if (!root) throw new Error("the fixture has no root");
    issued = { ...rest, root };
    vi.unstubAllGlobals();
});
// The certificates of the fixture are valid around its time.
beforeEach(() => vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-09-01T00:00:00Z") }));
afterEach(() => vi.useRealTimers());

const verdict = async (pdf: Uint8Array, options?: VerificationOptions) => {
    const [timestamp] = await verifyPdfTimestamps(pdf, options);
    if (!timestamp) throw new Error("no timestamp");
    return timestamp;
};

describe("status of a timestamp", () => {
    it("is unchecked after reading, which is not the same as invalid", async () => {
        expect(await extractTimestamps(issued.pdf)).toMatchObject([
            { status: "unchecked", verified: false },
        ]);
        expect((await extractTimestamps(issued.pdf))[0]).not.toHaveProperty("verificationError");
    });

    it("is valid without a trust store, and trusted only with a matching one", async () => {
        expect(await verdict(issued.pdf)).toMatchObject({ status: "valid", verified: true });
        expect(await verdict(issued.pdf, { trustStore: null })).toMatchObject({ status: "valid" });
        expect(await verdict(issued.pdf, { trustStore: storeOf(issued.root) })).toMatchObject({
            status: "trusted",
            verified: true,
        });
        const { timestamps } = await inspectPdfTimestamps(issued.pdf, {
            trustStore: storeOf(issued.root),
        });
        expect(timestamps).toMatchObject([{ status: "trusted" }]);
    });

    it("is untrusted when only the trust is missing", async () => {
        expect(await verdict(issued.pdf, { trustStore: storeOf(selfSigned.signer) })).toMatchObject(
            {
                status: "untrusted",
                verified: false,
                verificationError: "Certificate chain not trusted",
                verificationErrorCode: "VERIFICATION_FAILED",
            }
        );
    });

    it("is invalid for a changed document, whatever the trust store says", async () => {
        const changed = issued.pdf.slice();
        changed[12] = (changed[12] ?? 0) ^ 1;
        for (const trustStore of [undefined, storeOf(issued.root), storeOf(selfSigned.signer)]) {
            expect(await verdict(changed, { trustStore })).toMatchObject({
                status: "invalid",
                verified: false,
                verificationError: expect.stringContaining("hash mismatch") as string,
            });
        }
    });

    it("is invalid, not untrusted, when both the certificate and the trust fail", async () => {
        const { rawToken } = await createRFC3161TokenFixture({ eku: "missing", form: "raw" });
        const [timestamp] = await extractTimestamps(issued.pdf);
        const other = { ...timestamp, token: rawToken } as ExtractedTimestamp;
        expect(await verifyTimestamp(other, { trustStore: storeOf(issued.root) })).toMatchObject({
            status: "invalid",
            verificationError: expect.stringContaining("ExtendedKeyUsage") as string,
        });
    });

    it("stays unchecked when a check could not run", async () => {
        const [timestamp] = await extractTimestamps(issued.pdf);
        if (!timestamp) throw new Error("no timestamp");
        const wrongType = "document.pdf" as unknown as Uint8Array;
        expect(await verifyTimestamp(timestamp, { pdf: wrongType })).toMatchObject({
            status: "unchecked",
            verificationErrorCode: "INVALID_ARGUMENT",
        });
        const withoutHistory: TrustStore = { verifyChain: () => Promise.resolve(true) };
        expect(
            await verdict(issued.pdf, {
                trustStore: withoutHistory,
                chainValidationTime: "genTime",
            })
        ).toMatchObject({ status: "unchecked", verificationErrorCode: "INVALID_ARGUMENT" });
    });

    it("forgets the status of an earlier check", async () => {
        const trusted = await verdict(issued.pdf, { trustStore: storeOf(issued.root) });
        expect(await verifyTimestamp(trusted)).toMatchObject({ status: "valid" });
    });
});

describe("trusted certificates", () => {
    const text = (value: string) => new TextEncoder().encode(value);
    const variants: [
        string,
        (root: Uint8Array) => Parameters<SimpleTrustStore["addCertificate"]>[0],
    ][] = [
        ["DER", (root) => root],
        ["an ArrayBuffer with DER", (root) => new Uint8Array(root).buffer],
        ["PEM text", (root) => pem(root)],
        ["a PEM file", (root) => text(pem(root))],
        [
            "a PEM file with comments and several certificates",
            (root) => text(`# My CAs\n\n${pem(selfSigned.signer)}\nSubject: root\n${pem(root)}`),
        ],
        [
            "a parsed certificate",
            (root) =>
                new pkijs.Certificate({
                    schema: asn1js.fromBER(new Uint8Array(root).buffer).result,
                }),
        ],
    ];
    it.each(variants)("are read from %s", async (_, make) => {
        const store = new SimpleTrustStore();
        store.addCertificate(make(issued.root));
        expect(await verdict(issued.pdf, { trustStore: store })).toMatchObject({
            status: "trusted",
        });
    });

    it.each<[string, unknown]>([
        ["a file name", "roots.pem"],
        ["an empty file", new Uint8Array()],
        ["a damaged PEM file", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"],
        ["a number", 5],
        ["nothing", undefined],
    ])("are refused when the caller passes %s", (_, value) => {
        const store = new SimpleTrustStore();
        expect(() => store.addCertificate(value as Uint8Array)).toThrow(
            expect.objectContaining({ code: "INVALID_ARGUMENT" }) as Error
        );
    });

    it("refuses a file with one damaged certificate instead of leaving it out", () => {
        const damaged = pem(issued.root).replace(/\n.{64}\n/, "\n");
        expect(() => new SimpleTrustStore().addCertificate(pem(issued.root) + damaged)).toThrow(
            expect.objectContaining({ code: "INVALID_ARGUMENT" }) as Error
        );
    });

    it("may be a self-signed TSA certificate without the CA flag", async () => {
        const trustStore = storeOf(selfSigned.signer);
        expect(await verdict(selfSigned.pdf, { trustStore })).toMatchObject({ status: "trusted" });
    });

    it("must still be valid at the time of the check", async () => {
        const trustStore = storeOf(selfSigned.signer);
        vi.setSystemTime(new Date("2126-01-01T00:00:00Z"));
        expect(await verdict(selfSigned.pdf, { trustStore })).toMatchObject({
            status: "untrusted",
        });
        expect(
            await verdict(selfSigned.pdf, { trustStore, chainValidationTime: "genTime" })
        ).toMatchObject({ status: "trusted" });
    });

    it("needs no addCertificate in a store of the caller", async () => {
        const trustStore: TrustStore = { verifyChain: () => Promise.resolve(true) };
        expect(await verdict(issued.pdf, { trustStore })).toMatchObject({ status: "trusted" });
    });
});

describe("the hash that identifies the signing certificate", () => {
    it.each([
        { ess: "v2", usesESSCertIDv2: true, certIdHashAlgorithm: "SHA-256" },
        { ess: "v1", usesESSCertIDv2: false, certIdHashAlgorithm: "SHA-1" },
        { ess: "both", usesESSCertIDv2: true, certIdHashAlgorithm: "SHA-256" },
        { ess: "missing", usesESSCertIDv2: undefined, certIdHashAlgorithm: undefined },
    ] as const)("is the same everywhere for ESS $ess", async ({ ess, ...expected }) => {
        const { response } = await createRFC3161TokenFixture({ ess, form: "response" });
        expect(parseTimestampResponse(response).info).toMatchObject(
            Object.fromEntries(Object.entries(expected).filter(([, value]) => value !== undefined))
        );

        // Such a token is refused when signing.
        if (ess === "missing") return;
        const { pdf } = await sign({ ess });
        const [read] = await extractTimestamps(pdf);
        const verified = await verdict(pdf);
        for (const info of [read?.info, verified.info]) {
            expect(info?.usesESSCertIDv2).toBe(expected.usesESSCertIDv2);
            expect(info?.certIdHashAlgorithm).toBe(expected.certIdHashAlgorithm);
        }
    });
});
