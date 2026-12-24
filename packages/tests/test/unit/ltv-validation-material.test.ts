import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { completeLTVData } from "../../../core/src/pdf/ltv.js";
import { getCRLDistributionPoints } from "../../../core/src/pki/crl-utils.js";
import { createOCSPRequest, getOCSPURI } from "../../../core/src/pki/ocsp-utils.js";
import {
    createCrlCandidate,
    createOcspResponseCandidate,
} from "../fixtures/revocation-material.js";
import { generateRSAKeyPair, importKeyForCertificate } from "../utils/crypto.js";
import { getLogger, setLogger } from "../../../core/src/utils/logger.js";
import { DefaultFetcher, MockFetcher } from "pdf-rfc3161/advanced";

vi.mock(
    "../../../core/src/pki/ocsp-utils.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => ({
        ...(await importOriginal<typeof import("../../../core/src/pki/ocsp-utils.js")>()),
        getOCSPURI: vi.fn(),
    })
);

vi.mock(
    "../../../core/src/pki/crl-utils.js",
    async (importOriginal: <T = unknown>() => Promise<T>) => ({
        ...(await importOriginal<typeof import("../../../core/src/pki/crl-utils.js")>()),
        getCRLDistributionPoints: vi.fn(),
    })
);

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
    return bytes.slice().buffer;
}

function parseCertificate(bytes: Uint8Array): pkijs.Certificate {
    const asn1 = asn1js.fromBER(toArrayBuffer(bytes));
    if (asn1.offset === -1) throw new Error("fixture certificate is not DER");
    return new pkijs.Certificate({ schema: asn1.result });
}

function certIdKeyHash(request: Uint8Array): string {
    const asn1 = asn1js.fromBER(toArrayBuffer(request));
    if (asn1.offset === -1) throw new Error("captured OCSP request is not DER");
    const parsed = new pkijs.OCSPRequest({ schema: asn1.result });
    const first = parsed.tbsRequest.requestList[0];
    if (!first) throw new Error("captured OCSP request has no requests");
    return Buffer.from(first.reqCert.issuerKeyHash.valueBlock.valueHexView).toString("hex");
}

async function certificatePair(): Promise<Uint8Array[]> {
    // Real issuance: LTV OCSP collection binds requests to signature-verified
    // issuers, so the pair must verify, not merely share a subject name.
    const caKeys = await generateRSAKeyPair();
    const leafKeys = await generateRSAKeyPair();
    const leaf = await chainCertificateBytes({
        subject: "LTV Test Leaf",
        issuerName: "LTV Test CA",
        serial: 11001,
        keys: leafKeys,
        signerKeys: caKeys,
    });
    const ca = await chainCertificateBytes({
        subject: "LTV Test CA",
        serial: 11002,
        keys: caKeys,
    });
    return [leaf, ca];
}

function sequenceContents(bytes: Uint8Array): Uint8Array {
    if (bytes[0] !== 0x30) throw new Error("test fixture must be a sequence");

    const firstLength = bytes[1];
    if (firstLength === undefined) throw new Error("test fixture sequence has no length");
    if (firstLength < 0x80) return bytes.slice(2);

    const lengthOctets = firstLength & 0x7f;
    if (lengthOctets === 0 || bytes.length < 2 + lengthOctets) {
        throw new Error("test fixture sequence has an invalid length");
    }
    return bytes.slice(2 + lengthOctets);
}

function indefiniteLengthSequence(bytes: Uint8Array): Uint8Array {
    return Uint8Array.of(0x30, 0x80, ...sequenceContents(bytes), 0x00, 0x00);
}

function nonMinimalLengthSequence(bytes: Uint8Array): Uint8Array {
    const firstLength = bytes[1];
    if (firstLength === undefined) throw new Error("test fixture sequence has no length");
    const contents = sequenceContents(bytes);
    if (firstLength < 0x80) return Uint8Array.of(0x30, 0x81, firstLength, ...contents);

    const lengthOctets = firstLength & 0x7f;
    return Uint8Array.of(
        0x30,
        firstLength + 1,
        0x00,
        ...bytes.slice(2, 2 + lengthOctets),
        ...contents
    );
}

function derSequence(contents: Uint8Array): Uint8Array {
    if (contents.length < 0x80) return Uint8Array.of(0x30, contents.length, ...contents);

    const lengthOctets: number[] = [];
    for (let length = contents.length; length > 0; length = Math.floor(length / 0x100)) {
        lengthOctets.unshift(length & 0xff);
    }
    return Uint8Array.of(0x30, 0x80 | lengthOctets.length, ...lengthOctets, ...contents);
}

function tlvLength(bytes: Uint8Array): number {
    const firstLength = bytes[1];
    if (firstLength === undefined) throw new Error("test fixture TLV has no length");
    if (firstLength < 0x80) return 2 + firstLength;

    const lengthOctets = firstLength & 0x7f;
    let length = 0;
    for (let index = 0; index < lengthOctets; index++) {
        const octet = bytes[2 + index];
        if (octet === undefined) throw new Error("test fixture TLV length is truncated");
        length = length * 0x100 + octet;
    }
    return 2 + lengthOctets + length;
}

function canonicalOuterWithIndefiniteFirstChild(bytes: Uint8Array): Uint8Array {
    const contents = sequenceContents(bytes);
    const childLength = tlvLength(contents);
    return derSequence(
        Uint8Array.of(
            ...indefiniteLengthSequence(contents.slice(0, childLength)),
            ...contents.slice(childLength)
        )
    );
}

function outerSequenceWithExtraNull(bytes: Uint8Array): Uint8Array {
    return derSequence(Uint8Array.of(...sequenceContents(bytes), 0x05, 0x00));
}

function nonMinimalOcspStatus(bytes: Uint8Array): Uint8Array {
    const parsed = asn1js.fromBER(toArrayBuffer(bytes));
    if (parsed.offset !== bytes.length || !(parsed.result instanceof asn1js.Sequence)) {
        throw new Error("test fixture must be a complete OCSPResponse sequence");
    }
    const responseStatus = parsed.result.valueBlock.value[0];
    if (!(responseStatus instanceof asn1js.Enumerated)) {
        throw new Error("test fixture OCSPResponse must begin with ENUMERATED status");
    }
    responseStatus.valueBlock.valueHexView = Uint8Array.of(0x00, 0x00);
    return new Uint8Array(parsed.result.toBER(false));
}

function ocspResponseWithStatusContent(bytes: Uint8Array, statusContent: Uint8Array): Uint8Array {
    const parsed = asn1js.fromBER(toArrayBuffer(bytes));
    if (parsed.offset !== bytes.length || !(parsed.result instanceof asn1js.Sequence)) {
        throw new Error("test fixture must be a complete OCSPResponse sequence");
    }
    const responseStatus = parsed.result.valueBlock.value[0];
    if (!(responseStatus instanceof asn1js.Enumerated)) {
        throw new Error("test fixture OCSPResponse must begin with ENUMERATED status");
    }
    responseStatus.valueBlock.valueHexView = statusContent;
    return new Uint8Array(parsed.result.toBER(false));
}

function firstInteger(value: asn1js.BaseBlock): asn1js.Integer | undefined {
    if (value instanceof asn1js.Integer) return value;
    if (value instanceof asn1js.Constructed) {
        for (const child of value.valueBlock.value) {
            const found = firstInteger(child);
            if (found) return found;
        }
    }
    return undefined;
}

function nonMinimalFirstInteger(bytes: Uint8Array): Uint8Array {
    const parsed = asn1js.fromBER(toArrayBuffer(bytes));
    if (parsed.offset !== bytes.length) throw new Error("test fixture must be complete DER");
    const integer = firstInteger(parsed.result);
    if (!integer) throw new Error("test fixture must contain an INTEGER");
    integer.valueBlock.valueHexView = Uint8Array.of(0x00, 0x01);
    return new Uint8Array(parsed.result.toBER(false));
}

describe("network LTV validation material", () => {
    // An attempt that failed is only logged when another one supplied the data.
    let logged: string[];
    const previousLogger = getLogger();

    beforeEach(() => {
        vi.clearAllMocks();
        logged = [];
        setLogger({ ...previousLogger, warn: (message: string) => void logged.push(message) });
    });
    afterEach(() => setLogger(previousLogger));

    it("skips malformed OCSP bytes and falls back to a structurally complete CRL candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    ocspFetcher: async () => Uint8Array.of(0x30, 0x01),
                    crlFetcher: async () => crl,
                },
            }
        );

        expect(result.data.ocspResponses).toEqual([]);
        expect(result.data.crls).toEqual([crl]);
        expect(logged.join()).toMatch(/^OCSP response for certificate "LTV Test Leaf"/);
        expect(result.errors).toEqual([]);
    });

    it("does not accept a non-good OCSP response and uses the CRL fallback", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    ocspFetcher: async () => createOcspResponseCandidate("revoked"),
                    crlFetcher: async () => crl,
                },
            }
        );

        expect(result.data.ocspResponses).toEqual([]);
        expect(result.data.crls).toEqual([crl]);
        expect(result.errors.join(" ")).toContain("not good");
    });

    for (const status of ["good-constructed", "good-nonempty"] as const) {
        it(`rejects malformed ${status} OCSP CertStatus and uses the CRL fallback`, async () => {
            vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
            vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
            const crl = createCrlCandidate();

            const result = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: async () => createOcspResponseCandidate(status),
                        crlFetcher: async () => crl,
                    },
                }
            );

            expect(result.data.ocspResponses).toEqual([]);
            expect(result.data.crls).toEqual([crl]);
            expect(logged.join()).toMatch(/^OCSP response for certificate "LTV Test Leaf"/);
            expect(result.errors).toEqual([]);
        });
    }

    for (const [description, transform] of [
        ["indefinite-length", indefiniteLengthSequence],
        ["non-minimal-length", nonMinimalLengthSequence],
    ] as const) {
        it(`rejects a ${description} OCSP response and uses the CRL fallback`, async () => {
            vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
            vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
            const crl = createCrlCandidate();

            const result = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: async () => transform(createOcspResponseCandidate("good")),
                        crlFetcher: async () => crl,
                    },
                }
            );

            expect(result.data.ocspResponses).toEqual([]);
            expect(result.data.crls).toEqual([crl]);
            expect(logged.join()).toMatch(/^OCSP response for certificate "LTV Test Leaf"/);
        expect(result.errors).toEqual([]);
        });
    }

    it("rejects an OCSP response with canonical outer DER and indefinite ResponseData", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    ocspFetcher: async () =>
                        createOcspResponseCandidate("good", canonicalOuterWithIndefiniteFirstChild),
                    crlFetcher: async () => crl,
                },
            }
        );

        expect(result.data.ocspResponses).toEqual([]);
        expect(result.data.crls).toEqual([crl]);
        expect(logged.join()).toMatch(/indefinite-length/i);
    });

    it("rejects a canonically framed OCSP response with an extra outer value and uses the CRL fallback", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    ocspFetcher: async () =>
                        outerSequenceWithExtraNull(createOcspResponseCandidate("good")),
                    crlFetcher: async () => crl,
                },
            }
        );

        expect(result.data.ocspResponses).toEqual([]);
        expect(result.data.crls).toEqual([crl]);
        expect(logged.join()).toMatch(/^OCSP response for certificate "LTV Test Leaf"/);
        expect(result.errors).toEqual([]);
    });

    for (const [description, response] of [
        [
            "outer response status ENUMERATED",
            () => nonMinimalOcspStatus(createOcspResponseCandidate("good")),
        ],
        [
            "nested CertID serial number INTEGER",
            () => createOcspResponseCandidate("good", nonMinimalFirstInteger),
        ],
    ] as const) {
        it(`rejects a non-minimal ${description} value and uses the CRL fallback`, async () => {
            vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
            vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
            const crl = createCrlCandidate();

            const result = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: async () => response(),
                        crlFetcher: async () => crl,
                    },
                }
            );

            expect(result.data.ocspResponses).toEqual([]);
            expect(result.data.crls).toEqual([crl]);
            expect(logged.join()).toMatch(/non-minimal.*(INTEGER|ENUMERATED)/i);
        });
    }

    for (const [description, statusContent] of [
        ["canonical large positive", Uint8Array.of(0x00, 0x80, 0x00, 0x00)],
        ["negative", Uint8Array.of(0xff)],
        ["undefined", Uint8Array.of(0x07)],
        ["canonical multi-byte", Uint8Array.of(0x00, 0x80)],
    ] as const) {
        it(`rejects a ${description} responseStatus and uses the CRL fallback`, async () => {
            vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
            vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
            const crl = createCrlCandidate();

            const result = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: async () =>
                            ocspResponseWithStatusContent(
                                createOcspResponseCandidate("good"),
                                statusContent
                            ),
                        crlFetcher: async () => crl,
                    },
                }
            );

            expect(result.data.ocspResponses).toEqual([]);
            expect(result.data.crls).toEqual([crl]);
            expect(logged.join()).toMatch(/responseStatus/i);
        });
    }

    for (const [description, transform] of [
        ["indefinite-length", indefiniteLengthSequence],
        ["non-minimal-length", nonMinimalLengthSequence],
    ] as const) {
        it(`rejects an OCSP response with a ${description} BasicOCSPResponse`, async () => {
            vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
            vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/valid"]);
            const crl = createCrlCandidate();

            const result = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: async () => createOcspResponseCandidate("good", transform),
                        crlFetcher: async () => crl,
                    },
                }
            );

            expect(result.data.ocspResponses).toEqual([]);
            expect(result.data.crls).toEqual([crl]);
            expect(logged.join()).toMatch(
                /BasicOCSPResponse.*(indefinite-length|non-minimal|DER)/i
            );
        });
    }

    it("skips malformed and trailing CRLs before collecting a complete candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://crl.example.test/malformed",
            "https://crl.example.test/trailing",
            "https://crl.example.test/valid",
        ]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async (url) => {
                        if (url.endsWith("malformed")) return Uint8Array.of(0x30, 0x01);
                        if (url.endsWith("trailing")) return Uint8Array.of(...crl, 0x00);
                        return crl;
                    },
                },
            }
        );

        expect(result.data.crls).toEqual([crl]);
        expect(logged.filter((message) => message.startsWith("CRL for certificate"))).toHaveLength(2);
    });

    it("skips indefinite-length and non-minimal-length CRLs before collecting a DER candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://crl.example.test/indefinite",
            "https://crl.example.test/non-minimal",
            "https://crl.example.test/valid",
        ]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async (url) => {
                        if (url.endsWith("indefinite")) return indefiniteLengthSequence(crl);
                        if (url.endsWith("non-minimal")) return nonMinimalLengthSequence(crl);
                        return crl;
                    },
                },
            }
        );

        expect(result.data.crls).toEqual([crl]);
        expect(logged.filter((message) => message.startsWith("CRL for certificate"))).toHaveLength(2);
    });

    it("skips a canonical-outer CRL with indefinite TBSCertList before collecting a DER candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://crl.example.test/nested-indefinite",
            "https://crl.example.test/valid",
        ]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async (url) =>
                        url.endsWith("nested-indefinite")
                            ? canonicalOuterWithIndefiniteFirstChild(crl)
                            : crl,
                },
            }
        );

        expect(result.data.crls).toEqual([crl]);
        expect(logged.join()).toMatch(/indefinite-length/i);
    });

    it("skips a canonically framed CRL with an extra outer value before collecting a complete candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://crl.example.test/extra-null",
            "https://crl.example.test/valid",
        ]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async (url) =>
                        url.endsWith("extra-null") ? outerSequenceWithExtraNull(crl) : crl,
                },
            }
        );

        expect(result.data.crls).toEqual([crl]);
        expect(logged.filter((message) => message.startsWith("CRL for certificate"))).toHaveLength(1);
    });

    it("skips a CRL with a non-minimal INTEGER before collecting a complete candidate", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://crl.example.test/non-minimal-integer",
            "https://crl.example.test/valid",
        ]);
        const crl = createCrlCandidate();

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async (url) =>
                        url.endsWith("non-minimal-integer") ? nonMinimalFirstInteger(crl) : crl,
                },
            }
        );

        expect(result.data.crls).toEqual([crl]);
        expect(logged.join()).toMatch(/non-minimal.*INTEGER/i);
    });

    it("collects a structurally good OCSP response as candidate material without asserting revocation trust", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue(["https://crl.example.test/unused"]);
        const ocsp = createOcspResponseCandidate("good");

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            { fetchers: { ocspFetcher: async () => ocsp } }
        );

        expect(result.data.ocspResponses).toEqual([ocsp]);
        expect(result.data.crls).toEqual([]);
    });
});

interface ChainKeys {
    publicKey: CryptoKey;
    privateKey: CryptoKey;
}

async function chainCertificateBytes(options: {
    subject: string;
    issuerName?: string;
    serial: number;
    keys: ChainKeys;
    signerKeys?: ChainKeys;
    caIssuersUrl?: string;
}): Promise<Uint8Array> {
    const cert = new pkijs.Certificate();
    cert.version = 2;
    cert.serialNumber = new asn1js.Integer({ value: options.serial });
    const subject = new pkijs.RelativeDistinguishedNames();
    subject.typesAndValues.push(
        new pkijs.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1js.PrintableString({ value: options.subject }),
        })
    );
    cert.subject = subject;
    const issuer = new pkijs.RelativeDistinguishedNames();
    issuer.typesAndValues.push(
        new pkijs.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1js.PrintableString({ value: options.issuerName ?? options.subject }),
        })
    );
    cert.issuer = issuer;
    cert.notBefore = new pkijs.Time({ value: new Date("2020-01-01T00:00:00Z") });
    cert.notAfter = new pkijs.Time({ value: new Date("2030-01-01T00:00:00Z") });
    cert.subjectPublicKeyInfo = await importKeyForCertificate(options.keys.publicKey);
    if (options.caIssuersUrl) {
        const accessDescription = new pkijs.AccessDescription({
            accessMethod: "1.3.6.1.5.5.7.48.2",
            accessLocation: new pkijs.GeneralName({ type: 6, value: options.caIssuersUrl }),
        });
        const syntax = new asn1js.Sequence({ value: [accessDescription.toSchema()] });
        cert.extensions = [
            new pkijs.Extension({
                extnID: "1.3.6.1.5.5.7.1.1",
                critical: false,
                extnValue: syntax.toBER(false),
            }),
        ];
    }
    await cert.sign((options.signerKeys ?? options.keys).privateKey, "SHA-256");
    return new Uint8Array(cert.toSchema().toBER(false));
}

describe("issuer-gated AIA chain building and serial-twin handling (T05)", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("fetches OCSP for an issuer that shares the leaf serial", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Serial Twin Leaf",
            issuerName: "Serial Twin CA",
            serial: 4242,
            keys: leafKeys,
            signerKeys: caKeys,
        });
        const ca = await chainCertificateBytes({
            subject: "Serial Twin CA",
            serial: 4242,
            keys: caKeys,
        });
        const ocspFetcher = vi.fn(async () => createOcspResponseCandidate("good"));

        const result = await completeLTVData(
            { certificates: [leaf, ca], crls: [], ocspResponses: [] },
            { fetchers: { ocspFetcher } }
        );

        expect(ocspFetcher).toHaveBeenCalledTimes(1);
        expect(result.data.ocspResponses).toHaveLength(1);
    });

    it("binds the OCSP CertID to the signature-verified issuer under same-subject twins", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caAKeys = await generateRSAKeyPair();
        const caBKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Twin Leaf",
            issuerName: "Twin CA",
            serial: 4242,
            keys: leafKeys,
            signerKeys: caBKeys,
        });
        // Wrong issuer first: same subject, different key, never signed the leaf.
        const caA = await chainCertificateBytes({
            subject: "Twin CA",
            serial: 9001,
            keys: caAKeys,
        });
        const caB = await chainCertificateBytes({
            subject: "Twin CA",
            serial: 9002,
            keys: caBKeys,
        });
        const ocspFetcher = vi.fn(
            async (_url: string, _request: Uint8Array): Promise<Uint8Array> =>
                createOcspResponseCandidate("good")
        );

        const result = await completeLTVData(
            { certificates: [leaf, caA, caB], crls: [], ocspResponses: [] },
            { fetchers: { ocspFetcher } }
        );

        expect(ocspFetcher).toHaveBeenCalledTimes(1);
        const firstCall = ocspFetcher.mock.calls[0];
        expect(firstCall).toBeDefined();
        const captured = firstCall?.[1];
        expect(captured).toBeInstanceOf(Uint8Array);
        if (!(captured instanceof Uint8Array)) throw new Error("no captured OCSP request");
        const leafCert = parseCertificate(leaf);
        const caACert = parseCertificate(caA);
        const caBCert = parseCertificate(caB);
        const expectedB = await createOCSPRequest(leafCert, caBCert, { includeNonce: false });
        const expectedA = await createOCSPRequest(leafCert, caACert, { includeNonce: false });
        expect(certIdKeyHash(captured)).toBe(certIdKeyHash(expectedB));
        expect(certIdKeyHash(captured)).not.toBe(certIdKeyHash(expectedA));
        expect(result.data.ocspResponses).toHaveLength(1);
    });

    it("issues no OCSP request when no candidate verifies as issuer", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const absentCaKeys = await generateRSAKeyPair();
        const wrongCaKeys = await generateRSAKeyPair();
        // Signed by an absent CA; the present CA only shares the subject name.
        const leaf = await chainCertificateBytes({
            subject: "Orphan Leaf",
            issuerName: "Absent CA",
            serial: 4243,
            keys: leafKeys,
            signerKeys: absentCaKeys,
        });
        const wrongCa = await chainCertificateBytes({
            subject: "Absent CA",
            serial: 9003,
            keys: wrongCaKeys,
        });
        const ocspFetcher = vi.fn(
            async (_url: string, _request: Uint8Array): Promise<Uint8Array> =>
                createOcspResponseCandidate("good")
        );

        const result = await completeLTVData(
            { certificates: [leaf, wrongCa], crls: [], ocspResponses: [] },
            { fetchers: { ocspFetcher } }
        );

        expect(ocspFetcher).not.toHaveBeenCalled();
        expect(result.data.ocspResponses).toHaveLength(0);
    });

    it("retains same-serial issuers fetched for different targets", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafAKeys = await generateRSAKeyPair();
        const caAKeys = await generateRSAKeyPair();
        const leafBKeys = await generateRSAKeyPair();
        const caBKeys = await generateRSAKeyPair();
        const leafA = await chainCertificateBytes({
            subject: "Chain Leaf A",
            issuerName: "Chain CA A",
            serial: 501,
            keys: leafAKeys,
            signerKeys: caAKeys,
            caIssuersUrl: "https://aia.example.test/ca-a",
        });
        const leafB = await chainCertificateBytes({
            subject: "Chain Leaf B",
            issuerName: "Chain CA B",
            serial: 502,
            keys: leafBKeys,
            signerKeys: caBKeys,
            caIssuersUrl: "https://aia.example.test/ca-b",
        });
        const caA = await chainCertificateBytes({
            subject: "Chain CA A",
            serial: 9,
            keys: caAKeys,
        });
        const caB = await chainCertificateBytes({
            subject: "Chain CA B",
            serial: 9,
            keys: caBKeys,
        });
        const certFetcher = vi.fn(async (url: string) => (url.endsWith("ca-a") ? caA : caB));

        const result = await completeLTVData(
            { certificates: [leafA, leafB], crls: [], ocspResponses: [] },
            { fetchers: { certFetcher } }
        );

        expect(result.data.certificates).toHaveLength(4);
        // Only the leaves have a gap: this test gives them no address.
        expect(result.errors).toEqual([
            expect.stringContaining('No revocation data for certificate "Chain Leaf A"'),
            expect.stringContaining('No revocation data for certificate "Chain Leaf B"'),
        ]);
        expect(certFetcher).toHaveBeenCalledTimes(2);
    });

    it("rejects an AIA certificate whose key did not issue the target", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const evilKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Gated Leaf",
            issuerName: "Gated CA",
            serial: 601,
            keys: leafKeys,
            signerKeys: caKeys,
            caIssuersUrl: "https://aia.example.test/gated",
        });
        const evil = await chainCertificateBytes({
            subject: "Gated CA",
            serial: 602,
            keys: evilKeys,
        });
        const certFetcher = vi.fn(async () => evil);

        const result = await completeLTVData(
            { certificates: [leaf], crls: [], ocspResponses: [] },
            { fetchers: { certFetcher } }
        );

        expect(result.data.certificates).toHaveLength(1);
        expect(result.errors.join("\n")).toMatch(/did not issue/i);
        expect(certFetcher).toHaveBeenCalledTimes(1);
    });

    it.each([
        ["a damaged PEM certificate", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"],
        ["an HTML page", "<!DOCTYPE html><title>Moved</title>"],
        ["nothing", ""],
    ])("reports an AIA address that returns %s", async (_name, body) => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leaf = await chainCertificateBytes({
            subject: "Gated Leaf",
            issuerName: "Gated CA",
            serial: 603,
            keys: await generateRSAKeyPair(),
            signerKeys: await generateRSAKeyPair(),
            caIssuersUrl: "https://user:secret@aia.example.test/gated?token=1",
        });

        const result = await completeLTVData(
            { certificates: [leaf], crls: [], ocspResponses: [] },
            { fetchers: { certFetcher: async () => new TextEncoder().encode(body) } }
        );

        expect(result.data.certificates).toHaveLength(1);
        expect(result.errors).toEqual([
            'The issuer of certificate "Gated Leaf" (serial 025b) from ' +
                "https://aia.example.test/gated is not a certificate",
            expect.stringContaining("No revocation data"),
        ]);
    });

    it("rejects an AIA certificate with a non-matching subject name", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const strangerKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Gated Leaf",
            issuerName: "Gated CA",
            serial: 601,
            keys: leafKeys,
            signerKeys: caKeys,
            caIssuersUrl: "https://aia.example.test/gated",
        });
        const stranger = await chainCertificateBytes({
            subject: "Unrelated CA",
            serial: 603,
            keys: strangerKeys,
        });
        const certFetcher = vi.fn(async () => stranger);

        const result = await completeLTVData(
            { certificates: [leaf], crls: [], ocspResponses: [] },
            { fetchers: { certFetcher } }
        );

        expect(result.data.certificates).toHaveLength(1);
        expect(result.errors.join("\n")).toMatch(/did not issue/i);
        expect(certFetcher).toHaveBeenCalledTimes(1);
    });
});

describe("LTV diagnostic URL redaction (T12 log audit)", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("redacts credential-bearing CRL URLs in collection diagnostics", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([
            "https://user:pass@crl.example.test/x?token=MARKER",
        ]);

        const result = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    crlFetcher: async () => {
                        throw new Error("responder down");
                    },
                },
            }
        );

        const joined = result.errors.join("\n");
        expect(joined).toContain("https://crl.example.test/x");
        expect(joined).not.toContain("MARKER");
        expect(joined).not.toContain("user:pass@");
    });

    it("redacts credential-bearing AIA URLs in collection diagnostics", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Redact Leaf",
            issuerName: "Missing CA",
            serial: 701,
            keys: leafKeys,
            signerKeys: caKeys,
            caIssuersUrl: "https://user:pass@aia.example.test/ca?token=MARKER",
        });

        const result = await completeLTVData(
            { certificates: [leaf], crls: [], ocspResponses: [] },
            {
                fetchers: {
                    certFetcher: async () => {
                        throw new Error("aia down");
                    },
                },
            }
        );

        const joined = result.errors.join("\n");
        expect(joined).toContain("https://aia.example.test/ca");
        expect(joined).not.toContain("MARKER");
        expect(joined).not.toContain("user:pass@");
    });

    it("redacts credential-bearing AIA URLs in non-issuance diagnostics", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const evilKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Gated Leaf",
            issuerName: "Gated CA",
            serial: 702,
            keys: leafKeys,
            signerKeys: caKeys,
            caIssuersUrl: "https://user:pass@aia.example.test/gated?token=MARKER",
        });
        const evil = await chainCertificateBytes({
            subject: "Gated CA",
            serial: 703,
            keys: evilKeys,
        });

        const result = await completeLTVData(
            { certificates: [leaf], crls: [], ocspResponses: [] },
            { fetchers: { certFetcher: async () => evil } }
        );

        const joined = result.errors.join("\n");
        expect(joined).toMatch(/did not issue/i);
        expect(joined).toContain("https://aia.example.test/gated");
        expect(joined).not.toContain("MARKER");
        expect(joined).not.toContain("user:pass@");
    });

    it("redacts credential-bearing AIA URLs in debug logging", async () => {
        vi.mocked(getOCSPURI).mockReturnValue(null);
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const leafKeys = await generateRSAKeyPair();
        const caKeys = await generateRSAKeyPair();
        const leaf = await chainCertificateBytes({
            subject: "Redact Leaf",
            issuerName: "Missing CA",
            serial: 704,
            keys: leafKeys,
            signerKeys: caKeys,
            caIssuersUrl: "https://user:pass@aia.example.test/ca?token=MARKER",
        });
        const debugMessages: string[] = [];
        const originalLogger = getLogger();
        setLogger({
            debug: (message: string) => void debugMessages.push(message),
            info: () => undefined,
            warn: () => undefined,
            error: () => undefined,
        });

        try {
            await completeLTVData(
                { certificates: [leaf], crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        certFetcher: async () => {
                            throw new Error("aia down");
                        },
                    },
                }
            );
        } finally {
            setLogger(originalLogger);
        }

        const joined = debugMessages.join("\n");
        expect(joined).toContain("https://aia.example.test/ca");
        expect(joined).not.toContain("MARKER");
        expect(joined).not.toContain("user:pass@");
    });
});

describe("README fetcher wiring (runnable)", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("wires a MockFetcher into completeLTVData through the documented adapters", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const ocsp = createOcspResponseCandidate("good");
        const mockFetcher = new MockFetcher();
        mockFetcher.setOCSPResponse("https://ocsp.example.test", ocsp);

        const completed = await completeLTVData(
            { certificates: await certificatePair(), crls: [], ocspResponses: [] },
            {
                fetchers: {
                    ocspFetcher: (url, request) => mockFetcher.fetchOCSP(url, request),
                    crlFetcher: (url) => mockFetcher.fetchCRL(url),
                },
            }
        );

        expect(completed.data.ocspResponses).toEqual([ocsp]);
        expect(completed.errors).toEqual([]);
    });

    it("wires a DefaultFetcher into completeLTVData through the documented adapters", async () => {
        vi.mocked(getOCSPURI).mockReturnValue("https://ocsp.example.test");
        vi.mocked(getCRLDistributionPoints).mockReturnValue([]);
        const ocsp = createOcspResponseCandidate("good");
        const fetchMock = vi.fn(async () => new Response(ocsp as BodyInit, { status: 200 }));
        vi.stubGlobal("fetch", fetchMock);
        try {
            const customFetcher = new DefaultFetcher({ timeout: 10000 });
            const completed = await completeLTVData(
                { certificates: await certificatePair(), crls: [], ocspResponses: [] },
                {
                    fetchers: {
                        ocspFetcher: (url, request, context) =>
                            customFetcher.fetchOCSP(url, request, context),
                        crlFetcher: (url, context) => customFetcher.fetchCRL(url, context),
                    },
                }
            );

            expect(fetchMock).toHaveBeenCalled();
            expect(completed.data.ocspResponses).toEqual([ocsp]);
            expect(completed.errors).toEqual([]);
        } finally {
            vi.unstubAllGlobals();
        }
    });
});
