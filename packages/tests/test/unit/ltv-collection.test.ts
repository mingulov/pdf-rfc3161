import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { completeLTVData, type LTVSettings } from "../../../core/src/pdf/ltv.js";
import { getLogger, setLogger } from "../../../core/src/utils/logger.js";
import { createOcspResponseCandidate } from "../fixtures/revocation-material.js";
import {
    createSignedCRL,
    createTestCA,
    createTestLeaf,
    distinguishedName,
    type TestCertificateAuthority,
    type TestLeaf,
} from "../fixtures/signed-revocation-material.js";
import { deferred } from "../utils/deferred.js";

// The certificates here carry real addresses and signatures; only the
// downloads are replaced.

const ISSUER_URL = "http://pki.example.com/intermediate";
const ROOT_URL = "http://pki.example.com/root";
const LEAF_CRL = "http://crl.example.com/leaf.crl";
const INTERMEDIATE_CRL = "http://crl.example.com/intermediate.crl";
const LEAF_OCSP = "http://ocsp.example.com/";

const encoded = ({ cert }: { cert: pkijs.Certificate }) =>
    new Uint8Array(cert.toSchema(true).toBER(false));

const pem = (label: string, bytes: Uint8Array) =>
    new TextEncoder().encode(
        `Exported by a CA\r\n-----BEGIN ${label}-----\r\n` +
            Buffer.from(bytes)
                .toString("base64")
                .replace(/.{64}/g, "$&\r\n") +
            `\r\n-----END ${label}-----\r\n`
    );

/** A `.p7c` file: signed data without content and signature, only with certificates. */
function pkcs7(...certificates: { cert: pkijs.Certificate }[]): Uint8Array {
    const signedData = new pkijs.SignedData({
        version: 1,
        encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
        certificates: certificates.map(({ cert }) => cert),
    });
    const file = new pkijs.ContentInfo({
        contentType: "1.2.840.113549.1.7.2",
        content: signedData.toSchema(true),
    });
    return new Uint8Array(file.toSchema().toBER(false));
}

describe("collecting LTV data", () => {
    let root: TestCertificateAuthority;
    let intermediate: TestLeaf;
    let leaf: TestLeaf;
    let crl: Uint8Array;
    let otherCrl: Uint8Array;
    let log: string[];
    const previousLogger = getLogger();

    beforeAll(async () => {
        const dates = { thisUpdate: new Date("2026-05-01"), nextUpdate: new Date("2026-06-01") };
        root = await createTestCA("Root CA");
        intermediate = await createTestLeaf(root, {
            commonName: "Issuing CA",
            certificateAuthority: true,
            crlUrls: [INTERMEDIATE_CRL],
            issuerUrl: ROOT_URL,
        });
        leaf = await createTestLeaf(intermediate, {
            commonName: "Time Stamp Unit",
            serial: 0x4711,
            crlUrls: [LEAF_CRL],
            issuerUrl: ISSUER_URL,
        });
        crl = await createSignedCRL(intermediate, dates);
        otherCrl = await createSignedCRL(root, dates);
    });

    beforeEach(() => {
        log = [];
        const add = (message: string) => void log.push(message);
        setLogger({ debug: () => undefined, info: () => undefined, warn: add, error: add });
    });
    afterEach(() => setLogger(previousLogger));

    /** Offers these files for download; every other address fails. */
    function downloads(files: Record<string, Uint8Array>) {
        const fetcher = vi.fn(async (url: string) => {
            const file = files[url];
            if (file === undefined) throw new Error("not found");
            return file;
        });
        return { certFetcher: fetcher, crlFetcher: fetcher, ocspFetcher: fetcher };
    }

    const everything = () => ({
        [ISSUER_URL]: encoded(intermediate),
        [ROOT_URL]: encoded(root),
        [LEAF_CRL]: crl,
        [INTERMEDIATE_CRL]: otherCrl,
    });

    const collect = (
        certificates: { cert: pkijs.Certificate }[],
        fetchers: LTVSettings["fetchers"],
        budget?: LTVSettings["budget"]
    ) =>
        completeLTVData(
            { certificates: certificates.map(encoded), crls: [], ocspResponses: [] },
            { fetchers, budget }
        );

    it("collects the whole chain without a message", async () => {
        const { data, errors } = await collect([leaf], downloads(everything()));

        expect(errors).toEqual([]);
        expect(data).toEqual({
            certificates: [leaf, intermediate, root].map(encoded),
            crls: [crl, otherCrl],
            ocspResponses: [],
        });
    });

    describe("reports every gap", () => {
        it("a missing issuer without an address; the CRL is still stored", async () => {
            const lonely = await createTestLeaf(root, {
                commonName: "Lonely Unit",
                serial: 0x99,
                crlUrls: [LEAF_CRL],
            });

            const { data, errors } = await collect([lonely], downloads(everything()));

            expect(data.crls).toEqual([crl]);
            expect(errors).toEqual([
                'The issuer of certificate "Lonely Unit" (serial 0099) is missing, and the ' +
                    "certificate does not say where to find it",
            ]);
        });

        it("a missing issuer that an OCSP request needs", async () => {
            const lonely = await createTestLeaf(root, { serial: 0x11, ocspUrl: LEAF_OCSP });

            const { errors } = await collect([lonely], downloads({}));

            expect(errors).toEqual([
                expect.stringContaining("(serial 11) is missing"),
                'No revocation data for certificate "T06 Leaf" (serial 11): the OCSP request ' +
                    "needs the missing issuer",
            ]);
        });

        it("a certificate without an OCSP or CRL address", async () => {
            const silent = await createTestLeaf(root, { serial: 0x12 });

            const { errors } = await collect([silent, root], downloads({}));

            expect(errors).toEqual([
                'No revocation data for certificate "T06 Leaf" (serial 12): it has no OCSP or ' +
                    "CRL address",
            ]);
        });

        it("every failed download that leaves a gap", async () => {
            const { data, errors } = await collect([leaf], downloads({}));

            expect(data.certificates).toHaveLength(1);
            expect(errors).toHaveLength(2);
            expect(errors[0]).toMatch(/issuer.*"Time Stamp Unit".*pki\.example\.com.*not found/);
            expect(errors[1]).toMatch(/CRL.*"Time Stamp Unit".*crl\.example\.com.*not found/);
        });

        it("a certificate that cannot be read; the others are still used", async () => {
            const { data, errors } = await completeLTVData(
                {
                    certificates: [
                        Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x05),
                        encoded(intermediate),
                        encoded(root),
                    ],
                    crls: [],
                    ocspResponses: [],
                },
                { fetchers: downloads(everything()) }
            );

            expect(data.crls).toEqual([otherCrl]);
            expect(errors).toEqual(["Certificate 1 of the LTV data cannot be read"]);
        });
    });

    describe("does not report", () => {
        it("a failed OCSP request when the CRL is there, but logs it", async () => {
            const unit = await createTestLeaf(root, { ocspUrl: LEAF_OCSP, crlUrls: [LEAF_CRL] });

            const { data, errors } = await collect([unit, root], downloads({ [LEAF_CRL]: crl }));

            expect(data.crls).toEqual([crl]);
            expect(errors).toEqual([]);
            expect(log.join()).toMatch(/OCSP.*ocsp\.example\.com.*not found/);
        });

        it("a failed address when the next one works, but logs it", async () => {
            const unit = await createTestLeaf(root, {
                crlUrls: ["http://crl.example.com/gone.crl", LEAF_CRL],
            });

            const { errors } = await collect([unit, root], downloads({ [LEAF_CRL]: crl }));

            expect(errors).toEqual([]);
            expect(log.join()).toMatch(/gone\.crl.*not found/);
        });
    });

    it("always reports that a certificate is revoked", async () => {
        const unit = await createTestLeaf(root, { ocspUrl: LEAF_OCSP, crlUrls: [LEAF_CRL] });

        const { data, errors } = await collect(
            [unit, root],
            downloads({ [LEAF_OCSP]: createOcspResponseCandidate("revoked"), [LEAF_CRL]: crl })
        );

        expect(data.crls).toEqual([crl]);
        expect(errors).toEqual([expect.stringMatching(/"T06 Leaf".*REVOKED/)]);
    });

    it("keeps the data of the others when one certificate has a damaged extension", async () => {
        const damaged = await createTestLeaf(root, {
            commonName: "Damaged Unit",
            crlDPExtension: new pkijs.Extension({
                extnID: "2.5.29.31",
                // A time of two letters, which the ASN.1 decoder refuses.
                extnValue: Uint8Array.of(0x18, 0x02, 0x41, 0x41).buffer,
            }),
        });
        const revoked = await createTestLeaf(root, { ocspUrl: LEAF_OCSP, crlUrls: [LEAF_CRL] });

        const { data, errors } = await collect(
            [damaged, revoked, root],
            downloads({ [LEAF_OCSP]: createOcspResponseCandidate("revoked"), [LEAF_CRL]: crl })
        );

        expect(data.crls).toEqual([crl]);
        expect(errors).toEqual([
            expect.stringContaining('"Damaged Unit"'),
            expect.stringMatching(/"T06 Leaf".*REVOKED/),
        ]);
    });

    it("reads no more certificates from one file than the budget allows", async () => {
        const fetchers = downloads({
            ...everything(),
            [ISSUER_URL]: pkcs7(intermediate, leaf, leaf, root),
        });

        const { data, errors } = await collect([leaf], fetchers, { maxCertificates: 3 });

        expect(errors).toEqual([]);
        expect(data.certificates).toEqual([leaf, intermediate, root].map(encoded));
        expect(fetchers.certFetcher).toHaveBeenCalledWith(ROOT_URL, expect.anything());
    });

    it("cancels the downloads that still run when the others were far too large", async () => {
        const units = await Promise.all(
            [1, 2, 3].map((serial) =>
                createTestLeaf(root, { serial, crlUrls: [`http://crl.example.com/${serial}`] })
            )
        );
        const huge = new Uint8Array(9 * 1024 * 1024);
        let cancelled = false;
        const crlFetcher = (url: string, { signal }: { signal?: AbortSignal } = {}) =>
            url.endsWith("/3")
                ? new Promise<Uint8Array>((_resolve, reject) => {
                      signal?.addEventListener("abort", () => {
                          cancelled = true;
                          reject(new Error("cancelled"));
                      });
                  })
                : Promise.resolve(huge);

        const { data, errors } = await collect([...units, root], { crlFetcher }, { maxBytes: 1000 });

        expect(cancelled).toBe(true);
        expect(data.crls).toEqual([]);
        expect(errors).toHaveLength(3);
    });

    describe("finds the issuer", () => {
        it.each<[string, () => Uint8Array]>([
            ["a PEM certificate", () => pem("CERTIFICATE", encoded(intermediate))],
            ["a PKCS #7 file", () => pkcs7(intermediate)],
            ["a PKCS #7 file in PEM", () => pem("PKCS7", pkcs7(intermediate))],
            [
                "several PEM certificates",
                () =>
                    Buffer.concat([
                        pem("CERTIFICATE", encoded(root)),
                        pem("CERTIFICATE", encoded(intermediate)),
                    ]),
            ],
        ])("in %s", async (_name, file) => {
            const { data, errors } = await collect(
                [leaf],
                downloads({ ...everything(), [ISSUER_URL]: file() })
            );

            expect(errors).toEqual([]);
            expect(data.certificates).toEqual([leaf, intermediate, root].map(encoded));
        });

        it("of the issuer in the same file, without another download", async () => {
            const fetchers = downloads({
                [ISSUER_URL]: pkcs7(root, intermediate),
                [LEAF_CRL]: crl,
                [INTERMEDIATE_CRL]: otherCrl,
            });

            const { data, errors } = await collect([leaf], fetchers);

            expect(errors).toEqual([]);
            expect(data.certificates).toEqual([leaf, intermediate, root].map(encoded));
            expect(fetchers.certFetcher).not.toHaveBeenCalledWith(ROOT_URL, expect.anything());
        });

        it("when another CA certificate has the same name", async () => {
            const namesake = await createTestLeaf(root, {
                commonName: "Issuing CA",
                certificateAuthority: true,
                crlUrls: [INTERMEDIATE_CRL],
            });

            const { data, errors } = await collect(
                [leaf, namesake, root],
                downloads(everything())
            );

            expect(errors).toEqual([]);
            expect(data.certificates).toContainEqual(encoded(intermediate));
            expect(data.crls).toContainEqual(crl);
        });

        it("when it writes its name in another encoding", async () => {
            const issuerName = new pkijs.RelativeDistinguishedNames({
                typesAndValues: [
                    new pkijs.AttributeTypeAndValue({
                        type: "2.5.4.3",
                        value: new asn1js.Utf8String({ value: "Root CA" }),
                    }),
                ],
            });
            expect(issuerName.toString()).not.toBe(distinguishedName("Root CA").toString());
            const unit = await createTestLeaf(root, { issuerName, ocspUrl: LEAF_OCSP });
            const answer = createOcspResponseCandidate("good");

            const { data, errors } = await collect(
                [unit, root],
                downloads({ [LEAF_OCSP]: answer })
            );

            expect(errors).toEqual([]);
            expect(data.ocspResponses).toEqual([answer]);
        });
    });

    it("asks for all certificates at once and keeps their order", async () => {
        const first = deferred<Uint8Array>();
        const second = deferred<Uint8Array>();
        const crlFetcher = vi.fn((url: string) =>
            url === LEAF_CRL ? first.promise : second.promise
        );

        const pending = collect([leaf, intermediate, root], { crlFetcher });
        await vi.waitFor(() => expect(crlFetcher).toHaveBeenCalledTimes(2), { timeout: 20_000 });
        second.resolve(otherCrl);
        await second.promise;
        first.resolve(crl);

        expect((await pending).data.crls).toEqual([crl, otherCrl]);
    });
});
