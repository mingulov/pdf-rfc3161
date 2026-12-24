import { beforeAll, describe, expect, it } from "vitest";
import * as asn1js from "asn1js";
import { completeLTVData } from "../../../core/src/pdf/ltv.js";
import { parseCRLInfo } from "../../../core/src/pki/crl-client.js";
import { MockFetcher } from "../../../core/src/pki/fetchers/mock-fetcher.js";
import { ValidationSession } from "../../../core/src/pki/validation-session.js";
import {
    createLargeCRL,
    createTestCA,
    createTestLeaf,
    der,
    largeCrlSerial,
    type TestCertificateAuthority,
    type TestLeaf,
} from "../fixtures/signed-revocation-material.js";

const CRL_URL = "http://crl.example.com/large.crl";
const ENTRIES = 20_000;

const encoded = (leaf: { cert: TestLeaf["cert"] }) =>
    new Uint8Array(leaf.cert.toSchema(true).toBER(false));

describe("CRLs with many entries", () => {
    let ca: TestCertificateAuthority;
    let valid: TestLeaf;
    let revoked: TestLeaf;
    let crl: Uint8Array;

    beforeAll(async () => {
        ca = await createTestCA("Large CRL CA");
        valid = await createTestLeaf(ca, { serial: 5, crlUrls: [CRL_URL] });
        revoked = await createTestLeaf(ca, {
            serial: largeCrlSerial(ENTRIES - 1),
            crlUrls: [CRL_URL],
        });
        crl = await createLargeCRL(ca, ENTRIES);
    });

    const collect = (bytes: Uint8Array) =>
        completeLTVData(
            { certificates: [encoded(valid), encoded(ca)], crls: [], ocspResponses: [] },
            { fetchers: { crlFetcher: () => Promise.resolve(bytes) } }
        );

    it("are stored as LTV data", async () => {
        const { data, errors } = await collect(crl);

        expect(errors).toEqual([]);
        expect(data.crls).toEqual([crl]);
    });

    async function statusOf(leaf: TestLeaf, bytes: Uint8Array) {
        const fetcher = new MockFetcher();
        fetcher.setCRLResponse(CRL_URL, bytes);
        const session = new ValidationSession({
            fetcher,
            checkDate: new Date("2026-05-01T12:00:00Z"),
        });
        session.queueCertificate(leaf.cert, { issuer: ca.cert });
        const [result] = await session.validateAll();
        return { status: result?.revocationStatus, errors: result?.errors };
    }

    it("decide whether a certificate is revoked", async () => {
        expect(await statusOf(valid, crl)).toEqual({ status: "good", errors: [] });
        expect(await statusOf(revoked, crl)).toEqual({ status: "revoked", errors: [] });
    });

    it("are refused with a second list, which could contain the certificate", async () => {
        const secondList = der(
            0x30,
            der(0x30, der(0x02, Uint8Array.of(5)), der(0x17, Buffer.from("260401000000Z")))
        );
        const twoLists = await createLargeCRL(ca, 3, secondList);

        const { status, errors } = await statusOf(valid, twoLists);

        expect(status).toBe("unknown");
        expect(errors?.join()).toContain("more than one list of revoked certificates");
        expect((await collect(twoLists)).data.crls).toEqual([]);
    });

    it("are described by parseCRLInfo", () => {
        expect(parseCRLInfo(crl)).toMatchObject({
            parsed: true,
            isDelta: false,
            nextUpdate: new Date("2026-05-02T11:00:00Z"),
        });
    });

    /** The CRL with its entry `index` replaced; the signature no longer matches. */
    function withEntry(index: number, entry: Uint8Array): Uint8Array {
        const [tbs, ...rest] = (asn1js.fromBER(crlOfThree.slice().buffer).result as asn1js.Sequence)
            .valueBlock.value;
        const fields: Uint8Array[] = (tbs as asn1js.Sequence).valueBlock.value.map(
            (field) => new Uint8Array(field.toBER(false))
        );
        const entries = ((tbs as asn1js.Sequence).valueBlock.value[5] as asn1js.Sequence).valueBlock
            .value;
        fields[5] = der(
            0x30,
            ...entries.map((old, at) => (at === index ? entry : new Uint8Array(old.toBER(false))))
        );
        return der(
            0x30,
            der(0x30, ...fields),
            ...rest.map((block) => new Uint8Array(block.toBER(false)))
        );
    }

    let crlOfThree: Uint8Array;
    beforeAll(async () => {
        crlOfThree = await createLargeCRL(ca, 3);
    });

    const serial = der(0x02, Uint8Array.of(9));
    const date = der(0x17, Buffer.from("260401000000Z", "ascii"));

    it.each<[string, Uint8Array]>([
        ["is not a sequence", serial],
        ["is empty", der(0x30)],
        ["has no date", der(0x30, serial)],
        ["has its fields in the wrong order", der(0x30, date, serial)],
        ["has something else than extensions", der(0x30, serial, date, der(0x02, Uint8Array.of(1)))],
        ["has an additional field", der(0x30, serial, date, der(0x30), der(0x30))],
    ])("are refused when an entry %s", async (_name, entry) => {
        const { data, errors } = await collect(withEntry(1, entry));

        expect(data.crls).toEqual([]);
        expect(errors.join()).toContain("CRL candidate: malformed entry in the list");
        expect(parseCRLInfo(withEntry(1, entry)).parsed).toBe(false);
    });

    it("keep an entry with a GeneralizedTime and no extensions", async () => {
        const generalized = der(0x18, Buffer.from("20510401000000Z", "ascii"));

        expect((await collect(withEntry(1, der(0x30, serial, generalized)))).errors).toEqual([]);
    });
});
