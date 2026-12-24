import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { SimpleTrustStore } from "../../../core/src/pki/trust-store.js";
import { roundTripCertificate } from "../fixtures/signed-revocation-material.js";
import { cryptoEngine, generateRSAKeyPair, importKeyForCertificate } from "../utils/crypto.js";

const DAY_MS = 86400000;

interface Party {
    name: string;
    keys: CryptoKeyPair;
}

let serial = 1;

async function party(name: string): Promise<Party> {
    return { name, keys: (await generateRSAKeyPair()) as CryptoKeyPair };
}

/** A certificate for the subject's name and key, signed by the issuer's key. */
async function certify(
    subject: Party,
    issuer: Party,
    options: { ca?: boolean; expired?: boolean } = {}
): Promise<pkijs.Certificate> {
    const named = (name: string) => [
        new pkijs.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1js.PrintableString({ value: name }),
        }),
    ];
    const cert = new pkijs.Certificate();
    cert.version = 2;
    cert.serialNumber = new asn1js.Integer({ value: serial++ });
    cert.subject.typesAndValues = named(subject.name);
    cert.issuer.typesAndValues = named(issuer.name);
    cert.notBefore.value = new Date(Date.now() - 30 * DAY_MS);
    cert.notAfter.value = new Date(Date.now() + (options.expired === true ? -DAY_MS : DAY_MS));
    cert.subjectPublicKeyInfo = await importKeyForCertificate(subject.keys.publicKey);
    if (options.ca !== false) {
        cert.extensions = [
            new pkijs.Extension({
                extnID: "2.5.29.19",
                critical: true,
                extnValue: new pkijs.BasicConstraints({ cA: true }).toSchema().toBER(false),
            }),
        ];
    }
    await cert.sign(issuer.keys.privateKey, "SHA-256", cryptoEngine);
    return roundTripCertificate(cert);
}

function storeWith(...anchors: pkijs.Certificate[]): SimpleTrustStore {
    const store = new SimpleTrustStore();
    for (const anchor of anchors) store.addCertificate(anchor);
    return store;
}

describe("SimpleTrustStore path search", () => {
    let root: Party;
    let oldRoot: Party;
    let intermediate: Party;
    let signer: Party;
    let rootCert: pkijs.Certificate;
    let intermediateCert: pkijs.Certificate;
    let signerCert: pkijs.Certificate;

    beforeAll(async () => {
        [root, oldRoot, intermediate, signer] = await Promise.all([
            party("Root"),
            party("Old Root"),
            party("Intermediate"),
            party("Signer"),
        ]);
        rootCert = await certify(root, root);
        intermediateCert = await certify(intermediate, root);
        signerCert = await certify(signer, intermediate, { ca: false });
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("finishes when two CA certificates sign each other", async () => {
        const [a, b] = await Promise.all([party("Loop A"), party("Loop B")]);
        const chain = [
            await certify(signer, a, { ca: false }),
            await certify(a, b),
            await certify(b, a),
        ];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(false);
    });

    it("finds the root behind two CA certificates that sign each other", async () => {
        const other = await party("Other");
        const chain = [
            signerCert,
            await certify(intermediate, other),
            await certify(other, intermediate),
            intermediateCert,
        ];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(true);
    });

    it("limits the signature checks when many CA certificates sign each other", async () => {
        // One key keeps the setup fast; the names make the certificates differ.
        const shared = await party("CA 0");
        const cas = Array.from({ length: 12 }, (_, index) => ({ ...shared, name: `CA ${index}` }));
        const certs = await Promise.all(
            cas.flatMap((subject) =>
                cas.filter((issuer) => issuer !== subject).map((issuer) => certify(subject, issuer))
            )
        );
        const leaf = await certify(signer, shared, { ca: false });
        const verify = vi.spyOn(pkijs.Certificate.prototype, "verify");

        await expect(storeWith(rootCert).verifyChain([leaf, ...certs])).resolves.toBe(false);
        expect(verify.mock.calls.length).toBeLessThanOrEqual(200);
    });

    it("limits the work when the token has many copies of one CA certificate", async () => {
        const ca = await party("Copied CA");
        const copies = await Promise.all(Array.from({ length: 100 }, () => certify(ca, ca)));
        const leaf = await certify(signer, ca, { ca: false });
        const encodeKey = vi.spyOn(pkijs.PublicKeyInfo.prototype, "toSchema");

        await expect(storeWith(rootCert).verifyChain([leaf, ...copies])).resolves.toBe(false);
        expect(encodeKey.mock.calls.length).toBeLessThan(2_000);
    });

    it("accepts the pinned root when the token also has a cross-signed copy of it", async () => {
        const chain = [signerCert, intermediateCert, await certify(root, oldRoot)];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(true);
        await expect(
            storeWith(rootCert).verifyChain([signerCert, ...chain.slice(2)])
        ).resolves.toBe(false);
    });

    it("tries another path when the shortest one has expired", async () => {
        const chain = [signerCert, intermediateCert, await certify(root, oldRoot)];
        const expiredRoot = await certify(root, root, { expired: true });
        const store = storeWith(expiredRoot, await certify(oldRoot, oldRoot));

        await expect(store.verifyChain(chain)).resolves.toBe(true);
        await expect(storeWith(expiredRoot).verifyChain(chain)).resolves.toBe(false);
    });

    it("follows a root that signed its own replacement key", async () => {
        // RFC 5280 section 3.2: self-issued certificates have the same name twice.
        const renewed: Party = { ...(await party("Root")) };
        const chain = [await certify(signer, renewed, { ca: false }), await certify(renewed, root)];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(true);
    });

    it("rejects a CA certificate that only claims the pinned root's name", async () => {
        const impostor = await party("Root");
        const chain = [
            await certify(signer, impostor, { ca: false }),
            await certify(impostor, impostor),
        ];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(false);
    });

    it("rejects a path through a certificate that is not a CA", async () => {
        const chain = [signerCert, await certify(intermediate, root, { ca: false })];

        await expect(storeWith(rootCert).verifyChain(chain)).resolves.toBe(false);
    });
});
