import { beforeAll, describe, expect, it } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { getCaIssuers } from "../../../core/src/pki/cert-utils.js";
import { getCRLDistributionPoints } from "../../../core/src/pki/crl-utils.js";
import { createTestCA, roundTripCertificate } from "../fixtures/signed-revocation-material.js";

const LDAP = "ldap:///CN=Company%20CA,CN=CDP,DC=example,DC=com?certificateRevocationList?base";
const WEB = "http://pki.example.com/company-ca";
const MIRROR = "https://mirror.example.com/company-ca";

const uri = (value: string) => new pkijs.GeneralName({ type: 6, value });

describe("addresses in certificates", () => {
    let base: pkijs.Certificate;

    beforeAll(async () => {
        base = (await createTestCA("Company CA")).cert;
    });

    /** Encodes the certificate and parses it again, as with a certificate from a TSA. */
    function withExtension(extnID: string, value: asn1js.Sequence): pkijs.Certificate {
        const cert = roundTripCertificate(base);
        cert.extensions = [new pkijs.Extension({ extnID, extnValue: value.toBER(false) })];
        cert.tbsView = new Uint8Array(cert.encodeTBS().toBER(false));
        return roundTripCertificate(cert);
    }

    /** Each inner list is one distribution point. */
    const crlAddresses = (points: string[][]) =>
        getCRLDistributionPoints(
            withExtension(
                "2.5.29.31",
                new pkijs.CRLDistributionPoints({
                    distributionPoints: points.map(
                        (names) =>
                            new pkijs.DistributionPoint({ distributionPoint: names.map(uri) })
                    ),
                }).toSchema() as asn1js.Sequence
            )
        );

    const issuerAddresses = (urls: string[]) =>
        getCaIssuers(
            withExtension(
                "1.3.6.1.5.5.7.1.1",
                new pkijs.InfoAccess({
                    accessDescriptions: urls.map(
                        (url) =>
                            new pkijs.AccessDescription({
                                accessMethod: "1.3.6.1.5.5.7.48.2",
                                accessLocation: uri(url),
                            })
                    ),
                }).toSchema()
            )
        );

    it("reads every address of one CRL distribution point", () => {
        expect(crlAddresses([[WEB, MIRROR]])).toEqual([WEB, MIRROR]);
    });

    it("prefers web addresses, because Microsoft CAs list an LDAP address first", () => {
        expect(crlAddresses([[LDAP, WEB]])).toEqual([WEB]);
        expect(crlAddresses([[LDAP], [WEB]])).toEqual([WEB]);
        expect(issuerAddresses([LDAP, WEB])).toEqual([WEB]);
    });

    it("keeps other addresses when there is no web address, so that the error names them", () => {
        expect(crlAddresses([[LDAP]])).toEqual([LDAP]);
        expect(issuerAddresses([LDAP])).toEqual([LDAP]);
    });
});
