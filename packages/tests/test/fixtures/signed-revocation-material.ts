import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { toArrayBuffer } from "../../../core/src/utils.js";
import { generateRSAKeyPair, importKeyForCertificate } from "../utils/crypto.js";

// T06: independently signed revocation fixtures. Every certificate and OCSP
// response here carries real keys and real signatures, serialized through
// DER. Nothing in this file mocks a verdict parser: the responses are
// verifiable without the library's own validators (see the T06 report for
// the openssl / raw-WebCrypto receipts).
//
// The intentionally bogus structural fixtures in revocation-material.ts are
// kept for collector tests; the builders below are for authentication.

// ---------------------------------------------------------------------------
// Keys and certificates
// ---------------------------------------------------------------------------

export interface TestKeyPair {
    publicKey: CryptoKey;
    privateKey: CryptoKey;
}

export async function generateECKeyPair(): Promise<TestKeyPair> {
    const pair = await globalThis.crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"]
    );
    return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

export function distinguishedName(commonName: string): pkijs.RelativeDistinguishedNames {
    const name = new pkijs.RelativeDistinguishedNames();
    name.typesAndValues.push(
        new pkijs.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1js.PrintableString({ value: commonName }),
        })
    );
    return name;
}

export function roundTripCertificate(cert: pkijs.Certificate): pkijs.Certificate {
    const der = new Uint8Array(cert.toSchema(true).toBER(false));
    const asn1 = asn1js.fromBER(toArrayBuffer(der));
    if (asn1.offset === -1) throw new Error("test certificate is not DER");
    return new pkijs.Certificate({ schema: asn1.result });
}

function skiExtension(keyId: Uint8Array): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.14",
        critical: false,
        extnValue: new asn1js.OctetString({ valueHex: toArrayBuffer(keyId) }).toBER(false),
    });
}

/** Basic constraints of a CA certificate. */
function caExtension(): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.19",
        critical: true,
        extnValue: new pkijs.BasicConstraints({ cA: true }).toSchema().toBER(false),
    });
}

export function akiExtension(keyId: Uint8Array): pkijs.Extension {
    const aki = new pkijs.AuthorityKeyIdentifier({
        keyIdentifier: new asn1js.OctetString({ valueHex: toArrayBuffer(keyId) }),
    });
    return new pkijs.Extension({
        extnID: "2.5.29.35",
        critical: false,
        extnValue: aki.toSchema().toBER(false),
    });
}

/** Key usage extension from raw content bytes (bit 0 of byte 0 is digitalSignature). */
export function keyUsageExtension(content: Uint8Array, critical = true): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.15",
        critical,
        extnValue: new asn1js.BitString({ valueHex: toArrayBuffer(content) }).toBER(false),
    });
}

export function extendedKeyUsageExtension(oids: string[], critical = false): pkijs.Extension {
    const sequence = new asn1js.Sequence({
        value: oids.map((oid) => new asn1js.ObjectIdentifier({ value: oid })),
    });
    return new pkijs.Extension({
        extnID: "2.5.29.37",
        critical,
        extnValue: sequence.toBER(false),
    });
}

/** id-pkix-ocsp-nocheck (RFC 6960 4.2.2.2.1): the responder needs no revocation check. */
export function ocspNoCheckExtension(): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "1.3.6.1.5.5.7.48.1.5",
        critical: false,
        extnValue: new asn1js.Null().toBER(false),
    });
}

/** id-pkix-ocsp-nocheck with an attacker-chosen extnValue (must be NULL to pass). */
export function rawNoCheckExtension(extnValueDer: ArrayBuffer, critical = false): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "1.3.6.1.5.5.7.48.1.5",
        critical,
        extnValue: extnValueDer,
    });
}

/** Key usage with an attacker-chosen extnValue (must be a canonical BIT STRING). */
export function rawKeyUsageExtension(extnValueDer: ArrayBuffer, critical = true): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.15",
        critical,
        extnValue: extnValueDer,
    });
}

/** Extended key usage with an attacker-chosen extnValue (must be a clean OID sequence). */
export function rawEkuExtension(extnValueDer: ArrayBuffer, critical = false): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.37",
        critical,
        extnValue: extnValueDer,
    });
}

/** An extension OID the OCSP profile does not recognize (criticality is the test knob). */
export function unknownExtension(oid: string, critical: boolean): pkijs.Extension {
    return new pkijs.Extension({
        extnID: oid,
        critical,
        extnValue: new asn1js.OctetString({ valueHex: new Uint8Array([0x01]).buffer }).toBER(false),
    });
}

export function crlDistributionPointsExtension(crlUrls: string[]): pkijs.Extension {
    const cdp = new pkijs.CRLDistributionPoints({
        distributionPoints: crlUrls.map(
            (crlUrl) =>
                new pkijs.DistributionPoint({
                    distributionPoint: [new pkijs.GeneralName({ type: 6, value: crlUrl })],
                })
        ),
    });
    return new pkijs.Extension({
        extnID: "2.5.29.31",
        critical: false,
        extnValue: cdp.toSchema().toBER(false),
    });
}

/** Authority information access: where to ask for the status and to find the issuer. */
function accessExtension(ocspUrl?: string, issuerUrl?: string): pkijs.Extension {
    const entry = (accessMethod: string, value: string) =>
        new pkijs.AccessDescription({
            accessMethod,
            accessLocation: new pkijs.GeneralName({ type: 6, value }),
        });
    const aia = new pkijs.InfoAccess({
        accessDescriptions: [
            ...(ocspUrl === undefined ? [] : [entry("1.3.6.1.5.5.7.48.1", ocspUrl)]),
            ...(issuerUrl === undefined ? [] : [entry("1.3.6.1.5.5.7.48.2", issuerUrl)]),
        ],
    });
    return new pkijs.Extension({
        extnID: "1.3.6.1.5.5.7.1.1",
        critical: false,
        extnValue: aia.toSchema().toBER(false),
    });
}

export interface TestCertificateAuthority {
    cert: pkijs.Certificate;
    keys: TestKeyPair;
}

export async function createTestCA(
    commonName: string,
    options: {
        serial?: number;
        keys?: TestKeyPair;
        notBefore?: Date;
        notAfter?: Date;
        ski?: Uint8Array;
        /** CA key usage content bytes; omitted (no KU) unless a test sets it. */
        keyUsage?: Uint8Array;
    } = {}
): Promise<TestCertificateAuthority> {
    const keys = options.keys ?? (await generateRSAKeyPair());
    const cert = new pkijs.Certificate();
    cert.version = 2;
    cert.serialNumber = new asn1js.Integer({ value: options.serial ?? 1001 });
    cert.subject = distinguishedName(commonName);
    cert.issuer = distinguishedName(commonName);
    cert.notBefore = new pkijs.Time({
        value: options.notBefore ?? new Date("2020-01-01T00:00:00Z"),
    });
    cert.notAfter = new pkijs.Time({ value: options.notAfter ?? new Date("2030-01-01T00:00:00Z") });
    cert.subjectPublicKeyInfo = await importKeyForCertificate(keys.publicKey);
    const extensions: pkijs.Extension[] = [caExtension()];
    if (options.keyUsage) extensions.push(keyUsageExtension(options.keyUsage));
    if (options.ski) extensions.push(skiExtension(options.ski));
    cert.extensions = extensions;
    await cert.sign(keys.privateKey, "SHA-256");
    return { cert: roundTripCertificate(cert), keys };
}

export interface TestLeaf {
    cert: pkijs.Certificate;
    keys: TestKeyPair;
}

export async function createTestLeaf(
    issuer: TestCertificateAuthority,
    options: {
        commonName?: string;
        serial?: number;
        keys?: TestKeyPair;
        ocspUrl?: string;
        /** Where the certificate says that its issuer certificate can be downloaded. */
        issuerUrl?: string;
        /** The issuer name to use instead of the exact subject of the issuer. */
        issuerName?: pkijs.RelativeDistinguishedNames;
        crlUrls?: string[];
        /** Raw CRLDistributionPoints extension; overrides crlUrls when set. */
        crlDPExtension?: pkijs.Extension;
        aki?: Uint8Array;
        notBefore?: Date;
        notAfter?: Date;
        /** Makes it an intermediate CA certificate. */
        certificateAuthority?: boolean;
    } = {}
): Promise<TestLeaf> {
    const keys = options.keys ?? (await generateRSAKeyPair());
    const cert = new pkijs.Certificate();
    cert.version = 2;
    cert.serialNumber = new asn1js.Integer({ value: options.serial ?? 2001 });
    cert.subject = distinguishedName(options.commonName ?? "T06 Leaf");
    cert.issuer = options.issuerName ?? issuer.cert.subject;
    cert.notBefore = new pkijs.Time({
        value: options.notBefore ?? new Date("2020-01-01T00:00:00Z"),
    });
    cert.notAfter = new pkijs.Time({ value: options.notAfter ?? new Date("2030-01-01T00:00:00Z") });
    cert.subjectPublicKeyInfo = await importKeyForCertificate(keys.publicKey);
    const extensions: pkijs.Extension[] = [];
    if (options.certificateAuthority) extensions.push(caExtension());
    if (options.aki) extensions.push(akiExtension(options.aki));
    if (options.ocspUrl || options.issuerUrl) {
        extensions.push(accessExtension(options.ocspUrl, options.issuerUrl));
    }
    if (options.crlDPExtension) {
        extensions.push(options.crlDPExtension);
    } else if (options.crlUrls && options.crlUrls.length > 0) {
        extensions.push(crlDistributionPointsExtension(options.crlUrls));
    }
    if (extensions.length > 0) cert.extensions = extensions;
    await cert.sign(issuer.keys.privateKey, "SHA-256");
    return { cert: roundTripCertificate(cert), keys };
}

export interface TestResponder {
    cert: pkijs.Certificate;
    keys: TestKeyPair;
}

/**
 * Builds a delegated OCSP responder certificate issued by the CA. Defaults
 * describe a fully authorized delegate (digitalSignature KU, OCSPSigning
 * EKU, nocheck); each knob can be turned to build a negative fixture.
 */
export async function createDelegateResponder(
    issuer: TestCertificateAuthority,
    options: {
        commonName?: string;
        serial?: number;
        keys?: TestKeyPair;
        keyUsage?: Uint8Array | null;
        eku?: string[] | null;
        notBefore?: Date;
        notAfter?: Date;
        nocheck?: boolean;
        extraExtensions?: pkijs.Extension[];
    } = {}
): Promise<TestResponder> {
    const keys = options.keys ?? (await generateECKeyPair());
    const cert = new pkijs.Certificate();
    cert.version = 2;
    cert.serialNumber = new asn1js.Integer({ value: options.serial ?? 3001 });
    cert.subject = distinguishedName(options.commonName ?? "T06 OCSP Responder");
    cert.issuer = issuer.cert.subject;
    cert.notBefore = new pkijs.Time({
        value: options.notBefore ?? new Date("2020-01-01T00:00:00Z"),
    });
    cert.notAfter = new pkijs.Time({ value: options.notAfter ?? new Date("2030-01-01T00:00:00Z") });
    cert.subjectPublicKeyInfo = await importKeyForCertificate(keys.publicKey);
    const extensions: pkijs.Extension[] = [];
    const keyUsage = options.keyUsage === undefined ? new Uint8Array([0x80]) : options.keyUsage;
    if (keyUsage !== null) extensions.push(keyUsageExtension(keyUsage));
    const eku = options.eku === undefined ? ["1.3.6.1.5.5.7.3.9"] : options.eku;
    if (eku !== null) extensions.push(extendedKeyUsageExtension(eku));
    if (options.nocheck !== false) extensions.push(ocspNoCheckExtension());
    for (const extra of options.extraExtensions ?? []) extensions.push(extra);
    cert.extensions = extensions;
    await cert.sign(issuer.keys.privateKey, "SHA-256");
    return { cert: roundTripCertificate(cert), keys };
}

// ---------------------------------------------------------------------------
// Signed OCSP responses
// ---------------------------------------------------------------------------

export type OcspFixtureStatus = "good" | "revoked" | "unknown";

export interface OcspSingleResponseSpec {
    cert: pkijs.Certificate;
    issuer: pkijs.Certificate;
    status: OcspFixtureStatus;
    thisUpdate: Date;
    nextUpdate?: Date;
    revocationTime?: Date;
    /** CRLReason value for a valid revoked status; omitted when undefined. */
    revocationReason?: number;
    /**
     * Raw certStatus block for malformed-grammar probes; overrides
     * status/revocationTime/revocationReason. pkijs re-emits the block
     * verbatim, so the response is genuinely signed over these bytes.
     */
    certStatusOverride?: asn1js.BaseBlock;
    singleExtensions?: pkijs.Extension[];
}

export interface OcspResponderIdSpec {
    /** "byName" matches the responder certificate subject, "byKey" its SHA-1 key hash. */
    form: "byName" | "byKey";
    /** Defaults to the signing certificate; override to build a wrong-ResponderID fixture. */
    name?: pkijs.RelativeDistinguishedNames;
    keyHash?: Uint8Array;
}

/** RFC 6960 KeyHash: SHA-1 over the subjectPublicKey BIT STRING contents. */
export async function responderKeyHash(cert: pkijs.Certificate): Promise<Uint8Array> {
    const contents = cert.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView;
    const digest = await globalThis.crypto.subtle.digest("SHA-1", contents.slice(0));
    return new Uint8Array(digest);
}

function certificateStatusBlock(
    status: OcspFixtureStatus,
    revocationTime: Date,
    revocationReason?: number
): asn1js.BaseBlock {
    if (status === "good") {
        return new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 } });
    }
    if (status === "unknown") {
        return new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 2 } });
    }
    const children: asn1js.BaseBlock[] = [
        new asn1js.GeneralizedTime({ valueDate: revocationTime }),
    ];
    if (revocationReason !== undefined) {
        children.push(
            new asn1js.Constructed({
                idBlock: { tagClass: 3, tagNumber: 0 },
                value: [new asn1js.Enumerated({ value: revocationReason })],
            })
        );
    }
    return new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 1 },
        value: children,
    });
}

export function nonceExtension(nonce: Uint8Array): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "1.3.6.1.5.5.7.48.1.2",
        critical: false,
        extnValue: new asn1js.OctetString({ valueHex: toArrayBuffer(nonce) }).toBER(false),
    });
}

export interface SignedOCSPResponseOptions {
    /** Key that signs the response (usually the CA or delegate key pair). */
    signerKeys?: TestKeyPair;
    /** Certificate the ResponderID is derived from; defaults to the issuer. */
    responderCert?: pkijs.Certificate;
    responderId?: OcspResponderIdSpec;
    producedAt: Date;
    responses: OcspSingleResponseSpec[];
    /** Exact nonce bytes to echo in responseExtensions; omitted when undefined. */
    nonceEcho?: Uint8Array;
    extraResponseExtensions?: pkijs.Extension[];
    /**
     * Embedded certificates. `undefined` embeds the responder certificate
     * when it differs from the issuer and nothing otherwise (the
     * issuer-direct no-embedded-cert profile); pass an explicit array
     * (possibly empty) to override.
     */
    certs?: pkijs.Certificate[];
    certIdHash?: string;
    /** ResponseData version; omitted (v1) unless a test sets it explicitly. */
    responseVersion?: number;
}

export async function createSignedOCSPResponse(
    issuer: pkijs.Certificate,
    options: SignedOCSPResponseOptions
): Promise<Uint8Array> {
    const responderCert = options.responderCert ?? issuer;
    const idSpec = options.responderId ?? { form: "byName" as const };
    let responderID: pkijs.RelativeDistinguishedNames | asn1js.OctetString;
    if (idSpec.form === "byName") {
        responderID = idSpec.name ?? responderCert.subject;
    } else {
        responderID = new asn1js.OctetString({
            valueHex: toArrayBuffer(idSpec.keyHash ?? (await responderKeyHash(responderCert))),
        });
    }

    const singles: pkijs.SingleResponse[] = [];
    for (const spec of options.responses) {
        const certID = new pkijs.CertID();
        await certID.createForCertificate(spec.cert, {
            hashAlgorithm: options.certIdHash ?? "SHA-1",
            issuerCertificate: spec.issuer,
        });
        singles.push(
            new pkijs.SingleResponse({
                certID,
                certStatus:
                    spec.certStatusOverride ??
                    certificateStatusBlock(
                        spec.status,
                        spec.revocationTime ?? new Date("2024-06-01T00:00:00Z"),
                        spec.revocationReason
                    ),
                thisUpdate: spec.thisUpdate,
                ...(spec.nextUpdate === undefined ? {} : { nextUpdate: spec.nextUpdate }),
                ...(spec.singleExtensions === undefined
                    ? {}
                    : { singleExtensions: spec.singleExtensions }),
            })
        );
    }

    const responseExtensions: pkijs.Extension[] = [...(options.extraResponseExtensions ?? [])];
    if (options.nonceEcho !== undefined) {
        responseExtensions.push(nonceExtension(options.nonceEcho));
    }

    const tbs = new pkijs.ResponseData({
        responderID,
        producedAt: options.producedAt,
        responses: singles,
        ...(responseExtensions.length === 0 ? {} : { responseExtensions }),
        ...(options.responseVersion === undefined ? {} : { version: options.responseVersion }),
    });
    const certs = options.certs ?? (responderCert === issuer ? [] : [responderCert]);
    const basic = new pkijs.BasicOCSPResponse({
        tbsResponseData: tbs,
        ...(certs.length === 0 ? {} : { certs }),
    });
    if (options.signerKeys === undefined) {
        throw new Error(
            "createSignedOCSPResponse needs signerKeys (private keys are not in the DER)"
        );
    }
    await basic.sign(options.signerKeys.privateKey, "SHA-256");

    const response = new pkijs.OCSPResponse({
        responseStatus: new asn1js.Enumerated({ value: 0 }),
        responseBytes: new pkijs.ResponseBytes({
            responseType: "1.3.6.1.5.5.7.48.1.1",
            response: new asn1js.OctetString({
                valueHex: basic.toSchema().toBER(false),
            }),
        }),
    });
    const bytes = new Uint8Array(response.toSchema().toBER(false));
    // Round-trip through DER so construction errors surface here, not in the test.
    const reparsed = asn1js.fromBER(toArrayBuffer(bytes.slice()));
    if (reparsed.offset === -1) throw new Error("built OCSP response is not DER");
    return bytes;
}

/**
 * Corrupts the BasicOCSPResponse signature BIT STRING in place (structure
 * stays valid, the signature stops verifying). The corruption flips the
 * last signature byte; the re-encoded response keeps byte-identical TBS.
 */
export function corruptResponseSignature(responseBytes: Uint8Array): Uint8Array {
    const outer = asn1js.fromBER(toArrayBuffer(responseBytes.slice()));
    if (outer.offset === -1) throw new Error("response is not DER");
    const response = new pkijs.OCSPResponse({ schema: outer.result });
    const inner = response.responseBytes?.response.valueBlock.valueHexView;
    if (!inner) throw new Error("response has no responseBytes");
    const basicAsn1 = asn1js.fromBER(toArrayBuffer(new Uint8Array(inner).slice()));
    if (basicAsn1.offset === -1) throw new Error("BasicOCSPResponse is not DER");
    const basic = new pkijs.BasicOCSPResponse({ schema: basicAsn1.result });
    const signature = new Uint8Array(basic.signature.valueBlock.valueHexView);
    if (signature.length === 0) throw new Error("response has an empty signature");
    signature[signature.length - 1] = (signature[signature.length - 1] ?? 0) ^ 0x01;
    basic.signature = new asn1js.BitString({ valueHex: toArrayBuffer(signature) });
    response.responseBytes = new pkijs.ResponseBytes({
        responseType: "1.3.6.1.5.5.7.48.1.1",
        response: new asn1js.OctetString({ valueHex: basic.toSchema().toBER(false) }),
    });
    return new Uint8Array(response.toSchema().toBER(false));
}

// ---------------------------------------------------------------------------
// Request inspection (test-side only; the library never imports this file)
// ---------------------------------------------------------------------------

export interface InspectedOCSPRequest {
    requestCount: number;
    certId: pkijs.CertID | null;
    nonces: Uint8Array[];
}

function decodeNonceValue(extension: pkijs.Extension): Uint8Array | null {
    try {
        const raw = extension.extnValue.valueBlock.valueHexView;
        const parsed = asn1js.fromBER(raw.slice(0));
        if (parsed.offset === -1 || !(parsed.result instanceof asn1js.OctetString)) return null;
        if (parsed.offset !== raw.length) return null;
        return new Uint8Array(parsed.result.valueBlock.valueHexView);
    } catch {
        return null;
    }
}

/** Parses request bytes with pkijs directly (no library validator involved). */
export function inspectOCSPRequest(requestBytes: Uint8Array): InspectedOCSPRequest {
    const asn1 = asn1js.fromBER(toArrayBuffer(requestBytes.slice()));
    if (asn1.offset === -1) throw new Error("request is not DER");
    const request = new pkijs.OCSPRequest({ schema: asn1.result });
    const first = request.tbsRequest.requestList[0];
    const nonces: Uint8Array[] = [];
    for (const extension of request.tbsRequest.requestExtensions ?? []) {
        if (extension.extnID !== "1.3.6.1.5.5.7.48.1.2") continue;
        const decoded = decodeNonceValue(extension);
        nonces.push(decoded ?? new Uint8Array(0));
    }
    return {
        requestCount: request.tbsRequest.requestList.length,
        certId: first?.reqCert ?? null,
        nonces,
    };
}

/** Re-encodes request bytes with an extra nonce extension (duplicate-nonce fixture). */
export function requestWithDuplicateNonce(requestBytes: Uint8Array, nonce: Uint8Array): Uint8Array {
    const asn1 = asn1js.fromBER(toArrayBuffer(requestBytes.slice()));
    if (asn1.offset === -1) throw new Error("request is not DER");
    const request = new pkijs.OCSPRequest({ schema: asn1.result });
    const extensions = [...(request.tbsRequest.requestExtensions ?? [])];
    extensions.push(nonceExtension(nonce));
    extensions.push(nonceExtension(nonce));
    request.tbsRequest.requestExtensions = extensions;
    request.tbsRequest.tbsView = new Uint8Array(0);
    return new Uint8Array(request.toSchema(true).toBER(false));
}

/** Re-encodes request bytes with the single request duplicated (multi-request fixture). */
export function requestWithDuplicateEntries(requestBytes: Uint8Array): Uint8Array {
    const asn1 = asn1js.fromBER(toArrayBuffer(requestBytes.slice()));
    if (asn1.offset === -1) throw new Error("request is not DER");
    const request = new pkijs.OCSPRequest({ schema: asn1.result });
    const first = request.tbsRequest.requestList[0];
    if (!first) throw new Error("request has no entries to duplicate");
    request.tbsRequest.requestList = [first, first];
    request.tbsRequest.tbsView = new Uint8Array(0);
    return new Uint8Array(request.toSchema(true).toBER(false));
}

// ---------------------------------------------------------------------------
// Signed CRLs (T07)
// ---------------------------------------------------------------------------
//
// Same independence contract as the OCSP builders above: real keys, real
// signatures, DER round-trips, verifiable without the library's own
// validators (see the T07 report for the openssl receipts).

/** CRL number extension (RFC 5280 5.2.3). */
export function crlNumberExtension(crlNumber: number): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.20",
        critical: false,
        extnValue: new asn1js.Integer({ value: crlNumber }).toBER(false),
    });
}

/** Delta CRL indicator (RFC 5280 5.2.4); presence marks a delta CRL. */
export function deltaCrlIndicatorExtension(baseNumber: number): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.27",
        critical: false,
        extnValue: new asn1js.Integer({ value: baseNumber }).toBER(false),
    });
}

/** Issuing distribution point (RFC 5280 5.2.5) from a pkijs value. */
export function issuingDistributionPointExtension(
    idp: pkijs.IssuingDistributionPoint,
    critical = false
): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.28",
        critical,
        extnValue: idp.toSchema().toBER(false),
    });
}

/** CRL entry reason code (RFC 5280 5.3.1). */
export function reasonCodeExtension(reason: number, critical = false): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.21",
        critical,
        extnValue: new asn1js.Enumerated({ value: reason }).toBER(false),
    });
}

/** CRL entry certificate issuer scope (RFC 5280 5.3.3). */
export function certificateIssuerExtension(
    issuers: pkijs.GeneralName[],
    critical = true
): pkijs.Extension {
    const sequence = new asn1js.Sequence({
        value: issuers.map((issuer) => issuer.toSchema()),
    });
    return new pkijs.Extension({
        extnID: "2.5.29.29",
        critical,
        extnValue: sequence.toBER(false),
    });
}

/** CRL entry hold instruction code (RFC 5280 5.3.4). */
export function holdInstructionExtension(oid: string): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.23",
        critical: false,
        extnValue: new asn1js.ObjectIdentifier({ value: oid }).toBER(false),
    });
}

/** CRL entry invalidity date (RFC 5280 5.3.2). */
export function invalidityDateExtension(date: Date): pkijs.Extension {
    return new pkijs.Extension({
        extnID: "2.5.29.24",
        critical: false,
        extnValue: new asn1js.GeneralizedTime({ valueDate: date }).toBER(false),
    });
}

/** Directory-name GeneralName for cRLIssuer / certificateIssuer scope fixtures. */
export function directoryNameGeneralName(
    name: pkijs.RelativeDistinguishedNames
): pkijs.GeneralName {
    return new pkijs.GeneralName({ type: 4, value: name });
}

/**
 * Builds a CRLDistributionPoints certificate extension from raw
 * DistributionPoint values (scope-binding fixtures: reasons, cRLIssuer,
 * relative names). The plain-URL helper stays for ordinary leaves.
 */
export function crlDistributionPointsExtensionFromPoints(
    points: pkijs.DistributionPoint[]
): pkijs.Extension {
    const cdp = new pkijs.CRLDistributionPoints({ distributionPoints: points });
    return new pkijs.Extension({
        extnID: "2.5.29.31",
        critical: false,
        extnValue: cdp.toSchema().toBER(false),
    });
}

/**
 * ReasonFlags value with exactly the given bits set (bit 1 is
 * keyCompromise), encoded as the raw [1] IMPLICIT BIT STRING content:
 * the unused-bits count octet followed by the data octets.
 * KeyCompromise-only is content `06 40` (wire `81 02 06 40`).
 *
 * The valueHex layout is deliberate, not a layering slip: pkijs
 * DistributionPoint.toSchema emits `reasons.valueBlock.valueHexView`
 * VERBATIM as the [1] content, omitting the unused-bits octet a real
 * BIT STRING carries. Building a textbook BitString here (data octets
 * only, unusedBits set) would emit malformed wire bytes -- the T07 fix
 * round 2 fixture correction (`81 01 40`, where `40` reads as an
 * unused-bits count of 64). The quirk is byte-stable in both
 * directions, so parsed-back values carry the same layout.
 */
export function reasonFlagsBitString(bits: number[]): asn1js.BitString {
    for (const bit of bits) {
        if (!Number.isInteger(bit) || bit < 0 || bit > 15) {
            throw new Error("reason bit out of range for fixture");
        }
    }
    const maxBit = bits.length === 0 ? 0 : Math.max(...bits);
    const octets = Math.floor(maxBit / 8) + 1;
    const data = new Uint8Array(octets);
    for (const bit of bits) {
        const at = Math.floor(bit / 8);
        data[at] = (data[at] ?? 0) | (0x80 >> (bit % 8));
    }
    const unused = octets * 8 - (maxBit + 1);
    return new asn1js.BitString({ valueHex: toArrayBuffer(new Uint8Array([unused, ...data])) });
}

/**
 * Reasons field with attacker-chosen raw [1] content bytes
 * (malformed-grammar probes: empty content, invalid unused-bits
 * counts, nonzero padding). pkijs emits the bytes verbatim.
 */
export function rawReasonFlagsContent(content: Uint8Array): asn1js.BitString {
    return new asn1js.BitString({ valueHex: toArrayBuffer(content) });
}

export interface CrlEntrySpec {
    /** Serial number; ignored when serialValueHex is set. */
    serial?: number;
    /** Raw INTEGER content octets for serial-identity probes (minimal or not). */
    serialValueHex?: Uint8Array;
    revocationDate?: Date;
    entryExtensions?: pkijs.Extension[];
}

export interface SignedCRLOptions {
    /**
     * Key that signs the CRL. Defaults to the issuer keys (direct
     * issuance); override with another CA's keys for a wrong-key fixture.
     */
    signerKeys?: TestKeyPair;
    /**
     * Certificate the CRL issuer name is taken from. Defaults to the
     * issuer; override for a wrong-issuer fixture.
     */
    crlIssuerCert?: pkijs.Certificate;
    /** CRL version (0 = v1, 1 = v2). Defaults to 1 when any extension is present, else 0. */
    version?: number;
    thisUpdate: Date;
    nextUpdate?: Date;
    entries?: CrlEntrySpec[];
    crlExtensions?: pkijs.Extension[];
}

export async function createSignedCRL(
    issuer: TestCertificateAuthority,
    options: SignedCRLOptions
): Promise<Uint8Array> {
    const revokedCertificates = (options.entries ?? []).map((entry) => {
        const userCertificate =
            entry.serialValueHex === undefined
                ? new asn1js.Integer({ value: entry.serial ?? 2001 })
                : new asn1js.Integer({ valueHex: toArrayBuffer(entry.serialValueHex) });
        return new pkijs.RevokedCertificate({
            userCertificate,
            revocationDate: new pkijs.Time({
                value: entry.revocationDate ?? new Date("2026-04-01T00:00:00Z"),
            }),
            ...(entry.entryExtensions === undefined
                ? {}
                : {
                      crlEntryExtensions: new pkijs.Extensions({
                          extensions: entry.entryExtensions,
                      }),
                  }),
        });
    });
    const hasEntryExtensions = (options.entries ?? []).some(
        (entry) => entry.entryExtensions !== undefined
    );
    const hasCrlExtensions =
        options.crlExtensions !== undefined && options.crlExtensions.length > 0;
    const crl = new pkijs.CertificateRevocationList({
        version: options.version ?? (hasCrlExtensions || hasEntryExtensions ? 1 : 0),
        issuer: (options.crlIssuerCert ?? issuer.cert).subject,
        thisUpdate: new pkijs.Time({ value: options.thisUpdate }),
        ...(options.nextUpdate === undefined
            ? {}
            : { nextUpdate: new pkijs.Time({ value: options.nextUpdate }) }),
        ...(revokedCertificates.length === 0 ? {} : { revokedCertificates }),
        ...(options.crlExtensions === undefined || options.crlExtensions.length === 0
            ? {}
            : {
                  crlExtensions: new pkijs.Extensions({
                      extensions: options.crlExtensions,
                  }),
              }),
    });
    await crl.sign((options.signerKeys ?? issuer.keys).privateKey, "SHA-256");
    // pkijs types CertificateRevocationList.toSchema() as `any`; the
    // double assertion recovers the documented SEQUENCE type.
    const schema = crl.toSchema(true) as unknown as asn1js.Sequence;
    const bytes = new Uint8Array(schema.toBER(false));
    // Round-trip through DER so construction errors surface here, not in the test.
    const reparsed = asn1js.fromBER(toArrayBuffer(bytes.slice()));
    if (reparsed.offset === -1 || reparsed.offset !== bytes.length) {
        throw new Error("built CRL is not DER");
    }
    return bytes;
}

/** Encodes one DER element. */
export function der(tag: number, ...contents: Uint8Array[]): Uint8Array {
    const length = contents.reduce((sum, part) => sum + part.length, 0);
    const lengthOctets: number[] = [];
    for (let rest = length; rest > 0; rest = Math.floor(rest / 0x100)) {
        lengthOctets.unshift(rest & 0xff);
    }
    const head =
        length < 0x80 ? [tag, length] : [tag, 0x80 | lengthOctets.length, ...lengthOctets];
    return new Uint8Array(Buffer.concat([Uint8Array.from(head), ...contents]));
}

/** `keyCompromise` as a complete, not critical extension list. */
const REASON_CODE_EXTENSIONS = Uint8Array.from(Buffer.from("300c300a0603551d1504030a0101", "hex"));

/** The serial number of entry `index` of {@link createLargeCRL}. */
export const largeCrlSerial = (index: number): number => 0x100000 + index;

/**
 * Builds a signed CRL with many entries, each with a reason code. It is encoded
 * by hand, because pkijs would need minutes and asn1js refuses the size.
 */
export async function createLargeCRL(
    issuer: TestCertificateAuthority,
    entries: number,
    /** Fields to add after the list of entries. */
    ...fieldsAfterList: Uint8Array[]
): Promise<Uint8Array> {
    const time = (value: string) => der(0x17, Buffer.from(value, "ascii"));
    const sha256WithRsa = Uint8Array.from(Buffer.from("300d06092a864886f70d01010b0500", "hex"));
    const revoked = Array.from({ length: entries }, (_, index) => {
        const serial = largeCrlSerial(index);
        return der(
            0x30,
            der(0x02, Uint8Array.of(serial >>> 16, (serial >>> 8) & 0xff, serial & 0xff)),
            time("260401000000Z"),
            REASON_CODE_EXTENSIONS
        );
    });
    const tbs = der(
        0x30,
        der(0x02, Uint8Array.of(1)),
        sha256WithRsa,
        new Uint8Array(issuer.cert.subject.toSchema().toBER(false)),
        time("260501110000Z"),
        time("260502110000Z"),
        der(0x30, ...revoked),
        ...fieldsAfterList
    );
    const signature = await globalThis.crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        issuer.keys.privateKey,
        toArrayBuffer(tbs)
    );
    return der(0x30, tbs, sha256WithRsa, der(0x03, Uint8Array.of(0), new Uint8Array(signature)));
}

/**
 * Corrupts the CRL signatureValue BIT STRING in place (structure stays
 * valid, the signature stops verifying). Flips the last signature byte;
 * the re-encoded CRL keeps byte-identical TBSCertList.
 */
export function corruptCRLSignature(crlBytes: Uint8Array): Uint8Array {
    const asn1 = asn1js.fromBER(toArrayBuffer(crlBytes.slice()));
    if (asn1.offset === -1 || !(asn1.result instanceof asn1js.Sequence)) {
        throw new Error("CRL is not DER");
    }
    const outer = asn1.result;
    const signatureValue = outer.valueBlock.value[2];
    if (!(signatureValue instanceof asn1js.BitString)) throw new Error("CRL has no signature");
    const signature = new Uint8Array(signatureValue.valueBlock.valueHexView);
    if (signature.length === 0) throw new Error("CRL has an empty signature");
    signature[signature.length - 1] = (signature[signature.length - 1] ?? 0) ^ 0x01;
    outer.valueBlock.value[2] = new asn1js.BitString({
        valueHex: toArrayBuffer(signature),
        unusedBits: signatureValue.valueBlock.unusedBits,
    });
    return new Uint8Array(outer.toBER(false));
}
