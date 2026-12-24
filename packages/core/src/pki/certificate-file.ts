import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { toArrayBuffer } from "../utils.js";

/** A parsed certificate together with its exact bytes. */
export interface EncodedCertificate {
    cert: pkijs.Certificate;
    bytes: Uint8Array;
}

/** Reads one DER certificate; returns `undefined` if the bytes are something else. */
export function readCertificate(bytes: Uint8Array): EncodedCertificate | undefined {
    try {
        const asn1 = asn1js.fromBER(toArrayBuffer(bytes));
        if (asn1.offset === -1) return undefined;
        return { cert: new pkijs.Certificate({ schema: asn1.result }), bytes };
    } catch {
        return undefined;
    }
}

/** Reads the certificates of a PKCS #7 file (`.p7b`, `.p7c`). */
function readPkcs7(bytes: Uint8Array): EncodedCertificate[] {
    try {
        const asn1 = asn1js.fromBER(toArrayBuffer(bytes));
        if (asn1.offset === -1) return [];
        const file = new pkijs.ContentInfo({ schema: asn1.result });
        const signedData = new pkijs.SignedData({ schema: file.content });
        return (signedData.certificates ?? [])
            .filter((entry) => entry instanceof pkijs.Certificate)
            .map((cert) => ({ cert, bytes: new Uint8Array(cert.toSchema().toBER(false)) }));
    } catch {
        return [];
    }
}

function readDer(bytes: Uint8Array): EncodedCertificate[] {
    const certificate = readCertificate(bytes);
    return certificate === undefined ? readPkcs7(bytes) : [certificate];
}

/** Decodes the blocks of a PEM file. Blocks that are not Base64 are left out. */
function readPem(text: string): Uint8Array[] {
    const blocks: Uint8Array[] = [];
    // The text between two markers never contains "-", so splitting is enough.
    const parts = text.split("-----");
    for (let index = 0; index + 2 < parts.length; index++) {
        const label = /^BEGIN (.{1,30})$/.exec(parts[index] ?? "")?.[1];
        if (label === undefined || parts[index + 2] !== `END ${label}`) continue;
        try {
            const decoded = atob((parts[index + 1] ?? "").replace(/\s/g, ""));
            blocks.push(Uint8Array.from(decoded, (character) => character.charCodeAt(0)));
        } catch {
            // Not Base64.
        }
    }
    return blocks;
}

/** Counts the certificates that a PEM file announces, readable or not. */
export function countPemCertificates(bytes: Uint8Array): number {
    const text = new TextDecoder("latin1").decode(bytes);
    return text.split("-----BEGIN CERTIFICATE-----").length - 1;
}

/**
 * Reads the certificates of a file as CAs offer it for download: one DER
 * certificate, a PKCS #7 file, or either of them in PEM. Returns an empty list
 * if there is none.
 */
export function readCertificateFile(bytes: Uint8Array): EncodedCertificate[] {
    const certificates = readDer(bytes);
    if (certificates.length > 0) return certificates;
    return readPem(new TextDecoder("latin1").decode(bytes)).flatMap(readDer);
}
