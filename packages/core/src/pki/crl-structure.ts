import type * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { TimestampError, TimestampErrorCode } from "../types.js";
import {
    checkCanonicalDERSequence,
    childElements,
    createDerDecodeBudget,
    parseCanonicalDERSequenceTree,
    requireSchemaRoundTrip,
    type DerDecodeBudget,
    type DerElement,
} from "./der-utils.js";

const INTEGER = 0x02;
const BIT_STRING = 0x03;
const UTC_TIME = 0x17;
const GENERALIZED_TIME = 0x18;
const SEQUENCE = 0x30;

/** One revoked certificate of a CRL. The arrays are views of the CRL. */
export interface CrlEntry {
    /** Content octets of the serial number. */
    serial: Uint8Array;
    /** The complete entry. */
    der: Uint8Array;
    /** The complete extension list, if the entry has one. */
    extensions: Uint8Array | undefined;
}

export interface CrlStructure {
    /** The CRL as pkijs reads it, but without its list of revoked certificates. */
    crl: pkijs.CertificateRevocationList;
    /** The TBSCertList of the original CRL: the bytes that are signed. */
    signedBytes: Uint8Array;
    /** Reads the list of revoked certificates; its form has been checked. */
    entries: () => Generator<CrlEntry>;
}

function malformed(description: string, problem: string): TimestampError {
    return new TimestampError(TimestampErrorCode.INVALID_RESPONSE, `${description}: ${problem}`);
}

const isTime = (element: DerElement | undefined): boolean =>
    element?.tag === UTC_TIME || element?.tag === GENERALIZED_TIME;

/**
 * `revokedCertificates` is the only SEQUENCE directly after the one or two
 * dates of a TBSCertList (RFC 5280, 5.1).
 */
function findEntryList(fields: DerElement[]): DerElement | undefined {
    const thisUpdate = fields.findIndex(isTime);
    if (thisUpdate === -1) return undefined;
    const next = fields[isTime(fields[thisUpdate + 1]) ? thisUpdate + 2 : thisUpdate + 1];
    return next?.tag === SEQUENCE ? next : undefined;
}

function* readEntries(
    bytes: Uint8Array,
    list: DerElement | undefined,
    description: string
): Generator<CrlEntry> {
    if (list === undefined) return;
    for (const entry of childElements(bytes, list)) {
        const [serial, date, extensions, ...others] =
            entry.tag === SEQUENCE ? childElements(bytes, entry) : [];
        if (
            serial?.tag !== INTEGER ||
            !isTime(date) ||
            (extensions !== undefined && extensions.tag !== SEQUENCE) ||
            others.length > 0
        ) {
            throw malformed(description, "malformed entry in the list of revoked certificates");
        }
        yield {
            serial: bytes.subarray(serial.contentStart, serial.end),
            der: bytes.subarray(entry.start, entry.end),
            extensions: extensions && bytes.subarray(extensions.start, extensions.end),
        };
    }
}

/** Encodes a SEQUENCE of elements that are already encoded. */
function sequenceOf(parts: Uint8Array[]): Uint8Array {
    const length = parts.reduce((sum, part) => sum + part.length, 0);
    const lengthOctets: number[] = [];
    for (let rest = length; rest > 0; rest = Math.floor(rest / 0x100)) {
        lengthOctets.unshift(rest % 0x100);
    }
    const head =
        length < 0x80
            ? [SEQUENCE, length]
            : [SEQUENCE, 0x80 | lengthOctets.length, ...lengthOctets];
    const result = new Uint8Array(head.length + length);
    result.set(head);
    let offset = head.length;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    return result;
}

/**
 * Checks and reads a CRL. The list of revoked certificates can have a hundred
 * thousand entries, which asn1js refuses and pkijs needs seconds for. So only the
 * rest of the CRL is given to them.
 *
 * @throws TimestampError `INVALID_RESPONSE` if the bytes are not one complete CRL in DER
 */
export function readCrlStructure(
    bytes: Uint8Array,
    description: string,
    budget: DerDecodeBudget = createDerDecodeBudget()
): CrlStructure {
    const root = checkCanonicalDERSequence(bytes, description, budget);
    const [tbs, algorithm, signature, ...others] = childElements(bytes, root);
    if (
        tbs?.tag !== SEQUENCE ||
        algorithm?.tag !== SEQUENCE ||
        signature?.tag !== BIT_STRING ||
        others.length > 0
    ) {
        throw malformed(
            description,
            "must contain TBSCertList, AlgorithmIdentifier, and BIT STRING only"
        );
    }

    const fields = [...childElements(bytes, tbs)];
    const list = findEntryList(fields);
    const entries = () => readEntries(bytes, list, description);
    for (const _entry of entries()) {
        // Reading an entry checks it.
    }

    const element = ({ start, end }: DerElement) => bytes.subarray(start, end);
    const withoutList = sequenceOf([
        sequenceOf(fields.filter((field) => field !== list).map(element)),
        element(algorithm),
        element(signature),
    ]);
    const schema = parseCanonicalDERSequenceTree(withoutList, description, { budget });
    let crl: pkijs.CertificateRevocationList;
    try {
        crl = new pkijs.CertificateRevocationList({ schema });
    } catch {
        throw malformed(description, "bytes do not parse as a CertificateList");
    }
    if (crl.revokedCertificates !== undefined) {
        throw malformed(description, "more than one list of revoked certificates");
    }
    const encoded = crl.toSchema(true) as asn1js.Sequence;
    requireSchemaRoundTrip(withoutList, encoded.toBER(false), description);
    return {
        crl,
        signedBytes: element(tbs),
        entries,
    };
}
