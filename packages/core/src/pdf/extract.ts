import * as pkijs from "pkijs";
import {
    type PDFDocument,
    PDFDict,
    PDFName,
    PDFArray,
    PDFHexString,
    PDFNumber,
    PDFRef,
    PDFString,
} from "@cantoo/pdf-lib";
import {
    type Bytes,
    TimestampError,
    TimestampErrorCode,
    type TimestampInfo,
    type VerificationOptions,
    type ExtractOptions,
} from "../types.js";
import { toArrayBuffer, bytesToHex, extractBytesFromByteRange } from "../utils.js";
import { snapshotDateMs } from "../utils/date.js";
import { MAX_GROWN_PDF_SIZE, readPdfInput, batchVerificationByteLimit } from "../constants.js";
import { toBytes } from "../utils/input.js";
import { subtleCrypto } from "../utils/web-crypto.js";
import { parsePdfDate } from "../utils/pdf-date.js";
import { type DSSInfo, readDSSInfo } from "./dss-info.js";
import { pdfToRead } from "./header.js";
import { hexStringSpan, loadPdfDocument } from "./load.js";
import { getLogger } from "../utils/logger.js";
import {
    parseTimestampToken as extractTimestampInfo,
    isCertValidAtTime,
    validityOk,
} from "../pki/pki-utils.js";
import {
    getEmbeddedCertificates,
    hasTimestampingEKU,
    parseTimestampToken as parseStrictTimestampToken,
    selectSignerCertificate,
    validateTimestampESS,
    verifyTimestampCmsSignature,
} from "../tsa/token-validation.js";
import {
    collectAcroFormFields,
    FieldLimitError,
    type ResolvedAcroFormField,
} from "./field-traversal.js";
import { assertTimestampByteRange, type ByteRange } from "./signed-revision.js";

/**
 * What is known about a timestamp:
 *
 * - `"unchecked"`: nothing yet, as after `extractTimestamps`, or a check could
 *   not run. Then `verificationError` says why.
 * - `"invalid"`: a check failed. The document or the timestamp was changed, or
 *   the TSA certificate may not issue timestamps.
 * - `"untrusted"`: every other check passed, but the trust store does not trust
 *   the TSA.
 * - `"valid"`: every check passed. No trust store was given, so anybody can
 *   have issued the timestamp.
 * - `"trusted"`: every check passed, and the trust store trusts the TSA.
 */
export type TimestampStatus = "unchecked" | "invalid" | "untrusted" | "valid" | "trusted";

/**
 * Information about an extracted timestamp signature from a PDF
 */
export interface ExtractedTimestamp {
    /** Timestamp information */
    info: TimestampInfo;
    /**
     * The raw timestamp token (DER-encoded ContentInfo).
     *
     * Fields that inherit one selected PDF /V may share this buffer. Treat it
     * as read-only and copy it before mutation.
     */
    token: Bytes;
    /**
     * Complete decoded /Contents value bytes, including reserved zero padding.
     *
     * Fields that inherit one selected PDF /V may share this buffer. Treat it
     * as read-only and copy it before mutation.
     */
    contentsValueBytes: Uint8Array;
    /** The field name in the PDF */
    fieldName: string;
    /** Whether the signature covers the entire document */
    coversWholeDocument: boolean;
    /** What is known about the timestamp, trust included. */
    status: TimestampStatus;
    /**
     * Whether every requested check passed: true for the status `"valid"` and
     * `"trusted"`. False also before any check; see `status`.
     */
    verified: boolean;
    /** Verification error message if verification failed */
    verificationError?: string;
    /**
     * Machine-readable verification failure code. Every verification-failure
     * result sets it: `INVALID_ARGUMENT` for unsatisfiable
     * chain-validation-time requests, `VERIFICATION_FAILED` for every
     * token, trust, profile, and document-hash failure. A
     * `TimestampError` escaping verification keeps its own code.
     * See MIGRATION.md for the per-path table.
     */
    verificationErrorCode?: TimestampErrorCode;
    /**
     * The certificates found in the timestamp signature.
     * Useful for performing manual revocation checks (CRL/OCSP).
     *
     * Fields that inherit one verified PDF /V may share this array. Treat the
     * array and its certificate objects as read-only; copy before mutation.
     */
    certificates?: pkijs.Certificate[];
    /** Byte range [offset1, length1, offset2, length2] */
    byteRange: [number, number, number, number];
    /** Number of CRLs found in the signature */
    crlCount?: number;
    /** Number of OCSP responses found in the signature */
    ocspCount?: number;
    /** The Reason entry from the PDF Signature Dictionary */
    reason?: string;
    /** The Location entry from the PDF Signature Dictionary */
    location?: string;
    /** The ContactInfo entry from the PDF Signature Dictionary */
    contactInfo?: string;
    /** The Modification Time (M) entry from the PDF Signature Dictionary */
    m?: Date;
}

/**
 * What {@link verifyTimestamp} reads: a result of {@link extractTimestamps},
 * also one that was stored or that comes from an older version.
 */
export type VerifiableTimestamp = Omit<ExtractedTimestamp, "status" | "token"> & {
    token: Uint8Array;
};

/**
 * Input options for the timestamp extraction/verification entries.
 * Extends `ExtractOptions` with the enforced input ceiling. DSS helpers accept
 * plain `ExtractOptions` and do not enforce `maxSize`; pass it only where it
 * is documented as enforced.
 */
export interface ExtractInputOptions extends ExtractOptions {
    /**
     * Maximum accepted input PDF size in bytes. The default is 64 MiB above
     * the 250 MiB that can be signed, so signed files can be read back. An
     * override must be a positive safe integer of at most `MAX_PDF_SIZE`;
     * larger inputs reject with `PDF_ERROR` before any PDF parsing, invalid
     * overrides with `INVALID_ARGUMENT`.
     */
    maxSize?: number;
}

/** An RFC 3161 timestamp that could not be read. */
export interface UnreadableTimestamp {
    /**
     * Name of its signature field, or of the place where a form exceeds the
     * supported number or depth of fields: a timestamp may follow there.
     */
    fieldName: string;
    /** For people; the wording may change. It can quote the PDF. */
    reason: string;
}

/** @internal Detailed timestamp discovery used by archive renewal only. */
export interface ArchiveTimestampDiscovery {
    timestamps: ExtractedTimestamp[];
    malformedFieldNames: string[];
    unreadable: UnreadableTimestamp[];
    dss: DSSInfo | null;
}

/**
 * Returns the exact length of one canonical DER TLV at the start of `bytes`.
 * PDF /Contents reserves a fixed-width hex string, so only the bytes after
 * this TLV can be considered placeholder padding.
 */
function derTlvLength(bytes: Uint8Array): number {
    const firstLengthOctet = bytes[1];
    if (bytes.length < 2 || firstLengthOctet === undefined) {
        throw new Error("Timestamp /Contents does not contain a DER TLV header");
    }
    if (firstLengthOctet < 0x80) {
        const total = 2 + firstLengthOctet;
        if (total > bytes.length)
            throw new Error("Timestamp /Contents DER length exceeds its contents");
        return total;
    }

    const lengthOctets = firstLengthOctet & 0x7f;
    if (lengthOctets === 0 || lengthOctets > 6 || 2 + lengthOctets > bytes.length) {
        throw new Error("Timestamp /Contents uses an invalid DER long-form length");
    }
    const firstLengthByte = bytes[2];
    if (firstLengthByte === undefined || firstLengthByte === 0) {
        throw new Error("Timestamp /Contents uses a non-canonical DER length");
    }

    let contentLength = 0;
    for (let index = 0; index < lengthOctets; index++) {
        const value = bytes[2 + index];
        if (value === undefined) throw new Error("Timestamp /Contents has a truncated DER length");
        contentLength = contentLength * 256 + value;
    }
    if (contentLength < 0x80) {
        throw new Error("Timestamp /Contents uses a non-canonical DER long-form length");
    }
    const total = 2 + lengthOctets + contentLength;
    if (!Number.isSafeInteger(total) || total > bytes.length) {
        throw new Error("Timestamp /Contents DER length exceeds its contents");
    }
    return total;
}

function tokenWithoutPdfContentsPadding(contents: Uint8Array): Bytes {
    const tokenLength = derTlvLength(contents);
    const suffix = contents.subarray(tokenLength);
    if (!suffix.every((byte) => byte === 0)) {
        throw new Error("Timestamp /Contents has a nonzero suffix after its DER token");
    }
    return contents.slice(0, tokenLength);
}

function isRfc3161SubFilter(value: unknown): boolean {
    return value instanceof PDFName && value.toString() === "/ETSI.RFC3161";
}

function isDocumentTimestampType(value: unknown): boolean {
    return value instanceof PDFName && value.toString() === "/DocTimeStamp";
}

function resolveIndirectPdfObject(context: PDFDocument["context"], value: unknown): unknown {
    return value instanceof PDFRef ? context.lookup(value) : value;
}

function fieldNameForDiscovery(field: PDFDict, index: number): string {
    const fieldNameObj = field.get(PDFName.of("T"));
    return fieldNameObj
        ? fieldNameObj.toString().replace(/^\(/, "").replace(/\)$/, "")
        : `Signature${index.toString()}`;
}

interface ParsedTimestampSignatureValue {
    kind: "timestamp";
    info: TimestampInfo;
    token: Bytes;
    contentsBytes: Uint8Array;
    byteRange: ByteRange;
    coversWholeDocument: boolean;
    metadata: TimestampSignatureMetadata;
}

interface TimestampSignatureMetadata {
    reason?: string;
    location?: string;
    contactInfo?: string;
    m?: Date;
}

interface TimestampPlaceholderValue {
    kind: "placeholder";
}

type TimestampSignatureValue = ParsedTimestampSignatureValue | TimestampPlaceholderValue;

type CachedTimestampSignatureValue = { value: TimestampSignatureValue } | { error: unknown };

interface TimestampFieldDescriptor {
    fieldName: string;
    sigValue: PDFDict;
}

/**
 * Finds the fields that hold RFC 3161 timestamps, so that nothing reports an
 * ordinary approval signature or an unrelated value as a malformed timestamp.
 */
function collectTimestampFieldDescriptors(
    pdfDoc: PDFDocument,
    fields: readonly ResolvedAcroFormField[],
    archiveDetailed: boolean,
    recordUnreadableTimestamp: (fieldName: string, reason: unknown) => void
): TimestampFieldDescriptor[] {
    const descriptors: TimestampFieldDescriptor[] = [];

    for (let index = 0; index < fields.length; index += 1) {
        const fieldEntry = fields[index];
        if (fieldEntry === undefined || fieldEntry.isWidget) continue;

        try {
            // FT and V are inheritable AcroForm field attributes. The shared
            // traversal resolves direct and indirect /Kids nodes while keeping
            // a fully qualified field name for each unique field node.
            const ft = resolveIndirectPdfObject(pdfDoc.context, fieldEntry.inheritedValue("FT"));
            if (ft?.toString() !== "/Sig") continue;

            const fieldName =
                fieldEntry.fieldName ?? fieldNameForDiscovery(fieldEntry.field, index);
            const fieldMarksRfc3161 = isRfc3161SubFilter(
                resolveIndirectPdfObject(pdfDoc.context, fieldEntry.inheritedValue("SubFilter"))
            );
            const fieldMarksDocumentTimestamp = isDocumentTimestampType(
                resolveIndirectPdfObject(pdfDoc.context, fieldEntry.inheritedValue("Type"))
            );

            const inheritedValue = fieldEntry.inheritedValue("V");
            if (inheritedValue === undefined) {
                if (fieldMarksRfc3161 || fieldMarksDocumentTimestamp) {
                    recordUnreadableTimestamp(fieldName, "The field has no signature value");
                }
                continue;
            }

            const sigValueRef =
                inheritedValue instanceof PDFRef || inheritedValue instanceof PDFDict
                    ? inheritedValue
                    : undefined;
            const sigValue =
                sigValueRef instanceof PDFRef ? pdfDoc.context.lookup(sigValueRef) : sigValueRef;
            if (!(sigValue instanceof PDFDict) || sigValueRef === undefined) {
                if (fieldMarksRfc3161 || fieldMarksDocumentTimestamp) {
                    recordUnreadableTimestamp(fieldName, "The signature value is not a dictionary");
                }
                continue;
            }

            // Public extraction retains its historical SubFilter-only match.
            // Archive renewal requires the exact Type/SubFilter pair and
            // reports either one alone as a malformed timestamp candidate.
            const valueMarksRfc3161 = isRfc3161SubFilter(sigValue.get(PDFName.of("SubFilter")));
            const valueMarksDocumentTimestamp = isDocumentTimestampType(
                sigValue.get(PDFName.of("Type"))
            );
            if (archiveDetailed && valueMarksRfc3161 !== valueMarksDocumentTimestamp) {
                recordUnreadableTimestamp(fieldName, "Only one of /Type and /SubFilter is right");
                continue;
            }
            if (!valueMarksRfc3161) continue;

            descriptors.push({ fieldName, sigValue });
        } catch {
            // Keep public discovery best-effort. A field cannot be identified
            // as an RFC 3161 candidate unless its marker/value checks above
            // completed, so this mirrors the existing per-field behavior.
            continue;
        }
    }

    return descriptors;
}

function optionalSignatureText(sigValue: PDFDict, name: string): string | undefined {
    const value = sigValue.get(PDFName.of(name));
    if (value === undefined) return undefined;
    return value instanceof PDFString || value instanceof PDFHexString
        ? value.decodeText()
        : value.toString();
}

function timestampSignatureMetadata(sigValue: PDFDict): TimestampSignatureMetadata {
    const reason = optionalSignatureText(sigValue, "Reason");
    const location = optionalSignatureText(sigValue, "Location");
    const contactInfo = optionalSignatureText(sigValue, "ContactInfo");
    const mText = optionalSignatureText(sigValue, "M");
    return {
        ...(reason === undefined ? {} : { reason }),
        ...(location === undefined ? {} : { location }),
        ...(contactInfo === undefined ? {} : { contactInfo }),
        ...(mText === undefined ? {} : { m: parsePdfDate(mText) }),
    };
}

function parseTimestampSignatureValue(
    pdfBytes: Uint8Array,
    sigValue: PDFDict,
    archiveDetailed: boolean
): TimestampSignatureValue {
    const contents = sigValue.get(PDFName.of("Contents"));
    if (!(contents instanceof PDFHexString)) {
        throw new Error("RFC 3161 document timestamp /Contents must be a hex string");
    }

    // Keep the exact decoded PDF value, including all reserved zero padding.
    const contentsBytes = contents.asBytes();
    if (contentsBytes.every((byte) => byte === 0)) {
        if (archiveDetailed) {
            throw new Error("RFC 3161 document timestamp /Contents is an all-zero placeholder");
        }
        return { kind: "placeholder" };
    }

    // A signature placeholder is fixed-width and therefore carries zero
    // bytes after the DER token. Derive the token boundary from its outer DER
    // TLV rather than relaxing the strict token parser.
    const token = tokenWithoutPdfContentsPadding(contentsBytes);
    const byteRange = sigValue.get(PDFName.of("ByteRange"));
    if (!(byteRange instanceof PDFArray) || byteRange.size() !== 4) {
        throw new Error("RFC 3161 document timestamp /ByteRange must contain four numbers");
    }

    const byteRangeStart = byteRange.get(0);
    const byteRangeFirstLength = byteRange.get(1);
    const byteRangeSecondStart = byteRange.get(2);
    const byteRangeSecondLength = byteRange.get(3);
    if (
        !(byteRangeStart instanceof PDFNumber) ||
        !(byteRangeFirstLength instanceof PDFNumber) ||
        !(byteRangeSecondStart instanceof PDFNumber) ||
        !(byteRangeSecondLength instanceof PDFNumber)
    ) {
        throw new Error("RFC 3161 document timestamp /ByteRange must contain four numbers");
    }

    const values = [
        byteRangeStart.asNumber(),
        byteRangeFirstLength.asNumber(),
        byteRangeSecondStart.asNumber(),
        byteRangeSecondLength.asNumber(),
    ] as ByteRange;
    // The gap must be the /Contents of this very dictionary. An update could
    // otherwise replace the dictionary by a copy and show another reason or
    // location next to a valid timestamp. This comes first, because it also
    // keeps many dictionaries from having one long gap scanned for each of them.
    const [gapStart, gapEnd] = hexStringSpan(contents) ?? [];
    if (gapStart !== values[1] || gapEnd !== values[2]) {
        throw new Error(
            "RFC 3161 document timestamp /ByteRange must leave out its own /Contents and nothing else"
        );
    }
    assertTimestampByteRange(pdfBytes, values, contentsBytes);

    return {
        kind: "timestamp",
        info: extractTimestampInfo(token),
        token,
        contentsBytes,
        byteRange: values,
        coversWholeDocument: values[2] + values[3] === pdfBytes.length,
        metadata: timestampSignatureMetadata(sigValue),
    };
}

function cloneTimestampInfo(info: TimestampInfo): TimestampInfo {
    // The decoded nonce belongs to the cached token. Sharing it across fields
    // that inherit one /V keeps imported, attacker-controlled nonce lengths
    // from multiplying by field count; callers that intend to mutate it must
    // make their own copy.
    return {
        ...info,
        genTime: new Date(info.genTime.getTime()),
    };
}

/**
 * Every `VerificationOptions` field the verify worker reads. Each is
 * materialized eagerly below so the original receiver governs; no other
 * field of the options object is ever read downstream.
 */
const POLICY_FIELDS = [
    "trustStore",
    "chainValidationTime",
    "pdf",
    "requireTimestampingEKU",
    "requireCertValidAtGenTime",
    "strictESSValidation",
] as const;

/**
 * Copies verification options for one own-value override while preserving
 * lookup semantics: the same prototype, every non-policy own descriptor
 * (including non-enumerable), and every policy field eagerly read once
 * with the ORIGINAL receiver and rebuilt as an own data property (BASE
 * spread semantics). A spread would drop an inherited or non-enumerable
 * trustStore (T09b-N1); copied getters would instead run with the clone
 * as `this` and lose WeakMap- or proxy-backed policy (T09b-N3). The
 * override is defined, never assigned, so inherited setters cannot
 * swallow it and getter-only shapes cannot throw (T09b-N2). A throwing
 * policy getter becomes a deferred throw the worker raises inside its
 * try/catch, so verification fails with the getter's own diagnostic
 * instead of rejecting uncoded.
 *
 * @internal
 */
export function withOwn(
    o: object | null,
    k: "chainValidationTime" | "pdf",
    v: unknown
): VerificationOptions {
    const s = (o ?? {}) as Record<string, unknown>;
    const d = Object.getOwnPropertyDescriptors(s);
    for (const f of POLICY_FIELDS) {
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- transient fresh descriptors stripped once per clone.
        delete d[f];
    }
    const c = Object.create(Reflect.getPrototypeOf(s), d) as VerificationOptions &
        Record<string, unknown>;
    for (const f of POLICY_FIELDS) {
        try {
            // defineProperty never invokes setters. The override key takes
            // the frozen value without invoking user code; every other
            // policy field is read eagerly with the original receiver
            // (BASE spread semantics).
            Object.defineProperty(c, f, {
                value: f === k ? v : s[f],
                writable: true,
                enumerable: true,
                configurable: true,
            });
        } catch (error) {
            // Deferred throw, unreachable for the override key (its fresh
            // definition cannot fail): the worker reads every policy field
            // inside its try/catch, so this surfaces as verified:false
            // with the getter's own diagnostic.
            Object.defineProperty(c, f, {
                enumerable: true,
                configurable: true,
                get() {
                    throw error;
                },
            });
        }
    }
    return c;
}

/**
 * Freezes a caller-owned `chainValidationTime` Date synchronously at a
 * public entry point, before the first await lets the caller mutate it
 * (T09b-F1). Strings, undefined, and non-Date shapes pass through
 * untouched; a genuine Date becomes a fresh plain Date the caller
 * cannot reach, holding the intrinsic call-time instant. A Date read
 * that throws (revoked proxy) becomes an invalid Date the dispatch
 * codes as INVALID_ARGUMENT. The dispatch snapshot stays as
 * idempotent defense-in-depth.
 *
 * @internal
 */
export function freezeValidationTime(options: VerificationOptions): VerificationOptions {
    let time: unknown;
    try {
        time = options.chainValidationTime;
    } catch {
        return options;
    }
    // Strings, null/undefined, and primitives pass through; every object
    // (Date, revoked proxy, cross-realm, duck type) resolves through the
    // total intrinsic read -- hostile shapes become an invalid Date the
    // dispatch codes as INVALID_ARGUMENT.
    if (typeof time !== "object" || time === null) return options;
    return withOwn(options, "chainValidationTime", new Date(snapshotDateMs(time)));
}

/**
 * Extracts all RFC 3161 document timestamps from a PDF.
 *
 * @param pdfBytes - The PDF document bytes
 * @param options - Extraction options
 * @returns Array of extracted timestamps
 */
export async function extractTimestamps(
    pdfBytes: Uint8Array | ArrayBuffer,
    options?: ExtractInputOptions
): Promise<ExtractedTimestamp[]> {
    const discovery = await discoverTimestamps(pdfBytes, options, false);
    return discovery.timestamps;
}

/**
 * Discovers RFC 3161 document timestamp fields for archive renewal.
 *
 * Unlike the compatible public {@link extractTimestamps} API, this retains
 * the field names of recognized timestamp fields that cannot be parsed, so
 * archive renewal can warn or reject rather than silently overlook them.
 *
 * @internal
 */
export async function discoverArchiveTimestamps(
    pdfBytes: Uint8Array,
    options?: ExtractInputOptions
): Promise<ArchiveTimestampDiscovery> {
    return discoverTimestamps(pdfBytes, options, true);
}

/**
 * Makes sure that a file is never returned as signed when the timestamp just
 * added to it cannot be found again.
 *
 * @internal
 */
export async function assertTimestampReadable(
    pdfBytes: Uint8Array,
    token: Uint8Array,
    password: string | Uint8Array | undefined
): Promise<void> {
    const { timestamps, unreadable } = await discoverTimestamps(pdfBytes, { password }, true);
    const isNewOne = (timestamp: ExtractedTimestamp): boolean =>
        timestamp.token.length === token.length &&
        timestamp.token.every((byte, index) => byte === token[index]);
    if (timestamps.some(isNewOne)) return;
    throw new TimestampError(
        TimestampErrorCode.PDF_ERROR,
        `The new timestamp cannot be read back from the signed PDF: ${
            unreadable.at(-1)?.reason ?? "its field was not found"
        }`
    );
}

async function discoverTimestamps(
    pdf: Uint8Array | ArrayBuffer,
    options: ExtractInputOptions | undefined,
    archiveDetailed: boolean
): Promise<ArchiveTimestampDiscovery> {
    const pdfBytes = pdfToRead(readPdfInput(pdf, options?.maxSize, MAX_GROWN_PDF_SIZE));
    let pdfDoc;
    try {
        pdfDoc = await loadPdfDocument(pdfBytes, {
            password: options?.password,
            ignoreEncryption: options?.ignoreEncryption,
        });
    } catch (error) {
        const isAboutPassword =
            error instanceof TimestampError &&
            (error.code === TimestampErrorCode.PASSWORD_ERROR ||
                error.code === TimestampErrorCode.INVALID_ARGUMENT);
        if (isAboutPassword) throw error;
        throw new TimestampError(
            TimestampErrorCode.PDF_ERROR,
            `Failed to parse PDF: ${error instanceof Error ? error.message : String(error)}`,
            error
        );
    }
    // pdf-lib can synthesize a document instance with no catalog for a
    // truncated header/xref. Preserve the public parse-error contract for
    // that case rather than treating it as an ordinary PDF without fields.
    if (!(pdfDoc.catalog instanceof PDFDict)) {
        throw new TimestampError(
            TimestampErrorCode.PDF_ERROR,
            "Failed to parse PDF: missing catalog"
        );
    }

    const timestamps: ExtractedTimestamp[] = [];
    const malformedFieldNames: string[] = [];
    const unreadable: UnreadableTimestamp[] = [];
    const dss = readDSSInfo(pdfDoc);
    const recordMalformed = (name: string, message: string): void => {
        if (malformedFieldNames.includes(name)) return;
        malformedFieldNames.push(name);
        if (!archiveDetailed) getLogger().warn(message);
    };
    const recordUnreadable = (fieldName: string, reason: unknown): void => {
        if (unreadable.some((entry) => entry.fieldName === fieldName)) return;
        unreadable.push({
            fieldName,
            reason: reason instanceof Error ? reason.message : String(reason),
        });
    };
    const recordMalformedField = (fieldName: string | undefined, error?: unknown): void => {
        const name = fieldName ?? "<AcroForm>";
        if (!(error instanceof FieldLimitError)) {
            recordMalformed(name, `Skipping malformed form field '${name}'.`);
            return;
        }
        // A timestamp may be among the fields that were not read.
        recordMalformed(name, `The form is too large; fields in '${name}' were not read.`);
        recordUnreadable(name, error);
    };
    const recordUnreadableTimestamp = (name: string, reason: unknown): void => {
        recordMalformed(name, `Skipping malformed RFC 3161 document timestamp '${name}'.`);
        recordUnreadable(name, reason);
    };

    let fields: ReturnType<typeof collectAcroFormFields>;
    try {
        fields = collectAcroFormFields(pdfDoc, {
            continueOnError: true,
            onMalformedField: recordMalformedField,
        });
    } catch {
        // Public extraction has always been best-effort. A malformed ordinary
        // AcroForm tree must not turn a timestamp listing into a PDF-load
        // error. Archive renewal must not silently treat a malformed field
        // graph as a document with no timestamps, because strict renewal
        // needs an auditable rejection target even when no field name can be
        // resolved safely.
        recordMalformedField(undefined);
        return { timestamps, malformedFieldNames, unreadable, dss };
    }

    const descriptors = collectTimestampFieldDescriptors(
        pdfDoc,
        fields,
        archiveDetailed,
        recordUnreadableTimestamp
    );
    // Fields that inherit one /V share its parsed value.
    const signatureValueCache = new Map<PDFDict, CachedTimestampSignatureValue>();
    for (const { fieldName, sigValue } of descriptors) {
        try {
            let cached = signatureValueCache.get(sigValue);
            if (cached === undefined) {
                try {
                    cached = {
                        value: parseTimestampSignatureValue(pdfBytes, sigValue, archiveDetailed),
                    };
                } catch (error) {
                    cached = { error };
                }
                signatureValueCache.set(sigValue, cached);
            }
            if ("error" in cached) throw cached.error;
            if (cached.value.kind === "placeholder") continue;
            const parsedValue = cached.value;

            timestamps.push({
                info: cloneTimestampInfo(parsedValue.info),
                token: parsedValue.token,
                contentsValueBytes: parsedValue.contentsBytes,
                fieldName,
                coversWholeDocument: parsedValue.coversWholeDocument,
                byteRange: [...parsedValue.byteRange] as ByteRange,
                status: "unchecked",
                verified: false, // Not verified until verifyTimestamp is called
                ...parsedValue.metadata,
                ...(parsedValue.metadata.m === undefined
                    ? {}
                    : { m: new Date(parsedValue.metadata.m.getTime()) }),
            });
        } catch (error) {
            recordUnreadableTimestamp(fieldName, error);
        }
    }

    return { timestamps, malformedFieldNames, unreadable, dss };
}

function freshVerdict(timestamp: VerifiableTimestamp): ExtractedTimestamp {
    const result: ExtractedTimestamp = {
        ...timestamp,
        token: timestamp.token as Bytes,
        status: "unchecked",
        verified: false,
    };
    delete result.verificationError;
    delete result.verificationErrorCode;
    delete result.certificates;
    delete result.crlCount;
    delete result.ocspCount;
    return result;
}

/**
 * Builds a `verified: false` result that always carries the adopted
 * machine-readable `verificationErrorCode`. `certificates` stays absent
 * (not undefined) when the failure precedes signer selection. Only a failed
 * check makes a timestamp invalid; one that could not run leaves it unchecked.
 */
function failVerify(
    timestamp: ExtractedTimestamp,
    verificationError: string,
    verificationErrorCode: TimestampErrorCode,
    certificates?: pkijs.Certificate[],
    status: TimestampStatus = COULD_NOT_CHECK.has(verificationErrorCode) ? "unchecked" : "invalid"
): ExtractedTimestamp {
    return {
        ...freshVerdict(timestamp),
        status,
        verificationError,
        verificationErrorCode,
        ...(certificates !== undefined && { certificates }),
    };
}

const COULD_NOT_CHECK: ReadonlySet<TimestampErrorCode> = new Set([
    TimestampErrorCode.INVALID_ARGUMENT,
    TimestampErrorCode.UNSUPPORTED_ALGORITHM,
]);

// Private batch bookkeeping: parse failures must preserve each alias's own
// unverified discovery info. Never attach this marker to a public result.
interface VerificationAttempt {
    info?: TimestampInfo;
}

async function verifyOneTimestamp(
    input: VerifiableTimestamp,
    options: VerificationOptions = {},
    attempt?: VerificationAttempt
): Promise<ExtractedTimestamp> {
    const timestamp = freshVerdict(input);
    // Throws: without it, a good document would be reported as failing.
    subtleCrypto();
    try {
        const parsed = parseStrictTimestampToken(timestamp.token);
        timestamp.info = parsed.info;
        if (attempt !== undefined) attempt.info = parsed.info;
        const certificates = getEmbeddedCertificates(parsed.signedData);
        const signingCertificate = selectSignerCertificate(parsed.signerInfo, certificates);
        const crlCount = parsed.signedData.crls?.length ?? 0;
        const ocspCount = parsed.signedData.ocsps?.length ?? 0;

        // Step 1: Verify document hash if PDF is provided. Use the parsed
        // TSTInfo rather than caller-supplied metadata.
        if (options.pdf) {
            const pdf = pdfToRead(toBytes(options.pdf, "pdf"));
            assertTimestampByteRange(pdf, timestamp.byteRange, timestamp.contentsValueBytes);
            const dataToHash = extractBytesFromByteRange(pdf, timestamp.byteRange);
            const hashBuffer = await subtleCrypto().digest(
                parsed.info.hashAlgorithm,
                toArrayBuffer(dataToHash)
            );
            const actualHash = bytesToHex(hashBuffer);

            if (actualHash.toLowerCase() !== parsed.info.messageDigest.toLowerCase()) {
                return failVerify(
                    timestamp,
                    `Document hash mismatch. Expected ${parsed.info.messageDigest}, found ${actualHash}`,
                    TimestampErrorCode.VERIFICATION_FAILED,
                    certificates
                );
            }
        }

        // Step 2: Reuse the pre-embed CMS verifier after selecting the signer
        // by its original SID. This validates signed attributes, content digest,
        // and the CMS signature without treating certificate order as authority.
        await verifyTimestampCmsSignature(parsed.signedData, parsed.signerInfo, signingCertificate);

        // Strict RFC 3161 EKU validation. This opt-out is retained only
        // for post-embed historical verification, never the pre-embed gate.
        const requireEKU = options.requireTimestampingEKU ?? true;
        if (requireEKU) {
            if (!hasTimestampingEKU(signingCertificate)) {
                return failVerify(
                    timestamp,
                    "Signing certificate must have one critical exclusive id-kp-timeStamping ExtendedKeyUsage required by RFC 3161 Sec. 2.3",
                    TimestampErrorCode.VERIFICATION_FAILED,
                    certificates
                );
            }
        }

        // Enforce that the signing TSA cert is valid at genTime.
        // Otherwise an expired or not-yet-valid TSA cert can mint timestamps.
        // Defaults to `true` since 0.2.0; opt out with
        // `requireCertValidAtGenTime: false`.
        const requireValidity = options.requireCertValidAtGenTime ?? true;
        if (requireValidity) {
            const genTime = parsed.info.genTime;
            if (!(genTime instanceof Date)) {
                return failVerify(
                    timestamp,
                    "requireCertValidAtGenTime: token has no genTime to compare against",
                    TimestampErrorCode.VERIFICATION_FAILED,
                    certificates
                );
            }
            if (
                !validityOk(signingCertificate) ||
                !isCertValidAtTime(signingCertificate, genTime)
            ) {
                return failVerify(
                    timestamp,
                    `Signing certificate was not valid at genTime ${genTime.toISOString()} (notBefore=${signingCertificate.notBefore.value instanceof Date ? signingCertificate.notBefore.value.toISOString() : "unknown"}, notAfter=${signingCertificate.notAfter.value instanceof Date ? signingCertificate.notAfter.value.toISOString() : "unknown"})`,
                    TimestampErrorCode.VERIFICATION_FAILED,
                    certificates
                );
            }
        }

        // Complete ESS signing-certificate binding check.
        if (options.strictESSValidation) {
            await validateTimestampESS(parsed.signerInfo, signingCertificate);
        }

        // Trust comes last, so "untrusted" means that nothing else is wrong.
        if (options.trustStore) {
            // Put the SID-selected signer first: the trust store verifies
            // chain[0] and treats the remaining CMS bag entries as untrusted
            // path-building candidates. This remains caller-owned trust
            // policy; self-consistency alone never establishes TSA trust.
            const chain = [
                signingCertificate,
                ...certificates.filter((certificate) => certificate !== signingCertificate),
            ];
            // Historical requests need the store capability and a
            // finite date; incapable stores fail loudly with a code,
            // never silently at a wrong date.
            const validationTime = options.chainValidationTime ?? "renewal";
            let isTrusted: boolean;
            // "renewal" is resolved for a list of timestamps; one alone has no newer one.
            if (validationTime === "current" || validationTime === "renewal") {
                isTrusted = await options.trustStore.verifyChain(chain);
            } else {
                const checkDate =
                    validationTime === "genTime" ? parsed.info.genTime : validationTime;
                if (typeof options.trustStore.verifyChainAtTime !== "function") {
                    return failVerify(
                        timestamp,
                        "trust store does not support verifyChainAtTime",
                        TimestampErrorCode.INVALID_ARGUMENT,
                        certificates
                    );
                }
                // Snapshot before the store await; the store gets a fresh Date.
                const checkMs = snapshotDateMs(checkDate);
                if (!Number.isFinite(checkMs)) {
                    return failVerify(
                        timestamp,
                        "chainValidationTime must be a finite date",
                        TimestampErrorCode.INVALID_ARGUMENT,
                        certificates
                    );
                }
                isTrusted = await options.trustStore.verifyChainAtTime(chain, new Date(checkMs));
            }
            if (!isTrusted) {
                return failVerify(
                    timestamp,
                    "Certificate chain not trusted",
                    TimestampErrorCode.VERIFICATION_FAILED,
                    certificates,
                    "untrusted"
                );
            }
        }

        return {
            ...timestamp,
            status: options.trustStore ? "trusted" : "valid",
            verified: true,
            certificates,
            crlCount,
            ocspCount,
        };
    } catch (error) {
        return failVerify(
            timestamp,
            error instanceof Error ? error.message : String(error),
            error instanceof TimestampError ? error.code : TimestampErrorCode.VERIFICATION_FAILED
        );
    }
}

/**
 * Verifies an extracted timestamp's cryptographic signature and trust
 * properties. When PDF bytes are supplied, the /ByteRange must leave out
 * exactly the timestamp's /Contents before its message imprint is checked.
 *
 * The verification runs in order:
 *   1. The raw CMS token is parsed strictly and its signer is selected by
 *      the original issuer/serial or SubjectKeyIdentifier SID.
 *   2. (optional, when `options.pdf` is supplied) The document ByteRange
 *      hash matches the parsed messageImprint.
 *   3. The shared CMS verifier checks signed attributes, content digest, and
 *      signature math with the SID-selected certificate.
 *   4. (enabled by default) The selected certificate has one
 *      critical EKU whose sole value is id-kp-timeStamping.
 *   5. (enabled by default) The selected certificate is valid at
 *      the token's generation time.
 *   6. (opt-in) Complete signed ESS v1/v2 bindings
 *      match the selected certificate.
 *   7. (optional, when `options.trustStore` is supplied) The caller's trust
 *      policy validates that signer's certificate chain. No default trust is
 *      assumed by this function.
 *
 * @param timestamp - The {@link ExtractedTimestamp} to verify.
 * @param options - Optional {@link VerificationOptions}.
 * @returns A fresh result with verdict fields from this attempt only. The
 *   input is unchanged. After strict token parsing, `info` describes the
 *   current token even if a later check fails; a parse failure retains the
 *   unverified input/discovery `info` required by `ExtractedTimestamp`.
 *
 * @example
 * Basic verify (CMS signature and the default RFC 3161 profile checks; no
 * trust policy is implied):
 * ```typescript
 * const verified = await verifyTimestamp(extracted);
 * if (!verified.verified) throw new Error(verified.verificationError);
 * ```
 *
 * @example
 * Verification with chain validation and opt-in complete ESS binding checks:
 * ```typescript
 * // Since 0.2.0, requireTimestampingEKU and requireCertValidAtGenTime
 * // default to `true`. The only remaining opt-in is strictESSValidation.
 * const verified = await verifyTimestamp(extracted, {
 *     trustStore: myTSARoots,
 *     pdf: originalPdfBytes,
 *     strictESSValidation: true,
 * });
 * ```
 *
 * @example
 * Caller-policy opt-outs for a token whose TSA certificate lacks the
 * id-kp-timeStamping EKU or was outside its validity window at `genTime`:
 * ```typescript
 * const verified = await verifyTimestamp(extracted, {
 *     trustStore: myTSARoots,
 *     pdf: originalPdfBytes,
 *     requireTimestampingEKU: false,
 *     requireCertValidAtGenTime: false,
 * });
 * ```
 */
export async function verifyTimestamp(
    timestamp: VerifiableTimestamp,
    options: VerificationOptions = {}
): Promise<ExtractedTimestamp> {
    // Freeze the call-time instant before the worker's first await.
    return verifyOneTimestamp(timestamp, freezeValidationTime(options));
}

function coveredByteLength(timestamp: ExtractedTimestamp): number | undefined {
    const length1 = timestamp.byteRange[1];
    const length2 = timestamp.byteRange[3];
    if (
        !Number.isSafeInteger(length1) ||
        !Number.isSafeInteger(length2) ||
        length1 < 0 ||
        length2 < 0 ||
        length1 > Number.MAX_SAFE_INTEGER - length2
    ) {
        return undefined;
    }
    return length1 + length2;
}

function verificationWorkBudgetFailure(timestamp: ExtractedTimestamp): ExtractedTimestamp {
    return failVerify(
        timestamp,
        "Timestamp verification work budget exhausted",
        TimestampErrorCode.VERIFICATION_FAILED,
        undefined,
        "unchecked"
    );
}

function cloneSharedVerification(
    timestamp: ExtractedTimestamp,
    shared: ExtractedTimestamp,
    parsedInfo?: TimestampInfo
): ExtractedTimestamp {
    const result: ExtractedTimestamp = {
        ...freshVerdict(timestamp),
        status: shared.status,
        verified: shared.verified,
    };
    if (parsedInfo !== undefined) result.info = cloneTimestampInfo(parsedInfo);
    if (shared.verified) {
        result.crlCount = shared.crlCount;
        result.ocspCount = shared.ocspCount;
    }
    if (shared.verificationError !== undefined) {
        result.verificationError = shared.verificationError;
    }
    if (shared.verificationErrorCode !== undefined) {
        result.verificationErrorCode = shared.verificationErrorCode;
    }
    if (shared.certificates !== undefined) {
        result.certificates = shared.certificates;
    }
    return result;
}

/** Where the part of the PDF ends that a timestamp covers. */
const coveredEnd = ({ byteRange }: ExtractedTimestamp): number => byteRange[2] + byteRange[3];

/**
 * Verifies extracted timestamps, with one CMS verification for all fields that
 * share a signature value. The results keep the order of the input.
 *
 * This is intentionally internal: public callers use {@link verifyTimestamp}
 * for one timestamp or {@link verifyPdfTimestamps} for a PDF.
 * When PDF bytes are supplied, a fixed aggregate 512 MiB covered
 * byte budget is reserved before any per-value PDF copy or hash. Exhausted
 * values retain their input order and return `verified: false`; archive strict
 * renewal consequently rejects before mutation while default renewal warns.
 *
 * @internal
 */
export async function verifyTimestampList(
    timestamps: readonly ExtractedTimestamp[],
    options: VerificationOptions = {}
): Promise<ExtractedTimestamp[]> {
    // Freeze the call-time instant before the first per-value await.
    const frozen = freezeValidationTime(options);
    const verifiedValues = new Map<
        Uint8Array,
        VerificationAttempt & { result: ExtractedTimestamp }
    >();
    const results: ExtractedTimestamp[] = [];
    let coveredBytesReserved = 0;
    const maxCoveredBytes = batchVerificationByteLimit(frozen.pdf?.byteLength ?? 0);

    const followRenewals =
        (frozen.chainValidationTime ?? "renewal") === "renewal" &&
        typeof frozen.trustStore?.verifyChainAtTime === "function";
    // Each timestamp covers everything before it, so the newest one ends last.
    const order = followRenewals
        ? [...timestamps.entries()].sort(([, a], [, b]) => coveredEnd(b) - coveredEnd(a))
        : timestamps.entries();
    // The next newer timestamp that is valid itself.
    let renewal: { end: number; time: Date } | undefined;

    for (const [index, timestamp] of order) {
        // Discovery gives the fields that share one /V the same buffer.
        const key = timestamp.contentsValueBytes;
        const shared = verifiedValues.get(key);
        if (shared !== undefined) {
            results[index] = cloneSharedVerification(timestamp, shared.result, shared.info);
            continue;
        }

        // Reserve the exact PDF bytes that this distinct signature would copy
        // and hash before entering verifyOneTimestamp. Invalid geometry
        // keeps its established verifier error; only valid safe lengths are
        // charged to the aggregate work budget.
        const coveredBytes = frozen.pdf === undefined ? undefined : coveredByteLength(timestamp);
        if (coveredBytes !== undefined && coveredBytes > maxCoveredBytes - coveredBytesReserved) {
            const exhausted = verificationWorkBudgetFailure(timestamp);
            verifiedValues.set(key, { result: exhausted });
            results[index] = exhausted;
            continue;
        }
        if (coveredBytes !== undefined) coveredBytesReserved += coveredBytes;

        // Sequential processing gives untrusted PDFs a fixed peak of one CMS
        // parse/signature verification. The cache avoids repeating that work
        // when several AcroForm fields inherit the same selected /V value.
        const attempt: VerificationAttempt = {};
        const end = coveredEnd(timestamp);
        const optionsAtRenewal =
            renewal !== undefined && end < renewal.end
                ? withOwn(frozen, "chainValidationTime", new Date(renewal.time))
                : frozen;
        const verified = await verifyOneTimestamp(timestamp, optionsAtRenewal, attempt);
        verifiedValues.set(key, { result: verified, ...attempt });
        results[index] = verified;
        if (followRenewals && verified.verified) {
            renewal = { end, time: verified.info.genTime };
        }
    }
    return results;
}

/**
 * Extracts and verifies every RFC 3161 timestamp in a PDF in one call.
 *
 * Produces the same ordered results as extracting then verifying each value,
 * while processing unique signature values sequentially. The original PDF bytes
 * are automatically forwarded to `verifyTimestamp` so document-hash checks run
 * by default.
 *
 * @param pdfBytes - The PDF document to inspect.
 * @param options - Combined extract+verify options (all optional).
 * @returns One `ExtractedTimestamp` per signature, each with `verified`
 *   reflecting the verify-step outcome.
 *
 * @example
 * ```typescript
 * // EKU enforcement is on by default since 0.2.0; just pass trustStore.
 * const verified = await verifyPdfTimestamps(pdf, { trustStore });
 * console.log(`${verified.filter(t => t.verified).length}/${verified.length} valid`);
 * ```
 */
export async function verifyPdfTimestamps(
    pdfBytes: Uint8Array | ArrayBuffer,
    options: ExtractInputOptions & Omit<VerificationOptions, "pdf"> = {}
): Promise<ExtractedTimestamp[]> {
    return (await inspectPdfTimestamps(pdfBytes, options)).timestamps;
}

/** What {@link inspectPdfTimestamps} found in a PDF. */
export interface PdfTimestampInspection {
    /** The same verified results as `verifyPdfTimestamps`. */
    timestamps: ExtractedTimestamp[];
    /** Timestamps that `timestamps` lacks because they could not be read. */
    unreadable: UnreadableTimestamp[];
    /** Number of LTV entries, or null without a Document Security Store. */
    dss: DSSInfo | null;
}

/**
 * Like `verifyPdfTimestamps`, but also reports what that list cannot show:
 * timestamps that could not be read, and the size of the LTV data. The PDF is
 * parsed once for all of it.
 *
 * `verified` is about the part of the PDF that a timestamp covers. If no
 * timestamp has `coversWholeDocument`, something was added after the newest one:
 * LTV data, which versions 0.2.0 to 0.4.2 wrote there, or a changed page.
 *
 * @example
 * ```typescript
 * const { timestamps, unreadable } = await inspectPdfTimestamps(pdf, { trustStore });
 * const wholeFileIsTimestamped =
 *     unreadable.length === 0 &&
 *     timestamps.every((timestamp) => timestamp.verified) &&
 *     timestamps.some((timestamp) => timestamp.coversWholeDocument);
 * ```
 */
export async function inspectPdfTimestamps(
    pdfBytes: Uint8Array | ArrayBuffer,
    options: ExtractInputOptions & Omit<VerificationOptions, "pdf"> = {}
): Promise<PdfTimestampInspection> {
    // Freeze the call-time instant before discovery awaits; discovery
    // itself never reads chainValidationTime.
    const frozen = freezeValidationTime(options);
    const pdf = pdfToRead(toBytes(pdfBytes, "pdf"));
    const { timestamps, unreadable, dss } = await discoverTimestamps(pdf, options, false);
    return {
        timestamps: await verifyTimestampList(timestamps, withOwn(frozen, "pdf", pdf)),
        unreadable,
        dss,
    };
}
