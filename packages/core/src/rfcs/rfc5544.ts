/**
 * RFC 5544 - Syntax for Binding Documents with Time-Stamps
 *
 * This module implements TimeStampedData - a CMS content type that binds
 * arbitrary data to RFC 3161 timestamps without modifying the original file.
 *
 * Use cases:
 * - Archival systems
 * - Evidence preservation
 * - Detached timestamping
 * - Legal document timestamping
 */

/* eslint-disable @typescript-eslint/no-deprecated -- the deprecated functions use each other. */
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { TimestampError, TimestampErrorCode } from "../types.js";
import { toArrayBuffer } from "../utils.js";

// RFC 5544 OID: id-ct-timestampedData
const TIMESTAMPED_DATA_OID = "1.2.840.113549.1.9.16.1.31";

/**
 * Options for creating TimeStampedData
 */
export interface TimeStampedDataOptions {
    /** Original data to timestamp (optional - if not provided, only hash is stored) */
    data?: Uint8Array;
    /** Data URI for detached timestamping */
    dataUri?: string;
    /** File name metadata */
    fileName?: string;
    /** MIME type metadata */
    mediaType?: string;
    /** More metadata: values by object identifier, such as `{ "1.2.3.4": ["value"] }` */
    otherMetaData?: Record<string, string[]>;
    /**
     * Set this only when the first timestamp covers the DER-encoded metadata
     * followed by the data (default: false).
     */
    hashProtected?: boolean;
}

/**
 * Parsed TimeStampedData structure
 */
export interface ParsedTimeStampedData {
    /** Version (currently 1) */
    version: number;
    /** Original data if embedded */
    data?: Uint8Array;
    /** Data URI if specified */
    dataUri?: string;
    /** Metadata */
    metaData?: {
        hashProtected: boolean;
        fileName?: string;
        mediaType?: string;
        otherMetaData?: Record<string, string[]>;
    };
    /** Timestamp tokens */
    timestampTokens: Uint8Array[];
}

/**
 * Creates a TimeStampedData envelope containing data bound to timestamps.
 *
 * @param timestampTokens - DER-encoded RFC 3161 timestamp token(s)
 * @param options - Additional options for the envelope
 * @returns DER-encoded TimeStampedData CMS content
 *
 * @example
 * ```typescript
 * import { createTimeStampedData } from "pdf-rfc3161/rfcs/rfc5544";
 * const envelope = createTimeStampedData(tsToken, {
 *     data: fileBytes,
 *     fileName: "contract.pdf",
 *     mediaType: "application/pdf",
 * });
 * ```
 *
 * @deprecated No other tool reads this encoding of RFC 5544. To keep a timestamp
 * with its data, store the token next to the file.
 */
export function createTimeStampedData(
    timestampTokens: Uint8Array | Uint8Array[],
    options: TimeStampedDataOptions = {}
): Uint8Array {
    const tokens = Array.isArray(timestampTokens) ? timestampTokens : [timestampTokens];
    // Create TimeStampedData structure
    const timeStampedDataItems: asn1js.AsnType[] = [
        // version INTEGER { v1(1) }
        new asn1js.Integer({ value: 1 }),
    ];

    // dataUri IA5String OPTIONAL
    if (options.dataUri) {
        timeStampedDataItems.push(new asn1js.IA5String({ value: options.dataUri }));
    }

    // metaData MetaData OPTIONAL
    const metaData = createMetaData(options);
    if (metaData) {
        timeStampedDataItems.push(metaData);
    }

    // content OCTET STRING OPTIONAL
    if (options.data) {
        timeStampedDataItems.push(new asn1js.OctetString({ valueHex: options.data }));
    }

    // temporalEvidence Evidence
    timeStampedDataItems.push(createTemporalEvidence(tokens));

    const timeStampedData = new asn1js.Sequence({
        value: timeStampedDataItems,
    });

    // Wrap in CMS ContentInfo
    const contentInfo = new pkijs.ContentInfo({
        contentType: TIMESTAMPED_DATA_OID,
        content: new asn1js.OctetString({ valueHex: timeStampedData.toBER(false) }),
    });

    return new Uint8Array(contentInfo.toSchema().toBER(false));
}

/**
 * Adds additional timestamp(s) to an existing TimeStampedData envelope.
 *
 * @param envelope - Existing TimeStampedData envelope
 * @param newTokens - Additional timestamp tokens to add
 * @returns Updated TimeStampedData envelope
 *
 * @deprecated No other tool reads this encoding of RFC 5544. To keep a timestamp
 * with its data, store the token next to the file.
 */
export function addTimestampsToEnvelope(envelope: Uint8Array, newTokens: Uint8Array[]): Uint8Array {
    const parsed = parseTimeStampedData(envelope);
    const allTokens = [...parsed.timestampTokens, ...newTokens];

    // Reconstruct with additional tokens
    const options: TimeStampedDataOptions = {
        data: parsed.data,
        dataUri: parsed.dataUri,
        fileName: parsed.metaData?.fileName,
        mediaType: parsed.metaData?.mediaType,
        otherMetaData: parsed.metaData?.otherMetaData,
        hashProtected: parsed.metaData?.hashProtected,
    };

    if (parsed.data) {
        options.data = parsed.data;
    }
    return createTimeStampedData(allTokens, options);
}

/**
 * Parses a TimeStampedData envelope and extracts its contents.
 *
 * @param envelope - DER-encoded TimeStampedData CMS content
 * @returns Parsed TimeStampedData structure
 *
 * @example
 * ```typescript
 * import { parseTimeStampedData } from "pdf-rfc3161/rfcs/rfc5544";
 * const parsed = parseTimeStampedData(envelopeBytes);
 * console.log(parsed.metaData?.fileName, parsed.timestampTokens.length);
 * ```
 *
 * @deprecated No other tool reads this encoding of RFC 5544. To keep a timestamp
 * with its data, store the token next to the file.
 */
export function parseTimeStampedData(envelope: Uint8Array): ParsedTimeStampedData {
    try {
        // Parse CMS ContentInfo
        const asn1 = asn1js.fromBER(toArrayBuffer(envelope));
        if (asn1.offset === -1 || asn1.offset !== envelope.byteLength) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "Failed to parse TimeStampedData envelope"
            );
        }

        const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });

        // Verify content type
        if (contentInfo.contentType !== TIMESTAMPED_DATA_OID) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                `Invalid content type: expected ${TIMESTAMPED_DATA_OID}, got ${contentInfo.contentType}`
            );
        }

        // Parse TimeStampedData
        const timeStampedDataAsn1 = asn1js.fromBER(
            (contentInfo.content as asn1js.OctetString).valueBlock.valueHexView
        );

        if (timeStampedDataAsn1.offset === -1) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "Failed to parse TimeStampedData content"
            );
        }

        // Any shape mismatch crashes below and funnels through the
        // normalized wrapper (stable message plus cause, pinned by tests).
        // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment
        const timeStampedDataSeq = timeStampedDataAsn1.result as asn1js.Sequence;
        const values = timeStampedDataSeq.valueBlock.value;

        let index = 0;

        // Parse version. A missing element throws below and funnels
        // through the normalized wrapper; a present non-INTEGER would
        // otherwise decode as undefined (or, for ENUMERATED, as a
        // numeric valueDec), so reject anything that is not a
        // universal INTEGER by tag. instanceof alone is insufficient
        // because asn1js Enumerated extends Integer.
        const versionElement = values[index++] as asn1js.Integer;
        const version = versionElement.valueBlock.valueDec;
        if (
            versionElement.idBlock.tagClass !== 1 ||
            versionElement.idBlock.tagNumber !== 2 ||
            typeof version !== "number"
        ) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "TimeStampedData version must be an INTEGER"
            );
        }

        // Parse dataUri (optional)
        let dataUri: string | undefined;
        if (values[index] instanceof asn1js.IA5String) {
            dataUri = (values[index++] as asn1js.IA5String).valueBlock.value;
        }

        // Parse metaData (optional)
        // metaData and temporalEvidence are both Sequences -- disambiguate by
        // looking at the first child: metaData starts with a Boolean
        // (hashProtected), while temporalEvidence starts with a context-specific
        // tag for the CHOICE between tstEvidence/ersEvidence.
        let metaData: ParsedTimeStampedData["metaData"];
        if (
            values[index] instanceof asn1js.Sequence &&
            (values[index] as asn1js.Sequence).valueBlock.value[0] instanceof asn1js.Boolean
        ) {
            metaData = parseMetaData(values[index++] as asn1js.Sequence);
        }

        // Parse content (optional) or temporalEvidence
        let data: Uint8Array | undefined;
        let temporalEvidence: asn1js.Sequence;

        if (values[index] instanceof asn1js.OctetString) {
            data = new Uint8Array((values[index++] as asn1js.OctetString).valueBlock.valueHexView);
            temporalEvidence = values[index] as asn1js.Sequence;
        } else {
            // No content field, temporalEvidence is next
            temporalEvidence = values[index] as asn1js.Sequence;
        }

        const timestampTokens = parseTemporalEvidence(temporalEvidence);

        return {
            version,
            dataUri,
            metaData,
            data,
            timestampTokens,
        };
    } catch (error) {
        if (error instanceof TimestampError) {
            throw error;
        }
        // Deterministic rejection: engine-specific crash text stays out
        // of the contract; the original failure is retained as `cause`.
        throw new TimestampError(
            TimestampErrorCode.INVALID_RESPONSE,
            "Failed to parse TimeStampedData envelope",
            error
        );
    }
}

/**
 * Extracts original data from a TimeStampedData envelope.
 *
 * @param envelope - TimeStampedData envelope
 * @returns Original data if embedded, null otherwise
 *
 * @deprecated No other tool reads this encoding of RFC 5544. To keep a timestamp
 * with its data, store the token next to the file.
 */
export function extractDataFromEnvelope(envelope: Uint8Array): Uint8Array | null {
    const parsed = parseTimeStampedData(envelope);
    return parsed.data ?? null;
}

/**
 * Extracts timestamp tokens from a TimeStampedData envelope.
 *
 * @param envelope - TimeStampedData envelope
 * @returns Array of DER-encoded timestamp tokens
 *
 * @deprecated No other tool reads this encoding of RFC 5544. To keep a timestamp
 * with its data, store the token next to the file.
 */
export function extractTimestampsFromEnvelope(envelope: Uint8Array): Uint8Array[] {
    const parsed = parseTimeStampedData(envelope);
    return parsed.timestampTokens;
}

/**
 * Checks only the structure of a TimeStampedData envelope.
 *
 * It checks neither the timestamps nor whether they belong to the data, so the
 * result is also true after the data or a token was replaced.
 *
 * @param envelope - TimeStampedData envelope to verify
 * @returns True if the envelope can be parsed and contains a token
 *
 * @deprecated It checks only that the envelope can be read. It also returns true
 * when the data was changed after the timestamp.
 */
export function verifyTimeStampedDataEnvelope(envelope: Uint8Array): boolean {
    try {
        const parsed = parseTimeStampedData(envelope);
        return parsed.version === 1 && parsed.timestampTokens.length > 0;
    } catch {
        return false;
    }
}

// Helper functions

/** True when the text survives encoding; asn1js turns anything else into an empty identifier. */
function isObjectIdentifier(text: string): boolean {
    const encoded = new asn1js.ObjectIdentifier({ value: text }).toBER(false);
    const decoded = asn1js.fromBER(encoded).result;
    return (
        text !== "" &&
        decoded instanceof asn1js.ObjectIdentifier &&
        decoded.valueBlock.toString() === text
    );
}

function createMetaData(options: TimeStampedDataOptions): asn1js.Sequence | undefined {
    if (!options.fileName && !options.mediaType && !options.otherMetaData) {
        return undefined;
    }

    const metaDataItems: asn1js.AsnType[] = [
        // hashProtected BOOLEAN
        new asn1js.Boolean({ value: options.hashProtected ?? false }),
    ];

    // fileName Utf8String OPTIONAL
    if (options.fileName) {
        metaDataItems.push(new asn1js.Utf8String({ value: options.fileName }));
    }

    // mediaType IA5String OPTIONAL
    if (options.mediaType) {
        metaDataItems.push(new asn1js.IA5String({ value: options.mediaType }));
    }

    // otherMetaData Attributes OPTIONAL
    if (options.otherMetaData) {
        const attributes: asn1js.Sequence[] = [];
        for (const [key, values] of Object.entries(options.otherMetaData)) {
            if (!isObjectIdentifier(key)) {
                throw new TimestampError(
                    TimestampErrorCode.INVALID_ARGUMENT,
                    `otherMetaData key ${JSON.stringify(key)} must be an object identifier such as 1.2.3.4`
                );
            }
            const attrValues = values.map((value: string) => new asn1js.Utf8String({ value }));
            attributes.push(
                new asn1js.Sequence({
                    value: [
                        new asn1js.ObjectIdentifier({ value: key }),
                        new asn1js.Set({ value: attrValues }),
                    ],
                })
            );
        }
        metaDataItems.push(new asn1js.Sequence({ value: attributes }));
    }

    return new asn1js.Sequence({ value: metaDataItems });
}

function createTemporalEvidence(tokens: Uint8Array[]): asn1js.Sequence {
    // For simplicity, we'll implement basic TimeStampTokenEvidence
    // Full RFC 5544 support would include ERS evidence as well
    const timeStampAndCRLs: asn1js.Sequence[] = tokens.map(
        (token) =>
            new asn1js.Sequence({
                value: [
                    new asn1js.OctetString({ valueHex: token }),
                    // CRL is optional, omit for now
                ],
            })
    );

    return new asn1js.Sequence({
        value: [
            // CHOICE: tstEvidence [0] TimeStampTokenEvidence
            new asn1js.Constructed({
                idBlock: { tagClass: 3, tagNumber: 0 }, // context-specific [0]
                value: [new asn1js.Sequence({ value: timeStampAndCRLs })],
            }),
        ],
    });
}

function parseMetaData(metaDataSeq: asn1js.Sequence): ParsedTimeStampedData["metaData"] {
    const values = metaDataSeq.valueBlock.value;
    let index = 0;

    const hashProtected = (values[index++] as asn1js.Boolean).valueBlock.value;

    let fileName: string | undefined;
    if (values[index] instanceof asn1js.Utf8String) {
        fileName = (values[index++] as asn1js.Utf8String).valueBlock.value;
    }

    let mediaType: string | undefined;
    if (values[index] instanceof asn1js.IA5String) {
        mediaType = (values[index++] as asn1js.IA5String).valueBlock.value;
    }

    let otherMetaData: Record<string, string[]> | undefined;
    if (values[index] instanceof asn1js.Sequence) {
        otherMetaData = {};
        const attributes = (values[index] as asn1js.Sequence).valueBlock.value;
        for (const attr of attributes) {
            if (attr instanceof asn1js.Sequence) {
                // Skip (never crash on or coerce) attributes outside the
                // OID plus SET-of-Utf8String shape the builder emits.
                const attrValues = attr.valueBlock.value;
                const attrId = attrValues[0];
                const attrSet = attrValues[1];
                if (
                    attrId instanceof asn1js.ObjectIdentifier &&
                    attrSet instanceof asn1js.Set &&
                    attrSet.valueBlock.value.every((v) => v instanceof asn1js.Utf8String)
                ) {
                    const oid = attrId.valueBlock.toString();
                    otherMetaData[oid] = attrSet.valueBlock.value.map((v: asn1js.AsnType) => {
                        // Every element passed the instanceof gate above.
                        // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment
                        const text = v as asn1js.Utf8String;
                        return text.valueBlock.value;
                    });
                }
            }
        }
    }

    return {
        hashProtected,
        fileName,
        mediaType,
        otherMetaData,
    };
}

function parseTemporalEvidence(evidenceSeq: asn1js.Sequence): Uint8Array[] {
    const values = evidenceSeq.valueBlock.value;
    const tokens: Uint8Array[] = [];

    // Parse tstEvidence [0] TimeStampTokenEvidence
    if (values[0] instanceof asn1js.Constructed) {
        const tstEvidence = values[0];
        if (tstEvidence.valueBlock.value[0] instanceof asn1js.Sequence) {
            const timeStampTokenEvidence = tstEvidence.valueBlock.value[0];
            for (const item of timeStampTokenEvidence.valueBlock.value) {
                if (
                    item instanceof asn1js.Sequence &&
                    item.valueBlock.value[0] instanceof asn1js.OctetString
                ) {
                    const token = item.valueBlock.value[0];
                    tokens.push(new Uint8Array(token.valueBlock.valueHexView));
                }
            }
        }
    }

    return tokens;
}
