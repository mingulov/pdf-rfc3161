import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PDFRef } from "pdf-lib-incremental-save";
import { type DSSInfo, readDSSInfo } from "./dss-info.js";
import { TimestampError, TimestampErrorCode, type ExtractOptions } from "../types.js";
import { toArrayBuffer } from "../utils.js";
import type { OperationBudgetLimits } from "../utils/operation-budget.js";
import type { RevocationFetchContext } from "../pki/validation-types.js";
import { loadPdfDocument } from "./load.js";
import { toBytes } from "../utils/input.js";
import { updateValidationStore } from "./validation-store.js";

/**
 * LTV (Long-Term Validation) data extracted from a timestamp token
 */
export interface LTVData {
    /** DER-encoded certificate candidate material from the timestamp token or caller. */
    certificates: Uint8Array[];
    /** DER-encoded CRL candidate material; caller-supplied bytes are caller-responsible. */
    crls: Uint8Array[];
    /** DER-encoded OCSP candidate material; caller-supplied bytes are caller-responsible. */
    ocspResponses: Uint8Array[];
}

/**
 * Settings for LTV data completion, allowing custom network fetchers.
 *
 * Every fetcher (built-in or custom), every retry, and every repeated
 * URL consumes from one operation budget per completion. Custom fetchers
 * are counted like built-in I/O (one attempt per call, returned bytes
 * counted) and their returns are size-checked against the same service
 * caps, whether or not they observe the trailing context argument.
 * Explicitly: a legacy fetcher that ignores the abort signal cannot have
 * its underlying I/O forcibly cancelled, nor its internal allocations
 * bounded, by the caller; late results are discarded once the budget is
 * spent, but the fetcher's own work already happened.
 */
export interface LTVSettings {
    fetchers?: {
        certFetcher?: (url: string, context?: RevocationFetchContext) => Promise<Uint8Array>;
        ocspFetcher?: (
            url: string,
            request: Uint8Array,
            context?: RevocationFetchContext
        ) => Promise<Uint8Array>;
        crlFetcher?: (url: string, context?: RevocationFetchContext) => Promise<Uint8Array>;
    };
    /**
     * Per-completion operation-budget overrides. Omitted fields take the
     * default budget (32 attempts, 20 MiB, 32 certificates, 8 URLs per
     * certificate, 60 s elapsed). Exhaustion yields partial data plus
     * diagnostics, never a failure.
     */
    budget?: OperationBudgetLimits;
    /**
     * Validation check-time carried by the completion's budget. Defaults
     * to the time the completion runs. Must be a finite date.
     */
    checkDate?: Date;
    /** Cancels the collection, which then rejects with the reason of the signal. */
    signal?: AbortSignal;
    /** Replaces the global `fetch` for the downloads without a fetcher of their own. */
    fetch?: typeof fetch;
}

/**
 * Extracts LTV validation data from a timestamp token.
 * This includes certificates from the SignedData structure.
 *
 * @param timestampToken - The DER-encoded timestamp token (ContentInfo)
 * @returns LTV data containing certificates and revocation info
 *
 * @example
 * ```typescript
 * const ltv = extractLTVData(timestamp.token);
 * console.log(`Certs: ${ltv.certificates.length}, CRLs: ${ltv.crls.length}`);
 * ```
 */
export function extractLTVData(timestampToken: Uint8Array): LTVData {
    try {
        // Parse the ContentInfo
        const asn1 = asn1js.fromBER(toArrayBuffer(timestampToken));
        if (asn1.offset === -1) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_RESPONSE,
                "Failed to parse timestamp token ASN.1"
            );
        }

        const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
        const signedData = new pkijs.SignedData({ schema: contentInfo.content });

        const certificates: Uint8Array[] = [];
        const crls: Uint8Array[] = [];
        const ocspResponses: Uint8Array[] = [];

        // Extract certificates
        if (signedData.certificates) {
            for (const cert of signedData.certificates) {
                if (cert instanceof pkijs.Certificate) {
                    const certDer = cert.toSchema().toBER(false);
                    certificates.push(new Uint8Array(certDer));
                }
            }
        }

        // Extract CRLs if present
        if (signedData.crls) {
            for (const crl of signedData.crls) {
                if (crl instanceof pkijs.CertificateRevocationList) {
                    const crlAsn1 = crl.toSchema() as asn1js.Sequence;
                    const crlDer = crlAsn1.toBER(false);
                    crls.push(new Uint8Array(crlDer));
                }
            }
        }

        return {
            certificates,
            crls,
            ocspResponses,
        };
    } catch (error) {
        if (error instanceof TimestampError) {
            throw error;
        }
        throw new TimestampError(
            TimestampErrorCode.INVALID_RESPONSE,
            `Failed to extract LTV data: ${error instanceof Error ? error.message : String(error)}`,
            error
        );
    }
}

/**
 * Adds a Document Security Store (DSS) to a PDF for LTV enablement.
 * The DSS contains certificate and revocation candidate material for a
 * caller or validator to evaluate under its own trust policy. Embedding it
 * does not validate the material or guarantee validity after certificate expiry.
 *
 * Uses incremental save to append DSS without rewriting the existing
 * document structure, which would invalidate any existing signatures.
 *
 * @param pdfBytes - The PDF bytes (should already contain a timestamp)
 * @param ltvData - LTV validation data to embed
 * @param options - Additional options for PDF loading
 * @returns PDF bytes with DSS added incrementally
 *
 * @example
 * ```typescript
 * const pdfWithDss = await addDSS(timestampedPdf, {
 *     certificates: [issuerDer, rootDer],
 *     crls: [crlBytes],
 *     ocspResponses: [],
 * });
 * ```
 */
export async function addDSS(
    pdfBytes: Uint8Array | ArrayBuffer,
    ltvData: LTVData,
    options?: ExtractOptions
): Promise<Uint8Array> {
    return updateValidationStore(pdfBytes, { validationData: ltvData }, options);
}

/** Options for adding VRI validation data for one signature field. */
export interface AddVRIForSignatureOptions extends ExtractOptions {
    validationData: LTVData;
}

/**
 * Adds validation data to a VRI entry bound to one PDF signature field.
 * The VRI key is derived from the complete decoded, padded /Contents bytes.
 */
export async function addVRIForSignature(
    pdfBytes: Uint8Array | ArrayBuffer,
    signature: { fieldName: string },
    options: AddVRIForSignatureOptions
): Promise<Uint8Array> {
    return updateValidationStore(
        pdfBytes,
        { vri: { fieldName: signature.fieldName, validationData: options.validationData } },
        options
    );
}

export interface DeprecatedVRIOptions extends ExtractOptions {
    signatureFieldName?: string;
    hashAlgorithm?: "SHA-1" | "SHA-256";
    dssCertRefs?: PDFRef[];
    dssCrlRefs?: PDFRef[];
    dssOcspRefs?: PDFRef[];
    timestampRef?: PDFRef;
}

export interface AddVRIEnhancedOptions extends DeprecatedVRIOptions {
    revocationData?: { crls?: Uint8Array[]; ocspResponses?: Uint8Array[] };
}

function validateLegacyVriOptions(options: DeprecatedVRIOptions): string {
    if (options.signatureFieldName === undefined || options.signatureFieldName.length === 0) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            "addVRI requires signatureFieldName; use addVRIForSignature to bind validation data to a PDF signature"
        );
    }
    if (options.hashAlgorithm !== undefined && options.hashAlgorithm !== "SHA-1") {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            "VRI keys must use SHA-1 over PDF /Contents bytes"
        );
    }
    if (
        options.dssCertRefs !== undefined ||
        options.dssCrlRefs !== undefined ||
        options.dssOcspRefs !== undefined ||
        options.timestampRef !== undefined
    ) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            "VRI reference options cannot be reused across PDF load contexts; supply raw validation data"
        );
    }
    return options.signatureFieldName;
}

function legacyValidationData(
    signingCert: pkijs.Certificate,
    revocationData?: { crls?: Uint8Array[]; ocspResponses?: Uint8Array[] }
): LTVData {
    return {
        certificates: [new Uint8Array(signingCert.toSchema().toBER(false))],
        crls: revocationData?.crls ?? [],
        ocspResponses: revocationData?.ocspResponses ?? [],
    };
}

/**
 * @deprecated Use {@link addVRIForSignature} with a signature field name and raw validation data.
 */
export async function addVRI(
    pdfBytes: Uint8Array | ArrayBuffer,
    signingCert: pkijs.Certificate,
    revocationData: { crls?: Uint8Array[]; ocspResponses?: Uint8Array[] },
    options: DeprecatedVRIOptions = {}
): Promise<Uint8Array> {
    const signatureFieldName = validateLegacyVriOptions(options);
    return addVRIForSignature(
        pdfBytes,
        { fieldName: signatureFieldName },
        { validationData: legacyValidationData(signingCert, revocationData), ...options }
    );
}

/**
 * @deprecated Use {@link addVRIForSignature} with a signature field name and raw validation data.
 */
export async function addVRIEnhanced(
    pdfBytes: Uint8Array | ArrayBuffer,
    signingCert: pkijs.Certificate,
    options: AddVRIEnhancedOptions = {}
): Promise<Uint8Array> {
    const signatureFieldName = validateLegacyVriOptions(options);
    return addVRIForSignature(
        pdfBytes,
        { fieldName: signatureFieldName },
        { validationData: legacyValidationData(signingCert, options.revocationData), ...options }
    );
}

/**
 * Result of completing LTV data, including any errors encountered
 */
export interface CompletedLTVData {
    /**
     * The enriched candidate material. Network OCSP/CRL bytes are only
     * structurally parsed before collection, not signature/path/freshness or
     * revocation validated. Caller-supplied bytes remain caller responsibility.
     */
    data: LTVData;
    /**
     * What is missing: an issuer certificate, or revocation data. Also names every
     * certificate that is reported as revoked. Failed attempts whose alternative
     * worked are only logged.
     */
    errors: string[];
}

export { completeLTVData } from "./ltv-completion.js";

/**
 * Returns information about the Document Security Store (DSS) in the PDF.
 * This indicates how many LTV validation objects are embedded in the document structure.
 *
 * @param pdfBytes - The PDF bytes
 * @param options - Extraction options
 * @returns Counts of Certs, CRLs, and OCSPs in the DSS
 */
export async function getDSSInfo(
    pdfBytes: Uint8Array | ArrayBuffer,
    options?: ExtractOptions
): Promise<DSSInfo | null> {
    const pdf = toBytes(pdfBytes, "pdf");
    try {
        return readDSSInfo(
            await loadPdfDocument(pdf, {
                ignoreEncryption: options?.ignoreEncryption ?? false,
            })
        );
    } catch {
        return null;
    }
}
