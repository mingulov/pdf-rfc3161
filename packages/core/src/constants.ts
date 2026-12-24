import { TimestampError, TimestampErrorCode } from "./types.js";
import { toBytes } from "./utils/input.js";

/** The hash algorithms for document hashes, with their object identifiers. */
export const HASH_ALGORITHM_TO_OID: Record<string, string> = {
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",
};

export const OID_TO_HASH_ALGORITHM: Record<string, string> = Object.fromEntries(
    Object.entries(HASH_ALGORITHM_TO_OID).map(([name, oid]) => [oid, name])
);

/**
 * Default TSA configuration values
 */
export const DEFAULT_TSA_CONFIG = {
    hashAlgorithm: "SHA-256" as const,
    requestCertificate: true,
    timeout: 30000,
    retry: 3,
    retryDelay: 1000,
};

/**
 * Default CRL configuration values.
 * CRLs are typically larger and slower to fetch, so we allow more time and retries.
 */
export const DEFAULT_CRL_CONFIG = {
    timeout: 15000, // 15 seconds
    retry: 3,
    retryDelay: 1000, // 1 second base delay
    resetTimeoutMs: 120000, // 2 minutes circuit breaker reset
    /** H5 cap. Real-world CRLs can be a few MB; 10MB is a generous upper bound. */
    maxResponseBytes: 10 * 1024 * 1024,
};

/**
 * Default OCSP configuration values.
 * OCSP requests are small and should be fast.
 */
export const DEFAULT_OCSP_CONFIG = {
    timeout: 5000, // 5 seconds
    retry: 3,
    retryDelay: 500, // 500ms base delay
    resetTimeoutMs: 60000, // 1 minute circuit breaker reset
    /** H5 cap. OCSP responses are typically 1-5 KB; 50 KB is more than enough. */
    maxResponseBytes: 50 * 1024,
};

/**
 * Default Certificate configuration values (AIA).
 */
export const DEFAULT_CERT_CONFIG = {
    timeout: 10000, // 10 seconds
    retry: 2,
    retryDelay: 500, // 500ms base delay
    resetTimeoutMs: 60000, // 1 minute circuit breaker reset
    /** H5 cap. Single certificates are typically 1-3 KB. 50 KB is the cap. */
    maxResponseBytes: 50 * 1024,
};

/**
 * H5 cap for TSA responses. TimeStampResp bodies hold a single token +
 * possibly an embedded chain; 100 KB is the cap.
 */
export const DEFAULT_TSA_MAX_RESPONSE_BYTES = 100 * 1024;

/**
 * Content-Type headers for TSA communication
 */
export const TSA_CONTENT_TYPE = {
    REQUEST: "application/timestamp-query",
    RESPONSE: "application/timestamp-reply",
};

/**
 * Maximum supported PDF size in bytes (to prevent DoS)
 * Default: 250MB
 */
export const MAX_PDF_SIZE = 250 * 1024 * 1024;

/**
 * Largest PDF that is read back, and that is processed again after this
 * library has grown it. It leaves room for timestamps and LTV data, so a file
 * signed at the input limit can still be verified.
 */
export const MAX_GROWN_PDF_SIZE = MAX_PDF_SIZE + 64 * 1024 * 1024;

const OWN_CALL = Symbol("pdf-rfc3161: options passed on by this library");

/**
 * Marks options that one function of this library passes on to another. The
 * first one has checked the caller's PDF, which may have grown since, and will
 * read back the PDF that it returns.
 * The mark survives a spread and never appears in the public types.
 */
export function markOwnCall<T extends object>(options: T): T {
    return Object.assign(options, { [OWN_CALL]: true });
}

export function isOwnCall(options: object | undefined): boolean {
    return options !== undefined && OWN_CALL in options;
}

/** Default size limit for the PDF that belongs to these options. */
export function pdfSizeCeiling(options: object | undefined): number {
    return isOwnCall(options) ? MAX_GROWN_PDF_SIZE : MAX_PDF_SIZE;
}

/**
 * Minimum aggregate covered-byte budget for one PDF-level timestamp
 * verification batch. It is intentionally internal: callers cannot raise it
 * per request, which keeps repeated /ByteRange extraction and hashing bounded
 * for untrusted PDFs.
 */
export const MAX_BATCH_TIMESTAMP_VERIFICATION_BYTES = 512 * 1024 * 1024;

/**
 * Covered-byte budget for a PDF of this size. Every timestamp hashes almost
 * the whole file, so a fixed budget would reject realistic timestamp chains
 * on large files.
 */
export function batchVerificationByteLimit(pdfLength: number): number {
    return Math.max(MAX_BATCH_TIMESTAMP_VERIFICATION_BYTES, 32 * pdfLength);
}

/**
 * Default reserved size for the timestamp signature placeholder.
 * 8192 bytes (8KB) is typically sufficient for most DocTimeStamp tokens.
 */
export const DEFAULT_SIGNATURE_SIZE = 8192;

/**
 * Default reserved size for LTV (Long-Term Validation) signatures.
 * LTV requires significantly more space to embed certificate chains and revocation data (DSS).
 * We allocate double the default size to be safe.
 */
export const LTV_SIGNATURE_SIZE = DEFAULT_SIGNATURE_SIZE * 2;

/**
 * Constants for signature sizing and optimization.
 */
export const SIGNATURE_SIZE_OPTIMIZE_ADD = 32;
export const SIGNATURE_SIZE_OPTIMIZE_ALIGN = 32;
export const MAX_SIGNATURE_SIZE = 65536;

/**
 * Maximum ASN.1 nesting depth accepted by the canonical DER preflight in
 * `pki/der-utils.ts`. The outermost SEQUENCE counts as level 1. Ordinary
 * CMS tokens nest about 19 levels, so 64 leaves wide headroom while keeping
 * every downstream recursive decoder far from the call stack limit.
 */
export const MAX_DER_DEPTH = 64;

/**
 * Maximum ASN.1 TLV nodes accepted by one canonical DER preflight budget.
 * The budget is consumed iteratively before any recursive decoder runs, so
 * hostile wide values fail with `INVALID_RESPONSE` instead of exhausting
 * memory or the call stack. Nested decodings may share one budget.
 */
export const MAX_DER_NODES = 1000000;

/**
 * Validates a caller-supplied `maxSize` override and returns the effective
 * input PDF ceiling. Rejects before any PDF parsing or network use.
 */
function resolveMaxPdfSize(maxSize: number | undefined, ceiling = MAX_PDF_SIZE): number {
    if (maxSize === undefined) return ceiling;
    if (!Number.isSafeInteger(maxSize) || maxSize <= 0 || maxSize > MAX_PDF_SIZE) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            `maxSize must be a positive safe integer of at most ${MAX_PDF_SIZE.toString()} bytes (got ${String(
                maxSize
            )})`
        );
    }
    return maxSize;
}

/**
 * Returns the bytes of the caller's PDF. Every entry point calls this before it
 * parses anything. It refuses other types with `INVALID_ARGUMENT`, and a PDF
 * above the caller's `maxSize` or the ceiling with `PDF_ERROR`.
 */
export function readPdfInput(
    pdf: Uint8Array | ArrayBuffer,
    maxSize: number | undefined,
    ceiling = MAX_PDF_SIZE
): Uint8Array {
    const pdfBytes = toBytes(pdf, "pdf");
    const maxPdfSize = resolveMaxPdfSize(maxSize, ceiling);
    if (pdfBytes.length > maxPdfSize) {
        throw new TimestampError(
            TimestampErrorCode.PDF_ERROR,
            `PDF exceeds maximum supported size of ${maxPdfSize.toString()} bytes`
        );
    }
    return pdfBytes;
}

/**
 * Validates a caller-supplied `signatureSize` reservation override. Omitted
 * and 0 keep their historical auto-sizing meaning; any other value must be
 * a positive safe integer within the reservation cap. Rejects before any
 * placeholder allocation or PDF parsing.
 */
export function assertValidSignatureSize(signatureSize: number | undefined): void {
    if (signatureSize === undefined || signatureSize === 0) return;
    if (
        !Number.isSafeInteger(signatureSize) ||
        signatureSize <= 0 ||
        signatureSize > MAX_SIGNATURE_SIZE
    ) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            `signatureSize must be omitted, 0 (auto), or a positive safe integer of at most ${MAX_SIGNATURE_SIZE.toString()} bytes (got ${String(
                signatureSize
            )})`
        );
    }
}
