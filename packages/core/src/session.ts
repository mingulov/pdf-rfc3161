import { preparePdfForTimestamp, type PreparedPDF, type PrepareOptions } from "./pdf/prepare.js";
import { extractBytesToHash } from "./pdf/embed.js";
import { createTimestampRequestFromHash } from "./tsa/index.js";
import { toArrayBuffer } from "./utils.js";
import { ensureWebCrypto } from "./utils/web-crypto.js";
import { embedTimestampToken } from "./pdf/embed.js";
import { assertTimestampReadable } from "./pdf/extract.js";
import { extractLTVData, addDSS, completeLTVData } from "./pdf/ltv.js";
import { validateTimestampToken, type HashedRequestContext } from "./tsa/token-validation.js";
import {
    type HashAlgorithm,
    TimestampErrorCode,
    TimestampError,
    type TimestampRequestOptions,
    type TimestampResponseValidationOptions,
} from "./types.js";
import {
    LTV_SIGNATURE_SIZE,
    DEFAULT_SIGNATURE_SIZE,
    MAX_SIGNATURE_SIZE,
    SIGNATURE_SIZE_OPTIMIZE_ADD,
    SIGNATURE_SIZE_OPTIMIZE_ALIGN,
    assertValidSignatureSize,
    assertPdfWithinSize,
    isOwnCall,
    pdfSizeCeiling,
} from "./constants.js";

/**
 * Options for configuring a TimestampSession
 */
export interface TimestampSessionOptions {
    /** Hash algorithm to use (default: SHA-256) */
    hashAlgorithm?: HashAlgorithm;
    /** Options for preparing the PDF (signature size, reason, etc.) */
    prepareOptions?: PrepareOptions;
    /**
     * Maximum accepted input PDF size in bytes (default: 250 MiB). Must be a
     * positive safe integer of at most `MAX_PDF_SIZE`; larger inputs reject
     * with `PDF_ERROR` in the constructor, before any preparation.
     */
    maxSize?: number;
    /** Whether to prepare for Long-Term Validation (default: true) */
    enableLTV?: boolean;
    /**
     * Whether to ignore PDF encryption when loading the document.
     * Forwarded into prepareOptions.ignoreEncryption when set here.
     * Diagnostic parser opt-in only; does not decrypt password-protected PDFs.
     * @default false
     */
    ignoreEncryption?: boolean;
}

/**
 * TimestampSession vs timestampPdf -- which to use:
 *
 *   - `timestampPdf({ pdf, tsa })` is the one-call API. It does
 *     prepare -> TSQ -> send -> embed for you, and writes LTV data
 *     before the timestamp.
 *     Use this for almost everything. Internally, it constructs a
 *     TimestampSession and drives it.
 *
 *   - `TimestampSession` is the step-by-step API for callers who
 *     must split the TSA round-trip out of the library -- e.g. send
 *     the TSQ from a different process, batch through a custom queue,
 *     or test individual stages. The flow is:
 *         const session = new TimestampSession(pdf, options);
 *         const tsq = await session.createTimestampRequest();
 *         // ...send tsq to TSA somehow, get tsr bytes back...
 *         const out = await session.embedTimestampToken(tsr);
 *
 * Both apply the same security checks (nonce, digest, eContentType,
 * etc.) -- the session is not a "less safe" mode. The flag that
 * differs in behaviour is LTV: `timestampPdf` extracts and returns
 * the LTV bundle to the caller; the session embeds LTV in the PDF
 * but does not return the bundle separately. The session handles one
 * response, so its LTV data follows the timestamp. Adobe Acrobat reports
 * such a timestamp as invalid until a second session with
 * `enableLTV: false` timestamps the result.
 */
/**
 * Simplified API for handling multi-step (async/manual) timestamping workflows.
 * Useful when the timestamp request (TSQ) needs to be sent externally or out-of-band.
 *
 * @example
 * ```typescript
 * const session = new TimestampSession(pdfBytes, { hashAlgorithm: "SHA-256" });
 * const tsq = await session.createTimestampRequest();
 * // ... send `tsq` to your TSA out-of-band; receive `tsr` bytes ...
 * const result = await session.embedTimestampToken(tsr);
 * ```
 */
export class TimestampSession {
    private pdfBytes: Uint8Array;
    private options: TimestampSessionOptions;
    private prepared: PreparedPDF | null = null;
    private disposed = false;
    private operation: object | null = null;
    /** Exact request binding captured for the mandatory pre-embed validator. */
    private currentRequestContext: HashedRequestContext | null = null;
    private ltvErrors: string[] = [];

    // Store mutable prepare options directly to allow updates
    private currentPrepareOptions: PrepareOptions;

    /**
     * Start a new timestamping session
     * @param pdfBytes The original PDF bytes
     * @param options Session configuration options
     */
    constructor(pdfBytes: Uint8Array, options: TimestampSessionOptions = {}) {
        assertPdfWithinSize(pdfBytes, options.maxSize, pdfSizeCeiling(options.prepareOptions));
        assertValidSignatureSize(options.prepareOptions?.signatureSize);
        this.pdfBytes = pdfBytes;
        this.options = options;
        this.currentPrepareOptions = {
            ...(options.prepareOptions ?? {}),
            ignoreEncryption: options.ignoreEncryption ?? options.prepareOptions?.ignoreEncryption,
        };
    }

    /**
     * Get the current signature size configuration
     */
    get signatureSize(): number {
        if (
            this.currentPrepareOptions.signatureSize &&
            this.currentPrepareOptions.signatureSize > 0
        ) {
            return this.currentPrepareOptions.signatureSize;
        }
        // Logic interpretation: signatureSize: 0 means default/auto
        // If LTV is enabled, we need a larger default (usually 16KB)
        return this.options.enableLTV !== false ? LTV_SIGNATURE_SIZE : DEFAULT_SIGNATURE_SIZE;
    }

    /** Copy of the latest admitted embed's diagnostics; reset on admission and dispose. */
    getLTVErrors(): readonly string[] {
        return [...this.ltvErrors];
    }

    /**
     * Update the signature size for the next request generation.
     * Useful for optimization loops or retries. The value is validated when
     * the next request is created: it must be 0 (auto) or a positive safe
     * integer within the reservation cap, else request creation rejects with
     * `INVALID_ARGUMENT` before allocating or parsing.
     * Throws `STATE_ERROR` while an operation is pending or after disposal.
     * Resizing invalidates both preparation and the previous request binding.
     * @param newSize New size in bytes
     */
    setSignatureSize(newSize: number): void {
        this.assertOperation(null);
        this.currentPrepareOptions.signatureSize = newSize;
        // Preparation and its request binding must describe the same bytes.
        this.prepared = null;
        this.currentRequestContext = null;
    }

    /**
     * Releases resources held by this session.
     * Call this method when you're done with the session to free memory.
     *
     * After calling dispose(), the session cannot be used for further operations.
     * Any subsequent calls to createTimestampRequest() or embedTimestampToken()
     * reject with `STATE_ERROR`, as do pending operations when they resume.
     * Repeated disposal is safe; signatureSize remains readable.
     */
    dispose(): void {
        this.disposed = true;
        this.operation = null;
        this.pdfBytes = new Uint8Array();
        this.prepared = null;
        this.currentRequestContext = null;
        this.ltvErrors = [];
        this.currentPrepareOptions = {};
    }

    private assertOperation(operation: object | null): void {
        if (this.disposed || this.operation !== operation) {
            throw new TimestampError(
                TimestampErrorCode.STATE_ERROR,
                this.disposed
                    ? "Session has been disposed. Create a new TimestampSession."
                    : "Session operation already in progress"
            );
        }
    }

    /**
     * Calculate the optimal signature size based on an existing token.
     * Includes a safety margin for LTV data and padding.
     * @param token The DER-encoded timestamp token
     * @returns Recommended signature size
     */
    /**
     * Calculates an optimized signature size for a given token length.
     * Original precise formula with alignment, capped at
     * `MAX_SIGNATURE_SIZE` so automatic growth never issues an over-cap
     * reservation. A token that genuinely needs more than the cap still
     * fails clearly at embed time with `PlaceholderTooSmallError`.
     */
    static calculateOptimalSize(token: Uint8Array): number {
        const tokenLength = token.length;
        const optimal =
            Math.ceil((tokenLength + SIGNATURE_SIZE_OPTIMIZE_ADD) / SIGNATURE_SIZE_OPTIMIZE_ALIGN) *
            SIGNATURE_SIZE_OPTIMIZE_ALIGN;
        return Math.min(optimal, MAX_SIGNATURE_SIZE);
    }

    /**
     * Step 1: Prepare the PDF and generate the Timestamp Request (TSQ).
     * Uses the configuration provided in constructor or updated via setters.
     * Overlapping request/embed calls reject with `STATE_ERROR`.
     * @param reqOptions Optional overrides for specific request parameters
     * @returns The DER-encoded Timestamp Request (TSQ)
     */
    async createTimestampRequest(reqOptions: TimestampRequestOptions = {}): Promise<Uint8Array> {
        this.assertOperation(null);
        const operation = (this.operation = {});
        try {
            // Snapshot all request-shaping options before preparation/hash yield.
            const requestOptions = {
                hashAlgorithm: reqOptions.hashAlgorithm ?? this.options.hashAlgorithm ?? "SHA-256",
                policy: reqOptions.policy,
                requestCertificate: reqOptions.requestCertificate ?? true,
            };
            // Disposed sessions are already rejected on admission, so this is a
            // fresh session with empty input bytes.
            if (this.pdfBytes.length === 0 && this.prepared === null) {
                throw new TimestampError(TimestampErrorCode.PDF_ERROR, "PDF must not be empty.");
            }
            // Validate raw setter values before the sizing getter remaps them.
            assertValidSignatureSize(this.currentPrepareOptions.signatureSize);
            assertPdfWithinSize(
                this.pdfBytes,
                this.options.maxSize,
                pdfSizeCeiling(this.currentPrepareOptions)
            );
            const prepared =
                this.prepared ??
                (await preparePdfForTimestamp(this.pdfBytes, {
                    ...this.currentPrepareOptions,
                    signatureSize: this.signatureSize,
                }));
            this.assertOperation(operation);
            const { hashAlgorithm } = requestOptions;
            await ensureWebCrypto();
            // Only the digest is kept; the hashed bytes are a copy of the document.
            const digest = new Uint8Array(
                await crypto.subtle.digest(
                    hashAlgorithm,
                    toArrayBuffer(extractBytesToHash(prepared))
                )
            );
            this.assertOperation(operation);
            const { request, nonce } = createTimestampRequestFromHash(
                digest,
                hashAlgorithm,
                requestOptions
            );
            // Publish preparation and request context together, only after success.
            this.prepared = prepared;
            this.currentRequestContext = { digest, nonce, ...requestOptions };
            // The update was appended, so the original is the start of the result.
            this.pdfBytes = prepared.bytes.subarray(0, this.pdfBytes.length);
            return request;
        } catch (error) {
            // Invalidation takes precedence over a late dependency rejection.
            this.assertOperation(operation);
            throw error;
        } finally {
            if (this.operation === operation) this.operation = null;
        }
    }

    /**
     * Step 2: Embed the Timestamp Response (TSR) into the prepared PDF.
     * Automatically handles LTV if enabled in constructor.
     * @param responseOrToken The DER-encoded Timestamp Response or raw ContentInfo token
     * @param validationOptions External signer candidates for a certReq=false manual response
     * @returns The final timestamped PDF bytes
     */
    async embedTimestampToken(
        responseOrToken: Uint8Array,
        validationOptions: TimestampResponseValidationOptions = {}
    ): Promise<Uint8Array> {
        this.assertOperation(null);
        const operation = (this.operation = {});
        try {
            // Only an admitted embed attempt owns/reset these diagnostics.
            this.ltvErrors = [];
            const prepared = this.prepared;
            const context = this.currentRequestContext;
            const shouldEnableLTV = this.options.enableLTV !== false;
            const ignoreEncryption = this.currentPrepareOptions.ignoreEncryption;
            const readsBack = !isOwnCall(this.currentPrepareOptions);
            const validation = {
                signerCertificates: validationOptions.signerCertificates?.slice(),
            };
            if (!prepared || !context) {
                throw new TimestampError(
                    TimestampErrorCode.STATE_ERROR,
                    "Session not ready: call createTimestampRequest first"
                );
            }

            // Mandatory validation remains the immediate gate before embedding.
            const { token } = await validateTimestampToken(responseOrToken, context, validation);
            this.assertOperation(operation);
            let finalPdf = embedTimestampToken(prepared, token);
            if (shouldEnableLTV) {
                const completed = await completeLTVData(extractLTVData(token));
                this.assertOperation(operation);
                this.ltvErrors = completed.errors;
                finalPdf = await addDSS(finalPdf, completed.data, { ignoreEncryption });
                this.assertOperation(operation);
            }
            if (readsBack) {
                await assertTimestampReadable(finalPdf, token, ignoreEncryption);
                this.assertOperation(operation);
            }
            return finalPdf;
        } catch (error) {
            this.assertOperation(operation);
            throw error;
        } finally {
            if (this.operation === operation) this.operation = null;
        }
    }
}
