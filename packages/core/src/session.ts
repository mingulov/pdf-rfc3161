import { preparePdfForTimestamp, type PreparedPDF, type PrepareOptions } from "./pdf/prepare.js";
import { extractBytesToHash } from "./pdf/embed.js";
import { createTimestampRequestFromHash, type TimestampRequest } from "./tsa/request.js";
import { assertHashAlgorithm } from "./tsa/config.js";
import { toArrayBuffer } from "./utils.js";
import { readPassword, toBytes } from "./utils/input.js";
import { subtleCrypto } from "./utils/web-crypto.js";
import { embedTimestampToken } from "./pdf/embed.js";
import { assertTimestampReadable } from "./pdf/extract.js";
import { pdfToUpdate } from "./pdf/header.js";
import {
    extractLTVData,
    addDSS,
    completeLTVData,
    type CompletedLTVData,
    type LTVSettings,
} from "./pdf/ltv.js";
import { findOtherCertificates } from "./pdf/ltv-completion.js";
import { validateTimestampToken, type HashedRequestContext } from "./tsa/token-validation.js";
import {
    type Bytes,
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
    readPdfInput,
    isOwnCall,
    markOwnCall,
    pdfSizeCeiling,
} from "./constants.js";

/**
 * Options for configuring a TimestampSession: those of `timestampPdf` that do
 * not concern the TSA.
 */
export interface TimestampSessionOptions extends PrepareOptions {
    /** Hash algorithm to use (default: SHA-256) */
    hashAlgorithm?: HashAlgorithm;
    /**
     * @deprecated Set these options directly, as for `timestampPdf`. Those have
     * priority over the ones in here.
     */
    prepareOptions?: PrepareOptions;
    /**
     * Maximum accepted input PDF size in bytes (default: 250 MiB). Must be a
     * positive safe integer of at most `MAX_PDF_SIZE`; larger inputs reject
     * with `PDF_ERROR` in the constructor, before any preparation.
     */
    maxSize?: number;
    /**
     * `true` appends LTV data after the timestamp. Adobe Acrobat then shows the
     * timestamp as invalid until another one covers the data, so use
     * {@link TimestampSession.addLTVData} instead. `false` reserves less space
     * for the token. By default nothing is appended.
     */
    enableLTV?: boolean;
}

/**
 * Step-by-step API for callers who send the request to the TSA themselves, for
 * example from another process or through a queue. For everything else use
 * `timestampPdf`, which does all steps in one call. Both check the response of
 * the TSA in the same way.
 *
 * @example
 * ```typescript
 * const session = new TimestampSession(pdfBytes, { hashAlgorithm: "SHA-256" });
 * const { request } = await session.createTimestampRequest();
 * const result = await session.embedTimestampToken(await send(request));
 * ```
 *
 * @example
 * With LTV data, which has to be in the PDF before the timestamp. Its
 * certificates are known only from a response, so this takes two requests:
 * ```typescript
 * const session = new TimestampSession(pdfBytes);
 * const first = await session.createTimestampRequest();
 * await session.addLTVData(await send(first.request));
 * const second = await session.createTimestampRequest();
 * const result = await session.embedTimestampToken(await send(second.request));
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
    /** What this session has added to the PDF, which may then be larger than the input. */
    private ltvData: { certificates: Uint8Array[]; errors: string[] } | undefined;

    // Store mutable prepare options directly to allow updates
    private currentPrepareOptions: PrepareOptions;

    /**
     * Start a new timestamping session
     * @param pdfBytes The original PDF bytes
     * @param options Session configuration options
     */
    constructor(pdfBytes: Uint8Array | ArrayBuffer, options: TimestampSessionOptions = {}) {
        // eslint-disable-next-line @typescript-eslint/no-deprecated -- the old place still works.
        const { prepareOptions, password, ...rest } = options;
        const nested = prepareOptions ?? {};
        // The password is only in currentPrepareOptions, where dispose() removes it.
        this.options = rest;
        this.pdfBytes = pdfToUpdate(
            readPdfInput(
                pdfBytes,
                options.maxSize,
                pdfSizeCeiling(isOwnCall(options) ? options : nested)
            )
        );
        this.currentPrepareOptions = {
            // Also passes on the mark of an own call.
            ...nested,
            signatureSize: options.signatureSize ?? nested.signatureSize,
            reason: options.reason ?? nested.reason,
            location: options.location ?? nested.location,
            contactInfo: options.contactInfo ?? nested.contactInfo,
            signatureFieldName: options.signatureFieldName ?? nested.signatureFieldName,
            omitModificationTime: options.omitModificationTime ?? nested.omitModificationTime,
            password: readPassword(password) ?? readPassword(nested.password),
        };
        if (isOwnCall(options)) markOwnCall(this.currentPrepareOptions);
        assertValidSignatureSize(this.currentPrepareOptions.signatureSize);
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
        // 0 means automatic. The larger size also has room for tokens that
        // contain a whole certificate chain.
        return this.options.enableLTV !== false ? LTV_SIGNATURE_SIZE : DEFAULT_SIGNATURE_SIZE;
    }

    /**
     * What the LTV data lacks. After `embedTimestampToken`, this also says if the
     * TSA used other certificates than in the response for `addLTVData`. Reset on
     * dispose.
     */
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
     * Any subsequent calls of its asynchronous methods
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
        this.ltvData = undefined;
        this.currentPrepareOptions.password = undefined;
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
     * Prepares the PDF and generates the Timestamp Request (TSQ).
     * Uses the configuration provided in constructor or updated via setters.
     * Overlapping request/embed calls reject with `STATE_ERROR`.
     * @param reqOptions Optional overrides for specific request parameters
     * @returns The DER-encoded Timestamp Request (TSQ) to send, and its nonce
     */
    async createTimestampRequest(
        reqOptions: TimestampRequestOptions = {}
    ): Promise<TimestampRequest> {
        this.assertOperation(null);
        const operation = (this.operation = {});
        try {
            // Snapshot all request-shaping options before preparation/hash yield.
            const requestOptions = {
                hashAlgorithm: reqOptions.hashAlgorithm ?? this.options.hashAlgorithm ?? "SHA-256",
                policy: reqOptions.policy,
                requestCertificate: reqOptions.requestCertificate ?? true,
            };
            assertHashAlgorithm(requestOptions.hashAlgorithm);
            // Disposed sessions are already rejected on admission, so this is a
            // fresh session with empty input bytes.
            if (this.pdfBytes.length === 0 && this.prepared === null) {
                throw new TimestampError(TimestampErrorCode.PDF_ERROR, "PDF must not be empty.");
            }
            // Validate raw setter values before the sizing getter remaps them.
            assertValidSignatureSize(this.currentPrepareOptions.signatureSize);
            const prepareOptions = {
                ...this.currentPrepareOptions,
                signatureSize: this.signatureSize,
            };
            if (this.ltvData !== undefined) {
                // The limit is for the input, which was checked before it grew.
                markOwnCall(prepareOptions);
            } else {
                readPdfInput(this.pdfBytes, this.options.maxSize, pdfSizeCeiling(prepareOptions));
            }
            const prepared =
                this.prepared ?? (await preparePdfForTimestamp(this.pdfBytes, prepareOptions));
            this.assertOperation(operation);
            const { hashAlgorithm } = requestOptions;
            // Only the digest is kept; the hashed bytes are a copy of the document.
            const digest = new Uint8Array(
                await subtleCrypto().digest(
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
            this.currentRequestContext = { digest, nonce: nonce.slice(), ...requestOptions };
            // The update was appended, so the original is the start of the result.
            this.pdfBytes = prepared.bytes.subarray(0, this.pdfBytes.length);
            return { request, nonce };
        } catch (error) {
            // Invalidation takes precedence over a late dependency rejection.
            this.assertOperation(operation);
            throw error;
        } finally {
            if (this.operation === operation) this.operation = null;
        }
    }

    /** Checks the response against the last request, before anything uses it. */
    private async readResponse(
        responseOrToken: Uint8Array | ArrayBuffer,
        signerCertificates: Uint8Array[] | undefined,
        operation: object
    ): Promise<{ prepared: PreparedPDF; token: Uint8Array }> {
        const { prepared, currentRequestContext: context } = this;
        if (!prepared || !context) {
            throw new TimestampError(
                TimestampErrorCode.STATE_ERROR,
                "Session not ready: call createTimestampRequest first"
            );
        }
        const { token } = await validateTimestampToken(
            toBytes(responseOrToken, "response"),
            context,
            { signerCertificates }
        );
        this.assertOperation(operation);
        return { prepared, token };
    }

    /**
     * Adds Long-Term Validation data to the PDF: the certificates of the TSA and
     * their revocation data, as far as they can be downloaded. The document
     * changes, so call `createTimestampRequest` again afterwards, and embed the
     * response to that request.
     * @param responseOrToken The response of the TSA to the last request. Only its certificates are used
     * @param options Signer certificates for a certReq=false response, and settings for the downloads
     * @returns The data in the PDF, and a message for each gap in it
     */
    async addLTVData(
        responseOrToken: Uint8Array | ArrayBuffer,
        options: TimestampResponseValidationOptions & LTVSettings = {}
    ): Promise<CompletedLTVData> {
        this.assertOperation(null);
        const operation = (this.operation = {});
        try {
            const { signerCertificates: callerCertificates, ...settings } = options;
            const signerCertificates = callerCertificates?.map((bytes) => new Uint8Array(bytes));
            const { password } = this.currentPrepareOptions;
            const { token } = await this.readResponse(
                responseOrToken,
                signerCertificates,
                operation
            );

            const found = extractLTVData(token);
            const completed = await completeLTVData(
                {
                    ...found,
                    certificates:
                        found.certificates.length > 0
                            ? found.certificates
                            : (signerCertificates ?? []),
                },
                settings
            );
            this.assertOperation(operation);
            const pdf = await addDSS(this.pdfBytes, completed.data, { password });
            this.assertOperation(operation);

            this.pdfBytes = pdf;
            // Copies, because the caller gets the original.
            this.ltvData = {
                certificates: [...completed.data.certificates],
                errors: [...completed.errors],
            };
            this.ltvErrors = [...completed.errors];
            // The last request was for the document without the data.
            this.prepared = null;
            this.currentRequestContext = null;
            return completed;
        } catch (error) {
            this.assertOperation(operation);
            throw error;
        } finally {
            if (this.operation === operation) this.operation = null;
        }
    }

    /**
     * Embeds the response of the TSA into the prepared PDF.
     * @param responseOrToken The DER-encoded Timestamp Response or raw ContentInfo token
     * @param validationOptions External signer candidates for a certReq=false manual response
     * @returns The final timestamped PDF bytes
     */
    async embedTimestampToken(
        responseOrToken: Uint8Array | ArrayBuffer,
        validationOptions: TimestampResponseValidationOptions = {}
    ): Promise<Bytes> {
        this.assertOperation(null);
        const operation = (this.operation = {});
        try {
            const { ltvData } = this;
            const appendsLTV = this.options.enableLTV === true && ltvData === undefined;
            if (appendsLTV) this.ltvErrors = [];
            const { password } = this.currentPrepareOptions;
            const readsBack = !isOwnCall(this.currentPrepareOptions);

            const { prepared, token } = await this.readResponse(
                responseOrToken,
                validationOptions.signerCertificates?.slice(),
                operation
            );
            let finalPdf = embedTimestampToken(prepared, token);
            if (appendsLTV) {
                const completed = await completeLTVData(extractLTVData(token));
                this.assertOperation(operation);
                this.ltvErrors = completed.errors;
                finalPdf = await addDSS(finalPdf, completed.data, { password });
                this.assertOperation(operation);
            }
            if (readsBack) {
                await assertTimestampReadable(finalPdf, token, password);
                this.assertOperation(operation);
            }
            if (ltvData !== undefined) {
                const { certificates } = extractLTVData(token);
                this.ltvErrors = [
                    ...ltvData.errors,
                    ...findOtherCertificates(certificates, ltvData.certificates),
                ];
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
