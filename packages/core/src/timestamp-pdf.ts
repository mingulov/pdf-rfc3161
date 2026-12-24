/**
 * One-call timestamping API (`timestampPdf`, `timestampPdfMultiple`).
 *
 * This orchestration lives in a focused internal module rather than in
 * `index.ts` so the entry stays a DAG root: `pdf/archive.ts` drives the
 * one-call API for its final revision, and importing it from the entry
 * created the audit-S1 `index.ts` <-> `pdf/archive.ts` value cycle. Both
 * the entry and archive import this module; nothing here imports the
 * entry. Public export locations are unchanged (`index.ts` re-exports
 * both functions).
 */
import {
    MAX_SIGNATURE_SIZE,
    assertPdfWithinSize,
    assertValidSignatureSize,
    markOwnCall,
    pdfSizeCeiling,
} from "./constants.js";
import { PlaceholderTooSmallError } from "./pdf/embed.js";

import { sendTimestampRequest, parseTimestampResponse } from "./tsa/index.js";

import { assertTimestampReadable } from "./pdf/extract.js";
import { extractLTVData, completeLTVData, addDSS } from "./pdf/ltv.js";
import { bytesToHex } from "./utils.js";

import { TimestampSession } from "./session.js";

import {
    type TimestampOptions,
    type TimestampResult,
    type TimestampInfo,
    type TSAConfig,
    type ParsedTimestampResponse,
    TimestampError,
    TimestampErrorCode,
} from "./types.js";

// Terminal reservation-cap exhaustion shared by the optimization probe and
// the retry loop. The token can never fit the cap, so surfacing this error
// must not cost another TSA request or an identical-repeat reservation.
function capError(size: number): PlaceholderTooSmallError {
    return new PlaceholderTooSmallError(
        size,
        `Timestamp token requires at least ${size.toString()} bytes but the signature reservation cap of ${MAX_SIGNATURE_SIZE.toString()} bytes was reached.`
    );
}

type LTVMaterial = NonNullable<TimestampResult["ltvData"]>;

interface SignedRevision {
    pdf: Uint8Array;
    token: Uint8Array;
    timestamp: TimestampInfo;
    /** Reservation that held the token; 0 is the session default. */
    signatureSize: number;
}

const copyAll = (items: Uint8Array[] = []): Uint8Array[] =>
    items.map((bytes) => new Uint8Array(bytes));

/** Reads every setting by name: a spread would drop inherited ones and getters. */
function copyTsa(tsa: TSAConfig): TSAConfig {
    const copy: { [Key in keyof Required<TSAConfig>]: TSAConfig[Key] } = {
        url: tsa.url,
        hashAlgorithm: tsa.hashAlgorithm,
        policy: tsa.policy,
        requestCertificate: tsa.requestCertificate,
        headers: tsa.headers && { ...tsa.headers },
        timeout: tsa.timeout,
        retry: tsa.retry,
        retryDelay: tsa.retryDelay,
        allowPrivateUrls: tsa.allowPrivateUrls,
    };
    return copy;
}

function copyRevocationData(data: NonNullable<TimestampOptions["revocationData"]>): LTVMaterial {
    return {
        certificates: copyAll(data.certificates),
        crls: copyAll(data.crls),
        ocspResponses: copyAll(data.ocspResponses),
    };
}

/**
 * Validates the options before anything is parsed or sent, and copies what the
 * caller could change while a request is pending: both signings have to see
 * the same document and TSA.
 */
function captureOptions(options: TimestampOptions): TimestampOptions {
    const { pdf, tsa, maxSize, signatureSize } = options;
    assertPdfWithinSize(pdf, maxSize, pdfSizeCeiling(options));
    if (tsa.requestCertificate === false) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            "timestampPdf requires tsa.requestCertificate=true; use TimestampSession.embedTimestampToken(..., { signerCertificates }) for certReq=false responses"
        );
    }
    assertValidSignatureSize(signatureSize);
    // The LTV data and the timestamp may exceed the caller's limit.
    return markOwnCall({
        ...options,
        maxSize: undefined,
        pdf: new Uint8Array(pdf),
        tsa: copyTsa(tsa),
    });
}

/** The TSA did not answer; a wrong or rejecting answer is never an outage. */
function isOutage(error: unknown): error is TimestampError {
    return (
        error instanceof TimestampError &&
        (error.code === TimestampErrorCode.NETWORK_ERROR ||
            error.code === TimestampErrorCode.TIMEOUT ||
            error.code === TimestampErrorCode.CIRCUIT_OPEN)
    );
}

/** Appends one document timestamp and nothing after it. */
async function appendTimestamp(options: TimestampOptions): Promise<SignedRevision> {
    const { pdf, tsa, signatureSize, optimizePlaceholder } = options;

    // Config for retries
    let currentSignatureSize = signatureSize ?? 0; // 0 will use default in Session
    const MAX_RETRIES = 3;

    const startSession = async (): Promise<{ session: TimestampSession; request: Uint8Array }> => {
        const session = new TimestampSession(pdf, {
            enableLTV: false, // The callers own the DSS and its place in the file
            prepareOptions: { ...options, signatureSize: currentSignatureSize },
            hashAlgorithm: tsa.hashAlgorithm,
        });
        const request = await session.createTimestampRequest({
            hashAlgorithm: tsa.hashAlgorithm,
            ...(tsa.policy !== undefined && { policy: tsa.policy }),
            requestCertificate: true,
        });
        return { session, request };
    };

    // Optimization phase: if enabled, determine optimal size first
    if (optimizePlaceholder) {
        try {
            const { request } = await startSession();
            // We need to fetch a real token to know its size
            const token = parseTimestampResponse(await sendTimestampRequest(request, tsa)).token;
            currentSignatureSize = TimestampSession.calculateOptimalSize(token);
            if (token.length > MAX_SIGNATURE_SIZE) throw capError(token.length);
        } catch (e) {
            // Terminal cap exhaustion escapes the optimization fallback.
            if (e instanceof PlaceholderTooSmallError) throw e;
            // If optimization probe fails, proceed with standard logic
        }
    }

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
        let tsResponse: ParsedTimestampResponse | undefined;
        try {
            const { session, request } = await startSession();
            const responseBytes = await sendTimestampRequest(request, tsa);
            tsResponse = parseTimestampResponse(responseBytes);

            // Preserve the complete response for the session's mandatory
            // validator; never downgrade the one-call path to a raw token.
            return {
                pdf: await session.embedTimestampToken(responseBytes),
                token: tsResponse.token,
                timestamp: tsResponse.info,
                signatureSize: currentSignatureSize,
            };
        } catch (error) {
            // Retry placeholder exhaustion by type, never by message text: an
            // unrelated error that merely mentions the placeholder must not
            // trigger another TSA request.
            // Only embedding throws it, so the parsed token is known here.
            if (
                error instanceof PlaceholderTooSmallError &&
                tsResponse &&
                attempt < MAX_RETRIES
            ) {
                const { token } = tsResponse;
                if (token.length > MAX_SIGNATURE_SIZE) throw capError(token.length);
                const nextSize = TimestampSession.calculateOptimalSize(token);
                // Cap automatic growth and never repeat an identical too-small
                // reservation or issue an extra TSA request past the cap.
                const cappedSize = Math.min(nextSize, MAX_SIGNATURE_SIZE);
                if (cappedSize <= currentSignatureSize) {
                    if (
                        nextSize > MAX_SIGNATURE_SIZE ||
                        currentSignatureSize >= MAX_SIGNATURE_SIZE
                    ) {
                        throw capError(error.requiredSignatureSize);
                    }
                    throw error;
                }
                currentSignatureSize = cappedSize;
                continue;
            }
            throw error;
        }
    }
    throw new TimestampError(TimestampErrorCode.PDF_ERROR, "Failed to timestamp after retries");
}

/** Collects LTV data for the certificates of a validated token. */
async function collectLTVData(
    token: Uint8Array
): Promise<{ ltvData: LTVMaterial; errors: string[] }> {
    const { data, errors } = await completeLTVData(extractLTVData(token));
    const { certificates, crls, ocspResponses } = data;
    return { ltvData: { certificates, crls, ocspResponses }, errors: [...errors] };
}

/**
 * Adds an RFC 3161 document timestamp to a PDF.
 *
 * This is the one-call API: prepare the PDF, send a TimeStampReq to the
 * TSA, embed the TimeStampResp as a Document Timestamp (DocTimeStamp /
 * ETSI.RFC3161) signature, and optionally collect Long-Term Validation
 * (LTV) data into the PDF's Document Security Store (DSS).
 * Cryptographic self-consistency does not establish TSA trust; reliance on
 * a timestamp remains a caller-owned trust policy.
 *
 * With LTV enabled (the default) the DSS is written before the timestamp,
 * because Adobe Acrobat reports a timestamp as invalid when anything follows
 * it. The TSA certificates are known only from a response, so this takes two
 * TSA requests: the first response supplies the LTV data, the second one
 * timestamps the PDF that contains it. Caller `revocationData` needs only one
 * request. A {@link TimestampSession} handles one response and still appends
 * the DSS after the timestamp.
 *
 * @param options - {@link TimestampOptions}: the PDF bytes, TSA config,
 *   and tuning flags. Only `pdf` and `tsa` are required.
 * @returns A {@link TimestampResult} with the timestamped PDF bytes,
 *   parsed {@link TimestampInfo}, optional `ltvData`, and optional
 *   `ltvErrors` collection diagnostics (present only when LTV collection
 *   ran and reported errors; never signing-fatal).
 *
 * @throws {TimestampError} with `code`:
 *   - `PDF_ERROR` if the input PDF can't be parsed, is cut off or exceeds
 *     `maxSize`, if the token never fits the reservation cap
 *     (`PlaceholderTooSmallError`), or if the finished timestamp cannot be
 *     read back.
 *   - `INVALID_ARGUMENT` if `requestCertificate` is false (use
 *     `TimestampSession` for that shape), or a `maxSize`,
 *     `signatureSize`, `retry`, `retryDelay`, or `timeout` option is
 *     out of range.
 *   - `TSA_ERROR` if the TSA returns any non-granted status.
 *   - `NETWORK_ERROR` if the TSA URL fails {@link validateUrl} (SSRF),
 *     exceeds the response size cap, or all retries are exhausted.
 *   - `TIMEOUT` if the per-attempt deadline is exhausted.
 *   - `CIRCUIT_OPEN` if the per-URL circuit breaker is open.
 *   - `INVALID_RESPONSE` / `MALFORMED_RESPONSE` if the TSA response
 *     cannot be parsed.
 *   - `VERIFICATION_FAILED` if the TSA response fails pre-embed request
 *     binding or CMS profile verification (for example, nonce or digest mismatch).
 *
 * LTV collection failures never throw: they are returned in
 * `TimestampResult.ltvErrors` alongside the signed bytes. If the TSA cannot be
 * reached for the second request, the result is the first timestamp without
 * `ltvData`, and `ltvErrors` says why; a rejected or invalid second response
 * throws. Caller
 * `revocationData` is silently ignored when `enableLTV` is false.
 *
 * @example
 * Minimal usage:
 * ```typescript
 * import { timestampPdf, KNOWN_TSA_URLS } from "pdf-rfc3161";
 * const { pdf, timestamp } = await timestampPdf({
 *     pdf: bytes,
 *     tsa: { url: KNOWN_TSA_URLS.FREETSA },
 * });
 * console.log("Timestamped at:", timestamp.genTime);
 * ```
 *
 * @example
 * With LTV embedding:
 * ```typescript
 * const result = await timestampPdf({
 *     pdf: bytes,
 *     tsa: { url: KNOWN_TSA_URLS.DIGICERT },
 *     enableLTV: true,
 * });
 * // result.ltvData contains the embedded certs/CRLs/OCSP responses.
 * ```
 */
export async function timestampPdf(options: TimestampOptions): Promise<TimestampResult> {
    const captured = captureOptions(options);
    const { signed, ...ltv } = await signCaptured(captured);
    await assertTimestampReadable(signed.pdf, signed.token, captured.ignoreEncryption);
    return { pdf: signed.pdf, timestamp: signed.timestamp, ...ltv };
}

async function signCaptured(
    captured: TimestampOptions
): Promise<{ signed: SignedRevision } & Pick<TimestampResult, "ltvData" | "ltvErrors">> {
    const { enableLTV = true, revocationData, ignoreEncryption } = captured;

    if (!enableLTV) {
        return { signed: await appendTimestamp(captured) };
    }

    if (revocationData) {
        const ltvData = copyRevocationData(revocationData);
        const isEmpty = Object.values(ltvData).every((items) => items.length === 0);
        const sealed = await appendTimestamp({
            ...captured,
            pdf: isEmpty
                ? captured.pdf
                : await addDSS(captured.pdf, ltvData, { ignoreEncryption }),
        });
        return {
            signed: sealed,
            ...(isEmpty
                ? { ltvErrors: ["LTV data was not embedded: revocationData is empty"] }
                : { ltvData }),
        };
    }

    // The first token supplies the certificates and the placeholder size.
    const first = await appendTimestamp({ ...captured, optimizePlaceholder: false });
    // The input is the start of the first result; a second copy is not needed.
    captured.pdf = first.pdf.subarray(0, captured.pdf.length);
    const { ltvData, errors } = await collectLTVData(first.token);
    captured.pdf = await addDSS(captured.pdf, ltvData, { ignoreEncryption });

    let final: SignedRevision;
    try {
        final = await appendTimestamp({
            ...captured,
            optimizePlaceholder: false,
            signatureSize: captured.optimizePlaceholder
                ? TimestampSession.calculateOptimalSize(first.token)
                : first.signatureSize,
        });
    } catch (error) {
        if (!isOutage(error)) throw error;
        // The first timestamp is complete and validated; only LTV data is lost.
        errors.push(`LTV data was not embedded: ${error.message}`);
        return { signed: first, ltvErrors: errors };
    }

    const embedded = new Set(ltvData.certificates.map(bytesToHex));
    if (extractLTVData(final.token).certificates.some((cert) => !embedded.has(bytesToHex(cert)))) {
        errors.push(
            "The TSA sent other certificates with the final timestamp than those the LTV data was collected for"
        );
    }
    return {
        signed: final,
        ltvData,
        ...(errors.length > 0 && { ltvErrors: errors }),
    };
}

/**
 * Timestamps a PDF with multiple TSAs in sequence. Each TSA produces a
 * separate signed timestamp; the resulting PDF carries all of them.
 *
 * With LTV enabled, each later timestamp covers the LTV data of the earlier
 * ones. Only the last TSA gets two requests; see {@link timestampPdf}.
 *
 * @example
 * ```typescript
 * const result = await timestampPdfMultiple({
 *     pdf,
 *     tsaList: [
 *         { url: KNOWN_TSA_URLS.FREETSA },
 *         { url: KNOWN_TSA_URLS.DIGICERT },
 *     ],
 * });
 * console.log(`Embedded ${result.timestamps.length} timestamps`);
 * ```
 */
export async function timestampPdfMultiple(
    options: { pdf: Uint8Array; tsaList: TSAConfig[] } & Omit<TimestampOptions, "pdf" | "tsa">
): Promise<{
    pdf: Uint8Array;
    timestamps: TimestampInfo[];
    ltvData?: TimestampResult["ltvData"][];
    /** LTV diagnostics of all TSAs in order; absent when there are none. */
    ltvErrors?: string[];
}> {
    const { pdf, tsaList: callerTsaList, revocationData, ...otherOptions } = options;
    // Copied for the whole run, like captureOptions does for one timestamp.
    const tsaList = callerTsaList.map(copyTsa);
    const rest = markOwnCall({
        ...otherOptions,
        maxSize: undefined,
        ...(otherOptions.enableLTV !== false &&
            revocationData && { revocationData: copyRevocationData(revocationData) }),
    });

    if (tsaList.length === 0) {
        throw new TimestampError(
            TimestampErrorCode.INVALID_ARGUMENT,
            "At least one TSA must be specified"
        );
    }
    // Checked once, here: later TSAs sign a PDF that this library has grown.
    assertPdfWithinSize(pdf, otherOptions.maxSize);

    let currentPdf = pdf;
    const timestamps: TimestampInfo[] = [];
    const ltvDataList: TimestampResult["ltvData"][] = [];
    const ltvErrors: string[] = [];
    const collectsLTV = rest.enableLTV !== false && !revocationData;

    for (const [index, tsa] of tsaList.entries()) {
        const options = { ...rest, pdf: currentPdf, tsa };
        let result: TimestampResult;
        if (collectsLTV && index < tsaList.length - 1) {
            // The next timestamp covers this DSS, so one request is enough.
            const signed = await appendTimestamp(captureOptions(options));
            const { ltvData, errors } = await collectLTVData(signed.token);
            const { ignoreEncryption } = rest;
            result = {
                pdf: await addDSS(signed.pdf, ltvData, { ignoreEncryption }),
                timestamp: signed.timestamp,
                ltvData,
                ltvErrors: errors,
            };
        } else {
            result = await timestampPdf(options);
        }

        currentPdf = result.pdf;
        timestamps.push(result.timestamp);
        if (result.ltvData) {
            ltvDataList.push(result.ltvData);
        }
        ltvErrors.push(...(result.ltvErrors ?? []));
    }

    return {
        pdf: currentPdf,
        timestamps,
        ltvData: ltvDataList.length > 0 ? ltvDataList : undefined,
        ...(ltvErrors.length > 0 && { ltvErrors }),
    };
}
