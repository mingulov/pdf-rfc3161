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
    readPdfInput,
    assertValidSignatureSize,
    markOwnCall,
    pdfSizeCeiling,
} from "./constants.js";
import { PlaceholderTooSmallError } from "./pdf/embed.js";

import { sendTimestampRequest, parseTimestampResponse } from "./tsa/index.js";

import { assertTimestampReadable } from "./pdf/extract.js";
import { pdfToUpdate } from "./pdf/header.js";
import { extractLTVData, completeLTVData, addDSS } from "./pdf/ltv.js";
import { findOtherCertificates } from "./pdf/ltv-completion.js";
import { assertUsableTsa } from "./tsa/config.js";
import { assertOptions, invalidArgument, readPassword } from "./utils/input.js";
import { withinLimits } from "./utils/limits.js";
import { formatDiagnosticUrl } from "./utils/url.js";

import { TimestampSession } from "./session.js";

import {
    type Bytes,
    type TimestampOptions,
    type TimestampResult,
    type TimestampInfo,
    type TSAConfig,
    type TSAFailure,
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
    pdf: Bytes;
    token: Uint8Array;
    timestamp: TimestampInfo;
    /** Reservation that held the token; 0 is the session default. */
    signatureSize: number;
}

/** A timestamped PDF, and what the result says about its LTV data. */
interface Signing {
    signed: SignedRevision;
    ltvData?: LTVMaterial;
    errors: string[];
    /** Why the LTV data is not in the PDF, although the timestamp is. */
    failure?: TimestampError;
}

/** A timestamp whose LTV data still has to get into the PDF, below another timestamp. */
interface OpenSigning extends Signing {
    options: SigningOptions;
    ltvData: LTVMaterial;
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

interface SigningOptions extends TimestampOptions {
    pdf: Uint8Array;
}

interface CapturedOptions extends SigningOptions {
    fallbackTsas: TSAConfig[];
}

/**
 * Validates the options before anything is parsed or sent, and copies what the
 * caller could change while a request is pending: every signing has to see the
 * same document and TSAs.
 */
function captureOptions(options: TimestampOptions): CapturedOptions {
    assertOptions(options);
    const { tsa, fallbackTsas = [], maxSize, signatureSize, revocationData } = options;
    const pdf = pdfToUpdate(readPdfInput(options.pdf, maxSize, pdfSizeCeiling(options)));
    for (const candidate of [tsa, ...fallbackTsas]) {
        assertUsableTsa(candidate);
        if (candidate.requestCertificate === false) {
            throw new TimestampError(
                TimestampErrorCode.INVALID_ARGUMENT,
                "timestampPdf requires tsa.requestCertificate=true; use TimestampSession.embedTimestampToken(..., { signerCertificates }) for certReq=false responses"
            );
        }
    }
    assertValidSignatureSize(signatureSize);
    // The LTV data and the timestamp may exceed the caller's limit.
    return markOwnCall({
        ...options,
        maxSize: undefined,
        pdf: new Uint8Array(pdf),
        password: readPassword(options.password),
        tsa: copyTsa(tsa),
        fallbackTsas: fallbackTsas.map(copyTsa),
        ...(options.enableLTV !== false &&
            revocationData && { revocationData: copyRevocationData(revocationData) }),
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

/** Another TSA could do better. An error in the PDF or the options would only come again. */
function isTsaFailure(error: unknown): error is TimestampError {
    return (
        isOutage(error) ||
        error instanceof PlaceholderTooSmallError ||
        (error instanceof TimestampError &&
            (error.code === TimestampErrorCode.TSA_ERROR ||
                error.code === TimestampErrorCode.INVALID_RESPONSE ||
                error.code === TimestampErrorCode.MALFORMED_RESPONSE ||
                error.code === TimestampErrorCode.VERIFICATION_FAILED ||
                error.code === TimestampErrorCode.UNSUPPORTED_ALGORITHM))
    );
}

const failureOf = (tsa: TSAConfig, error: TimestampError): TSAFailure => ({
    url: formatDiagnosticUrl(tsa.url),
    error,
});

/** The error for a call that got no timestamp at all. */
function noTimestamp(failures: TSAFailure[]): TimestampError {
    const errors = failures.map(({ error }) => error);
    const [first] = errors;
    if (first !== undefined && errors.length === 1) return first;
    const reasons = failures.map(({ url, error }) => `${url}: ${error.message}`);
    return new TimestampError(
        first?.code ?? TimestampErrorCode.TSA_ERROR,
        `No TSA returned a timestamp: ${reasons.join("; ")}`,
        new AggregateError(errors)
    );
}

/** Appends one document timestamp and nothing after it. */
async function appendTimestamp(options: SigningOptions): Promise<SignedRevision> {
    const { pdf, tsa, signatureSize, optimizePlaceholder, signal, fetch } = options;
    signal?.throwIfAborted();

    // Config for retries
    let currentSignatureSize = signatureSize ?? 0; // 0 will use default in Session
    const MAX_RETRIES = 3;

    const startSession = async (): Promise<{ session: TimestampSession; request: Bytes }> => {
        const session = new TimestampSession(pdf, {
            ...options,
            signatureSize: currentSignatureSize,
            enableLTV: false, // The callers own the DSS and its place in the file
            hashAlgorithm: tsa.hashAlgorithm,
        });
        const { request } = await session.createTimestampRequest({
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
            const response = await sendTimestampRequest(request, tsa, { signal, fetch });
            const { token } = parseTimestampResponse(response);
            currentSignatureSize = TimestampSession.calculateOptimalSize(token);
            if (token.length > MAX_SIGNATURE_SIZE) throw capError(token.length);
        } catch (e) {
            // Terminal cap exhaustion escapes the optimization fallback.
            if (e instanceof PlaceholderTooSmallError) throw e;
            signal?.throwIfAborted();
            // If optimization probe fails, proceed with standard logic
        }
    }

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
        let tsResponse: ParsedTimestampResponse | undefined;
        try {
            const { session, request } = await startSession();
            const responseBytes = await sendTimestampRequest(request, tsa, { signal, fetch });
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
            if (error instanceof PlaceholderTooSmallError && tsResponse && attempt < MAX_RETRIES) {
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

/**
 * Appends a timestamp and collects the LTV data for its certificates. The data
 * is not in the PDF yet, because nothing may follow the newest timestamp.
 * @param measures Whether `optimizePlaceholder` may cost a request of its own.
 *   It need not if `finishSigning` follows, because this token has the size.
 */
async function startSigning(options: SigningOptions, measures = false): Promise<OpenSigning> {
    const { signal, fetch, optimizePlaceholder } = options;
    const signed = await appendTimestamp({
        ...options,
        optimizePlaceholder: measures && optimizePlaceholder,
    });
    const found = extractLTVData(signed.token);
    const signing = {
        // The input is the start of the result; a second copy is not needed.
        options: { ...options, pdf: signed.pdf.subarray(0, options.pdf.length) },
        signed,
    };
    try {
        const { data, errors } = await completeLTVData(found, { signal, fetch });
        const { certificates, crls, ocspResponses } = data;
        return {
            ...signing,
            ltvData: { certificates, crls, ocspResponses },
            errors: [...errors],
        };
    } catch (error) {
        // The time limit must not cost the timestamp.
        if (!isOutage(error)) throw error;
        return { ...signing, ltvData: found, errors: [error.message] };
    }
}

/** Appends the LTV data behind the timestamp, so another timestamp has to follow. */
async function appendLTVData({ options, signed, ltvData }: OpenSigning): Promise<Bytes> {
    const { password } = options;
    const pdf = await addDSS(signed.pdf, ltvData, { password });
    // Both are the start of the new PDF, so the old one can be freed.
    signed.pdf = pdf.subarray(0, signed.pdf.length);
    options.pdf = pdf.subarray(0, options.pdf.length);
    return pdf;
}

/**
 * Timestamps the document again, now with the LTV data in it. If that fails in
 * a way that `isTolerable` accepts, the first timestamp is the result.
 */
async function finishSigning(
    { options, signed, ltvData, errors }: OpenSigning,
    isTolerable: (error: unknown) => error is TimestampError
): Promise<Signing> {
    const { password } = options;
    let final: SignedRevision;
    try {
        final = await appendTimestamp({
            ...options,
            pdf: await addDSS(options.pdf, ltvData, { password }),
            // The first token shows the size.
            optimizePlaceholder: false,
            signatureSize: options.optimizePlaceholder
                ? TimestampSession.calculateOptimalSize(signed.token)
                : signed.signatureSize,
        });
    } catch (error) {
        if (!isTolerable(error)) throw error;
        // The first timestamp is complete and validated; only LTV data is lost.
        return {
            signed,
            errors: [...errors, `LTV data was not embedded: ${error.message}`],
            failure: error,
        };
    }

    errors.push(
        ...findOtherCertificates(extractLTVData(final.token).certificates, ltvData.certificates)
    );
    return { signed: final, ltvData, errors };
}

/** Timestamps with a single request: without LTV data, or with the caller's. */
async function signOnce(options: SigningOptions): Promise<Signing> {
    const { revocationData, enableLTV = revocationData !== undefined, password } = options;
    if (!enableLTV) return { signed: await appendTimestamp(options), errors: [] };

    const ltvData = copyRevocationData(revocationData ?? {});
    if (Object.values(ltvData).every((items) => items.length === 0)) {
        return {
            signed: await appendTimestamp(options),
            errors: ["LTV data was not embedded: revocationData is empty"],
        };
    }
    const pdf = await addDSS(options.pdf, ltvData, { password });
    return { signed: await appendTimestamp({ ...options, pdf }), ltvData, errors: [] };
}

const collectsLTV = ({ enableLTV, revocationData }: TimestampOptions): boolean =>
    enableLTV === true && !revocationData;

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
 * By default this sends one request to the TSA and adds no LTV data.
 * {@link archiveTimestamp} can add the data later, as long as the certificate
 * of the TSA is valid.
 *
 * With `enableLTV: true` the DSS is written before the timestamp,
 * because Adobe Acrobat reports a timestamp as invalid when anything follows
 * it. The TSA certificates are known only from a response, so this takes two
 * TSA requests: the first response supplies the LTV data, the second one
 * timestamps the PDF that contains it. Caller `revocationData` needs only one
 * request. {@link TimestampSession.addLTVData} does the same step by step.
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
 *     `TimestampSession` for that shape), if the address of a TSA cannot
 *     work, or if a `maxSize`, `signatureSize`, `retry`, `retryDelay`,
 *     `timeout` or `totalTimeout` option is out of range.
 *   - `TSA_ERROR` if the TSA returns any non-granted status.
 *   - `NETWORK_ERROR` if the response exceeds the size cap, or all retries
 *     are exhausted.
 *   - `TIMEOUT` if the per-attempt deadline or `totalTimeout` is exhausted.
 *   - `PASSWORD_ERROR` if the PDF is encrypted, and `password` is missing or
 *     wrong.
 *   - `INVALID_RESPONSE` / `MALFORMED_RESPONSE` if the TSA response
 *     cannot be parsed.
 *   - `VERIFICATION_FAILED` if the TSA response fails pre-embed request
 *     binding or CMS profile verification (for example, nonce or digest mismatch).
 *
 * With `fallbackTsas`, an error of a TSA is thrown only if none of them
 * returned a timestamp; it then names all reasons. A cancelled call rejects with
 * the reason of `signal`.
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
 * With LTV data, which takes a second request to the TSA:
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
    return withinLimits(captured, async (signal) => {
        const sign = async (tsa: TSAConfig): Promise<Signing> => {
            if (!collectsLTV(captured)) return signOnce({ ...captured, tsa, signal });
            const open = await startSigning({ ...captured, tsa, signal });
            // Frees the copy of the input; the result starts with the same bytes.
            captured.pdf = open.options.pdf;
            return finishSigning(open, isOutage);
        };

        const failures: TSAFailure[] = [];
        let result: Signing | undefined;
        for (const tsa of [captured.tsa, ...captured.fallbackTsas]) {
            try {
                const signing = await sign(tsa);
                if (signing.failure === undefined) {
                    result = signing;
                    break;
                }
                // Another TSA may complete it.
                result ??= signing;
                failures.push(failureOf(tsa, signing.failure));
            } catch (error) {
                if (!isTsaFailure(error)) throw error;
                failures.push(failureOf(tsa, error));
            }
        }
        if (result === undefined) throw noTimestamp(failures);

        const { signed, ltvData, errors } = result;
        await assertTimestampReadable(signed.pdf, signed.token, captured.password);
        return {
            pdf: signed.pdf,
            timestamp: signed.timestamp,
            ...(ltvData && { ltvData }),
            ...(errors.length > 0 && { ltvErrors: errors }),
            ...(failures.length > 0 && { tsaErrors: failures }),
        };
    });
}

/**
 * Timestamps a PDF with multiple TSAs in sequence. Each TSA produces a
 * separate signed timestamp; the resulting PDF carries all of them.
 *
 * With LTV enabled, each later timestamp covers the LTV data of the earlier
 * ones. Only the last TSA gets two requests; see {@link timestampPdf}.
 *
 * A TSA that fails is left out and reported in `tsaErrors`. The call rejects
 * only if no TSA returned a timestamp.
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
    options: { pdf: Uint8Array | ArrayBuffer; tsaList: TSAConfig[] } & Omit<
        TimestampOptions,
        "pdf" | "tsa" | "fallbackTsas"
    >
): Promise<{
    pdf: Bytes;
    timestamps: TimestampInfo[];
    ltvData?: TimestampResult["ltvData"][];
    /** LTV diagnostics of all TSAs in order; absent when there are none. */
    ltvErrors?: string[];
    /** The TSAs that failed, in order; absent when there are none. */
    tsaErrors?: TSAFailure[];
}> {
    assertOptions(options);
    const { tsaList, ...otherOptions } = options;
    if (!Array.isArray(tsaList)) throw invalidArgument("tsaList must be an array");
    const [tsa, ...fallbackTsas] = tsaList;
    if (tsa === undefined) throw invalidArgument("At least one TSA must be specified");
    const captured = captureOptions({ ...otherOptions, tsa, fallbackTsas });
    const tsas = [captured.tsa, ...captured.fallbackTsas];
    const { password } = captured;

    return withinLimits(captured, async (signal) => {
        // Without the PDFs: each of them is as large as the document.
        const finished: (Omit<Signing, "signed"> & { timestamp: TimestampInfo })[] = [];
        const finish = ({ signed, ltvData, errors }: Signing): SignedRevision => {
            finished.push({ timestamp: signed.timestamp, ltvData, errors });
            return signed;
        };
        let last: SignedRevision | undefined;
        const failures: TSAFailure[] = [];
        // The newest timestamp, as long as its LTV data is not below another one.
        let open: OpenSigning | undefined;
        for (const [index, tsa] of tsas.entries()) {
            // captured.pdf grows with every timestamp.
            const isLast = index === tsas.length - 1;
            try {
                if (!collectsLTV(captured)) {
                    const signing = await signOnce({ ...captured, tsa, signal });
                    last = finish(signing);
                    captured.pdf = last.pdf;
                    continue;
                }
                const next = await startSigning({ ...captured, tsa, signal }, !isLast);
                if (open) finish(open);
                open = next;
                if (isLast) continue;
                // The next timestamp covers this DSS, so one request is enough.
                captured.pdf = await appendLTVData(open);
            } catch (error) {
                if (!isTsaFailure(error)) throw error;
                failures.push(failureOf(tsa, error));
            }
        }
        if (open) {
            // Only needed for another TSA.
            captured.pdf = open.options.pdf;
            const signing = await finishSigning(open, isTsaFailure);
            last = finish(signing);
            if (signing.failure) failures.push(failureOf(open.options.tsa, signing.failure));
        }

        if (last === undefined) throw noTimestamp(failures);
        await assertTimestampReadable(last.pdf, last.token, password);
        const ltvData = finished.flatMap((signing) => signing.ltvData ?? []);
        const ltvErrors = finished.flatMap(({ errors }) => errors);
        return {
            pdf: last.pdf,
            timestamps: finished.map(({ timestamp }) => timestamp),
            ltvData: ltvData.length > 0 ? ltvData : undefined,
            ...(ltvErrors.length > 0 && { ltvErrors }),
            ...(failures.length > 0 && { tsaErrors: failures }),
        };
    });
}
