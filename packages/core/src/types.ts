import type { TrustStore } from "./pki/trust-store.js";

/**
 * Configuration for connecting to a Time Stamping Authority (TSA)
 */
export interface TSAConfig {
    /** URL of the TSA server (e.g., "http://timestamp.digicert.com") */
    url: string;
    /** Hash algorithm to use (default: "SHA-256") */
    hashAlgorithm?: HashAlgorithm;
    /** Optional TSA policy OID */
    policy?: string;
    /** Request TSA certificate in response (default: true) */
    requestCertificate?: boolean;
    /** Custom HTTP headers for TSA requests */
    headers?: Record<string, string>;
    /** Timeout in milliseconds (default: 30000) */
    timeout?: number;
    /** Number of retry attempts for network errors (default: 3) */
    retry?: number;
    /** Base delay in ms between retries, doubles each retry (default: 1000) */
    retryDelay?: number;
    /**
     * Allow loopback, private-network, and `.localhost` TSA URLs
     * (default: false). For on-premise TSAs and tests only; the URL must
     * still be caller-supplied. Cert-supplied AIA/OCSP/CRL URLs never
     * honor this flag.
     */
    allowPrivateUrls?: boolean;
}

/**
 * Options for building an RFC 3161 TimeStampReq.
 *
 * Decoupled from {@link TSAConfig}: this carries only what affects the
 * request body itself (hash algorithm, policy OID, certificate request flag).
 * Network details like URL, timeout, retry, and headers live on {@link TSAConfig}.
 */
export interface TimestampRequestOptions {
    /** Hash algorithm to use (default: "SHA-256") */
    hashAlgorithm?: HashAlgorithm;
    /** Optional TSA policy OID -- forwarded as the `reqPolicy` field */
    policy?: string;
    /** Whether to ask the TSA to include its certificate in the response (default: true) */
    requestCertificate?: boolean;
}

/** Options for authenticating a manual RFC 3161 response before PDF embedding. */
export interface TimestampResponseValidationOptions {
    /** DER X.509 candidates required for a manual certReq=false response. */
    signerCertificates?: readonly Uint8Array[];
}

/**
 * Bytes in an ordinary `ArrayBuffer`, which `Response`, `Blob` and `fetch`
 * accept without a cast. Spelled like this because TypeScript before 5.7 does
 * not know `Uint8Array<ArrayBuffer>`.
 */
export type Bytes = ReturnType<typeof Uint8Array.of>;

/**
 * Supported hash algorithms for timestamping
 */
export type HashAlgorithm = "SHA-256" | "SHA-384" | "SHA-512";

/** Settings for all requests of an operation, the downloads of LTV data included. */
export interface NetworkOptions {
    /** Cancels the operation, which then rejects with the reason of the signal. */
    signal?: AbortSignal;
    /**
     * Time limit for the whole operation in milliseconds, with all requests and
     * retries. `tsa.timeout` limits only a single attempt. A timestamp that has
     * already been received when the time is up is still returned.
     */
    totalTimeout?: number;
    /** Replaces the global `fetch`, for example to use a proxy. */
    fetch?: typeof fetch;
}

/** A TSA that did not return a usable timestamp. */
export interface TSAFailure {
    /** Address of the TSA, without user name, password and query */
    url: string;
    error: TimestampError;
}

/**
 * Options for timestamping a PDF document
 */
export interface TimestampOptions extends NetworkOptions {
    /** PDF document bytes to timestamp */
    pdf: Uint8Array | ArrayBuffer;
    /** TSA configuration */
    tsa: TSAConfig;
    /**
     * TSAs to use instead when `tsa` is unavailable, refuses the request or
     * sends an invalid answer. They are tried in order.
     */
    fallbackTsas?: TSAConfig[];
    /** Optional reason for the timestamp */
    reason?: string;
    /** Optional location metadata */
    location?: string;
    /** Optional contact information */
    contactInfo?: string;
    /**
     * Optional requested base name for the signature field. A numeric suffix may be added to
     * avoid an existing fully qualified field name.
     */
    signatureFieldName?: string;
    /** Maximum size in bytes of the PDF you pass in (default: 250 MiB); the signed result may be larger */
    maxSize?: number;
    /**
     * Initial size reserved for the timestamp token in bytes (default: 8192).
     * Omit or set to 0 to use that default; timestampPdf retries with a larger
     * placeholder if the token does not fit.
     */
    signatureSize?: number;
    /**
     * Whether to omit the modification time (/M) from the signature dictionary.
     * The field is omitted by default because the timestamp token contains a signed `genTime`;
     * explicit `false` restores the legacy metadata.
     */
    omitModificationTime?: boolean;
    /**
     * Whether to optimize the signature placeholder size.
     * If true, may perform an additional TSA request to determine exact token size,
     * reducing file size and padding. Automatic LTV collection already has a
     * first token to measure, so it needs no additional request; in
     * `timestampPdfMultiple` that applies to the last TSA only.
     */
    optimizePlaceholder?: boolean;
    /**
     * Embed DSS (Document Security Store) candidate material, including certificates,
     * CRLs, and OCSP responses. This supplies validation inputs but does not establish
     * revocation trust, TSA trust, or long-term-validity sufficiency.
     * Takes two TSA requests unless `revocationData` is given, because the
     * material has to be in the file before the final timestamp.
     * @default false, or true if `revocationData` is given
     */
    enableLTV?: boolean;
    /**
     * Pre-fetched revocation candidate material for LTV embedding.
     * Allows supplying certificates, CRLs, and OCSP responses directly without network calls.
     * Useful for air-gapped environments or when revocation data is obtained separately.
     *
     * When provided, this data is embedded in the DSS instead of fetching from network.
     * It is caller-responsible raw material: the library does not claim it has
     * validated its signature, issuer/responder authorization, freshness,
     * scope, CertID, or revocation status.
     * Takes precedence over automatic fetching when enableLTV is true.
     * Silently ignored when enableLTV is false (no rejection).
     */
    revocationData?: {
        /** DER-encoded certificate candidate material to embed */
        certificates?: Uint8Array[];
        /** Caller-responsible DER-encoded CRL candidate material to embed */
        crls?: Uint8Array[];
        /** Caller-responsible DER-encoded OCSP candidate material to embed */
        ocspResponses?: Uint8Array[];
    };
    /**
     * User or owner password of an encrypted PDF. The result has the same
     * passwords. The permissions that the PDF sets are not enforced.
     */
    password?: string | Uint8Array;
    /**
     * @deprecated Has no effect when signing. It used to write unencrypted text
     * into an encrypted PDF, which other programs could not read. Use `password`.
     */
    ignoreEncryption?: boolean;
    /**
     * @deprecated All non-granted TSA statuses are fatal before embedding.
     * Retained only for source compatibility and has no effect.
     */
    rejectOnRevocationWarning?: boolean;
}

/**
 * Result of a successful timestamping operation
 */
export interface TimestampResult {
    /** The timestamped PDF bytes */
    pdf: Bytes;
    /** Information about the embedded timestamp */
    timestamp: TimestampInfo;
    /**
     * LTV candidate material embedded when enableLTV was true. Its presence
     * does not by itself establish revocation trust or indefinite validity.
     */
    ltvData?: {
        /** Certificates embedded for LTV */
        certificates: Uint8Array[];
        /** CRLs embedded for LTV */
        crls: Uint8Array[];
        /** OCSP responses embedded for LTV */
        ocspResponses: Uint8Array[];
    };
    /**
     * LTV diagnostics, present only with `enableLTV` and at least one
     * problem: a failed collection, LTV data that could not be embedded, or
     * a TSA that changed its certificates between the two requests. They
     * accompany a valid timestamp.
     * `archiveTimestamp` combines its own collection diagnostics with
     * the final timestamp's here. When the LTV data could not be embedded,
     * `ltvData` is absent and the last entry says why. See MIGRATION.md.
     */
    ltvErrors?: string[];
    /** The TSAs that failed, in order; absent when there are none. */
    tsaErrors?: TSAFailure[];
    /** @deprecated Successful timestamp operations never set this field. */
    tsaRevocationWarning?: TSAStatus;
}

/**
 * Information extracted from a timestamp token
 */
export interface TimestampInfo {
    /** Time from the TSA (UTC) */
    genTime: Date;
    /** TSA policy OID */
    policy: string;
    /** Serial number of the timestamp (hex string) */
    serialNumber: string;
    /** Hash algorithm used */
    hashAlgorithm: string;
    /** Hash algorithm OID */
    hashAlgorithmOID: string;
    /** Message digest that was timestamped (hex string) */
    messageDigest: string;
    /** Whether the TSA certificate was included */
    hasCertificate: boolean;
    /** Hash algorithm used for ESSCertID (if detectable) */
    certIdHashAlgorithm?: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512";
    /** Whether ESSCertIDv2 (RFC 5816) was used instead of legacy ESSCertID */
    usesESSCertIDv2?: boolean;
    /**
     * Nonce echoed from the TimeStampReq (RFC 3161 Sec. 2.4.2).
     * Optional in the protocol; populated when the TSTInfo includes a nonce field.
     * Used by TimestampSession's request-bound replay defence when it compares
     * the response with the nonce from the original request.
     * Extracted fields that inherit one selected PDF /V may share this buffer;
     * treat it as read-only and copy it before mutation.
     */
    nonce?: Uint8Array;
}

/**
 * Error codes for timestamp operations
 */
export enum TimestampErrorCode {
    /** Network error communicating with TSA */
    NETWORK_ERROR = "NETWORK_ERROR",
    /** TSA returned an error status */
    TSA_ERROR = "TSA_ERROR",
    /** TSA response could not be parsed at all (outer ASN.1 failure or not a TimeStampResp) */
    INVALID_RESPONSE = "INVALID_RESPONSE",
    /** TSA response parsed but inner structure is broken (e.g. granted but no TSTInfo) */
    MALFORMED_RESPONSE = "MALFORMED_RESPONSE",
    /** PDF parsing or manipulation error */
    PDF_ERROR = "PDF_ERROR",
    /** The PDF is encrypted, and the password is missing or wrong */
    PASSWORD_ERROR = "PASSWORD_ERROR",
    /** Timeout waiting for TSA response */
    TIMEOUT = "TIMEOUT",
    /** Hash algorithm not supported */
    UNSUPPORTED_ALGORITHM = "UNSUPPORTED_ALGORITHM",
    /** Timestamp verification failed */
    VERIFICATION_FAILED = "VERIFICATION_FAILED",
    /** Operation called in an invalid session/object state */
    STATE_ERROR = "STATE_ERROR",
    /** Caller passed an invalid argument */
    INVALID_ARGUMENT = "INVALID_ARGUMENT",
    /**
     * The address of a certificate, OCSP response or CRL failed several times, so
     * it is not asked for a while. Only the functions that download one of them
     * throw this; `timestampPdf` puts the message into `ltvErrors`. There is no
     * such pause for a TSA.
     */
    CIRCUIT_OPEN = "CIRCUIT_OPEN",
}

/**
 * Custom error class for timestamp operations
 */
export class TimestampError extends Error {
    constructor(
        public readonly code: TimestampErrorCode,
        message: string,
        public readonly cause?: unknown
    ) {
        super(message);
        this.name = "TimestampError";
    }
}

/**
 * TSA status codes from RFC 3161
 */
export enum TSAStatus {
    GRANTED = 0,
    GRANTED_WITH_MODS = 1,
    REJECTION = 2,
    WAITING = 3,
    REVOCATION_WARNING = 4,
    REVOCATION_NOTIFICATION = 5,
}

/**
 * Internal representation of a parsed TimeStampResp.
 *
 * Only successful statuses (0/1) are returned. All other TSA statuses throw
 * `TimestampErrorCode.TSA_ERROR` before a token can be used.
 */
export interface ParsedTimestampResponse {
    status: TSAStatus.GRANTED | TSAStatus.GRANTED_WITH_MODS;
    /** Optional TSA status text preserved for accepted statuses 0 and 1. */
    statusString?: string;
    token: Bytes;
    info: TimestampInfo;
    /** Present only for source compatibility; successful statuses have no failure bits. */
    failInfo?: undefined;
}

/**
 * Options for extracting timestamps or inspecting LTV info from a PDF
 */
export interface ExtractOptions {
    /** User or owner password of an encrypted PDF. */
    password?: string | Uint8Array;
    /**
     * Reads an encrypted PDF even if the password is missing or wrong. The
     * timestamps can be verified then, but their texts, such as `reason`, are
     * unreadable. Has no effect on functions that write a PDF.
     * @default false
     */
    ignoreEncryption?: boolean;
}

/**
 * Options for verifying a timestamp
 */
export interface VerificationOptions {
    /**
     * Trust store to use for chain validation.
     * If provided, the verification will fail if the signer is not trusted.
     * If omitted or set explicitly to `null`, only cryptographic integrity
     * is checked (no chain validation). The `null` form lets callers
     * explicitly opt out -- useful because `getDefaultTrustStore()` throws
     * on an empty bundle since 0.2.0, and `{ trustStore: null }` is the
     * documented escape hatch.
     */
    trustStore?: TrustStore | null;

    /**
     * Moment the signer's chain must have been valid at.
     *
     * `"renewal"` is the default. It follows the renewals of a PDF: the
     * newest timestamp must be valid now, and every older one at the time
     * of the next newer timestamp that is valid itself. So a file that was
     * renewed in time stays valid after the older certificates have
     * expired. For a single `verifyTimestamp` call, and for a store without
     * `verifyChainAtTime`, it is the same as `"current"`.
     *
     * `"current"` validates at a fresh wall-clock capture per distinct
     * signature value -- batch calls do not share one capture across
     * values -- and works with any store; `"genTime"` validates at the
     * token's own genTime; a `Date` validates at that instant (must be
     * finite; the intrinsic instant is snapshotted synchronously at
     * entry, so neither an overridden getTime nor later caller mutation
     * can change the verdict). Historical requests
     * require a store with the `verifyChainAtTime` capability and fail
     * with `INVALID_ARGUMENT` otherwise -- they never silently validate
     * at the wrong date. Historical path validity alone establishes
     * neither historical revocation nor archival qualification.
     * Revocation/network cache and breaker TTL clocks stay wall-clock
     * by design; only path validity is historical. The pkijs engine
     * additionally takes a discarded default-date reading per chain on
     * construction; verdicts follow only the captured or supplied date.
     */
    chainValidationTime?: "renewal" | "current" | "genTime" | Date;

    /**
     * Enforce strict PAdES ESS validation. If true, verifies the complete
     * signed SigningCertificate and/or SigningCertificateV2 binding to the
     * SID-selected signer certificate.
     */
    strictESSValidation?: boolean;

    /**
     * The original PDF bytes.
     * If provided, verifyTimestamp will also verify that the document hash
     * matches the hash stored in the timestamp token.
     */
    pdf?: Uint8Array | ArrayBuffer;

    /**
     * Require the signing TSA certificate to carry the id-kp-timeStamping
     * ExtendedKeyUsage (1.3.6.1.5.5.7.3.8) per RFC 3161 Sec. 2.3. The
     * certificate must have exactly one critical EKU extension containing
     * that sole purpose.
     *
     * Default `true` since 0.2.0. Pass `false` to verify legacy tokens that
     * pre-date the RFC 3161 EKU requirement.
     */
    requireTimestampingEKU?: boolean;

    /**
     * Require the signing TSA certificate to be valid (notBefore <= genTime
     * <= notAfter) at the timestamp's genTime. Without this check, a token
     * signed with an expired or not-yet-valid cert passes verification.
     *
     * Default `true` since 0.2.0. Pass `false` to verify tokens signed with
     * a TSA cert that was outside its validity window at signing time.
     */
    requireCertValidAtGenTime?: boolean;
}
