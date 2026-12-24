// Lower-level building blocks for callers who need PDF/PKI plumbing beyond
// the headline API. Imported via `import { ... } from "pdf-rfc3161/internals"`.
// The top-level entry stays focused on the common signing/verification flow.
//
// Audit H2: `reset*Circuits()` are intentionally NOT re-exported here. They
// mutate module-level singleton state shared across the hosting process; a
// hostile plugin in the same import graph could call them to defeat the
// rate-limiting / circuit-breaker protections meant to absorb outages or
// abuse against revocation responders. Test packages that genuinely need to
// reset breaker state import directly from the per-client source files
// (`packages/core/src/pki/cert-client.ts` etc.). They are deliberately not
// part of the supported public surface.

import { fetchCertificate as downloadCertificate } from "./pki/cert-client.js";
import { fetchCRL as downloadCRL } from "./pki/crl-client.js";
import { fetchOCSPResponse as downloadOCSPResponse } from "./pki/ocsp-client.js";
import type { Bytes, NetworkOptions } from "./types.js";

export {
    addDSS,
    addVRIForSignature,
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- legacy source API remains callable.
    addVRI,
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- legacy source API remains callable.
    addVRIEnhanced,
    extractLTVData,
    completeLTVData,
    getDSSInfo,
    type AddVRIForSignatureOptions,
} from "./pdf/ltv.js";
export { extractBytesToHash } from "./pdf/embed.js";
export { preparePdfForTimestamp, type PreparedPDF } from "./pdf/prepare.js";
export { getOCSPURI, createOCSPRequest, parseOCSPResponse } from "./pki/ocsp-utils.js";
export { getCaIssuers, findIssuer } from "./pki/cert-utils.js";
export { getCertCircuitState } from "./pki/cert-client.js";
export { getCRLDistributionPoints } from "./pki/crl-utils.js";
export { parseCRLInfo, getCRLCircuitState } from "./pki/crl-client.js";
export { getOCSPCircuitState } from "./pki/ocsp-client.js";

/** How to download: own `fetch`, and a signal to cancel. */
export type DownloadOptions = Pick<NetworkOptions, "signal" | "fetch">;

// The budget for the downloads of one operation stays an internal option.
/** Downloads a certificate or PKCS #7 file, as given by a CA issuers address. */
export const fetchCertificate: (url: string, options?: DownloadOptions) => Promise<Bytes> =
    downloadCertificate;
/** Downloads a CRL in DER. */
export const fetchCRL: (url: string, options?: DownloadOptions) => Promise<Bytes> = downloadCRL;
/** Sends a request from `createOCSPRequest` and returns the response in DER. */
export const fetchOCSPResponse: (
    url: string,
    request: Uint8Array,
    options?: DownloadOptions
) => Promise<Bytes> = downloadOCSPResponse;

// Diagnostic URL rendering (origin plus path; credentials, query, and
// fragment removed) for CLI output and other log paths that echo URLs.
export { formatDiagnosticUrl } from "./utils/url.js";
