# pdf-rfc3161

A pure JavaScript/TypeScript library for adding RFC 3161 document timestamps to PDFs. Works in Node.js, Cloudflare Workers, Deno, and modern browsers without native dependencies.

## About RFC 3161

RFC 3161 defines the Time-Stamp Protocol (TSP). A Time Stamping Authority (TSA) signs a
data hash and timestamp. Whether that TSA is trusted is a separate caller policy decision:
the caller must supply and apply an appropriate trust store.

When embedded in a PDF as a Document Timestamp (DocTimeStamp):

- It provides cryptographic evidence about a document hash and timestamp
- PDF readers such as Adobe Acrobat can inspect it; their validation result
  depends on the reader build and configured trust policy
- It does not require a signing certificate from the user
- Its long-term acceptance depends on the verifier's TSA, path, revocation, and freshness policy

The timestamp value dictionary is emitted as `/Type /DocTimeStamp` with
`/SubFilter /ETSI.RFC3161`; its AcroForm field remains `/FT /Sig`. This is a
structural interoperability behavior, not a claim of general PAdES conformance
or viewer-independent trust.

Existing AcroForm fields and widgets are preserved. A new timestamp field is
appended using the requested name or a deterministic collision-safe suffix.

## Features

- RFC 3161 compliant implementation of the Time-Stamp Protocol
- Document timestamps using the DocTimeStamp (ETSI.RFC3161) format
- Candidate certificate and revocation-material embedding for LTV workflows
- Support for multiple timestamps from different TSAs
- Extraction and verification of timestamps from existing PDFs
- RFC 8933 CMS Algorithm Identifier Protection validation
- Edge runtime compatible (Cloudflare Workers, Vercel Edge, Deno Deploy)
- Browser support via the Web Crypto API
- Full TypeScript type definitions
- No native dependencies

## Quick Start

The FreeTSA URLs in this README are testing and development examples, not a
production trust recommendation. FreeTSA uses a self-signed root; selecting
its URL does not trust its timestamps. For production verification, supply a
caller-selected `TrustStore` containing only roots your policy accepts.

```typescript
import { timestampPdf, KNOWN_TSA_URLS } from "pdf-rfc3161";
import { readFile, writeFile } from "fs/promises";

const pdfBytes = await readFile("document.pdf");

const result = await timestampPdf({
    pdf: new Uint8Array(pdfBytes),
    tsa: {
        url: KNOWN_TSA_URLS.FREETSA,
    },
});

await writeFile("document-timestamped.pdf", result.pdf);

console.log("Timestamp added at:", result.timestamp.genTime);
```

## Installation

```bash
npm install pdf-rfc3161
```

```bash
yarn add pdf-rfc3161
```

```bash
pnpm add pdf-rfc3161
```

## Production checklist

In 0.2.0, LTV collection, timestamping-EKU enforcement, and certificate
validity-at-generation-time enforcement are on by default. Production still
requires a caller-selected TSA trust policy. SSRF protection (URL allowlist
for AIA / OCSP / CRL fetches) is **on by default** and has no opt-out at the
public-call level.

Minimal timestamp metadata is the default: `/M`, `Reason`, `Location`, and
`ContactInfo` are omitted unless explicitly requested. `omitModificationTime:
false` restores `/M` for a compatibility use case; metadata opt-ins can take a
file outside baseline recommendations.

### Signing path

```typescript
const result = await timestampPdf({
    pdf,
    tsa: { url: KNOWN_TSA_URLS.FREETSA }, // testing/development TSA
    enableLTV: true,
});
```

`enableLTV` embeds collected certificate and revocation candidates. It does not establish TSA
trust, validate revocation freshness, or guarantee validity after certificate expiry.

Every public timestamp path validates the TSA response against the prepared
ByteRange, request nonce, requested policy, CMS signature, signer selection,
ESS binding, and timestamping EKU immediately before the PDF embed operation.
The raw PDF embed primitive is deliberately not published. For an external TSA
round trip, use `TimestampSession.createTimestampRequest()` followed by
`TimestampSession.embedTimestampToken()`; the session applies the same gate.

### Verify path

```typescript
const verified = await verifyTimestamp(ts, {
    trustStore, // your SimpleTrustStore
    pdf, // enables PDF-level checks
    // requireTimestampingEKU and requireCertValidAtGenTime already default
    // to true since 0.2.0 (RFC 3161 EKU 1.3.6.1.5.5.7.3.8; cert valid at
    // the signing instant).
    strictESSValidation: true, // ESS cert identifier must match
});
```

Every failure carries both a human-readable `verificationError` and a
machine-readable `verificationErrorCode` (`VERIFICATION_FAILED` for token,
trust, profile, and document-hash failures; `INVALID_ARGUMENT` for
unsatisfiable `chainValidationTime` requests; `UNSUPPORTED_ALGORITHM` for
elliptic curves that Web Crypto does not offer, such as brainpool).

`status` says in one word what is known about a timestamp:

| `status`      | `verified` | Meaning                                                                    |
| ------------- | ---------- | -------------------------------------------------------------------------- |
| `"trusted"`   | `true`     | Every check passed, and your trust store trusts the TSA                    |
| `"valid"`     | `true`     | Every check passed, but without a trust store anybody can be the TSA       |
| `"untrusted"` | `false`    | Only the trust is missing; every other check passed                        |
| `"invalid"`   | `false`    | A check failed, for example because the document was changed               |
| `"unchecked"` | `false`    | Not checked yet, as after `extractTimestamps`, or a check could not be run |

### Flag reference

In 0.2.0, `enableLTV`, `requireTimestampingEKU`, and
`requireCertValidAtGenTime` default to `true`. See `MIGRATION.md` if you need
to verify legacy or non-conforming tokens whose certificates do not satisfy the
RFC 3161 EKU requirement.

| Flag                        | Default          | Recommended for prod                              |
| --------------------------- | ---------------- | ------------------------------------------------- |
| `enableLTV`                 | `true` (0.2.0)   | `true`                                            |
| `rejectOnRevocationWarning` | deprecated no-op | not applicable; TSA statuses 4/5 are always fatal |
| `requireTimestampingEKU`    | `true` (0.2.0)   | `true`                                            |
| `requireCertValidAtGenTime` | `true` (0.2.0)   | `true`                                            |
| `strictESSValidation`       | `false`          | `true`                                            |

## Command-line interface

`pdf-rfc3161-cli` ships the same operations as a CLI.

```bash
npx pdf-rfc3161-cli --help
# FreeTSA is for testing/development; its root must be explicitly trusted for verification.
npx pdf-rfc3161-cli timestamp FREETSA input.pdf output.pdf
npx pdf-rfc3161-cli verify output.pdf -v
npx pdf-rfc3161-cli archive FREETSA output.pdf renewed.pdf
```

The [README of the CLI](./packages/cli/README.md) describes passwords, credentials for the TSA,
JSON output for scripts, and the exit codes.

## Usage

### Basic Timestamping

```typescript
import { timestampPdf } from "pdf-rfc3161";

const result = await timestampPdf({
    pdf: pdfBytes,
    tsa: {
        url: "https://freetsa.org/tsr",
        hashAlgorithm: "SHA-256", // or SHA-384, SHA-512
        timeout: 30000,
    },
});
```

The default output omits `/M`, `Reason`, `Location`, and `ContactInfo`. If a
legacy workflow requires metadata, set `omitModificationTime: false` and the
metadata fields deliberately; do not treat that compatibility shape as the
default output profile.

### LTV (Long-Term Validation)

Enable LTV to embed candidate certificates and revocation material for a verifier to evaluate:

```typescript
import { timestampPdf } from "pdf-rfc3161";

const result = await timestampPdf({
    pdf: pdfBytes,
    tsa: { url: "https://freetsa.org/tsr" },
    enableLTV: true,
});
```

LTV is on by default and takes **two TSA requests** per timestamp. Adobe Acrobat reports a
timestamp as invalid ("document modified") when anything follows it, so the LTV data has to be
in the file first, and the TSA certificates are known only from a response. The first response
supplies them; the second one timestamps the file with the LTV data. If the TSA cannot be
reached for the second request, you get the first timestamp without LTV data, and `ltvErrors`
says why. `ltvErrors` also names every gap in the LTV data: a missing issuer, a certificate
without revocation data, or one that is reported as revoked. It is absent if there is none.

One request is enough with `enableLTV: false` or with your own `revocationData`
(`optimizePlaceholder` adds one in both cases).

Versions 0.2.0 to 0.4.2 wrote the LTV data after the timestamp. To repair such a file, verify
it, then add one more timestamp with `enableLTV: false` (CLI: `--no-ltv`).

### Signature-specific VRI (explicit opt-in)

VRI is optional. If a caller has a field-specific interoperability reason, use
the internal subpath API after selecting the signed field. The VRI key is
derived inside the loaded PDF context from the complete decoded, padded
`/Contents` value; callers do not supply a certificate hash or PDF reference.
This is the project's implementation interpretation; see
[MIGRATION.md](./MIGRATION.md) for the standards and producer-compatibility
nuance.

```typescript
import { addVRIForSignature } from "pdf-rfc3161/internals";

const updatedPdf = await addVRIForSignature(
    timestampedPdf,
    { fieldName: "Timestamp" },
    {
        validationData: {
            certificates,
            crls,
            ocspResponses,
        },
    }
);
```

Adobe Acrobat reports the newest timestamp as invalid after such an update. Add another
timestamp with `enableLTV: false` afterwards.

`addVRI` and `addVRIEnhanced` are deprecated transition wrappers. See
[MIGRATION.md](./MIGRATION.md) for the supported field-bound replacement. Archive renewal never
creates VRI entries automatically.

### Multiple Timestamps

Add timestamps from multiple Time Stamping Authorities for redundancy:

```typescript
import { timestampPdfMultiple, KNOWN_TSA_URLS } from "pdf-rfc3161";

const result = await timestampPdfMultiple({
    pdf: pdfBytes,
    tsaList: [{ url: KNOWN_TSA_URLS.FREETSA }, { url: "https://another-tsa-server" }],
    enableLTV: true,
});

console.log(`Added ${result.timestamps.length} timestamps`);
for (const { url, error } of result.tsaErrors ?? []) {
    console.warn(`No timestamp from ${url}: ${error.message}`);
}
```

A TSA that fails is left out and listed in `tsaErrors`. The call fails only if no TSA works. To get
one timestamp from the first TSA that works, use `timestampPdf` with `fallbackTsas` instead.

### Time limits, cancelling and proxies

```typescript
const result = await timestampPdf({
    pdf: pdfBytes,
    tsa: { url: KNOWN_TSA_URLS.DIGICERT },
    fallbackTsas: [{ url: KNOWN_TSA_URLS.SECTIGO }],
    totalTimeout: 30_000, // for everything, with all requests and retries
    signal: controller.signal, // from your AbortController
    fetch: (url, init) => fetch(url, { ...init, dispatcher: proxyAgent }), // for example undici
});
```

`archiveTimestamp` takes the same options, and so does `timestampPdfMultiple`, except
`fallbackTsas`.

### RFC 3161 Document-Timestamp Renewal

Use `archiveTimestamp` to renew RFC 3161 document timestamps. It verifies existing timestamp
tokens, collects certificate and revocation candidates only from verified tokens, additively
updates the global DSS once, and adds a final document timestamp. Network OCSP and CRL bytes are
structural candidates only; caller-supplied revocation data remains the caller's responsibility.
This is not a general PAdES-LTA upgrader or an indefinite-validity guarantee:

```typescript
import { archiveTimestamp, KNOWN_TSA_URLS } from "pdf-rfc3161";
// `timestampPdfLTA` is a deprecated alias for `archiveTimestamp` kept for back-compat.

const result = await archiveTimestamp({
    pdf: signedPdfBytes,
    tsa: { url: KNOWN_TSA_URLS.FREETSA },
    includeExistingRevocationData: true,
});
```

`result.renewedTimestamps` is the number of valid earlier timestamps. If it is `0`, nothing was
renewed: the PDF only got a new timestamp.

### Extract and Verify Timestamps

Extract timestamps from an existing PDF:

```typescript
import { extractTimestamps, verifyTimestamp } from "pdf-rfc3161";

const timestamps = await extractTimestamps(pdfBytes);

for (const ts of timestamps) {
    console.log(`Timestamp: ${ts.info.genTime}`);
    console.log(`Policy: ${ts.info.policy}`);

    const verified = await verifyTimestamp(ts, { pdf: pdfBytes });
    console.log(`Verification: ${verified.status}`); // "valid" or "invalid"
}
```

This example does not make a TSA trust decision because it supplies no
`trustStore`. Add a caller-selected store when TSA-chain trust is required.

### Cloudflare Workers

```typescript
import { timestampPdf, KNOWN_TSA_URLS } from "pdf-rfc3161";

export default {
    async fetch(request: Request): Promise<Response> {
        const formData = await request.formData();
        const file = formData.get("pdf") as File;

        const result = await timestampPdf({
            pdf: await file.arrayBuffer(),
            tsa: { url: KNOWN_TSA_URLS.FREETSA },
            enableLTV: true,
        });

        return new Response(result.pdf, {
            headers: {
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="timestamped.pdf"',
            },
        });
    },
};
```

## API Reference

### `timestampPdf(options)`

Adds an RFC 3161 timestamp to a PDF document.

Options:

| Name                        | Type         | Required | Description                                                                                                                         |
| --------------------------- | ------------ | -------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `pdf`                       | `Uint8Array` | Yes      | PDF document bytes; an `ArrayBuffer` works too                                                                                      |
| `tsa.url`                   | `string`     | Yes      | TSA server URL                                                                                                                      |
| `tsa.hashAlgorithm`         | `string`     | No       | SHA-256, SHA-384, or SHA-512 (default: SHA-256)                                                                                     |
| `tsa.timeout`               | `number`     | No       | Request timeout in ms (default: 30000)                                                                                              |
| `tsa.retry`                 | `number`     | No       | Retry attempts (default: 3)                                                                                                         |
| `tsa.retryDelay`            | `number`     | No       | Base retry delay in ms (default: 1000)                                                                                              |
| `fallbackTsas`              | `TSAConfig[]` | No      | TSAs to try in order when `tsa` fails; the result lists the failed ones in `tsaErrors`                                              |
| `totalTimeout`              | `number`     | No       | Time limit in ms for the whole call, with all requests and retries                                                                  |
| `signal`                    | `AbortSignal` | No      | Cancels the call                                                                                                                    |
| `fetch`                     | `function`   | No       | Used instead of the global `fetch`, for example for a proxy                                                                         |
| `enableLTV`                 | `boolean`    | No       | Embed candidate DSS material (default: `true`); takes two TSA requests; not a trust or validity guarantee                            |
| `maxSize`                   | `number`     | No       | Maximum size of the PDF you pass in, in bytes (default: 250 MiB); the signed result may be larger                                   |
| `signatureSize`             | `number`     | No       | Initial token space: 8KB for `timestampPdf()`; 16KB for a `TimestampSession`, except with `enableLTV: false`. `0` means the default. |
| `signatureFieldName`        | `string`     | No       | Requested field-name base; deterministic suffixes avoid collisions (default: "Timestamp")                                           |
| `reason`                    | `string`     | No       | Reason for timestamping                                                                                                             |
| `location`                  | `string`     | No       | Location metadata                                                                                                                   |
| `contactInfo`               | `string`     | No       | Contact information                                                                                                                 |
| `omitModificationTime`      | `boolean`    | No       | `undefined` and `true` omit `/M`; explicit `false` restores legacy metadata                                                         |
| `optimizePlaceholder`       | `boolean`    | No       | Optimize signature size (default: false)                                                                                            |
| `rejectOnRevocationWarning` | `boolean`    | No       | Deprecated no-op retained for source compatibility; TSA statuses 4/5 are always fatal                                               |
| `password`                  | `string \| Uint8Array` | No | Password of an encrypted PDF, see [Encrypted PDFs](#encrypted-pdfs)                                                              |
| `ignoreEncryption`          | `boolean`    | No       | Deprecated, without effect. Use `password`                                                                                          |
| `revocationData`            | `LTVData`    | No       | Caller-provided candidate material, needs one TSA request; caller is responsible for trust                                           |

Returns a `TimestampResult` with the timestamped PDF, timestamp info, and optional candidate
`ltvData`. The deprecated `tsaRevocationWarning` field is never set: TSA statuses 4/5 are always
fatal.

Specify a larger `signatureSize` manually if you encounter "token larger than
placeholder" errors.

### `timestampPdfMultiple(options)`

Adds timestamps from multiple TSAs. Takes a `tsaList` array and supports `enableLTV`. With LTV,
only the last TSA gets two requests, because each later timestamp covers the LTV data of the
earlier ones. `ltvErrors` lists the diagnostics of all TSAs.

### `extractTimestamps(pdfBytes)`

Returns an array of `ExtractedTimestamp` objects from the PDF.

### `verifyTimestamp(timestamp, options?)`

Verifies the cryptographic signature of an extracted timestamp.

Each call returns a fresh result without mutating its input, so a returned result can be
verified again after changing the PDF or verification policy. `verified`, error fields,
certificates, and CRL/OCSP counts describe only the current attempt. A successful result
has no `verificationError` or `verificationErrorCode` keys. Failures before certificate
selection have no certificate/count evidence; explicit later failures may retain the
certificates selected in that attempt for inspection. Counts are populated on success.
After strict token parsing succeeds, `info` describes the current token even if a later
check fails. If parsing fails, the required `info` field retains unverified input/discovery
metadata and must not be treated as verified evidence.

Options:

| Name                        | Type                 | Required | Description                                                                                           |
| --------------------------- | -------------------- | -------- | ----------------------------------------------------------------------------------------------------- |
| `pdf`                       | `Uint8Array`         | No       | Original PDF bytes for hash verification                                                              |
| `trustStore`                | `TrustStore \| null` | No       | Caller-selected store for TSA-chain validation. Omit or use `null` for cryptographic/PDF checks only. |
| `chainValidationTime`       | see below            | No       | When the certificates must have been valid (default: `"renewal"`)                                     |
| `strictESSValidation`       | `boolean`            | No       | Enforce PAdES ESS-cert-id compliance (default: `false`)                                               |
| `requireTimestampingEKU`    | `boolean`            | No       | Require id-kp-timeStamping EKU on TSA cert (default: `true` in 0.2.0)                                 |
| `requireCertValidAtGenTime` | `boolean`            | No       | Require TSA cert valid at timestamp instant (default: `true` in 0.2.0)                                |

`chainValidationTime` applies when there is a trust store. With `"renewal"`,
`verifyPdfTimestamps` checks the newest timestamp now, and every older one at the time of the
next newer valid timestamp. A PDF that was renewed in time therefore stays valid after its
older certificates have expired. `"current"` checks everything now, `"genTime"` at the time in
the timestamp itself, and a `Date` at that moment.

## TSA Servers

The library includes `KNOWN_TSA_URLS` - a list of known TSA URLs for convenience.

Note: Usage is governed by providers' Terms and Conditions. FreeTSA is for
testing/development and uses a self-signed root. Do not treat selecting its URL
as trust; verify it only with an explicitly caller-selected trust store that
contains its root when that is appropriate for your policy.

## Demo

A client-side demo lives in `packages/demo/`. The repo is a pnpm workspace; run it with:

```bash
pnpm install
pnpm --filter pdf-rfc3161-demo dev
```

## Error Handling

```typescript
import { timestampPdf, TimestampError, TimestampErrorCode } from "pdf-rfc3161";

try {
    const result = await timestampPdf({/* ... */});
} catch (error) {
    if (error instanceof TimestampError) {
        switch (error.code) {
            case TimestampErrorCode.NETWORK_ERROR:
                // Handle network issues
                break;
            case TimestampErrorCode.TSA_ERROR:
                // TSA rejected the request
                break;
            case TimestampErrorCode.TIMEOUT:
                // Request timed out
                break;
        }
    }
}
```

## Scope & Design Philosophy

This library focuses on generating RFC 3161 timestamps for PDFs with candidate validation-material
support for LTV workflows.

**Primary use cases:**

- Adding timestamps to fresh documents
- Renewing RFC 3161 document timestamps with aggregate global DSS candidate material
- Extracting and verifying timestamp structures

**Verification scope:**

The `verifyTimestamp()` function checks cryptographic self-consistency and configured profile
requirements:

- The timestamp token is properly signed by the TSA
- The document hash matches what was timestamped
- The timestamp structure is valid

Without a `trustStore`, those checks are cryptographic and, when `pdf` is
supplied, PDF-consistency checks only. They do not trust the TSA, validate a
certificate path, or establish revocation freshness. Supply a caller-owned
`TrustStore` to apply a trust policy.

**Modular Network Architecture:**

The library is designed with pluggable network interfaces to support various deployment scenarios:

- **Edge Runtimes**: Cloudflare Workers, Vercel Edge, Deno Deploy (uses Web Fetch API)
- **Node.js**: Can use HTTP client of choice (fetch, axios, node-fetch, curl via child_process)
- **Testing**: Deterministic mock responses without network calls
- **Air-Gapped Environments**: Supply pre-fetched revocation data directly

All network operations use the Fetcher pattern. The fetcher classes live on
the `/advanced` subpath, available via tree-shakable deep import:

```typescript
import { completeLTVData } from "pdf-rfc3161/internals";
import { MockFetcher, DefaultFetcher } from "pdf-rfc3161/advanced";

// Use a mock fetcher for testing: wire it into LTV collection through
// the fetchers adapters (this pattern is executed by the test suite).
const mockFetcher = new MockFetcher();
mockFetcher.setOCSPResponse("http://ocsp.example.com", mockResponse);

const mocked = await completeLTVData(ltvData, {
    fetchers: {
        ocspFetcher: (url, request) => mockFetcher.fetchOCSP(url, request),
        crlFetcher: (url) => mockFetcher.fetchCRL(url),
    },
});

// Use DefaultFetcher with custom settings, wired the same way.
const customFetcher = new DefaultFetcher({ timeout: 10000 });

const collected = await completeLTVData(ltvData, {
    fetchers: {
        ocspFetcher: (url, request, context) =>
            customFetcher.fetchOCSP(url, request, context),
        crlFetcher: (url, context) => customFetcher.fetchCRL(url, context),
    },
});

// Supply pre-fetched LTV data (only the TSA is contacted)
const result = await timestampPdf({
    pdf: pdfBytes,
    tsa: { url: "https://tsa.example.com" },
    enableLTV: true,
    // Pre-fetched revocation data
    revocationData: {
        certificates: [issuerCert, rootCert],
        ocspResponses: [preFetchedOCSP],
        crls: [preFetchedCRL],
    },
});
```

Collection is best-effort: failures never fail signing. The one-call
result carries them in `ltvErrors`, which also says when LTV data was not
embedded or the TSA changed its certificates. `TimestampSession.addLTVData()` returns them as
`errors`, and `archiveTimestamp` combines its own collection diagnostics with the final
timestamp's. Caller `revocationData` is silently ignored when `enableLTV`
is `false`.

**Session Pattern for Complex Workflows:**

For advanced use cases, use the Session API for step-by-step control:

```typescript
const session = new TimestampSession(pdfBytes);

// Optional: LTV data. It has to be in the PDF before the timestamp, and only a
// response tells which certificates it is about, so this takes one more request.
const first = await session.createTimestampRequest();
const { errors } = await session.addLTVData(await myCustomTSAFetch(first.request));

const { request } = await session.createTimestampRequest();
const response = await myCustomTSAFetch(request);
const finalPdf = await session.embedTimestampToken(response);
```

The session takes `reason`, `signatureSize` and the other PDF options of `timestampPdf`.

`addLTVData` downloads certificates and revocation data. It takes the same `signal`, `fetch`,
`fetchers` and `budget` settings as `completeLTVData`. Without it, the session contacts nobody.

The session rejects a malformed, ambiguous, unbound, or cryptographically
invalid response before writing the PDF. A `certReq=false` manual response
requires external signer-certificate candidates through the session validation
options; the one-call `timestampPdf` API rejects that shape.

Await each session operation before starting another. Overlapping
`createTimestampRequest()`, `addLTVData()` or `embedTimestampToken()` calls reject with
`STATE_ERROR`; `setSignatureSize()` throws the same error while one of them is
pending. Resizing an idle session invalidates its previous request: generate
a fresh request and obtain its response before embedding. Separate sessions
can run concurrently.

`TimestampSession.dispose()` is synchronous, idempotent and permanent. It
clears held data and diagnostics; pending operations reject with `STATE_ERROR`
when they resume, including when their dependency rejects. `signatureSize`
remains readable after disposal.

`ValidationSession` (from `pdf-rfc3161/advanced`) retains its reset/reuse
behavior: `dispose()` clears the queue and results so a new run can start
immediately. An older pending `validateAll()` rejects with `STATE_ERROR` and
cannot change the new run's results or cache. During validation,
`exportLTVData()` includes only certificates already completed in the current
run; reset clears that partial export. `getResults()` still requires completion.

**RFC Compliance:**

The library implements or aims to support the following standards:

| RFC                          | Description                                                                                          |
| :--------------------------- | :--------------------------------------------------------------------------------------------------- |
| **RFC 3161**                 | Time-Stamp Protocol (Core implementation)                                                            |
| **RFC 5816**                 | ESSCertIDv2 (Supported via dependencies)                                                             |
| **RFC 6960**                 | OCSP (Implemented for LTV)                                                                           |
| **RFC 5544**                 | TimeStampedData envelope (deprecated: own encoding that no other tool reads)                         |
| **RFC 8933**                 | CMS Algorithm Identifier Protection (Implemented; see `pdf-rfc3161/rfcs/rfc8933`)                    |
| **ETSI EN 319 142-1 V1.2.1** | DocTimeStamp and DSS/VRI structural interoperability baseline; not a general PAdES conformance claim |

**Revocation & Chain Handling:**

- **OCSP/CRL**: The library can collect structurally parsed Online Certificate Status Protocol (OCSP) and Certificate Revocation List (CRL) candidate bytes. It does not verify responder signatures, certificate paths, CertIDs, freshness, scope, or revocation trust for those network candidates.
- **AIA**: Authority Information Access (AIA) extensions can discover and fetch intermediate certificate candidates. Fetching them does not construct or trust a certificate chain on its own.

**TrustStore validation:**

For production chain validation, pass a caller-owned `TrustStore` with the
roots you accept to `verifyTimestamp()`. In 0.2.0, `getDefaultTrustStore()`
throws `TimestampError` with code `STATE_ERROR` while the curated bundled-root
list is empty; it does not provide an implicit TSA trust anchor or full
chain-validation policy:

```typescript
import { readFile } from "node:fs/promises";
import { verifyTimestamp, SimpleTrustStore } from "pdf-rfc3161";

const trustStore = new SimpleTrustStore();
// PEM, DER or PKCS #7. All certificates of the file are trusted.
trustStore.addCertificate(await readFile("roots.pem"));

const verified = await verifyTimestamp(ts, {
    trustStore,
    pdf: pdfBytes, // enables the document-hash check
    // requireTimestampingEKU and requireCertValidAtGenTime default to
    // true since 0.2.0; strictESSValidation stays opt-in.
    strictESSValidation: true,
});
```

## Encrypted PDFs

Pass the user or the owner password as `password`. Every function that takes a PDF has this option:

```typescript
const { pdf } = await timestampPdf({ pdf: encrypted, tsa, password: "secret" });
const timestamps = await verifyPdfTimestamps(pdf, { trustStore, password: "secret" });
```

The result is encrypted like the original and opens with the same passwords. A missing or wrong
password fails with `PASSWORD_ERROR` before anything is sent to the TSA.

- A PDF that everybody can open, but not change, needs no password. The library does not enforce the
  permissions in such a file, for example "no signing". Check that you may add a timestamp.
- All password encryption of PDF 1.1 to 2.0 is supported: RC4 with 40 to 128 bits, and AES with 128
  and 256 bits. RC4 and 40-bit keys are not safe, and a timestamp does not change that.
- A PDF 2.0 file with an integrity code (ISO/TS 32004) can be read, but not signed, because every
  addition would break the code.
- To list timestamps without the password, use `extractTimestamps(pdf, { ignoreEncryption: true })`.
  Texts such as `reason` are then unreadable.

## Limitations

- PDFs that are encrypted for certificates instead of a password are not supported
- The library creates document timestamps, not signature timestamps on existing signatures
- The signer expects a clean, structurally valid input PDF. It preserves existing bytes and
  is not a PDF sanitizer, repair tool, or hostile-file validation gateway.
- The official `pdf-lib-incremental-save@1.17.4` loader has separate hostile-PDF
  resource and parsing limitations. Read
  [pdf-lib-incremental-save limitations](./docs/pdf-lib-incremental-save-limitations.md)
  before broadening a deployment to untrusted input; use a resource-limited sandbox when
  hostile inputs are in scope.

## Maintainer validation

The offline interoperability and packed-consumer gates complement unit tests. They
use a local TSA/root and do not require a public TSA, Acrobat Reader, or a
default trust anchor. On a clean Ubuntu 24.04 AMD64 runner, first install the
locked Python and binary tools using
[the clean-run recipe](./docs/pades-oracle-tools.md#run-from-a-clean-checkout),
then run:

```bash
pnpm build
PYTHON=/tmp/pdf-rfc3161-pades-python/bin/python \
  pnpm --filter pdf-rfc3161-tests test:interoperability
pnpm --filter pdf-rfc3161-tests test:package
```

For the tool-role boundaries and license cautions, see
[validation-tools.md](./docs/validation-tools.md). For a later, reproducible
Reader observation, use [manual-acrobat-validation.md](./docs/manual-acrobat-validation.md).

## Requirements

- Node.js 22.18.0 or later
- Modern browsers with Web Crypto API support
- Edge runtimes: Cloudflare Workers, Vercel Edge, Deno Deploy

## Upgrading

See [MIGRATION.md](./MIGRATION.md) for breaking-change guidance between
major and minor releases. The [CHANGELOG](./CHANGELOG.md) tracks every release.

## License

MIT
