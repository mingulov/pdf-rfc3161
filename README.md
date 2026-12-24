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

Save this as `index.mjs`, or set `"type": "module"` in `package.json`: Node.js reads an `index.js` in a
new npm project as CommonJS, where `import` does not work. In CommonJS, use `require`:

```javascript
const { timestampPdf, KNOWN_TSA_URLS } = require("pdf-rfc3161");
const { readFile, writeFile } = require("node:fs/promises");

async function main() {
    const result = await timestampPdf({
        pdf: await readFile("document.pdf"),
        tsa: { url: KNOWN_TSA_URLS.FREETSA },
    });
    await writeFile("document-timestamped.pdf", result.pdf);
}

main();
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

With its dependencies, the package takes about 38 MB on disk, mostly for the PDF library. A
bundler takes only the used part of it.

## Production checklist

The defaults are strict: the certificate of the TSA must be made for timestamps, and it must have
been valid at the time of the timestamp. What remains for you:

- **Decide which TSAs you trust.** The library contains no trusted roots. Pass a `trustStore` when
  you verify, or read `status` as described below.
- **Decide whether you need [LTV data](#ltv-long-term-validation).** It is off by default, because it
  takes a second request to the TSA. With `enableLTV: true`, look at `ltvErrors`: the timestamp is
  valid also when LTV data is missing.
- **Set a limit for the size** with `maxSize`, and `totalTimeout` for the time. If strangers can
  upload files, see [Memory and large files](#memory-and-large-files).

Addresses in certificates come from strangers. The library never downloads from private,
loopback or link-local addresses that a certificate names, and this cannot be turned off. It
checks the address as it is written, not what a host name resolves to. If that matters to you,
block private networks for the process as well.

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

See [MIGRATION.md](./MIGRATION.md) if you need to verify old tokens whose certificates do not satisfy
these rules.

| Flag                        | Default          | Recommended for prod                              |
| --------------------------- | ---------------- | ------------------------------------------------- |
| `enableLTV`                 | `false`          | `true` for PDFs that you keep for years           |
| `rejectOnRevocationWarning` | deprecated no-op | not applicable; TSA statuses 4/5 are always fatal |
| `requireTimestampingEKU`    | `true`           | `true`                                            |
| `requireCertValidAtGenTime` | `true`           | `true`                                            |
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

A timestamp without LTV data is complete, and Adobe Acrobat shows it as valid. The LTV data is for
later: it still shows that the certificates were good when the servers of the CA no longer answer.
You can also add it later with [`archiveTimestamp`](#rfc-3161-document-timestamp-renewal), as long as the
certificate of the TSA is valid.

LTV is off by default, because it takes **two TSA requests** per timestamp, and some TSAs charge
for each. Adobe Acrobat reports a timestamp as invalid ("document modified") when anything follows
it, so the LTV data has to be in the file first, and the TSA certificates are known only from a
response. The first response
supplies them; the second one timestamps the file with the LTV data. If the TSA cannot be
reached for the second request, you get the first timestamp without LTV data, and `ltvErrors`
says why. `ltvErrors` also names every gap in the LTV data: a missing issuer, a certificate
without revocation data, or one that is reported as revoked. It is absent if there is none.

With your own `revocationData`, which also turns LTV on, one request is enough.
`optimizePlaceholder` adds a request, except with collected LTV data. Some TSAs limit how often you
may ask: Sectigo wants 15 seconds between two requests of a script.

`tsa.retry` applies to the TSA only. The downloads of certificates, OCSP responses and CRLs have
their own fixed number of attempts, three or four. If an address fails for three downloads in a
row, the process does not ask it again for one or two minutes, and `ltvErrors` says "Circuit
breaker OPEN".

Versions 0.2.0 to 0.4.2 wrote the LTV data after the timestamp. To repair such a file, verify
it, then add one more timestamp.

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
timestamp afterwards.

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

`inspectPdfTimestamps` checks everything about the timestamps of a PDF at once:

```typescript
import { inspectPdfTimestamps } from "pdf-rfc3161";

const { timestamps, unreadable, dss } = await inspectPdfTimestamps(pdfBytes, { trustStore });

for (const { fieldName, info, status, coversWholeDocument, verificationError } of timestamps) {
    console.log(fieldName, info.genTime, status, coversWholeDocument, verificationError);
}
for (const { fieldName, reason } of unreadable) console.warn(fieldName, reason);
console.log("LTV data:", dss); // { certs, crls, ocsps } or null
```

A timestamp vouches only for the part of the file that it covers. `verified` is about that part.
If no timestamp has `coversWholeDocument`, something was added after the newest one, for example a
changed page. So this is the question for "is the whole file as it was timestamped?":

```typescript
const isUnchanged =
    unreadable.length === 0 &&
    timestamps.every((timestamp) => timestamp.verified) &&
    timestamps.some((timestamp) => timestamp.coversWholeDocument);
```

`verifyPdfTimestamps` returns only the list. `extractTimestamps` reads the timestamps without
checking them, and `verifyTimestamp` checks a single one.

Without a `trustStore`, nobody has decided whether the TSA can be trusted: the best `status` is
then `"valid"`, not `"trusted"`.

### Browsers

The library runs in browsers, but a page may only talk to servers that allow it with CORS, and
hardly any TSA does. Of `KNOWN_TSA_URLS`, only `AIMODA` is known to. The servers for certificates,
OCSP and CRLs usually do not either, and an `https:` page cannot call `http:` addresses. Use one of
these ways:

- Send the requests through your own server, with the `fetch` option.
- Let the page do the PDF part with `TimestampSession`, and your server the TSA part. The PDF then
  never leaves the browser, because a request contains only its hash.

`crypto.subtle` is missing on plain `http:` pages, except `localhost`.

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
| `tsa.policy`                | `string`     | No       | OID of the policy that the TSA must use; most TSAs have only one and need none                                                      |
| `tsa.headers`               | `object`     | No       | More HTTP headers, for example `{ Authorization: "Bearer ..." }`                                                                    |
| `tsa.allowPrivateUrls`      | `boolean`    | No       | Allow a TSA in your own network or on `localhost` (default: false). Addresses in certificates stay blocked                          |
| `tsa.timeout`               | `number`     | No       | Timeout of one attempt in ms (default: 30000)                                                                                       |
| `tsa.retry`                 | `number`     | No       | More attempts after a network error (default: 3)                                                                                    |
| `tsa.retryDelay`            | `number`     | No       | Base retry delay in ms (default: 1000)                                                                                              |
| `fallbackTsas`              | `TSAConfig[]` | No      | TSAs to try in order when `tsa` fails; the result lists the failed ones in `tsaErrors`                                              |
| `totalTimeout`              | `number`     | No       | Time limit in ms for the whole call, with all requests and retries                                                                  |
| `signal`                    | `AbortSignal` | No      | Cancels the call                                                                                                                    |
| `fetch`                     | `function`   | No       | Used instead of the global `fetch`, for example for a proxy                                                                         |
| `enableLTV`                 | `boolean`    | No       | Embed LTV data (default: `false`, or `true` with `revocationData`); takes two TSA requests; not a trust or validity guarantee         |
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

### `inspectPdfTimestamps(pdfBytes, options?)`

Verifies all timestamps of a PDF, and returns `timestamps`, `unreadable` and `dss`. Takes the
options of `verifyTimestamp`, except `pdf`, and also `password`.

### `verifyPdfTimestamps(pdfBytes, options?)`

The same, but returns only the list of verified `timestamps`.

### `extractTimestamps(pdfBytes, options?)`

Returns the timestamps of a PDF as `ExtractedTimestamp` objects, without checking them.

Each one has `info` (time, policy, serial number, hash), `fieldName`, `coversWholeDocument`,
`byteRange`, the `token` in DER, and the `reason`, `location`, `contactInfo` and `m` (time) that
the PDF states, if any.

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
| `requireTimestampingEKU`    | `boolean`            | No       | Require id-kp-timeStamping EKU on TSA cert (default: `true`)                                          |
| `requireCertValidAtGenTime` | `boolean`            | No       | Require TSA cert valid at timestamp instant (default: `true`)                                         |

`chainValidationTime` applies when there is a trust store. With `"renewal"`,
`verifyPdfTimestamps` checks the newest timestamp now, and every older one at the time of the
next newer valid timestamp. A PDF that was renewed in time therefore stays valid after its
older certificates have expired. `"current"` checks everything now, `"genTime"` at the time in
the timestamp itself, and a `Date` at that moment.

### Requests and responses alone

To timestamp something other than a PDF, or to send a request yourself:

```typescript
import {
    createTimestampRequest,
    parseTimestampResponse,
    sendTimestampRequest,
} from "pdf-rfc3161";

const { request } = await createTimestampRequest(data); // or createTimestampRequestFromHash
const response = await sendTimestampRequest(request, { url: KNOWN_TSA_URLS.DIGICERT });
const { token, info } = parseTimestampResponse(response);
```

`parseTimestampResponse` only reads the response. It does not check the signature, and not that
the response belongs to the request.

### Package entry points

| Import                     | Contents                                                          | Changes                                 |
| -------------------------- | ----------------------------------------------------------------- | --------------------------------------- |
| `pdf-rfc3161`              | Everything above                                                  | Breaking only in a new minor or major version, with a note in [MIGRATION.md](./MIGRATION.md) |
| `pdf-rfc3161/advanced`     | `ValidationSession`, fetchers, circuit breakers                   | The same                                |
| `pdf-rfc3161/internals`    | Building blocks such as `addDSS`, `completeLTVData`, `getDSSInfo` | The same for what this README describes; other exports may change in any release |

A few types come from `pkijs`, for example the certificates in `ExtractedTimestamp` and
`TrustStore`. Use the same `pkijs` version if you create such objects yourself.

## Supported algorithms

- **Hash of the document:** SHA-256, SHA-384, SHA-512.
- **Signature of the TSA:** RSA (PKCS #1 v1.5 and PSS), and ECDSA with P-256, P-384 and P-521, each
  with SHA-256, SHA-384 or SHA-512. SHA-1 signatures are refused. For other curves, such as
  brainpool, the result is `UNSUPPORTED_ALGORITHM`, because Web Crypto does not offer them.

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
            case TimestampErrorCode.PASSWORD_ERROR:
                // The PDF is encrypted, and the password is missing or wrong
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
roots you accept to `verifyTimestamp()`. `getDefaultTrustStore()` throws
`TimestampError` with code `STATE_ERROR`, because the package contains no roots:

```typescript
import { readFile } from "node:fs/promises";
import { verifyTimestamp, SimpleTrustStore } from "pdf-rfc3161";

const trustStore = new SimpleTrustStore();
// PEM, DER or PKCS #7. All certificates of the file are trusted.
trustStore.addCertificate(await readFile("roots.pem"));

const verified = await verifyTimestamp(ts, {
    trustStore,
    pdf: pdfBytes, // enables the document-hash check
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
- Poppler (`pdfsig`, Evince, Okular) cannot read a document timestamp in an encrypted PDF: version
  26.01 decrypts the token, which is never encrypted. qpdf and pyHanko accept these files.
- To list timestamps without the password, use `extractTimestamps(pdf, { ignoreEncryption: true })`.
  Texts such as `reason` are then unreadable.

## Memory and large files

The whole PDF is in memory, and signing needs room for copies. Measured with Node.js 24, for the
whole process:

| PDF                                       | Signing | Verifying |
| ----------------------------------------- | ------- | --------- |
| 50 MB, scanned pages                      | 0.3 GB  | 0.2 GB    |
| 210 MB, scanned pages                     | 0.9 GB  | 0.5 GB    |
| 7 MB with 100,000 small objects           | 0.3 GB  | 0.3 GB    |
| 68 MB with a million small objects        | 1.5 GB  | 1.2 GB    |

As a rule, count four times the size of the file, or 1.5 KB for each object if that is more. A file
with many objects also takes time: about 15 seconds for a million.

- `maxSize` refuses larger files (default: 250 MiB). It cannot limit the number of objects.
- The PDF library keeps every distinct name and object reference until the process ends. Restart
  long-lived workers from time to time if they handle many different files.
- A work limit stops small hostile files, but it is not a sandbox. If strangers can upload files,
  use a low `maxSize` and a process or container with limits for memory and CPU time. See
  [The PDF library and its limits](./docs/pdf-library-limitations.md).

## Limitations

- PDFs that are encrypted for certificates instead of a password are not supported
- At most 250 MiB per PDF by default, see [Memory and large files](#memory-and-large-files)
- Text before the header of a PDF is ignored and left out of the result, with a warning in the log.
  A few files count their positions from that text; they can be read, but not signed
- The library creates document timestamps, not signature timestamps on existing signatures
- The signer expects a clean, structurally valid input PDF. It preserves existing bytes and
  is not a PDF sanitizer, repair tool, or hostile-file validation gateway.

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
