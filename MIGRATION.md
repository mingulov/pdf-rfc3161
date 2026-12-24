# Migration Guide

This document covers breaking changes between major releases of `pdf-rfc3161`.

## From 0.1.x directly to 0.5.0

`timestampPdf({ pdf, tsa })` works as before, with one request to the TSA and no LTV data. With
`enableLTV: true` it now sends two requests, and in return Acrobat accepts the result. Check these
points:

- **Node.js** 22.18.0 or later is required.
- **Imports.** Most helpers have moved. The PDF, OCSP, CRL and certificate functions, such as
  `addDSS`, `getDSSInfo`, `getOCSPURI`, `createOCSPRequest` and `parseOCSPResponse`, are in
  `pdf-rfc3161/internals`. `ValidationSession`, the fetchers, the cache and the circuit breaker are
  in `pdf-rfc3161/advanced`. `CertificateStatus` stays in `pdf-rfc3161`. `embedTimestampToken` is
  gone: use the method of `TimestampSession` with the same name.
- **`createTimestampRequest`** returns `{ request, nonce }`, as a function and in a session. Send
  `request` to the TSA.
- **PKI.js 4 and ASN1.js 4.** If you pass your own PKI.js `Certificate` objects to the functions in
  `internals`, update `pkijs` to 4 and `asn1js` to 4 as well. With version 3, TypeScript reports
  TS2345, also with `skipLibCheck`.
- **`verifyTimestamp`** requires a certificate that is made for timestamps and was valid at that
  time. To ask whether the whole file is unchanged, use the example for `inspectPdfTimestamps` in the
  [README](./README.md#extract-and-verify-timestamps).
- **`timestampPdfMultiple`** no longer fails when one of several TSAs fails. See `tsaErrors`.
- **Command line:** `verify` exits with 2 if the timestamps are consistent, but no `--trust-store`
  was given, and with 1 if there are none. `timestamp` replaces another file only with `--force`.

The sections below have the details.

## 0.4.4 -> 0.5.0

Signing:

- **LTV data is off by default** in `timestampPdf`, `timestampPdfMultiple` and `pdf-rfc3161
  timestamp`. It takes a second request to the TSA, and some TSAs charge for every request. To keep
  it, pass `enableLTV: true` or `--ltv`. Nothing warns you: without it, the result has no `ltvData`.
  `revocationData` and `--require-ltv` turn it on by themselves. The timestamp is as valid as
  before, and `archiveTimestamp` can add the data later, as long as the certificate of the TSA is
  valid.
- A PDF whose end is missing now fails with `PDF_ERROR`, in every function that signs or adds LTV
  data. The PDF must name its cross-reference section (`startxref` and a number) after its last
  object. A wrong number, a missing `%%EOF` or text after the end are still accepted. Repair such a
  file first, for example with `qpdf damaged.pdf repaired.pdf`, and check that nothing is missing.
- Text before the header of a PDF (`%PDF-`), such as mail headers or a line break, is left out of
  the result, because Acrobat rejects a timestamp that covers it. The result then no longer begins
  with the exact bytes of the input. If the positions in the file, or an earlier signature, count
  from that text, signing fails with `PDF_ERROR`. This includes such files that were signed by
  0.4.4 or earlier: sign the original again.
- Signing parses the finished PDF once more. This is hardly noticeable, except for PDFs with
  hundreds of thousands of objects.
- `TimestampSession` no longer collects LTV data in `embedTimestampToken` unless you set
  `enableLTV: true`. Data that follows the timestamp makes it invalid in Acrobat. To keep LTV
  data, call the new `addLTVData` with the response to a first request, then make a second
  request and embed its response:

    ```typescript
    const session = new TimestampSession(pdf);
    const first = await session.createTimestampRequest();
    await session.addLTVData(await send(first.request));
    const second = await session.createTimestampRequest();
    const result = await session.embedTimestampToken(await send(second.request));
    ```

- `TimestampSession.createTimestampRequest` returns `{ request, nonce }`, like the function of the
  same name. Send `request` to the TSA. In plain JavaScript nothing warns you: the old code would
  send the text `[object Object]`.
- `TimestampSession` takes `reason`, `signatureSize` and the other PDF options directly, as
  `timestampPdf` does. `prepareOptions` still works, but is deprecated.
- `timestampPdfMultiple` no longer fails when one of several TSAs fails. It returns the PDF with
  the timestamps it got and lists the others in `tsaErrors`. Compare `timestamps.length` with the
  number of TSAs if you need all of them. It still fails if no TSA works.
- `ltvErrors`, and `errors` of `completeLTVData`, now have an entry only if something is missing
  or a certificate is reported as revoked. A failed download is only logged when another address
  worked. New are messages for certificates that name no issuer, OCSP or CRL address. The texts
  have changed, so do not compare them.
- LTV data of other programs is repaired, not refused: entries of the DSS that lead nowhere are
  removed, and a stream that only a VRI entry names is added to the main list.

Encrypted PDFs:

- Encrypted PDFs can be signed and verified. Pass the new option `password`. The result keeps its
  encryption.
- A PDF that opens without a password, but restricts what readers may do, is now signed instead of
  refused with `PDF_ERROR`. The library does not enforce these permissions. If your program relied
  on the error, check for the encryption yourself.
- If the password is missing or wrong, the new code is `PASSWORD_ERROR`; it was `PDF_ERROR`.
- `ignoreEncryption: true` no longer has an effect when signing. It used to add plain texts to an
  encrypted file, which damaged it. `extractTimestamps` and `verifyPdfTimestamps` still accept it.

Command line:

- An existing output file is replaced only if it is an earlier result for the same PDF. For any
  other file, add `--force`. `timestamp URL *.pdf` with two matching files used to replace the
  second one.
- `timestamp --ignore-encryption` has no effect. Use `--password env:NAME` or `--password file:PATH`.
- The log of `--verbose` goes to standard error, as warnings already did.
- `archive` no longer says "renewed" if the PDF had no valid earlier timestamp.

Reading timestamps:

- A timestamp followed by something that is not a regular PDF update used to be unreadable. It is
  now reported like any earlier timestamp: `verified` is about the bytes that it covers, and
  `coversWholeDocument` is `false`.
- With a trust store, `verifyPdfTimestamps` and the CLI check the newest timestamp now, and every
  older one at the time of the next newer valid timestamp. Older timestamps used to become
  invalid when their TSA certificate expired, even if the PDF had been renewed before. A PDF
  that was not renewed in time is still reported as before. Pass
  `chainValidationTime: "current"` for the old rule. It is also used for a trust store without
  `verifyChainAtTime`, and for a single `verifyTimestamp` call.
- `ExtractedTimestamp` no longer has the internal fields `contentsObject` and `contentsDirectValue`.
- Timestamps have the new field `status`: `"unchecked"`, `"invalid"`, `"untrusted"`, `"valid"` or
  `"trusted"`. `verified` keeps its meaning. If your tests build an `ExtractedTimestamp`
  themselves, add the field.
- The trust store is asked last. If several things are wrong with a timestamp, the error now names
  another problem before "Certificate chain not trusted".
- A self-signed TSA certificate in a `SimpleTrustStore` is trusted even if it is not marked as CA.

Errors:

- The functions check their arguments before they do anything. A file name instead of the PDF, a
  missing `tsa` or a hash algorithm like `"SHA256"` gives `INVALID_ARGUMENT` or
  `UNSUPPORTED_ALGORITHM` instead of a `TypeError` or `PDF_ERROR`.
- PDFs may be an `ArrayBuffer`. `extractTimestamps` used to return an empty list for one.
- An unusable TSA address (not HTTP, private without `allowPrivateUrls`, or with a user name) gives
  `INVALID_ARGUMENT` instead of `NETWORK_ERROR`. Put credentials into `tsa.headers`.
- Without `crypto.subtle`, as in browsers on pages without HTTPS, every function fails with
  `STATE_ERROR`. Verification used to report `verified: false` for good documents.
- An object identifier in `policy` and the names and values in `tsa.headers` are checked before the
  first request. Wrong ones used to end in retries, or in a request without the policy.
- `SimpleTrustStore.addCertificate` throws `INVALID_ARGUMENT` for a file that it cannot read; it
  was `INVALID_RESPONSE`.

Removed, because it could not work:

- `TimestampErrorCode.LTV_ERROR`, which was never thrown. Problems with LTV data are in `ltvErrors`.
- `fetchDeltaIfAvailable` and `ensureWebCrypto` from `pdf-rfc3161/internals`, and the `budget` option
  of the download functions there.
- `dssCertRefs`, `dssCrlRefs`, `dssOcspRefs` and `timestampRef` of `addVRI` and `addVRIEnhanced`,
  which always threw.

PDF library:

- PDFs are read and written with `@cantoo/pdf-lib` 2.11.1 instead of `pdf-lib-incremental-save`.
  Nothing in our API uses its types. If your bundler configuration names the old package, for
  example to put it into a chunk of its own, use the new name. An installation takes about 38 MB
  instead of 30 MB, because the new package contains more builds of itself.

RFC 5544 and RFC 8933:

- The functions for RFC 5544 envelopes are deprecated. No other tool reads their format, and
  `verifyTimeStampedDataEnvelope` returns `true` even for changed data.
- `strict: true` of the RFC 8933 check had no effect. It now requires the attribute that the RFC
  recommends, so most timestamps do not pass it.

Revocation data in `ValidationSession` (`pdf-rfc3161/advanced`):

- An OCSP answer without the nonce of the request is accepted until its `nextUpdate`. Most public
  CAs sign their answers in advance, so they never contain a nonce, and the status was always
  "unknown". The price: somebody who controls the connection can send an older answer that is
  still valid, and so hide a revocation for that time, often a few days. Browsers accept the same.
  Set `requireOCSPNonce: true` if your responder sends nonces. An answer with a wrong nonce is
  never accepted, and an answer "revoked" always counts.
- A CRL limited to an address is accepted if the certificate names that address. So is one that is
  only for CA certificates, or only for others, if the certificate is of that kind.
- A CRL may have any number of entries. It is still limited to 10 MiB when downloaded.

## 0.4.3 -> 0.4.4

Check scripts that call the CLI. `pdf-rfc3161 verify` now fails in cases that used to pass:

- It exits **1** when the PDF has no RFC 3161 timestamp. It used to exit 0.
- It exits **1** when a timestamp cannot be read, or when the form has too many fields to read
  all of them. It used to log a warning, report success for the other timestamps, and exit 0 if
  there were none.
- `--timeout` and `--retry` accept only whole numbers. `--timeout 10abc` used to mean 10.
- A new warning says when the PDF was extended after its newest timestamp. The exit code stays the
  same, because files signed by 0.2.0 to 0.4.2 have their LTV data there.

In the library:

- `extractTimestamps` and `verifyPdfTimestamps` still return only timestamps that can be read.
  The new `inspectPdfTimestamps` also names the others and says why they cannot be read.
- Signed files now end with a line break after `%%EOF`.
- `maxSize` limits only the PDF that you pass in, not the larger result. Without `maxSize`,
  verification accepts files up to 314 MiB, so every file that can be signed can be verified.
- `createTimeStampedData` sets `hashProtected` to false by default. Pass `true` only when the
  timestamp covers the metadata too. Keys of `otherMetaData` must be object identifiers.

## 0.4.2 -> 0.4.3

In our checks, Adobe Acrobat reports the newest document timestamp as invalid ("document
modified") when anything follows it. Versions 0.2.0 to 0.4.2 wrote the LTV data after the timestamp, which is the
default (until 0.5.0). The LTV data now comes first and the timestamp last. No API was removed.

- `timestampPdf` with LTV (the default until 0.5.0) sends **two TSA requests** instead of one. Check this
  if your TSA charges per request or limits the rate. `enableLTV: false`, or your own
  `revocationData`, needs one.
- `timestampPdfMultiple` with LTV sends one extra request, to the last TSA. Its result has a
  new optional `ltvErrors`.
- If the TSA cannot be reached for the second request, the result is the first timestamp
  without `ltvData`. If you require LTV data, check that `ltvErrors` is absent: it also
  reports incomplete data and a TSA that changed its certificates.
- A failed first request now fails the call with `optimizePlaceholder` too, because it is no
  longer only a size probe.
- With `revocationData` that has no `certificates`, `ltvData.certificates` is now empty. The
  TSA certificates are still in the timestamp token. An empty `revocationData` adds no DSS.
- The CLI prints `ltvErrors` as warnings.
- `TimestampSession` with `enableLTV` still writes the LTV data last (changed in 0.5.0). To get a
  file that Acrobat accepts, timestamp the result with a second session and `enableLTV: false`.

To repair an existing file, verify it, then add one more timestamp without LTV:

```bash
pdf-rfc3161 timestamp <tsa-url> affected.pdf repaired.pdf --no-ltv
```

## 0.4.0 -> 0.4.1

No API was added or removed. Two error cases are new:

- Await each `TimestampSession` operation before starting the next one.
  Overlapping `createTimestampRequest()` or `embedTimestampToken()` calls on
  one session, and `setSignatureSize()` while either is pending, now fail with
  `STATE_ERROR`. So does work that is still pending when the session is
  disposed. After resizing a session, create a new request before embedding.
  Separate sessions can still run concurrently.
- A PDF that needs excessive parser work, or whose object, XRef and DSS streams
  expand to more than 8 MiB plus 16 times the file size, now fails with
  `PDF_ERROR` instead of hanging, blocking or exhausting memory. A few such files
  previously loaded, slowly; they are now rejected.

## 0.3.0 -> 0.4.0

The minimum supported Node.js version is now **22.18.0**. Node.js 22.12 through
22.17 are no longer supported. Upgrade Node.js before installing the next
minor release. The public API and ESM/CJS entry points are unchanged.

The library uses `pkijs` 4 and `asn1js` 4. If you pass your own PKI.js objects to
`pdf-rfc3161/internals`, update both packages as well, or TypeScript reports TS2345.

The repository now uses tsup 9. Contributors should use Node 26 from `.nvmrc`,
or a compatible development runtime: Node 22.18.0+, Node 24.11.0+, or Node 26+.
The exact Node 22.18.0 runtime is exercised by a packed-consumer CI gate.

Timestamp verification also rejects inconsistent CMS signature algorithm
identifiers and unsupported parameters before cryptographic verification.
PDF metadata is encoded as literal text, not pre-escaped PDF syntax; callers
should pass the intended text directly, including parentheses and backslashes.

CMS signature algorithms using SHA-1 are now rejected outright, since SHA-1
is collision-broken. Timestamps from a legacy TSA that still signs with
SHA-1 will fail verification; migrate the TSA to SHA-256 or newer.

`pdf-rfc3161 verify` now exits with code 2 (instead of 0) when timestamps
are cryptographically consistent but TSA trust was not evaluated (no
`--trust-store` supplied). The output message is unchanged; scripts that
key on the exit code should treat 2 as "consistent but untrusted".

TSA, OCSP, CRL, and AIA URLs whose hostname sits under `*.localhost`
are now rejected as SSRF risks (RFC 6761 reserves the whole suffix for
loopback), joining the existing loopback/private-range blocks. On-prem
deployments that timestamp against a private TSA should pass
`allowPrivateUrls: true` (library) or `--allow-private-urls` (CLI) to
opt back in explicitly.

The `timestamp` and `archive` commands now refuse to write when the output
path resolves to the same file as the input, instead of destroying the
original. Pass a different output path; there is no force flag.

The `signatureFieldName` prepare option is capped at 2048 characters and
must not contain NUL bytes, matching the existing reason/location/contact
limits. Longer names now fail with a `PDF_ERROR` instead of producing a
malformed field.

## 0.2.2 -> 0.3.0

### HTTP transport rejects redirects, fails fast on 4xx, and bounds bodies

TSA, OCSP, CRL, and AIA fetches now use `redirect: "manual"`: a 3xx (or
opaque/opaqueredirect) response is a terminal `NETWORK_ERROR` and the
`Location` is never fetched. If your TSA or responder sits behind a
redirect, reconfigure the client with the final URL; there is no
automatic manual-hop support in this iteration. Likewise every 4xx,
including 408 and 429, now fails in one attempt without retrying, so
callers that relied on 429 retries must implement their own backoff
(this iteration does not honor `Retry-After`; adopting that policy is a
separate decision). A response body that stalls past the per-attempt
`timeout` now rejects with `TIMEOUT` after the configured retries
instead of hanging; raise `timeout` if you serve slow responders.

An open circuit breaker now surfaces as `TimestampError` with code
`"CIRCUIT_OPEN"` rather than `CircuitBreakerError`, and deadline
exhaustion reports `TIMEOUT` rather than `NETWORK_ERROR`. The
`CircuitBreakerError` class remains exported for direct
`CircuitBreaker.execute()` users. Invalid numeric `retry`, `retryDelay`,
`timeout`, or `maxResponseBytes` options now reject with
`INVALID_ARGUMENT` before any fetch. Optional AIA/OCSP/CRL failures
still yield a signed PDF with partial LTV material plus diagnostics;
only the mandatory TSA path fails signing.

Transport error messages now carry the origin plus path only: embedded
credentials, query strings, and fragments are redacted. `timeout` and
`retryDelay` above the 2^31 - 1 ms platform timer ceiling now reject
with `INVALID_ARGUMENT`, and exponential backoff is capped at that
ceiling instead of misfiring. A bare `AbortError` with a live attempt
signal and unexpired deadline now reports `NETWORK_ERROR`; `TIMEOUT`
requires owned-deadline state (timer fired or elapsed).

### Direct-TSA browser calls need TSA CORS; `no-cors` cannot help

A page calling a TSA directly issues a cross-origin TSQ `POST` whose
`Content-Type: application/timestamp-query` triggers a CORS preflight,
so the TSA must answer `Access-Control-Allow-Origin` for the page
origin (and allow the content type); otherwise the browser blocks the
response and signing fails with `NETWORK_ERROR`. Retrying that request
with `mode: "no-cors"` cannot recover the token: the response becomes
opaque, hiding its status and bytes from the page, so there is nothing
usable to embed. The library therefore never uses `no-cors` itself.

When the TSA does not serve CORS, use the existing manual
request/response workflow instead of the one-call path: build the
request with `TimestampSession.createTimestampRequest()`, carry the
TSQ bytes to the TSA over a channel of your choice (for example a
server-side fetch), and hand the TSR bytes back to
`TimestampSession.embedTimestampToken()`, which runs the same
request-bound pre-embed validation before writing the PDF. See the
"Session Pattern for Complex Workflows" section in
[README.md](./README.md). These requirements were exercised in
the controlled local-TSA browser gate only; live-TSA CORS behavior
varies by operator and still needs per-TSA confirmation.

### `verifyChain` verifies `chain[0]` (trust-target binding)

`TrustStore.verifyChain(chain)` now defines first-certificate target
semantics: only `chain[0]` is verified, and the remaining entries are
untrusted path-building candidates rather than additional trust sources.
Previously the verdict could follow an unrelated trusted intermediate
elsewhere in the array, so an untrusted signer with such a bag entry could
verify as trusted. That input now returns `false`, and
`verifyTimestamp`/`verifyPdfTimestamps` report "Certificate chain not
trusted".

No change is needed if you already pass the selected signer first (as
`verifyTimestamp` does). If you relied on the old order-dependent behavior,
place the intended target at index 0. A target that is itself a pinned
anchor is verified against that anchor without needing intermediates, but
engine validation still applies: CA-ness, validity-period, and name-chaining
checks must pass. In particular a pinned self-signed end-entity (non-CA)
target still returns `false`, while a pinned intermediate still chains to
its issuer anchor.

### Signature reservations and PDF ceilings are validated at every entry

`signatureSize` must now be omitted, 0 (auto), or a positive safe integer of
at most 65,536 bytes; fractional, negative, `NaN`, infinite, and over-cap
values reject with `INVALID_ARGUMENT` before any allocation, PDF parsing, or
TSA request. Previously `Infinity` threw an uncategorized `RangeError` while
negative, `NaN`, and over-cap values were silently accepted or remapped to
the default. If you passed a reservation above 65,536 bytes, lower it to the
cap: ordinary TSA tokens (including chained RSA fixtures at ~1.5 KB against
the 8/16 KB defaults) fit with wide headroom, and the retry loop now grows
automatically up to the cap instead of past it.

`maxSize` must now be a positive safe integer of at most 250 MiB
(`MAX_PDF_SIZE`); invalid overrides reject with `INVALID_ARGUMENT`, and
inputs above the effective ceiling reject with `PDF_ERROR` before parsing.
The ceiling is now enforced at every entry -- `timestampPdf`,
`TimestampSession` (new `maxSize` option), `extractTimestamps`,
`verifyPdfTimestamps`, archive discovery, and archive renewal -- instead of
only the one-call path. `extractTimestamps` previously attempted a full parse
(returning timestamps or `[]`) for over-ceiling inputs; it now throws `PDF_ERROR`.
If you relied on scanning inputs above 250 MiB, split the document first: the ceiling
itself cannot be raised.

Placeholder exhaustion now throws the internal typed `PlaceholderTooSmallError`
(still `PDF_ERROR`-coded with the historical "Increase signatureSize" message,
plus a `requiredSignatureSize` lower bound), and the one-call retry loop
matches on that type rather than the message text. An unrelated error that
merely mentions the placeholder no longer triggers another TSA request. The
class is internal to the signing path (not on a published subpath), so
external callers keep matching `code === "PDF_ERROR"` as before. The loop
also never repeats an identical too-small reservation and stops with a
cap-citing error instead of issuing another TSA request once the 65,536-byte
reservation cap is reached.

DER decoding keeps its contracted 1,000,000-node preflight budget, but the effective node ceiling is the binding asn1js 10,000-node default (the 1M preflight binds only above it).

### Advanced revocation results now default to unknown

`ValidationSession` results (the `pdf-rfc3161/advanced` entry) now carry
`revocationStatus: "good" | "revoked" | "unknown"`, and `isValid` is a
deprecated alias for `revocationStatus === "good"`. Only authenticated
evaluators may produce "good" or "revoked": a certificate with no
revocation endpoints, a missing issuer, a total outage, a malformed
response, or unauthenticated (including forged) OCSP/CRL evidence all
yield "unknown" with `isValid` false. Previously most of these cases
returned `isValid` true, so a forged GOOD response -- or no evidence at
all -- read as valid.

Both authenticated evaluators have landed since (OCSP, then CRL),
so evidence that authenticates now yields "good" or "revoked".
Otherwise treat "unknown" as unknown: do not map it to valid, and do
not gate signing on it. There is no compatibility switch to restore
the old `true`, by design. The one-call signing path is unaffected:
it never consumed these verdicts, and optional AIA/OCSP/CRL failures
still yield a signed PDF with partial LTV material plus diagnostics.

Two related repairs ship with this change. `parseCRLInfo` (the
`pdf-rfc3161/internals` entry) now detects delta CRLs via the
DeltaCRLIndicator extension -- previously every CRL reported non-delta --
and reports a new additive `parsed` flag separating malformed input from
a parsed complete non-delta CRL. The session CRL scan now reads the real
pkijs `revokedCertificates` list (previously a nonexistent property, so
listed serials were never found). Neither repair produces a verdict on
its own. Finally, `preferOCSP: false` now falls back to OCSP after CRL
instead of never trying OCSP, and the default `preferOCSP` mode now also
fetches CRL after an OCSP success instead of suppressing it: same
collection APIs (`sources`, `ocspResponses`, `crls`, `exportLTVData`),
but collection is now strictly more complete. Success-path `errors`
entries also carry new structural diagnostic strings.

### Pre-embed signing rejects signers outside their genTime window

`timestampPdf` and `TimestampSession.embedTimestampToken` now reject a
token whose SID-selected signer certificate was expired, not yet valid,
or carried unparseable validity dates at the token `genTime`, with
`VERIFICATION_FAILED` ("Timestamp signer certificate was not valid at
genTime"). Previously such tokens embedded successfully and only the
post-embed `verifyTimestamp` default caught them (still opt-outable via
`requireCertValidAtGenTime: false` for historical verification). There
is no opt-out for the pre-embed check: a TSA that mints tokens outside
its signer window must fix its certificate; callers cannot re-enable
embedding those tokens.

The gate compares against the token `genTime`, not the current time, so
a token whose signer has lapsed since issuance still embeds and
verifies. Signers whose `notBefore` or `notAfter` exactly equals the
`genTime` are accepted (the window is inclusive). Accepted tokens embed
byte-for-byte: the PDF `/Contents` value is the token plus reservation
zero padding, unchanged.

### Issuers are verified and caches use exact byte identity

`ValidationSession` (the `pdf-rfc3161/advanced` entry) now verifies
issuers before building OCSP requests. An explicitly supplied issuer
must have issued the target certificate -- same-subject names are not
enough; the target signature must verify with the issuer key -- and
`queueChain` stores every name-matching chain member as a candidate
instead of picking the first match. When no candidate verifies, the
result is "unknown" with an issuer diagnostic and no OCSP request is
built or fetched. If you queue certificates with explicit issuers, pass
the certificate that actually signed each target; a wrong-key or
unrelated issuer that previously produced requests now yields "unknown".
The target itself is never used as its own issuer.

`getResultForCert` now matches by exact certificate bytes rather than
serial strings: serial twins under different issuers resolve to their
own results. `exportLTVData` dedupes CRL/OCSP artifacts by full bytes
rather than length plus a 64-byte prefix, so same-length same-prefix
evidence with different tails is all embedded; previously all but one
were dropped from the DSS.

`InMemoryValidationCache` entries are now keyed by the full OCSP request
bytes scoped by the exact URL (previously the first 32 request bytes),
so requests that share a prefix but differ in the tail no longer
collide; fresh random-nonce requests normally miss. Bytes are copied on
insertion and retrieval, so mutating caller arrays can no longer poison
the cache. Entries expire after 300,000 ms, the cache holds at most 256
entries and 20 MiB with oldest-first eviction, and single entries larger
than the byte budget are not cached; pass
`new InMemoryValidationCache({ maxEntries, maxTotalBytes, retentionMs })`
to tune these. The `ValidationCache` interface itself is unchanged, so
existing custom caches keep typechecking, but the session now
revalidates cached bytes on use and refetches once after rejecting
poisoned entries -- a custom cache that serves structurally invalid
bytes will see one refetch per use instead of silent reuse.

`completeLTVData` (used by the one-call `timestampPdf` LTV path) now
only accepts an AIA-fetched certificate that actually issued its target
-- fetched bytes with a non-matching subject name or a non-verifying key
are skipped with a diagnostic error instead of joining the chain -- and
tracks collected certificates by exact bytes rather than serials, so
same-serial distinct issuers are now both retained. If your chain
relies on AIA responses that do not verify against their targets, those
issuers will no longer be collected; embed the correct intermediates
directly or via `revocationData` instead.

### OCSP evidence is authenticated and requests carry a real nonce

`ValidationSession` (the `pdf-rfc3161/advanced` entry) now
authenticates OCSP evidence instead of reporting "unknown" for every
certificate. A response yields "good" or "revoked" only when it is
signed by the verified issuer or an authorized delegate, answers the
exact request CertID and nonce, and is fresh at the check date;
anything else -- wrong signer, CertID or nonce mismatch, stale or
future-dated times, unauthorized responder -- yields "unknown" with a
diagnostic, and `isValid` stays true only for authenticated "good".
CRL evidence is authenticated too; see the next section. Fetched
OCSP bytes are still collected into
`sources`, `ocspResponses`, and `exportLTVData` even when strict
evaluation stays unknown, so LTV embedding never loses candidate
material to a strict verdict.

A revoked verdict additionally requires a finite `revocationTime`
no later than `thisUpdate` plus skew (inclusive boundary): an
authenticated, bound, and fresh response that names a later instant
yields "unknown" with a `revocationTime` diagnostic instead of
"revoked". Every matching SingleResponse is evaluated, so one
out-of-bound instant fails the response even when its siblings are
in bound. Unparseable or misshapen revocation instants stay
"unknown" as well. This closes the T06 deferral ("revoked means
revoked regardless of revocationTime").

OCSP requests now carry a fresh random 32-byte nonce inside
`requestExtensions` (previously the nonce never reached the wire), and
responses must echo it exactly (0.5.0 also accepts an answer without a
nonce until its `nextUpdate`). A responder that rewrites the
nonce yields "unknown" rather than a decisive verdict; if your
responder cannot echo nonces, pass `includeOCSPNonce: false` to send
nonce-free requests (the exchange then loses replay protection).
Because every request carries a fresh nonce, consecutive OCSP cache
lookups normally miss; pre-fetched or custom-cache responses are
validated against the current request bytes exactly like fetched ones.

One deliberate narrowing of the T05 cache contract rides along: a
cached entry that fails to parse is refetched once, and so is a
cached CRL whose nextUpdate has passed the check date (the responder
may have rotated since the entry was stored). Other parseable-but-
rejected entries -- wrong signer, CertID or nonce mismatch, a CRL
without nextUpdate, OCSP staleness -- yield "unknown" with no
refetch: those verdicts need evaluator context (issuer keys, request
binding) or restate responder profile, so a refetch would return the
same answer. Retention differs by implementation: the built-in cache
expires entries after retentionMs, but a custom ValidationCache has
no retention bound imposed on it -- bound retention yourself, or
stale entries linger as fail-closed "unknown" (except a passed CRL
nextUpdate, which refetches once per validation).

Delegated responders must be issued directly by the certificate issuer,
carry the `id-kp-OCSPSigning` extended key usage (plus
`digitalSignature` key usage when the extension is present), be live at
the check date, and carry `id-pkix-ocsp-nocheck`. The last requirement
is a deliberate profile boundary: the session does not check delegate
revocation, so a delegate that requires revocation checking is reported
"unknown", never silently trusted. Issuer-signed responses need no
embedded responder certificate. When the ResponderID matches the issuer
name but the issuer key does not verify, the session now falls through
to matching embedded delegates instead of stopping at the issuer
failure. Strict validation additionally rejects any critical extension
it does not process (only the nonce echo in responseExtensions; no
SingleResponse extension is processed, so any critical single
extension fails closed; only key usage, EKU, and nocheck on the
selected delegate), requires complete TBS consumption and v1-only
versions on
both request and response sides, complete TBSCertificate consumption
plus explicit Name/RDN/AttributeTypeAndValue grammar for the selected
delegate (a malformed responder name matches nothing; an empty RDN SET
fails while an entirely empty Name passes), requires X.509 v3 for the
selected delegate, requires the delegate inner/outer signature
algorithms to agree and suit the issuer key family (RSA keys pair only
with RSASSA-PKCS1-v1_5 OIDs and EC keys only with ECDSA OIDs; RSA-PSS
and unrecognized OIDs are unsupported), requires primitive
octet-aligned signature BIT STRINGs with canonical two-INTEGER ECDSA
payloads on both the response and the delegate certificate, requires
strict delegate public-key encodings (RSA parameters NULL-or-absent
with a canonical two-INTEGER key payload, EC parameters exactly the
named-curve OID), rejects inverted delegate validity intervals before
skew is applied, requires canonical DER extension payloads (nonce,
key usage with zeroed padding bits, EKU) with complete consumption,
requires canonical DER OBJECT IDENTIFIER contents (nonempty,
terminated, minimal base-128) in every EKU member and Name attribute
type, rejects empty extension OIDs (extnID) in response,
SingleResponse, and delegate-certificate extension lists, requires exactly
one NULL-valued
nocheck and an EKU sequence of only OIDs containing `id-kp-OCSPSigning`,
and checks the declared signature algorithm against the responder key:
RSA keys pair only with RSASSA-PKCS1-v1_5 OIDs (NULL or absent
parameters) and EC keys only with ECDSA OIDs (parameters must be
absent); RSA-PSS and unrecognized OIDs are unsupported. Anything outside
this narrowed profile yields "unknown" with a diagnostic. Tune the time policy with the new
`checkDate` (default: when `validateAll()` runs), `clockSkewMs`
(default: 300,000, i.e. 5 minutes), and
`maxAgeWithoutNextUpdateMs` (default: 604,800,000, i.e. 7 days)
session options; invalid values reject with `INVALID_ARGUMENT`.

Two smaller changes ride along: a certificate with no OCSP responder
URL and no CRL distribution points now records one "No revocation
endpoints attempted" diagnostic in `errors` instead of succeeding
silently, and the one-call signing path is unchanged -- LTV collection
stays structural and never depends on nonce echo or strict validation.

### CRL evidence is authenticated

`ValidationSession` (the `pdf-rfc3161/advanced` entry) now
authenticates CRL evidence instead of reporting "unknown" for every
certificate. A CRL yields "good" or "revoked" only when it is a
complete CRL issued directly by the T05-verified issuer key, in scope
for the certificate distribution point, and fresh at the check date;
anything else -- wrong key, forged signature, stale/future/missing
dates, missing cRLSign key usage, unknown critical extensions, scope
mismatch, indirect/partitioned/delta CRLs, malformed framing -- yields
"unknown" with a diagnostic, and `isValid` stays true only for
authenticated "good". Fetched CRL bytes are still collected into
`sources`, `crls`, and `exportLTVData` even when strict evaluation
stays unknown, so LTV embedding never loses candidate material to a
strict verdict; fetching needs only the leaf distribution point, so a
CRL is fetched and preserved even when no issuer can validate it
(only the verdict needs the verified issuer).

A revoked verdict additionally requires a finite `revocationDate`
on the matching entry no later than `thisUpdate` plus skew
(inclusive boundary): an authenticated, in-scope, fresh CRL that
lists the serial with a later instant yields "unknown" with a
`revocationDate` diagnostic instead of "revoked". This closes the
T07 deferral ("revoked means revoked regardless of
revocationDate").

Delta CRLs are explicitly deferred, never treated as complete: a CRL
carrying a DeltaCRLIndicator extension (detected by OID before value
parsing, at any criticality, even with a garbage value) always yields
"unknown", and the session moves on to the next CRL URL or falls back
to OCSP. Full base/delta merging is future work; it lands when a
follow-up task defines base-CRL selection (matching issuer, scope,
and CRL numbers across the fetched set), merge ordering and conflict
semantics, freshness rules for the merged view, and resource bounds
for the fetch-and-merge fan-out. Until then, point distribution
points at complete CRLs.

Strict validation additionally rejects any critical extension it
does not process (only CRL number, authority key identifier, and
issuing distribution point at CRL level; only reason code,
certificate issuer, hold instruction code, and invalidity date at
entry level), requires v1/v2 CRL versions with byte-exact
version identity (negative and out-of-range versions fail closed)
and v2 whenever any extension is present, requires a nextUpdate
horizon (a CRL without one fails closed as unbounded freshness),
requires inner/outer signature algorithms to agree and suit the
issuer key family (same RSA/ECDSA rules as OCSP), requires primitive
octet-aligned signature BIT STRINGs with canonical two-INTEGER ECDSA
payloads, requires complete schema consumption with an explicit Name
grammar walk (an empty RDN SET fails while an entirely empty Name
passes) and 64/256 RDN/attribute caps, compares serial numbers by
exact numeric identity (no float extraction past 2^53, no -128/128
conflation, one malformed entry fails the whole CRL), and caps each
CRL at 2000 revoked entries (until 0.5.0) and 64 extensions per list. Partitioned
(accepted since 0.5.0 if the certificate names the address),
indirect, and delta CRLs are outside the profile, as are RSA-PSS and
unrecognized signature OIDs. Anything outside this narrowed profile
yields "unknown" with a diagnostic. The time policy reuses the T06
`checkDate` and `clockSkewMs` session options; there is no
maximum-age fallback for a missing nextUpdate by design.

Entry processing is whole-CRL: every revoked entry's extension list
is gated before any verdict is selected (scan cap, empty-OID and
unknown-critical identifiers, recognized-OID duplicates, and the
payload grammar of every critical recognized extension), because RFC
5280 5.3 forbids using a CRL for any certificate when a critical
entry extension cannot be processed -- so an unknown critical
extension on a non-matching entry now fails the whole CRL (this
reverses the earlier rule that ignored non-selected entries).
Duplicate serial numbers reject outright instead of first-match. Only
non-critical recognized payloads on non-selected entries stay
verdict-neutral (the selected entry still gets the full grammar).

Entry-issuer scope follows certificateIssuer with the complete
payload grammar: the GeneralNames value must be nonempty and bounded,
every name must be a well-formed directoryName in a single-Name [4]
wrapper (a wrapper carrying trailers fails even when the first Name
matches), and every directoryName must equal the verified issuer
subject (a same-issuer scope restates the direct-issuance default and
is accepted). Any foreign, unbindable, or malformed scope on any entry
fails the CRL -- there is no per-entry skip, since RFC 5280 5.3.3
inheritance would propagate a foreign scope to following entries
without the extension.

Distribution-point scope likewise narrowed: a point carrying
cRLIssuer is always out of scope for this direct-only profile, even
one naming the verified issuer, because RFC 5280 6.3.3(b)(1) requires
a CRL matching such a point to carry an issuing distribution point
with indirectCRL asserted (conforming CAs MUST omit the redundant
same-issuer field anyway, RFC 5280 4.2.1.13). OpenSSL 3.5.5 accepts
same-issuer cRLIssuer with direct CRLs in both default and extended
modes; this strict profile deliberately does not. Distribution-point
metadata itself is grammar-checked before scope evaluation (the
distributionPoint-or-cRLIssuer presence rule, member order and
uniqueness, single-choice [0] framing, GeneralName wrapper
completeness, GeneralNames cardinality, directoryName grammar,
implicit ReasonFlags encoding), and cRLIssuer entries must be
well-formed directoryNames in single-Name wrappers
(`DistributionPointMetadata.hasUnbindableCrlIssuer` is retained for
API compatibility but always false now). otherName, x400Address,
and ediPartyName wrappers are outside the profile everywhere they
are walked: their flattened decoder grammar cannot prove complete
consumption (pkijs matches only leading ORAddress members for [3]),
so any such wrapper fails the CRL instead of resolving to an
ignored choice. CRL authority key identifiers carry the same bar:
[0]/[1]/[2] members must be unique and DER-ordered ([0]/[2]
primitive), and authorityCertIssuer must be a non-empty GeneralNames
under the same name profile (no undecidable wrappers, single-Name
directoryNames with strict Name grammar).

Reason codes are validated against the supported enumeration:
removeFromCRL (8) is restricted to delta CRLs and fails this
complete-CRL profile, as do negative and undefined values; every
other defined reason (0-7, 9, 10) confirms the listing, including
certificateHold (6), which does NOT soften "revoked" (hold/release
semantics belong to a later task). Invalidity dates must be canonical
`YYYYMMDDHHMMSSZ` with a real calendar date (the value itself stays
unevaluated). The issuer public key is gated before it executes in
WebCrypto (primitive octet-aligned SPKI framing, canonical two-INTEGER
RSA payload, NULL-or-absent RSA parameters, named-curve EC
parameters).

Two smaller changes ride along with the same verdict-vs-corruption
distinction as OCSP: a cached CRL that fails to parse is still
refetched once, but a cached CRL that parses and then fails
authentication yields "unknown" with no refetch; and issuer
resolution for CRL validation happens after the first fetch, so a
certificate whose issuer cannot be resolved records one issuer
diagnostic and stops instead of fetching every remaining URL.

### Historical chain validation via `chainValidationTime`

`verifyTimestamp` and `verifyPdfTimestamps` accept an optional
`VerificationOptions.chainValidationTime`: `"current"` (the default until 0.5.0,
one wall-clock capture per call, works with any store), `"genTime"`
(the token's own genTime), or an explicit finite `Date`. Historical
requests validate `chain[0]` -- the same target the default call
verifies -- as of the carried date, and require a trust store with
the optional `TrustStore.verifyChainAtTime(chain, checkDate)`
capability (implemented by `SimpleTrustStore`). A historical request
against a store without the capability, or with a non-finite date,
fails as `verified: false` with `verificationErrorCode:
"INVALID_ARGUMENT"` and a diagnostic message; it never silently
validates at the wrong date. Custom `TrustStore` implementations
without the new method keep working for default current-time calls.

Historical path validity alone establishes neither historical
revocation nor archival qualification: a chain that was valid at
genTime says nothing about whether the signer was already revoked
then, and nothing about long-term archival policy. Revocation and
network cache retention plus circuit-breaker TTL clocks stay
wall-clock by design; only path validity is evaluated historically.

`SimpleTrustStore` inputs are now fully consumed, and every decode
failure carries a code: `addCertificate` and `verifyChain` /
`verifyChainAtTime` reject DER-encoded anchors and chain entries with
trailing garbage (or unparseable framing) with `INVALID_RESPONSE`.
Anchors with trailing bytes were previously pinned silently, and
undecodable inputs (schema mismatch such as `05 00` / `30 00`, or
corrupted content such as a bad GeneralizedTime) surfaced a raw
`Error`; all of these now fail closed with `INVALID_RESPONSE`.
`pkijs.Certificate` objects are unaffected, and CRLs are still never
consulted during path validation. One bound remains: framing
strictness is not canonical DER -- indefinite-length, non-minimal, or
shortened outer lengths still pin (and a shortened framing of an
otherwise valid anchor still verifies), because the ASN.1 decoder
consumes them leniently. Tightening acceptance is future work pending
ecosystem profiling; boundary tests pin the current behavior.

### Parser contracts: request digests, TSTInfo profile, coded decode errors

`createTimestampRequestFromHash` now rejects a precomputed digest whose
length does not match the hash algorithm (32 bytes for SHA-256, 48 for
SHA-384, 64 for SHA-512) with `INVALID_ARGUMENT` before serializing;
callers passing truncated or over-long digests must fix the input
length. Offset views are measured by the view, not the backing buffer.
`createTimestampRequest` (which hashes internally) is unaffected.

The strict token parser now enforces the TSTInfo profile: the version
must be 1 (RFC 3161 defines no v2), unsupported critical extensions
reject (the library supports none; non-critical unknown extensions
stay accepted), and message-imprint digest parameters must be absent
or NULL (RFC 5754: SHA-2 identifiers must accept NULL and generate
absent). Tokens violating any of these now fail with
`MALFORMED_RESPONSE` where they previously parsed.

Decode failures that previously surfaced a raw `Error` (asn1js
"conversion" errors on corrupted GeneralizedTime, pkijs schema
errors) are now coded `TimestampError`s (`INVALID_RESPONSE` on parse
paths; EKU/AIA/SKI helpers fail closed to `false` / `null` / no
match). `TimeStampedData` (RFC 5544) schema failures likewise reject
with a stable `INVALID_RESPONSE` message instead of embedding
engine-specific crash text. Callers matching on the old raw messages
must switch to error codes.

### Loss-free LTV diagnostics and machine-readable verification codes

LTV collection failures are now visible on every signing path instead
of being dropped. The one-call `timestampPdf` result carries
`ltvErrors?: string[]`, present only when collection ran with
`enableLTV` and reported at least one error; `TimestampSession`
exposes `getLTVErrors(): readonly string[]` (a copy of the latest
embed's diagnostics, reset on every new embed attempt and on
dispose); `archiveTimestamp` combines its own collection diagnostics
with the final timestamp's `ltvErrors`. Collection stays best-effort:
these diagnostics accompany successful bytes and never fail signing.
Caller `revocationData` is silently ignored when `enableLTV` is
`false` (no rejection); this documents the existing behavior.

Every verification-failure result now sets the adopted
`ExtractedTimestamp.verificationErrorCode`:

| Failure | Code |
|---|---|
| Document-hash mismatch | `VERIFICATION_FAILED` |
| Untrusted certificate chain | `VERIFICATION_FAILED` |
| Missing/non-exclusive timestamping EKU | `VERIFICATION_FAILED` |
| Signer not valid at genTime (or no genTime) | `VERIFICATION_FAILED` |
| Strict ESS binding failure | `VERIFICATION_FAILED` |
| Escaping non-`TimestampError` | `VERIFICATION_FAILED` |
| Escaping `TimestampError` | its own code |
| Unsupported `verifyChainAtTime` / non-finite date | `INVALID_ARGUMENT` |
| Batch verification work-budget exhaustion | `VERIFICATION_FAILED` |

A `trustStore.verifyChain` that throws `TimestampError` now surfaces
that code (previously only the message survived). Archive renewal
still rethrows `INVALID_ARGUMENT`-coded existing-timestamp failures
in every mode, so a custom store that throws `INVALID_ARGUMENT` now
escapes renewal instead of degrading to a warning.

Transport cause redaction is now case-insensitive, consumes complete
URL spans (no match-length cliff), removes quoted query tails, and
resolves cyclic causes to sanitized copies; stacks participate in the
identity shortcut. LTV diagnostics and log lines that echo AIA/OCSP/
CRL URLs now render origin plus path only. The verbose CLI `TSA:` line
is redacted the same way.

`sendTimestampRequest` logs one warning per operation (not per retry)
when the TSA URL uses plain HTTP, with the URL redacted to origin
plus path. Loopback targets (`localhost`, `*.localhost`, 127.0.0.0/8,
`::1`) are exempt: loopback traffic never leaves the host, so there
is nothing network-visible to warn about, and the local-TSA
integration fixtures stay quiet. Private-network addresses still
warn. The warning says nothing about token authentication, which
verification handles independently. The CLI entry now awaits async
actions (`program.parseAsync().catch(...)`): an action rejection that
escapes every existing catch exits 1 with a clean `Error:` line on
stderr instead of crashing with an unhandled rejection.

## 0.2.1 -> 0.2.2

Both the library and CLI now require Node.js >=22.12.0. Upgrade Node.js before
installing 0.2.2 if you are using Node.js 20. The public timestamping API is
unchanged. Repository contributors should use the pnpm version declared in
the root `packageManager` field.

## 0.1.x -> 0.2.0 (breaking)

This guide describes the 0.2.0 release, which combines security hardening, an
API redesign with stricter defaults, and PDF timestamp interoperability fixes.
The basic `timestampPdf({ pdf, tsa })` call signature is unchanged, but the
verify / extract path and several helpers have defaults that are stricter than
0.1.x.

### 1. `createTimestampRequest` / `createTimestampRequestFromHash` return `{ request, nonce }`

The functions previously returned just `Uint8Array` (the DER-encoded request).
In 0.2.0, the API returns an object containing the request _and_ the 8-byte
nonce that was embedded inside it, so callers can verify the TSA echoed the
nonce back (RFC 3161 Sec. 2.4.2).

```diff
- const request = await createTimestampRequest(data, config);
- const responseBytes = await sendTimestampRequest(request, config);
+ const { request, nonce } = await createTimestampRequest(data, config);
+ const responseBytes = await sendTimestampRequest(request, config);
+ // Keep `nonce` with this exact request/response pair.
```

The main entry does not publish a standalone `validateTimestampResponse`
helper. Do not import an internal response helper to embed into a PDF. Use the
supported session flow, which performs request-bound validation immediately
before embedding the timestamp into the PDF:

```typescript
import { TimestampSession, sendTimestampRequest } from "pdf-rfc3161";

const session = new TimestampSession(pdfBytes, { hashAlgorithm: "SHA-256" });
const request = await session.createTimestampRequest();
const responseBytes = await sendTimestampRequest(request, { url: tsaUrl });
const timestampedPdf = await session.embedTimestampToken(responseBytes);
```

The session preserves its request nonce and checks it with the prepared
ByteRange, requested policy, CMS signer, ESS binding, and timestamping EKU.
Skipping that checked session embed defeats the protection the new request
shape is meant to enable.

### 2. `createTimestampRequest` / `createTimestampRequestFromHash` take `TimestampRequestOptions`

These helpers previously accepted a partial `TSAConfig` (URL-less). They now
accept a focused `TimestampRequestOptions` covering only what shapes the
request body (`hashAlgorithm`, `policy`, `requestCertificate`). Network
details remain on `TSAConfig` and are passed to `sendTimestampRequest`
instead.

```diff
- const { request, nonce } = await createTimestampRequest(data, {
-     url: "http://...",          // ignored, but accepted
-     hashAlgorithm: "SHA-256",
-     policy: "1.2.3.4",
- });
+ const { request, nonce } = await createTimestampRequest(data, {
+     hashAlgorithm: "SHA-256",
+     policy: "1.2.3.4",
+ });
+ // The TSA URL belongs on sendTimestampRequest:
+ const responseBytes = await sendTimestampRequest(request, { url: "http://..." });
```

`createTimestampRequestFromHash` is now also exported from the main entry
point.

### 3. `extractTimestamps`: `ignoreEncryption` defaults to `false`

In 0.1.x, the library silently treated encrypted PDFs as if they were plain
documents, which produced misleading "no timestamps found" results. In 0.2.0,
the default is `false`: calling `extractTimestamps` on an encrypted PDF now
throws `TimestampError` with code `PDF_ERROR`. If you need the old behaviour
(useful for diagnostic tooling on hostile inputs), set it explicitly:

```diff
- const timestamps = await extractTimestamps(pdfBytes);
+ const timestamps = await extractTimestamps(pdfBytes, { ignoreEncryption: true });
```

This flag is also exposed on the `verify` CLI command.

### 4. `timestampPdf({ enableLTV })` defaults to `true`

0.5.0 has changed this back to `false`.

In 0.1.x, `timestampPdf` defaulted `enableLTV` to `false`. This was
inconsistent with `TimestampSession` (which defaulted to `true`) and meant a
typical call would produce a signature without candidate validation material,
requiring an opt-in to embed it. In 0.2.0, the default is `true`. If
you intentionally want a signature _without_ the embedded validation data,
set `enableLTV: false` explicitly.

```diff
- const result = await timestampPdf({ pdf, tsa });            // no LTV in 0.1.x
+ const result = await timestampPdf({ pdf, tsa });            // LTV in 0.2.0
+ // Or, to keep 0.1.x behaviour:
+ const result = await timestampPdf({ pdf, tsa, enableLTV: false });
```

The one-call `timestampPdf()` path initially reserves 8KB for the RFC 3161
token, including when LTV is enabled, because it adds the candidate validation
material after embedding that token. If the token does not fit, the one-call
retry loop grows the placeholder. A directly constructed `TimestampSession`
uses a 16KB default, and 8KB with `enableLTV: false`. Set
`signatureSize` explicitly if the TSA token for your policy requires more
space.

### 5. `verifyTimestamp` enforces id-kp-timeStamping EKU and cert-validity-at-genTime by default

The timestamping-EKU and certificate-validity checks previously had to be
enabled via `requireTimestampingEKU: true` / `requireCertValidAtGenTime: true`.
In 0.2.0 both default to `true`. Verifying a legacy or
non-conforming token whose certificate lacks the required RFC 3161 EKU (or was
outside its validity window at `genTime`) now fails by default; pass
`{ requireTimestampingEKU: false }` or
`{ requireCertValidAtGenTime: false }` to restore the looser behaviour.

```typescript
// 0.2.0: same call, stricter result
const verified = await verifyTimestamp(ts, { trustStore });

// To match 0.1.x leniency exactly:
const verified = await verifyTimestamp(ts, {
    trustStore,
    requireTimestampingEKU: false,
    requireCertValidAtGenTime: false,
});
```

### 6. `getDefaultTrustStore()` throws on empty bundle

The function returned an empty `SimpleTrustStore` in 0.1.x. This was
hazardous: a custom `TrustStore` wrapper that returns `true` on empty trust
could silently accept any chain. In 0.2.0, the bundled root list is empty, so
the function throws `TimestampError(STATE_ERROR, ...)` until maintainers
populate it with curated roots.

Three correct migrations:

```typescript
// 1. Pin your own roots (recommended for production):
import { SimpleTrustStore } from "pdf-rfc3161";
const trustStore = new SimpleTrustStore();
trustStore.addCertificate(myRootDer);
const result = await verifyTimestamp(ts, { trustStore });

// 2. Skip chain validation explicitly (cryptographic-only verify):
const result = await verifyTimestamp(ts, { trustStore: null });

// 3. Omit trustStore only when cryptographic-only verification is intentional:
const result = await verifyTimestamp(ts);
```

Omitting `trustStore` does not select default roots now or automatically later.
It performs cryptographic and, when `pdf` is supplied, PDF-consistency checks
only; it does not trust the TSA chain. For a trust decision, explicitly provide
and maintain a trust store appropriate to the relying party's policy.

### 7. Low-level helpers moved to `pdf-rfc3161/internals`

The top-level entry retains the common signing/verification surface
(`timestampPdf`, `archiveTimestamp`, `timestampPdfMultiple`,
`extractTimestamps`, `verifyTimestamp`, `verifyPdfTimestamps`,
`TimestampSession`), request/response helpers, trust-store types, errors,
constants, and RFC helpers. Lower-level PDF and PKI helpers moved to the
`pdf-rfc3161/internals` subpath.

```diff
- import {
-     addDSS, addVRI, extractLTVData, completeLTVData, getDSSInfo,
-     embedTimestampToken, preparePdfForTimestamp, extractBytesToHash,
-     getOCSPURI, createOCSPRequest, parseOCSPResponse,
-     getCaIssuers, fetchCertificate, getCRLDistributionPoints,
- } from "pdf-rfc3161";
+ import {
+     addDSS, addVRI, extractLTVData, completeLTVData, getDSSInfo,
+     preparePdfForTimestamp, extractBytesToHash,
+     getOCSPURI, createOCSPRequest, parseOCSPResponse,
+     getCaIssuers, fetchCertificate, getCRLDistributionPoints,
+ } from "pdf-rfc3161/internals";
```

The raw PDF embed primitive is intentionally no longer published. Move manual
flows to `TimestampSession.createTimestampRequest()` followed by
`TimestampSession.embedTimestampToken()`. The session validates the response
against the prepared ByteRange, request nonce, requested policy, CMS signer,
ESS binding, and exclusive critical timestamping EKU immediately before it
embeds the timestamp into the PDF. This is mandatory request-bound pre-embed validation, not an
optional post-write check.

The main bundle's `.d.ts` is now about 40% smaller (~41 KB -> ~24 KB).

`/internals` does **not** re-export the circuit-breaker reset functions
(`resetCertCircuits`, `resetCRLCircuits`, `resetOCSPCircuits`). They mutate
process-shared singleton state; exposing them on a supported public surface
let any plugin in the same import graph defeat rate-limiting telemetry meant
to absorb outages against revocation responders. **There is no replacement
on the published API surface.** Module-level singletons reset on process
restart (serverless cold start, Workers isolate recycle, Deno deploy
restart). For long-running Node processes, restructure so each request
builds its own client.

### 8. `timestampPdfMultiple` forwards every `TimestampOptions` field; `timestampPdfLTA` renamed to `archiveTimestamp`

`timestampPdfMultiple` previously only forwarded `reason`, `location`,
`contactInfo`, and `enableLTV` to each underlying `timestampPdf` call.
In 0.2.0, every active `TimestampOptions` field is forwarded (for example,
`signatureFieldName` and `revocationData`), so you can configure the
whole pipeline once. `rejectOnRevocationWarning` remains accepted only for
source compatibility; it is a deprecated no-op because TSA statuses 4/5 are
always fatal.

```typescript
const result = await timestampPdfMultiple({
    pdf,
    tsaList: [tsa1, tsa2],
    signatureFieldName: "Timestamp", // forwarded to each timestamp request
    enableLTV: false,
});
```

`timestampPdfLTA` is now exposed as `archiveTimestamp`. The old name remains
as a `@deprecated` alias and continues to work; new code should use
`archiveTimestamp`. `ArchiveTimestampOptions` now `extends TimestampOptions`,
so every flag you can pass to `timestampPdf` is also accepted on the archive
path.

### 9. New `TimestampErrorCode.MALFORMED_RESPONSE`

Existing `catch` blocks that test for `TimestampError` generically are
unaffected; code that `switch`-es on the error code may want to add a case
for this. The new code is thrown when a TSR's outer ASN.1 parses but the
inner TSTInfo / token extraction fails -- previously this was conflated under
`INVALID_RESPONSE` and silently swallowed by the session, allowing an MITM
to substitute the wrong token.

### 10. CLI flag changes

Several CLI flag groups switched from positive to negative form. The default
behaviour for each is now to ENFORCE the security check (matching the new
library defaults). Pass the new `--no-*` form to opt out.

| Was (0.1.x)          | Now (0.2.0)             | New default                                          |
| -------------------- | ----------------------- | ---------------------------------------------------- |
| `--ltv`              | `--no-ltv`              | LTV enabled                                          |
| `--require-eku`      | `--no-require-eku`      | EKU enforced                                         |
| `--require-validity` | `--no-require-validity` | validity enforced                                    |
| (n/a)                | `--strict-ess`          | strict ESS still opt-in (library default is `false`) |

If you were invoking the CLI with an explicit positive flag (e.g.
`pdf-rfc3161-cli timestamp ... --ltv`), drop the flag -- the protections are
now on by default. To restore the 0.1.x CLI behaviour of producing a
non-LTV signature, pass `--no-ltv` explicitly.

0.5.0 has changed this back for LTV data: it is off by default, and `--ltv` turns it on.

`archive --no-update` previously was documented but ineffective. It now skips
embedded OCSP/CRL candidates from verified existing document timestamps. Their
certificates are still retained, and fresh OCSP/CRL candidates may still be
fetched. The archive path is RFC 3161 document-timestamp renewal: it verifies
recognized document timestamps, merges global DSS candidate material, and adds
a new document timestamp. It is not a general PAdES-LTA upgrader or an
indefinite-validity guarantee, and it never creates VRI entries automatically.

### 11. Removed: `rfcs/rfc4998` deep import

The `rfcs/rfc4998` module was a stub: `extractTimestampsFromEvidence` returned
`[]` unconditionally, masking real ERS evidence. It has been removed.
If you depended on the import path, please open an issue describing your use
case -- a real RFC 4998 implementation is on the roadmap.

```diff
- import { extractTimestampsFromEvidence } from "pdf-rfc3161/rfcs/rfc4998";
+ // No replacement yet. Track progress at:
+ // https://github.com/mingulov/pdf-rfc3161/issues
```

### 12. Removed: `rfcs/rfc6211` deep import

`pdf-rfc3161/rfcs/rfc6211` was a stub: `validateAlgorithmProtectAttribute`
always returned `true` because its underlying `getProtectedAlgorithms`
returned `[]`. The real RFC 8933 algorithm protection is exposed via
`validateTimestampTokenRFC8933Compliance` from the main entry point.

### 13. Document timestamp metadata is omitted by default

New document timestamps write a value dictionary with `/Type /DocTimeStamp`
and `/SubFilter /ETSI.RFC3161`. The AcroForm field remains `/FT /Sig`; a
DocTimeStamp is not an approval or certification signature merely because it
uses the signature field type.

`/M`, `Reason`, `Location`, and `ContactInfo` are omitted unless requested.
`omitModificationTime: false` restores the legacy `/M` behavior for a
compatibility case. Treat metadata as an explicit opt-in, not as a baseline
default.

`signatureFieldName` is a requested base name. When a fully qualified field
name already exists, the library adds a deterministic numeric suffix rather
than overwriting an existing form field. Existing field and widget structures
remain unchanged; the new timestamp field and widget are appended. Do not
assume the requested string is always the literal final field name in a
pre-existing AcroForm.

### 14. Replace legacy VRI calls with `addVRIForSignature`

VRI is field-specific and optional. The legacy wrappers are still callable but
deprecated. They now require a `signatureFieldName`, reject reusable PDF
references from another load context, and reject unsupported key choices.
Move code that supplied a certificate and loose references to raw validation
bytes bound to one named PDF signature field:

```diff
- import { addVRI } from "pdf-rfc3161/internals";
+ import { addVRIForSignature } from "pdf-rfc3161/internals";

- const updated = await addVRI(pdf, signingCert, { crls, ocspResponses });
+ const updated = await addVRIForSignature(
+     pdf,
+     { fieldName: "Timestamp" },
+     {
+         validationData: {
+             certificates: [certificateDer], // DER-encoded Uint8Array
+             crls,
+             ocspResponses,
+         },
+     }
+ );
```

The replacement resolves the field in the loaded PDF, derives an uppercase
SHA-1 VRI key from that signature's complete decoded, padded `/Contents`
value, and puts VRI below Catalog `/DSS`. It preserves existing global DSS
arrays, VRI entries, and unknown DSS keys, reusing byte-identical validation
streams where possible. The decoded-and-padded interpretation is this
project's implementation reading of the relevant PDF and ETSI material; the
current ETSI text calls the input the complete hexadecimal `/Contents`
string, so do not treat this sentence as a verbatim ETSI quote or an assertion
that every producer uses the same encoding.

VRI is optional, and ETSI EN 319 142-1 says it `SHOULD NOT` be used in the
baseline profile. `archiveTimestamp` merges global DSS candidate material but
does not create VRI automatically. Use the explicit API only for a
field-specific interoperability need.

### 15. Validate the published artifact and document loader limits

On a clean Ubuntu 24.04 AMD64 runner, install the locked validation tools using
[the clean-run recipe](./docs/pades-oracle-tools.md#run-from-a-clean-checkout),
then run the offline structural/interoperability and packed-consumer gates:

```bash
pnpm build
PYTHON=/tmp/pdf-rfc3161-pades-python/bin/python \
  pnpm --filter pdf-rfc3161-tests test:interoperability
pnpm --filter pdf-rfc3161-tests test:package
```

For the tool-role boundaries and a reproducible later Acrobat Reader
observation, see [docs/validation-tools.md](./docs/validation-tools.md) and
[docs/manual-acrobat-validation.md](./docs/manual-acrobat-validation.md).
These tests say nothing about hostile PDFs; see
[docs/pdf-library-limitations.md](./docs/pdf-library-limitations.md).

---

For the full list of changes, see [CHANGELOG.md](./CHANGELOG.md).
