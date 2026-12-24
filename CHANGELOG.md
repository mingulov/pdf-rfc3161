# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

For breaking-change migration guidance, see [MIGRATION.md](./MIGRATION.md).

## [0.5.0] - 2026-12-24

This release uses another PDF library and signs encrypted PDFs. Some defaults have changed;
read MIGRATION.md before you update.

### Changed

- **Breaking:** LTV data is off by default in `timestampPdf`, `timestampPdfMultiple` and the CLI, as
  it was in 0.1.x. It takes a second request to the TSA, and some TSAs charge for each. Use
  `enableLTV: true` or `--ltv` to keep it. `revocationData` turns it on, too.
- **Breaking:** `TimestampSession` no longer writes LTV data behind the timestamp by
  default, because Acrobat then shows the timestamp as invalid. Use the new
  `addLTVData` instead, or `enableLTV: true` for the old behavior.
- **Breaking:** `timestampPdfMultiple` keeps the timestamps it got when another TSA
  fails, and lists the failures in `tsaErrors`. They used to be lost.
- **Breaking:** `TimestampSession.createTimestampRequest` returns `{ request, nonce }`,
  like the function of the same name. The session takes `reason`, `signatureSize` and
  the other PDF options directly.
- **Breaking:** wrong arguments fail at once with `INVALID_ARGUMENT` and a message that
  says what is expected. This includes unusable TSA addresses, which were `NETWORK_ERROR`.
- **Breaking:** `ignoreEncryption` no longer has an effect when signing, where it damaged
  encrypted files. A PDF that opens without a password is now signed.
- **Breaking:** the CLI replaces an existing output file only if it is an earlier result for the
  same PDF, or with `--force`. It checks the output, the size of the input and swapped arguments
  before the first request.
- The reader no longer follows the revisions of a PDF. It checks that a timestamp
  leaves out only its own `/Contents` and covers the file up to its end or an
  earlier `%%EOF`. A timestamp with stray bytes after it is now verified, with
  `coversWholeDocument: false`; it used to be unreadable. See MIGRATION.md.
- A cut-off PDF is refused with `PDF_ERROR` before anything is sent to the TSA. It
  was signed as if it were complete, often without its last pages.
- The signed PDF is read back before it is returned. If its new timestamp cannot
  be found, signing fails instead of reporting success.
- Verification with a trust store checks an older timestamp at the time of the next
  newer valid one. A PDF that was renewed in time stays valid after its older
  certificates have expired. The new `chainValidationTime: "current"` restores the
  old rule.
- `ltvErrors` names only real gaps in the LTV data and revoked certificates. A failed
  download with a working alternative goes to the log. Gaps that used to be silent
  are reported: a missing issuer, or a certificate without revocation addresses.
- `ValidationSession` accepts OCSP answers without a nonce until their `nextUpdate`,
  as most public CAs send them. The new `requireOCSPNonce` restores the old rule.
- `crypto.subtle` is missing in browsers on pages without HTTPS. Every function now says
  so, instead of reporting good documents as failing.
- The message of a failed request names the reason, such as `ECONNREFUSED`, the HTTP
  status or a problem with the TLS certificate.
- All entry points share their code. Errors from `/internals` and `/advanced` are now
  instances of the exported `TimestampError`, and `setLogger` works for them too. The
  package is a quarter smaller.
- PDFs are read and written with `@cantoo/pdf-lib` instead of
  `pdf-lib-incremental-save`. An installation is 8 MB larger. A PDF with 300,000 objects takes
  about a tenth more computing time to read.
- The CLI writes the log of `--verbose` to standard error. `archive` no longer says "renewed" if
  there was no valid earlier timestamp.

### Security

- More small PDFs that kept the reader busy, or made it use hundreds of megabytes, are now read
  quickly or refused. Before, 1 MB of text between two objects took 5.7 seconds, 9 KB with one long
  compressed string took almost 500 MB, and 8 KB with 400 objects that share one stream took
  2.7 GB. The limits are described in docs/pdf-library-limitations.md.

### Added

- Encrypted PDFs can be signed, renewed and verified with the new option `password`. The
  result stays encrypted. RC4 and AES are supported, up to PDF 2.0.
- CLI: `--json`, `--require-ltv`, `--policy`, `--tsa-headers`, `--password`, names like `FREETSA`
  instead of an address, and `verify --validation-time`. `archive` takes the metadata options of
  `timestamp`, and `--trust-store`.
- `archiveTimestamp` returns `renewedTimestamps`, the number of valid earlier timestamps.
- `TimestampSession.addLTVData` writes the LTV data before the timestamp. `getLTVErrors` then
  also says if the TSA signed the timestamp with other certificates.
- `fallbackTsas`: other TSAs to try when the first one fails.
- `signal` cancels a call, `totalTimeout` limits its whole duration, and `fetch` replaces
  the global function, for example for a proxy.
- Timestamps have a `status` that tells "not checked", "invalid", "not trusted", "valid"
  and "trusted" apart.
- `SimpleTrustStore` and `verify --trust-store` read PEM, DER and PKCS #7 files.
- PDFs can be passed as `ArrayBuffer`, and results go into `Response` and `Blob` without
  a cast in TypeScript.
- `certIdHashAlgorithm` and `usesESSCertIDv2` are set for every timestamp.
- OCSP and CRL requests for all certificates run at the same time.
- Issuer certificates can be downloaded as PEM or PKCS #7 (`.p7c`) files.

### Fixed

- Older timestamps are found whatever the structure of the original PDF is. 0.4.4
  could find only the newest one, for example in PDFs with text before the header.
- A timestamp in a PDF with text before its header, such as mail headers, was invalid in Acrobat.
  The result now leaves that text out. A file whose positions count from that text is refused.
- `archiveTimestamp` copies its input at the start. A buffer that the caller
  changed during the call could damage the older timestamps in the result.
- Large CRLs no longer lose their LTV data. Lists with more than about 2,000 revoked
  certificates could not be read; 100,000 entries now take 0.1 seconds.
  `ValidationSession` had a limit of 2,000 entries, which is gone.
- `ValidationSession` accepts CRLs that name their own address, and those that are
  only for CA certificates or only for others.
- Certificates of the TSA are no longer matched by their name alone. A CA with the same
  name but another key kept the right issuer from being downloaded. Names that differ
  only in their text encoding now count as equal.
- A PDF with unusual LTV data from another program can be signed. A list that is null
  or missing, or a certificate listed only for one signature, stopped it with
  `PDF_ERROR` after the first TSA request.
- A self-signed TSA certificate in the trust store is trusted without a CA flag.
- A TSA that signs with an elliptic curve unknown to Web Crypto, such as brainpool, is
  reported with `UNSUPPORTED_ALGORITHM` instead of as an invalid signature.
- `strict` of the RFC 8933 check had no effect.
- The date `m` of a timestamp is read in all forms that the PDF standard allows,
  for example without seconds or with a time zone like `+02` or `+02'00`.
- The CLI did nothing, without a message, when the environment contained
  `CLI_TEST_MODE=true`.
- The demo writes the LTV data before the timestamp, shows the certificate that signed, and
  asks for the password of an encrypted PDF.

### Deprecated

- The functions for RFC 5544 envelopes. No other tool reads their format.
- `prepareOptions` of `TimestampSession`.

### Removed

- `LTV_ERROR`, `fetchDeltaIfAvailable`, `ensureWebCrypto` and four options of the
  deprecated VRI functions. None of them could work or was needed; see MIGRATION.md.

## [0.4.4] - 2026-12-24

Scripts that call `pdf-rfc3161 verify` should check its new exit codes; see
MIGRATION.md.

### Security

- Verification with a trust store always finishes. A PDF whose timestamp
  contains two CA certificates that sign each other kept `verifyPdfTimestamps`
  and `verify --trust-store` running forever, with growing memory. Services that
  verify uploaded PDFs with a trust store should update.
- `verify` showed text from the PDF unfiltered. Control characters in a field
  name or reason could change the terminal or add a line that looks like a
  successful result. They are now shown as escapes, also in error messages and
  in the library's log.
- A later update could replace the reason, location, contact and date of a
  timestamp by redefining its dictionary inside an object stream. The new text
  was shown next to the still valid timestamp. Such a timestamp is now reported
  as unreadable.
- A small PDF whose form fields share one long list of useless entries no
  longer keeps the reader busy. A 63 KB file took 31 seconds.

### Fixed

- Timestamps in PDFs exported by Microsoft Word are found again. Versions 0.2.0
  to 0.4.3 signed such files correctly but then reported no timestamp. The
  files need no re-signing.
- Timestamps are also found when another tool appended its update directly after
  `%%EOF`, and when `endstream` directly follows stream data.
- The newest timestamp is found whatever the structure of the original PDF is.
  PDFs with text before the header, or with an uncompressed attached PDF, were
  signed, but the timestamp was then not found.
- CLI: a full disk, Ctrl+C or a second run with the same output no longer damages
  an existing output file.
- PDF forms with `null` or missing objects can be signed again, as in 0.1.4.
  Acrobat Reader shows no signature that comes after such an entry in the form,
  so the new field is placed before it.
- New objects never take the number of a missing object that the PDF still
  refers to.
- A form with exactly 10,000 fields is refused. It was signed, but its timestamp
  was then not found.
- A large PDF with several timestamps no longer fails with "work budget
  exhausted", and a PDF signed just below the size limit can be verified.
- A pinned root is accepted when the timestamp also contains a cross-signed copy
  of it. An expired path no longer hides another valid one.
- CRLs and issuer certificates are fetched when the CA lists an `ldap://` address
  before the `http://` one, as Microsoft CAs do.
- An error for a refused request contains the text and the failure code that the
  TSA sent.
- `archiveTimestamp` returns the `ltvData` that it wrote.
- An issuer certificate address that does not return a DER certificate is
  reported in `ltvErrors`.
- RFC 5544 envelopes: a metadata key that is not an object identifier is
  rejected. It was written as an empty identifier.
- Demo: an unreadable PDF shows its error instead of "No Timestamps Found".

### Added

- `inspectPdfTimestamps` returns the verified timestamps, the timestamps that
  could not be read with the reason, and the number of LTV entries.

### Changed

- CLI `verify` exits 1 when the PDF has no timestamp or one that cannot be read.
  It warns when the PDF was extended after its newest timestamp.
- CLI `--timeout` and `--retry` accept only whole numbers.
- `maxSize` limits the PDF that you pass in, not the larger result.
- Signed files end with a line break after `%%EOF`.
- Large PDFs need less memory and CPU time. A 240 MB PDF with LTV data peaks at
  1.5 GB instead of 2.3 GB.
- RFC 5544 envelopes say that the timestamp covers the metadata only when you
  set `hashProtected`. The default was `true`.
- The ESM bundle ceiling moves from 274 to 283 KiB for the changes above.

## [0.4.3] - 2026-12-17

### Fixed

- Timestamps with LTV data, the default, are no longer shown as invalid
  ("document modified") in Adobe Acrobat. Acrobat rejects the newest document
  timestamp when anything follows it, so the LTV data is now written before
  the final timestamp instead of after it. Versions 0.2.0 to 0.4.2 are
  affected. To repair an existing file, add one more timestamp with
  `--no-ltv` / `enableLTV: false`. See MIGRATION.md.

### Changed

- **`timestampPdf` with LTV sends two TSA requests instead of one.** The first
  response supplies the certificates, the second one timestamps the file that
  contains the LTV data. `enableLTV: false`, or your own `revocationData`,
  needs one. `timestampPdfMultiple` sends one extra request, to the last TSA.
- If the TSA cannot be reached for the second request, the result is the first
  timestamp without `ltvData`, and `ltvErrors` says why. A rejected or invalid
  second response is an error.
- `ltvErrors` also reports a TSA that changed its certificates between the two
  requests. `timestampPdfMultiple` returns `ltvErrors` too, and the CLI prints
  them as warnings.
- `revocationData` without `certificates` no longer copies the token's
  certificates into the DSS, and an empty `revocationData` adds no DSS.
- A token larger than the 65,536-byte cap fails without another TSA request.
- The ESM bundle ceiling moves from 271 to 274 KiB for the fix above.

### Known limitation

- `TimestampSession` with `enableLTV` handles one response and still writes the
  LTV data last. Timestamp its result with a second session and
  `enableLTV: false` for a file that Acrobat accepts.

## [0.4.2] - 2026-12-17

### Fixed

- `extractTimestamps` and `verifyPdfTimestamps` no longer skip valid
  timestamps as malformed because of the layout of the original PDF.
  Versions 0.2.0 to 0.4.1 are affected; the timestamps themselves are valid
  and need no re-signing. These layouts are now read:
    - linearized ("fast web view") files with cross-reference streams;
    - stream data directly followed by `endstream`, with an indirect
      `/Length`;
    - a space between the `stream` keyword and its line ending;
    - an unusable older revision that a later full cross-reference section
      replaced.

  Archive renewal uses the same reader and benefits too.
- Signing no longer takes quadratic time on a malformed PDF whose page-tree
  nodes share one `/Kids` array.

### Changed

- The ESM bundle ceiling moves from 270 to 271 KiB for the fixes above.

## [0.4.1] - 2026-12-17

### Security

- Small malformed PDFs can no longer hang, crash or exhaust the process
  through the dependency PDF parser. Versions up to 0.4.0 are affected:
    - a negative stream `/Length` (130 bytes) or a huge XRef stream `/W`
      looped without end;
    - a huge XRef stream `/Size` or `/Index` ran the process out of memory;
    - a 3 KB nested compressed object stream or DSS stream expanded to
      gigabytes;
    - repeated object-stream offsets, repeated DSS references, long runs
      between objects and unterminated strings or streams took quadratic
      time;
    - a page tree with shared or self-referencing nodes hung signing or
      threw an uncoded `RangeError`.

  Each load and each DSS update now has a work budget: 16 MiB plus 32 times
  the input size of parser reads, and 8 MiB plus 16 times the input size of
  decoded structural data. Exceeding it fails with `PDF_ERROR`. This covers
  extraction, verification, preparation, archive renewal and DSS updates.
  Memory use still grows with input size, so keep `maxSize` and a sandbox
  for untrusted files: see docs/pdf-library-limitations.md.

### Fixed

- `TimestampSession` keeps its state consistent across asynchronous calls.
  Overlapping `createTimestampRequest()` / `embedTimestampToken()` calls on
  one session, and `setSignatureSize()` while either is pending, now fail
  with `STATE_ERROR` instead of interleaving. Pending work on a disposed
  session rejects instead of completing. Resizing a session invalidates its
  previous request. See MIGRATION.md.
- `ValidationSession` runs are isolated: a validation still pending when the
  session is disposed and reused cannot change the new run's results or
  cache.
- Verification replaces earlier verdicts and evidence on every attempt.
  Re-verifying a previously returned result no longer carries over a stale
  error, trust verdict, certificate list or revocation evidence.
- `ignoreEncryption` is now applied to the DSS update after signing, so
  `timestampPdf`, `timestampPdfMultiple` and `TimestampSession` no longer
  fail on encryption-flagged input when LTV is enabled. It remains a
  diagnostic parser option and does not decrypt documents.

### Changed

- Dependency refresh: asn1js 4.0.0 -> 4.1.0 and commander 15.0.0 ->
  15.1.0 are the only runtime updates. Development tooling is current
  (`pnpm outdated` is empty), including pnpm 12.29.0, eslint 10.17.0,
  typescript-eslint 8.76.0, vite 8.4.4, vitest 5.1.2 and Playwright 1.66.0.
- Development-only advisories in cross-spawn, tar, semver and minimatch
  are resolved with pinned overrides; no runtime dependency was affected.
- Validation tooling: uv 0.13.9, Python 3.12.16, pyHanko 0.38.2, Ubuntu
  snapshot 20261118 (OpenSSL 3.0.13-0ubuntu3.17), and refreshed GitHub
  Actions pins.
- The ESM bundle ceiling moves from 264 to 270 KiB for the fixes above.

## [0.4.0] - 2026-11-02

### Added

- `allowPrivateUrls` opt-out for callers timestamping against on-premise or
  other private TSAs: `TSAConfig.allowPrivateUrls` in the library and
  `--allow-private-urls` on the CLI `timestamp` and `archive` commands.
  The flag defaults to off and is honored only on the caller-supplied TSA
  request path; certificate-supplied AIA/OCSP/CRL fetches never honor it.
  See MIGRATION.md.

### Changed

- **Behavior (Node.js runtime floor):** the minimum supported Node.js
  version is now 22.18.0 (previously 22.12.0); Node.js 22.12 through 22.17
  are no longer supported. The repository now builds with tsup 9 and the
  asn1js 4.0.0 / pkijs 4.0.1 majors. See MIGRATION.md.
- **Behavior (SHA-1 CMS rejection):** timestamp tokens that use SHA-1 as
  the CMS signature hash or declared digest are now rejected up front with
  `VERIFICATION_FAILED` on both the embed and verify paths, instead of
  fully verifying against a collision-broken hash. Timestamps from a
  legacy TSA that still signs with SHA-1 will fail verification; migrate
  the TSA to SHA-256 or newer. See MIGRATION.md.
- **Behavior (CMS algorithm consistency):** inconsistent CMS
  signature-algorithm identifiers and unsupported parameters are now
  rejected before cryptographic verification. See MIGRATION.md.
- **Behavior (CLI verify exit code):** `pdf-rfc3161 verify` without
  `--trust-store` now exits with code 2 (instead of 0) when timestamps
  are cryptographically consistent but TSA trust was not evaluated. Exit
  codes are now 0 = verified and trusted, 2 = consistent but untrusted,
  1 = failure or partial. The output message is unchanged; scripts that
  key on the exit code should treat 2 as "consistent but untrusted".
  See MIGRATION.md.
- **Behavior (SSRF guard):** TSA, OCSP, CRL, and AIA URLs whose hostname
  sits under `*.localhost` are now rejected with the restricted-hostname
  `NETWORK_ERROR` (RFC 6761 reserves the whole suffix for loopback),
  joining the existing loopback/private-range blocks. On-premise
  deployments should pass `allowPrivateUrls: true` (library) or
  `--allow-private-urls` (CLI) to opt back in explicitly. See
  MIGRATION.md.
- **Behavior (overwrite guard):** the `timestamp` and `archive` commands
  now refuse to write when the output path resolves to the same file as
  the input (compared by file identity and re-verified before each
  write), instead of destroying the original. Pass a different output
  path; there is no force flag. See MIGRATION.md.
- **Behavior (PDF metadata):** reason/location/contact metadata is now
  encoded as literal text; callers should pass the intended text
  directly, including parentheses and backslashes. The
  `signatureFieldName` prepare option is capped at 2048 characters and
  must not contain NUL bytes, matching the existing reason/location/
  contact limits. Longer names now fail with a `PDF_ERROR` instead of
  producing a malformed field. See MIGRATION.md.
- **Behavior (LTV issuer binding):** LTV OCSP requests are now built only
  from signature-verified issuers; unverifiable candidates are skipped
  instead of being bound through the structural name-only match, so a
  same-subject serial twin can no longer bind a wrong-issuer GOOD
  response.
- **Behavior (RFC 5544 strictness):** trailing bytes after the first DER
  value in TimeStampedData envelopes are now rejected; the parser
  requires full input consumption like the strict token parser.
- **Behavior (RFC 8933 digest check):** when the optional
  CMSAlgorithmProtection attribute is present, its repeated digest
  algorithm must now equal the SignerInfo digest, otherwise a mismatch is
  reported. Absence still passes (optional attribute, no contradicting
  evidence); the narrowed semantics are spelled out in the helper docs
  instead of claiming a verified content binding.

### Fixed

- GeneralizedTime certificate-validity handling is now spelled out
  explicitly and fails closed: an asn1js re-encoding failure on
  out-of-range rollover years (for example a month-13 rollover
  normalizing past 2049) now yields the coded `VERIFICATION_FAILED`
  rejection instead of escaping as a raw `RangeError`.
- Empty `TimestampSession` input now reports `PDF_ERROR` instead of a
  disposed-session error.
- `DefaultFetcher` instances created with a custom config now share the
  module circuit breakers, matching the default instance.
- Supply chain refreshed (November 2026 rollup, including fast-uri
  3.1.9 and a minimatch override for GHSA-g3hv-75wg-m249). Scheduled
  Dependabot version updates are disabled in favor of a monthly manual
  rollup; Dependabot security updates are unaffected.

## [0.3.0] - 2026-10-03

### Changed

- **Behavior (HTTP transport bounds, C06):** the shared TSA / OCSP / CRL /
  AIA fetch path now sends `redirect: "manual"` and terminally rejects
  3xx and opaque/opaqueredirect responses instead of following them;
  every 4xx (including 408 and 429) fails fast in one attempt instead of
  being retried; the per-attempt deadline covers response bodies, so a
  stalled body rejects with `TIMEOUT` after the configured retries
  instead of hanging; invalid numeric retry/timeout/size options reject
  with `INVALID_ARGUMENT` before any fetch. Previously followed
  redirects, retried 4xx responses, and never-settling bodies now fail
  loudly; see MIGRATION.md.
- **Behavior (transport error taxonomy):** an open per-URL circuit breaker
  now short-circuits with `TimestampError(CIRCUIT_OPEN)` (zero fetches,
  no backoff) instead of `CircuitBreakerError`, and attempts exhausted
  on the built-in deadline now report `TIMEOUT` instead of
  `NETWORK_ERROR`. Terminal rejections (redirect, 4xx, empty or
  over-cap body, validator failure) make one attempt and no longer
  record a remote-outage circuit failure. Callers may pass an
  `AbortSignal` to cancel without retrying; cancellation stays distinct
  from retryable timeouts.
- **Behavior (transport diagnostics):** `NETWORK_ERROR`, `TIMEOUT`, and
  `CIRCUIT_OPEN` messages now carry the origin plus path only; embedded
  credentials, query strings, and fragments are redacted. `timeout` and
  `retryDelay` above the 2^31 - 1 ms platform timer ceiling now reject
  with `INVALID_ARGUMENT`, and exponential backoff is capped at that
  ceiling. A bare `AbortError` with a live attempt signal and unexpired
  deadline now reports `NETWORK_ERROR` instead of `TIMEOUT`; see
  MIGRATION.md.
- **Behavior (input resource bounds, C02/C06):** `signatureSize` must now
  be omitted, 0 (auto), or a positive safe integer of at most
  `MAX_SIGNATURE_SIZE` (65,536) bytes, and `maxSize` must be a positive
  safe integer of at most `MAX_PDF_SIZE` (250 MiB); anything else rejects
  with `INVALID_ARGUMENT` before any allocation, PDF parsing, or TSA
  request. The PDF ceiling is now enforced at every entry
  (`timestampPdf`, `TimestampSession`, `extractTimestamps`,
  `verifyPdfTimestamps`, archive discovery, archive renewal) instead of
  only the one-call path, and `TimestampSession`/`extractTimestamps`
  accept a `maxSize` override. Formerly accepted larger overrides and
  over-ceiling extract/archive inputs now fail loudly; see MIGRATION.md.
- **Behavior (placeholder retry, C06):** placeholder exhaustion now throws
  the typed `PlaceholderTooSmallError` (still `PDF_ERROR`-coded with the
  historical message plus `requiredSignatureSize`), and the `timestampPdf`
  retry loop matches on that type instead of the message text, so an
  unrelated error that merely mentions the placeholder no longer triggers
  another TSA request. Automatic growth is capped at 65,536 bytes: the
  loop never repeats an identical too-small reservation and never issues
  another TSA request once the cap is reached.
- **Behavior (revocation verdict containment, C01/C06):** advanced
  `ValidationSession` results now carry `revocationStatus: "good" |
"revoked" | "unknown"` (also exported as the `RevocationStatus` type),
  and `isValid` is a deprecated alias for `revocationStatus === "good"`.
  Missing endpoints/issuers, outages, malformed responses, and
  unauthenticated (including forged) OCSP/CRL evidence all yield
  "unknown" with `isValid` false; most of these cases previously
  returned `isValid` true. Both authenticated evaluators have landed
  since (OCSP, then CRL); there is no compatibility switch to restore
  the old `true`. The
  `preferOCSP: false` order now falls back to OCSP after CRL instead of
  never trying OCSP. The one-call signing path is unaffected: it never
  consumed these verdicts and still signs with partial LTV plus
  diagnostics when optional collection fails. See MIGRATION.md.
- **Behavior (verified issuers and byte identity, C01/C03/C05):** advanced
  `ValidationSession` OCSP requests are now built only with a verified
  issuer: an explicitly supplied issuer must have issued the target (name
  match plus target signature verification), and `queueChain` stores
  candidate issuers that are narrowed (names/AKI/SKI) and
  signature-verified at use instead of trusting the first name match.
  Unverifiable issuers yield "unknown" with an issuer diagnostic and no
  OCSP fetch; the target itself is never its own issuer.
  `getResultForCert` and `exportLTVData` now use exact certificate and
  artifact bytes instead of serial strings and length-plus-64-byte-prefix
  fingerprints, so serial twins under different issuers resolve to their
  own results and same-length same-prefix evidence with different tails
  is all retained. `InMemoryValidationCache` now keys OCSP entries by the
  full request bytes scoped by exact URL, copies bytes on insertion and
  retrieval, and honors retention (300,000 ms), entry (256), and byte
  (20 MiB) limits with oldest-first eviction, tunable via the new
  `InMemoryValidationCacheOptions`; oversized single entries are not
  cached. Cached bytes are revalidated on use and refetched once after
  rejection. See MIGRATION.md.
- **Behavior (AIA issuer gating, C01/C03):** `completeLTVData` chain
  building now only accepts a fetched certificate that actually issued
  its target -- fetched bytes with a non-matching subject name or a
  non-verifying key are skipped with a diagnostic error instead of
  joining the chain -- and tracks collected certificates by exact bytes
  rather than serials, so same-serial distinct issuers are now both
  retained and same-serial legitimate issuers are no longer skipped for
  OCSP collection. The embedded ContentInfo bytes remain exactly the
  accepted token bytes plus reservation zero padding; see MIGRATION.md.
- **Behavior (authenticated OCSP evidence, C01/C06):** advanced
  `ValidationSession` now authenticates OCSP responses instead of
  reporting "unknown" for every certificate. A response yields "good"
  or "revoked" only when it is signed by the verified issuer (no
  embedded responder certificate needed) or an authorized delegate
  (directly issued, `id-kp-OCSPSigning` EKU, `digitalSignature` key
  usage when present, live at the check date, and carrying
  `id-pkix-ocsp-nocheck`; delegates without nocheck are an unsupported
  policy and stay "unknown"), answers the exact request CertID and
  nonce, and is fresh at the check date. Wrong signers, CertID/nonce
  mismatches, conflicting matches, stale or future-dated times, and
  unauthorized responders yield "unknown" with a diagnostic; `isValid`
  stays true only for authenticated "good". Fetched bytes are still
  collected into `sources`, `ocspResponses`, and `exportLTVData` even
  when strict evaluation stays unknown, and the one-call signing path
  is unchanged (LTV collection stays structural). CRL evidence is
  authenticated too; see the next entry. See MIGRATION.md.
- **Behavior (OCSP request nonce, C06):** OCSP requests now serialize a
  fresh random 32-byte nonce inside `requestExtensions` (previously the
  nonce was assigned to a pkijs field that never reached the wire, so
  consecutive requests were byte-identical), and strict validation
  requires an exact echo. Responders that drop or rewrite the nonce
  yield "unknown"; pass the new `includeOCSPNonce: false` session
  option for nonce-free requests. Fresh-nonce requests normally miss
  the OCSP cache now. See MIGRATION.md.
- **Behavior (session OCSP policy options, C01):** `ValidationSession`
  accepts new optional `checkDate` (default: when `validateAll()`
  runs), `clockSkewMs` (default: 300,000, i.e. 5 minutes), and
  `maxAgeWithoutNextUpdateMs` (default: 604,800,000, i.e. 7 days)
  options governing OCSP freshness; invalid values reject with
  `INVALID_ARGUMENT`. A certificate with no OCSP responder URL and no
  CRL distribution points now records one "No revocation endpoints
  attempted" diagnostic in `errors` instead of succeeding silently.
- **Behavior (strict OCSP profile hardening):** advanced OCSP validation
  now rejects unsupported critical extensions (any critical extension
  besides the nonce echo in responseExtensions, and besides key usage
  / EKU / nocheck on the selected delegate; no SingleResponse
  extension is processed, so any critical single extension fails
  closed), requires
  complete TBS consumption on the request, response, and selected
  delegate certificate TBS (extra or duplicated TBS members yield
  "unknown"), plus explicit Name/RDN/AttributeTypeAndValue grammar for
  the delegate issuer/subject and responderID names that pkijs retains
  verbatim (a malformed responder name matches nothing; an empty RDN
  SET fails while an entirely empty Name passes), enforces v1-only
  request and response versions, requires exactly one NULL-valued nocheck and a
  clean id-kp-OCSPSigning EKU, requires canonical DER extension payloads
  (nonce, key usage with zeroed padding bits, EKU) with complete
  consumption, requires canonical DER OBJECT IDENTIFIER contents
  (nonempty, terminated, minimal base-128) in every EKU member and
  Name attribute type, rejects empty extension OIDs (extnID) in
  response, SingleResponse, and delegate-certificate extension lists,
  requires X.509 v3 for the selected
  delegate, requires the delegate inner/outer signature algorithms to
  agree and suit the issuer key family (RSA/ECDSA families only,
  RSA-PSS unsupported), requires primitive octet-aligned signature BIT
  STRINGs with canonical two-INTEGER ECDSA payloads on both the
  response and the delegate certificate, requires strict delegate
  public-key encodings (RSA parameters NULL-or-absent with a canonical
  two-INTEGER key payload, EC parameters exactly the named-curve OID),
  rejects inverted delegate validity intervals before skew is applied,
  falls through from a non-verifying
  issuer to matching embedded delegates, and checks the declared
  signature algorithm against the responder key (RSA/ECDSA families
  only, RSA-PSS unsupported, ECDSA parameters must be absent) before
  verifying. Responses outside this narrowed profile yield "unknown"
  with a diagnostic instead of a decisive verdict; see MIGRATION.md.
- **Behavior (authenticated CRL evidence, C01/C06):** advanced
  `ValidationSession` now authenticates CRLs instead of reporting
  "unknown" for every certificate. A CRL yields "good" or "revoked"
  only when it is a complete CRL issued directly by the verified
  issuer key, in scope for the certificate distribution point, and
  fresh at the check date (a CRL without nextUpdate fails closed as
  unbounded freshness). Wrong keys, forged signatures, stale/future
  dates, missing cRLSign key usage, unknown critical extensions,
  scope mismatches, and indirect/partitioned/delta CRLs yield
  "unknown" with a diagnostic; `isValid` stays true only for
  authenticated "good". Serials compare by exact numeric identity
  (no float extraction, no -128/128 conflation), entry scope follows
  the complete certificateIssuer grammar (same-issuer accepted,
  foreign/malformed fails the CRL -- no per-entry skip), entry
  processing is whole-CRL (critical faults on any entry fail closed,
  duplicate serials reject), cRLIssuer-bearing distribution points
  are out of scope per RFC 5280 6.3.3(b)(1), nested explicit
  wrappers must prove complete (single-Name directoryNames,
  single-choice distributionPoint fields with ordered unique
  members, otherName/x400Address/ediPartyName outside the profile),
  authority key identifiers need ordered unique [0]/[1]/[2] members
  with a complete authorityCertIssuer under the same name profile,
  removeFromCRL and undefined reason values fail the
  complete-CRL profile (hold stays revoked), invalidity dates need
  canonical UTC-seconds grammar, and the issuer SPKI is gated before
  use; delta CRLs are explicitly deferred (never complete; base/delta
  merging is future work with follow-up criteria in MIGRATION.md).
  Fetching needs only the leaf distribution point,
  so CRL bytes are still collected into `sources`, `crls`, and
  `exportLTVData` even when strict evaluation stays unknown -- and
  even when no issuer can validate them -- while issuer resolution
  failure stops the URL loop after the first fetch. The one-call
  signing path is unchanged (LTV collection stays structural). See
  MIGRATION.md.
- **Behavior (historical chain validation, C05):** `verifyTimestamp`
  and `verifyPdfTimestamps` accept
  `VerificationOptions.chainValidationTime` (`"current"` default,
  `"genTime"`, or a finite `Date`), and `TrustStore` gains the
  optional `verifyChainAtTime(chain, checkDate)` capability
  (implemented by `SimpleTrustStore`). Explicit historical requests
  validate `chain[0]` as of the carried date and fail with
  `INVALID_ARGUMENT` -- surfaced as `verified: false` with the new
  `verificationErrorCode` field -- against stores without the
  capability or with a non-finite date, instead of silently
  validating at the wrong date. Historical path validity alone
  establishes neither historical revocation nor archival
  qualification; see MIGRATION.md.
- **Behavior (revocation instants evaluated):** strict OCSP and CRL
  evaluation now check the revocation instant itself: a revoked
  verdict additionally requires a finite `revocationTime` /
  `revocationDate` no later than `thisUpdate` plus skew (inclusive
  boundary). Responses listing a later instant yield "unknown" with
  a diagnostic instead of "revoked". This closes the documented
  T06/T07 deferral; see MIGRATION.md.
- **Behavior (trust-anchor and chain DER consumption):**
  `SimpleTrustStore.addCertificate` and `verifyChain` /
  `verifyChainAtTime` now reject DER inputs with trailing garbage
  (or unparseable framing) with `INVALID_RESPONSE` instead of
  silently accepting the leading value (anchors) or surfacing a raw
  schema error (chain inputs); undecodable content (e.g. corrupted
  GeneralizedTime) is likewise coded now. `pkijs.Certificate` objects
  are unaffected. BER framing tolerance (indefinite/non-minimal/
  shortened outer lengths still pin) is unchanged; see MIGRATION.md.
- **Behavior (request digest lengths, R19):**
  `createTimestampRequestFromHash` now rejects a precomputed digest
  whose length does not match the hash algorithm (32/48/64 bytes for
  SHA-256/384/512) with `INVALID_ARGUMENT` before serializing,
  measuring offset views by the view. `createTimestampRequest` is
  unaffected. See MIGRATION.md.
- **Behavior (TSTInfo profile, R19/S19):** the strict token parser now
  requires TSTInfo version 1, rejects unsupported critical extensions
  (none are supported; non-critical unknown extensions stay accepted),
  and requires message-imprint digest parameters to be absent or NULL
  per RFC 5754. Violating tokens fail with `MALFORMED_RESPONSE`
  instead of parsing. See MIGRATION.md.
- **Behavior (deterministic parser rejection, R9/0x18):** decode
  failures that surfaced a raw `Error` (corrupted GeneralizedTime,
  schema mismatch) are now coded `TimestampError`s on every parse
  path, and `TimeStampedData` schema failures reject with a stable
  `INVALID_RESPONSE` message (the original failure is retained as
  `cause`). A `TimeStampedData` version that is not an INTEGER now
  rejects instead of parsing as undefined, and malformed
  `otherMetaData` attributes are skipped instead of crashing or
  coercing. DER-budget exhaustion now cites the enforced allowance
  instead of always citing the 1M default. See MIGRATION.md.

- **Preserve LTV collection diagnostics (item 1):** the one-call
  `timestampPdf` result now carries `ltvErrors?: string[]`, present
  only when collection ran and reported errors;
  `TimestampSession.getLTVErrors()` returns a copy of the latest
  embed's diagnostics (reset on every new embed attempt and on
  dispose); `archiveTimestamp` combines its own and the final
  timestamp's `ltvErrors`. Collection stays best-effort. Caller
  `revocationData` remains silently ignored when `enableLTV` is
  `false` (now documented).
- **Machine-readable verification codes (item 5):** every
  `verified: false` result now sets the adopted
  `verificationErrorCode` (`VERIFICATION_FAILED` for token, trust,
  profile, hash, and budget failures; `INVALID_ARGUMENT` for
  unsupported `verifyChainAtTime`/non-finite dates; `PDF_ERROR` for
  unbuildable signature indexes; escaping `TimestampError`s keep
  their code). A store that throws `INVALID_ARGUMENT` from
  `verifyChain` now escapes archive renewal instead of degrading to
  a warning. See MIGRATION.md.
- **Cause redaction completion (item 4):** error-cause URL redaction
  is now case-insensitive, consumes complete URL spans, removes
  quoted query tails, and resolves cyclic causes to sanitized
  copies. LTV diagnostics and debug logs that echo AIA/OCSP/CRL
  URLs, and the verbose CLI `TSA:` line, now render origin plus
  path only.
- **Plain-HTTP warning (S18):** `sendTimestampRequest` logs one
  warning per operation when the TSA URL uses plain HTTP, with the
  URL redacted to origin plus path. Loopback targets (`localhost`,
  `*.localhost`, 127.0.0.0/8, `::1`) are exempt; private-network
  addresses still warn.
- **Await CLI actions (R5):** the CLI entry now awaits async
  actions via `program.parseAsync().catch(...)`, so an action
  rejection that escapes every command catch exits 1 with a clean
  `Error:` line instead of crashing with an unhandled rejection.
- **Docs/examples:** README verify examples note the secure verify
  defaults and `verificationErrorCode`; the LTV fetcher example
  shows the runnable adapters wiring (exercised by the test suite);
  encrypted-PDF handling documents the `PDF_ERROR` default and the
  `ignoreEncryption` opt-in; `timestampPdf` `@throws` and
  `revocationData`-when-disabled behavior are documented.

### Fixed

- **Reliability (transport cleanup and deadlines):** rejected-body
  cleanup is now fire-and-observe, so a never-settling or rejecting
  `cancel()` can neither hang the caller past abort/deadline nor
  corrupt the verdict, and declared-oversized bodies are released too.
  Caller cancellation now preempts terminal discards, validation (both
  return and throw paths), and the backoff-to-dispatch boundary, so no
  new fetch starts after abort and no cancelled call records success.
  An absolute per-attempt deadline is now checked around body progress
  and synchronous validation, so responses completing after the
  deadline report `TIMEOUT` through the normal retry/accounting policy
  even when timer callbacks cannot run in time.

- **Security (trust-target binding):** `TrustStore.verifyChain(chain)` now
  verifies `chain[0]` as the trust target; every other entry is an
  untrusted path-building candidate. Previously the underlying path engine
  selected its own leaf, so an untrusted signer accompanied by an unrelated
  trusted intermediate in the CMS certificate bag could verify as trusted.
  `verifyTimestamp`/`verifyPdfTimestamps` with a custom trust store now
  reject such tokens with "Certificate chain not trusted". Callers that
  relied on the old order-dependent behavior must place the selected signer
  first; see MIGRATION.md.

- **Security (DER/PDF resource bounds):** the canonical DER validator is
  now iterative with a 64-level nesting limit and a 1,000,000-node budget
  enforced before any recursive decoder runs, so hostile values fail with
  `INVALID_RESPONSE` instead of an uncategorized `RangeError`. The PDF
  embed primitive now validates `Contents` delimiters, even hex
  reservation length, ByteRange-hole consistency, and in-bounds offsets
  before writing, so a malformed `PreparedPDF` fails with `PDF_ERROR`
  instead of silently truncating the token.
- **Security (CRL evidence reads):** `parseCRLInfo` now reads
  `crlExtensions.extensions` (the pkijs v3 `Extensions` object) instead
  of iterating `crlExtensions` as an array, so delta CRLs are detected
  via the DeltaCRLIndicator extension instead of always reporting
  non-delta; it also reports a new additive `parsed` flag separating
  malformed input from a parsed complete non-delta CRL. The session CRL
  scan now reads `revokedCertificates` (previously the nonexistent
  `revokedCertificateEntries`, so listed serials were never found) with
  leading-zero-tolerant serial comparison. Neither repair produces a
  verdict on its own: unauthenticated evidence still yields "unknown".
- **Security (pre-embed signer validity at genTime, C05):**
  `timestampPdf` and `TimestampSession.embedTimestampToken` now reject
  tokens whose SID-selected signer certificate was expired, not yet
  valid, or carried unparseable validity dates at the token `genTime`,
  with `VERIFICATION_FAILED` ("... was not valid at genTime").
  Previously only the post-embed `verifyTimestamp` default (opt-outable
  via `requireCertValidAtGenTime: false`) enforced the window, so such
  tokens embedded successfully. The pre-embed gate compares against
  `genTime`, never the current wall-clock time: a token whose signer
  has lapsed since issuance still embeds, and the embedded ContentInfo
  bytes remain exactly the accepted token bytes plus reservation zero
  padding. There is no opt-out for the pre-embed check; see
  MIGRATION.md.

## [0.2.2] - 2026-09-07

Release tooling and dependency refresh. **Node.js >=22.12.0 is now required**
for both the library and CLI; Node.js 20 is no longer supported.

### Fixed

- Updated the build-tool esbuild dependency to 0.28.2, removing the affected
  version reported by GHSA-g7r4-m6w7-qqqr.
- Kept all CodeQL steps on 4.37.9 and grouped future Dependabot updates to
  prevent mixed-version initialization and analysis failures.
- Packed-consumer tests now use pnpm 12's workspace override so the CLI and
  consumer both load the supplied core tarball. Unpublished releases can be
  tested before publishing, and a resolution check rejects a registry core
  substituted for the candidate artifact.

### Changed

- Refreshed dependencies and development tools, including Commander 15,
  pnpm 12, TypeScript 7, and the pinned PDF validation tools.
- Updated CI coverage to Node.js 22, 24, and 26, pinned GitHub Actions to
  immutable commits, and made the dependency audit blocking.
- Added independent timestamp verification with verifiedby to the offline
  PAdES conformance checks.

## [0.2.1] - 2026-08-30

Patch release: macOS Preview/Quick Look compatibility fix for timestamped
output. No API changes.

### Fixed

- PDFs timestamped from inputs that use cross-reference streams (the modern
  default) failed to open in macOS Preview/Quick Look and strict Ghostscript,
  because incremental updates always appended classic xref tables. Incremental
  sections now use a cross-reference stream whenever the input contains one,
  and a classic xref table for pure classic-table inputs. The `/DocTimeStamp`
  signature dictionary is serialized and written as a pre-rendered object so
  neither incremental writer can compress it into an object stream (reported
  in #63; regression harness in #65). Note that files already produced by
  0.2.0 from cross-reference-stream inputs stay unopenable in macOS Preview
  and are not repaired by re-timestamping them; regenerate them by
  timestamping the original input again.

## [0.2.0] - 2026-08-28

This release combines security hardening, an API redesign with stricter defaults,
and PDF timestamp interoperability fixes. See
[MIGRATION.md](./MIGRATION.md) for diff-level upgrade guidance from 0.1.x.
**The basic `timestampPdf({ pdf, tsa })` call signature is unchanged**; the
verify / extract path gain stricter defaults and several new opt-in checks.

### Added

- `verifyPdfTimestamps(pdfBytes, options)` -- extract + verify in one call.
- `archiveTimestamp` for RFC 3161 document-timestamp renewal (replaces
  `timestampPdfLTA`; old name kept as a `@deprecated` alias). It verifies
  recognized document timestamps, merges global DSS candidate material, and
  adds a new document timestamp. It is not a general PAdES-LTA upgrader or an
  indefinite-validity guarantee, and it never creates VRI automatically.
  `ArchiveTimestampOptions extends TimestampOptions`, so every applicable
  `TimestampOptions` field
  (`signatureFieldName`, `signatureSize`, `ignoreEncryption`, `reason`,
  `location`, `contactInfo`, `omitModificationTime`, `maxSize`,
  `optimizePlaceholder`, `rejectOnRevocationWarning`) is forwarded to the
  inner `timestampPdf` call. `enableLTV` is accepted but forced to `false`
  because archive owns the DSS update (and warns when it was explicitly
  `true`); `revocationData` is merged as caller-responsible candidate material
  into that archive-owned DSS update. New `strictExistingVerification: true` throws
  on the first failing in-PDF timestamp; default is to warn via
  `getLogger().warn`. New `existingTimestampVerifyOptions?:
VerificationOptions` lets callers add a `trustStore` or opt out of the
  default timestamping-EKU and certificate-validity checks when required by
  caller policy.
- `getDefaultTrustStore()` scaffolding (curated root CA bundle to follow).
  Throws `TimestampError(STATE_ERROR, ...)` while the bundled root list is
  empty (current state); see `MIGRATION.md` for the three correct
  migrations.
- `VerificationOptions.requireTimestampingEKU` (default `true`) -- enforce
  `id-kp-timeStamping` (RFC 3161 §2.3) on the signing cert. Closes G1.
- `VerificationOptions.requireCertValidAtGenTime` (default `true`) --
  enforce signing cert validity at the timestamp's `genTime`. Closes G2.
- `VerificationOptions.trustStore` accepts `TrustStore | null` so the
  documented `{ trustStore: null }` opt-out typechecks.
- `TimestampOptions.rejectOnRevocationWarning` -- retained as a deprecated
  no-op for source compatibility; TSA statuses 4/5 are always fatal.
- `TimestampResult.tsaRevocationWarning` -- retained as a deprecated field
  that is never set because TSA statuses 4/5 are always fatal.
- `TimestampOptions.ignoreEncryption`, `TimestampSessionOptions.ignoreEncryption`,
  `ExtractOptions` -- control PDF-encryption handling.
- `TimestampInfo.nonce` -- populated from the TSTInfo nonce when present.
- `TimestampRequestOptions` type; `createTimestampRequestFromHash` exported
  from main entry.
- `TimestampErrorCode.MALFORMED_RESPONSE` -- distinguishes "outer parse
  failed, raw-token fallback OK" from "parsed but inner structure broken,
  must not silently embed". Callers that switch on `code` should add a
  case for this.
- New error codes `STATE_ERROR` and `INVALID_ARGUMENT` (replace misplaced
  `PDF_ERROR` and `TSA_ERROR` use, respectively).
- `pdf-rfc3161/internals` subpath for low-level PDF/PKI helpers (main
  `.d.ts` is about 40% smaller: ~41 KB -> ~24 KB).
- `addVRIForSignature(pdf, { fieldName }, { validationData })` for explicit,
  field-bound VRI updates. The legacy VRI wrappers remain available only as
  deprecated compatibility calls.
- `MIGRATION.md` covering 0.1.x -> 0.2.0.
- Production checklist + Command-line interface sections in README; API
  tables list the new fields.
- CLI verify flags `--strict-ess`, `--trust-store`, `--no-require-eku`,
  `--no-require-validity`; timestamp flags
  `--reject-on-revocation-warning` (deprecated no-op), `--ignore-encryption`,
  `--no-ltv`; archive `--no-update` (now wired correctly).
- `docs/maintain-trust-store.md` for curating the bundled root list.
- `pdf/internals.ts` (`restoreLargestObjectNumber`) and `utils/pdf-date.ts`
  (PDF date parser) -- both extracted from duplicated inline workarounds.
- Project hygiene: `SECURITY.md`, `.nvmrc`, `.editorconfig`, CODEOWNERS,
  PR/issue templates, Dependabot, CI matrix + Codecov, bundle-size guard,
  changesets-based automated release.
- `bugs` URL in package metadata for both `pdf-rfc3161` and
  `pdf-rfc3161-cli`.
- Security guidance, release checks, and regression coverage for the stricter API.

### Changed

- `timestampPdf({ enableLTV })` defaults to `true` (matches
  `TimestampSession`). Pass `enableLTV: false` to opt out.
- `verifyTimestamp` enforces `requireTimestampingEKU` and
  `requireCertValidAtGenTime` by default. Opt out per-call to verify legacy
  tokens.
- `createTimestampRequest` / `createTimestampRequestFromHash` take a focused
  `TimestampRequestOptions` (`{ hashAlgorithm, policy, requestCertificate }`)
  instead of a URL-less `TSAConfig`. Network options belong on
  `sendTimestampRequest`.
- `timestampPdfMultiple` forwards every `TimestampOptions` field per-TSA.
- A successful `ParsedTimestampResponse` has a granted status and non-optional
  `token` and `info`.
- **H1** TSA response nonce verified against the request nonce (replay
  defence per RFC 3161 §2.4.2).
- **H2** `verifyTimestamp` rejects SignedData whose `eContentType` is not
  `id-ct-TSTInfo`.
- **H4** AIA / OCSP / CRL / TSA URLs validated against a strict allowlist
  (no loopback, RFC 1918, link-local, CGN, IPv4-mapped IPv6 private, etc.).
- **H5** Per-client response-size caps prevent OOM on malicious responses.
- `TimestampSession.embedTimestampToken` pre-detects TSR vs raw-CMS-token
  shape via outer ASN.1 inspection; nonce/digest validation failures are
  no longer silently swallowed.
- New document timestamps use `/Type /DocTimeStamp` with `/SubFilter
/ETSI.RFC3161` while retaining `/FT /Sig` on the AcroForm field. The
  placeholder revision uses the classic incremental writer and preserves the
  original PDF bytes as an exact prefix.
- `/M`, `Reason`, `Location`, and `ContactInfo` are omitted by default;
  explicit metadata remains a compatibility opt-in. Requested signature field
  names receive deterministic suffixes rather than overwriting existing form
  fields or widgets.
- `addVRIForSignature` derives its uppercase SHA-1 key from the selected
  field's complete decoded, padded `/Contents` bytes. DSS updates preserve
  existing global arrays, VRI entries, and unknown DSS keys; VRI references
  share the global DSS validation streams.
- The request-bound validation gate is mandatory immediately before every
  embed, and the raw PDF embed primitive is no longer public.
- `tryExtractStatusFromASN1` walks the asn1js `valueBlock.value` structure
  correctly and returns `null` for non-PKIStatusInfo shapes (no more
  sentinel "granted" for arbitrary ASN.1 input).
- **M1** OCSP and CRL circuit breakers now `recordFailure()` after retry
  exhaustion.
- **M2** `ValidationSession.exportLTVData()` returns the OCSP / CRL bytes
  actually fetched.
- **M5** `pdf/archive.ts` warnings flow through `getLogger()` instead of
  `console.warn`.
- **M6** `.changeset/config.json` access flipped to `public`.
- All `throw new Error(...)` in user-facing paths converted to
  `TimestampError` with the proper code.
- `TimestampSession.dispose()` uses an explicit `disposed` flag; mid-session
  dispose between `createTimestampRequest` and `embedTimestampToken`
  reliably throws `STATE_ERROR`.
- ESM build's `globalThis.crypto` polyfill is functional via lazy
  `await import("node:crypto")` (`ensureWebCrypto()`). The previous
  `require("node:crypto")` was transformed by tsup to `__require("crypto")`,
  which threw silently in ESM bundles.
- CJS consumers receive correct `.d.cts` types via the dual-condition
  `exports` map. Verified clean against `arethetypeswrong`.
- Network-touching unit tests use `vi.useFakeTimers()`; full unit suite
  wall-clock significantly improved.
- Coverage instrumentation fixed (absolute paths through alias boundary).
- **L1** Real CRL Number / Delta CRL Indicator parsing.
- **L3** New `toArrayBuffer` helper replaces 24 `.slice().buffer` defensive
  copies.
- **L4** Shared `fetchBytesWithRetry` helper unifies the cert / OCSP / CRL
  / TSA / DefaultFetcher retry-loop bodies.
- **L5** PDF strings (`reason`, `location`, `contactInfo`) length-capped to
  2048 chars; reject embedded NUL.
- Performance: precomputed lookup tables for `bytesToHex` / `hexToBytes`;
  O(N^2) to O(N) issuer lookup in LTV chain building; archive renewal
  verification reuse.

### Breaking

- `createTimestampRequest()` / `createTimestampRequestFromHash()` return
  `{ request: Uint8Array; nonce: Uint8Array }` instead of `Uint8Array`.
  Required for H1.
- `createTimestampRequest` / `createTimestampRequestFromHash` argument
  shape changed from URL-less `TSAConfig` to `TimestampRequestOptions`.
- `extractTimestamps()` (and adjacent extract APIs) default to
  `ignoreEncryption: false`. Pass `{ ignoreEncryption: true }` to keep the
  0.1.4 behaviour.
- `timestampPdfLTA` renamed to `archiveTimestamp` (old name kept as
  `@deprecated` alias).
- `timestampPdf({ enableLTV })` defaults to `true`; pass `false` to opt out.
- `verifyTimestamp` enforces EKU and gen-time validity by default; pass
  `false` per-call to verify legacy tokens.
- `getDefaultTrustStore()` throws `STATE_ERROR` while the bundled root list
  is empty. The previous empty-store-with-warn behaviour was hazardous.
  See `MIGRATION.md`.
- CLI: `verify --require-eku` / `--require-validity` flags (which were CLI
  defaults of `false` overriding library `true`) replaced with positive
  `--no-require-eku` / `--no-require-validity` opt-outs. `--strict-ess` is
  a positive opt-in (library default for `strictESSValidation` is `false`).
- CLI: `timestamp --ltv` (which was a CLI default of `false`) replaced
  with `--no-ltv` opt-out.
- CLI: `archive --no-update` now reads from commander's `update` field
  (previously a silent no-op).
- Deep-import-only: `pdf-rfc3161/internals` no longer re-exports
  `resetCertCircuits`, `resetCRLCircuits`, `resetOCSPCircuits` (these
  mutate process-shared singleton state).

### Removed

- `rfcs/rfc4998` module (`createEvidenceRecord`, `addTimestampToEvidence`,
  `validateEvidenceRecord`, `extractTimestampsFromEvidence`,
  `RFC4998_OIDS`). These were stubs -- `validateEvidenceRecord` returned
  `true` for any ASN.1 SEQUENCE, `extractTimestampsFromEvidence` returned
  `[]` -- and risked being mistaken for real implementations. RFC 4998
  (Evidence Record Syntax) is a standalone archival format unrelated to the
  RFC 3161 document-timestamp renewal provided here. If you need real RFC
  4998, use a dedicated library.
- **BREAKING (deep import only)**: `pdf-rfc3161/rfcs/rfc6211`. The module's
  `validateAlgorithmProtectAttribute` always returned `true` because its
  underlying `getProtectedAlgorithms` was a stub returning `[]`. Real RFC
  8933 algorithm protection is exposed via
  `validateTimestampTokenRFC8933Compliance` from the main entry point.
- Dead exports trimmed: `parseOCSPNonce`, `OCSPNonceInfo`,
  `ValidationResult.ocspStatus`, `CertificateToValidate.purposes`,
  `"TRUSTED"` from `ValidationResult.sources`,
  `ValidationSessionOptions.{timeout, maxRetries, trustStore}`.
- Dropped unused `pvutils` direct dependency (still pulled transitively by
  `pkijs`).

### Fixed

- `rfc5544` parser correctly distinguishes the `metaData` Sequence from the
  `temporalEvidence` Sequence; envelopes carrying only a `dataUri` (no
  embedded data) no longer throw.

### Documentation

- **M3** OCSP-wins revocation priority model documented in
  `validation-session.ts`.
- `types.ts` JSDoc on `requireTimestampingEKU` /
  `requireCertValidAtGenTime` reflects the default-true polarity.
- `TimestampSession` `@example` shows the correct constructor.
- `embed.ts` `@throws` references `preparePdfForTimestamp` correctly.
- README "Flag reference" tables corrected; CLI examples use `npx
pdf-rfc3161-cli`.
- README RFC table: dropped RFC 6211 row; RFC 5544 marked Implemented; RFC
  8933 row added.
- README and migration guidance describe `archiveTimestamp` as RFC 3161
  document-timestamp renewal, not a general PAdES-LTA or indefinite-validity
  claim. They also document the explicit VRI migration, the offline and packed
  artifact gates, manual Acrobat observation protocol, and separate official
  PDF-loader limitations.
- `createTimestampRequestFromHash` JSDoc documents the sync-crypto
  constraint and the `ensureWebCrypto` workaround.
- README setup commands corrected to `pnpm install` + `pnpm --filter
pdf-rfc3161-demo dev`.
- Documented the serverless lifecycle caveat for `CircuitBreakerMap`.
- `CLAUDE.md` known-issues block records that the default trust store remains empty.

### Security

The stricter verification defaults, request/response binding, bounded network
and parser paths, and circuit-breaker protections are described above. The
default chain-validation root bundle remains empty; curating and publishing it
is deferred to a separate release decision.

## [0.1.4] - 2026-01-14

### Fixed

- Fixed OCSP "UNKNOWN" status issues by robust issuer matching (AKI/SKI) and improved compatibility with TSA warnings.

## [0.1.3] - 2026-01-12

### Added

- Demo website for easy testing and visualization
- Improved internal engine (TimestampSession, VRI support, OCSP/CRL handling)

### Changed

- Refactored library structure for better maintainability

## [0.1.2] - 2026-01-10

### Added

- Historical `timestampPdfLTA` archive helper for archival workflows; it is
  now a deprecated alias and is not a general PAdES-LTA conformance guarantee
- Structural validation tests for LTV

### Changed

- Cleaned up API by removing deprecated functions (`timestampPdfWithLTV`, `fetchOCSP`)

## [0.1.1] - 2026-01-09

### Fixed

- LTV PDF fixed implementation (fixed issues where some PDFs could not be opened by some viewers)
- Signature validation (fixed ByteRange calculation and dictionary structure for Adobe validation)

### Added

- Unified `timestampPdf` API with `enableLTV` support
- LTV support in `timestampPdfMultiple`

### Deprecated

- `timestampPdfWithLTV` (use `timestampPdf` with `enableLTV: true`)

## [0.1.0] - 2026-01-07

### Added

- Initial release
- `timestampPdf()` function for adding RFC 3161 timestamps to PDFs
- Support for SHA-256, SHA-384, and SHA-512 hash algorithms
- Initial RFC 3161 PDF timestamp support (later DocTimeStamp dictionary
  metadata corrections are documented in the 0.2.0 section)
- Cloudflare Workers and edge runtime compatibility
- Browser support via Web Crypto API
- TypeScript type definitions
- Low-level API for advanced usage
- Known TSA server constants
