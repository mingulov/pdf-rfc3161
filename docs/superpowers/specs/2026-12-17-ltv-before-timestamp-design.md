# LTV data before the timestamp

## Problem

With LTV enabled (the default), `timestampPdf` appends the DSS after the document
timestamp. Adobe Acrobat then reports the timestamp as invalid ("document modified").
Manual Acrobat checks on 2026-12-17:

| Revisions after the original PDF | Last timestamp in Acrobat |
| --- | --- |
| TS, DSS (0.4.2, `@cantoo/pdf-lib` branch, pyHanko, and mixes of them) | invalid |
| TS, DSS, TS, DSS (last DSS with or without new data) | invalid |
| TS, filled reserved DSS (catalog not rewritten) | invalid |
| TS, rewritten identical catalog | invalid |
| TS, update without changed objects | invalid |
| DSS, TS | valid |
| TS, DSS, TS | both valid |
| TS, TS | both valid |

Acrobat accepts the newest document timestamp only when nothing follows it. ISO 32000-2 and
ETSI EN 319 142-1 allow a later DSS, and pyHanko accepts all these files.

## Approaches

1. **Request twice (chosen).** The TSA chain is known only from a response, so the first
   response supplies it. Collect the LTV data, append the DSS to the original, then
   timestamp that. One visible timestamp, two TSA requests.
2. Close with a second timestamp (TS, DSS, TS). Also two requests, two visible timestamps.
3. LTV off by default. One request, but users silently lose the LTV data.
4. Reserve a DSS and fill it later. One request; rejected by the Acrobat check above.

## Behaviour

- `timestampPdf`, LTV on: sign the original (response 1), collect LTV data from its token,
  append the DSS to the original, sign again (response 2), return the second file.
- The first file is already a complete, validated timestamp. When the TSA cannot be reached
  for the second signing (network error, timeout, open circuit), return the first file
  without `ltvData` and say so in `ltvErrors`. A rejected or invalid second response and a
  DSS update error throw.
- When the second token contains other certificates than the collected ones, report it in
  `ltvErrors`. No further requests.
- Copy the PDF, TSA settings and supplied LTV data before the first request, so both
  signings see the same input.
- The second signing starts with the placeholder size that fitted the first token.
  `optimizePlaceholder` uses the first token for its size, so it adds no request.
- `revocationData`: the caller's data goes into the DSS first; one request. Certificates the
  caller omits stay in the token only.
- `timestampPdfMultiple`: every response but the last one supplies the LTV data that the next
  timestamp covers; only the last TSA is asked twice (N + 1 requests). It also returns
  `ltvErrors`.
- `enableLTV: false`: unchanged, one request. `archiveTimestamp`: already in this order.
- `TimestampSession`: the caller transports one response, so `enableLTV` still appends the
  DSS last. Document it, and how to close the file with a second session.
- CLI: print `ltvErrors` as warnings.

## Not included

A two-response `TimestampSession` flow, caching of chain data, and the demo's manual LTV
panel, which appends the DSS itself.

## Verification

Tests pin the revision order, request counts, fallback, certificate change and placeholder
sizes. Acrobat's rule cannot be tested automatically, so tests require that the last
timestamp covers the whole file; a person checks samples in Acrobat before the release.
