---
"pdf-rfc3161": patch
---

`extractTimestamps` and `verifyPdfTimestamps` no longer skip valid timestamps as malformed when the original PDF is linearized with cross-reference streams, has stream data directly followed by `endstream`, has a space after the `stream` keyword, or contains an unusable older revision that a later full cross-reference section replaced.
