---
"pdf-rfc3161": patch
"pdf-rfc3161-cli": patch
---

Verification with a trust store always finishes, also when two certificates in the timestamp sign each other. A pinned root is accepted when the timestamp also contains a cross-signed copy of it. RFC 5544 envelopes reject metadata keys that are not object identifiers and no longer claim by default that the timestamp covers the metadata.
