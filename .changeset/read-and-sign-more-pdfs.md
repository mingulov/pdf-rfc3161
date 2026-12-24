---
"pdf-rfc3161": patch
"pdf-rfc3161-cli": patch
---

Timestamps in PDFs exported by Microsoft Word are found again, form PDFs with empty or missing references can be signed again, and large files with several timestamps verify. The CLI `verify` command now exits 1 when a PDF has no timestamp or one that cannot be read, and warns when the PDF was extended after its newest timestamp. A refused request now shows the reason that the TSA gave. The new `inspectPdfTimestamps` also reports timestamps that cannot be read. A reason or location that was changed after signing is no longer shown next to a valid timestamp. See MIGRATION.md.
