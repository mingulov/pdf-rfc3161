---
"pdf-rfc3161": patch
"pdf-rfc3161-cli": patch
---

Timestamps with LTV data (the default) are no longer shown as invalid ("document modified") in Adobe Acrobat. The LTV data is now written before the final timestamp instead of after it. This takes two TSA requests per timestamp; `enableLTV: false` / `--no-ltv`, or your own `revocationData`, needs one. The CLI warns when LTV data could not be embedded. See MIGRATION.md, also for how to repair existing files.
