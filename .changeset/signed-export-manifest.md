---
"@usehasp/verify": minor
---

Verify a whole signed export, not only `audit-export.json`. Pass the ZIP (or the directory it was extracted into) and a new manifest check binds every other file in it — the CSV, the FHIR R4 bundle and the AI transcripts — through the signed, RFC 3161-anchored `manifest.json`: a missing, extra or modified file fails, and so does a manifest signed under any key but the tenant's published one. Exported as `readExportPackage()` and `verifyExportPackage()`; the result gains `checks.manifest`.
