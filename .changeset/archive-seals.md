---
"@usehasp/verify": minor
---

Verify a restore of archived audit history. A signed export package that carries `archive-seals.json` and the sealed objects under `seals/` gains a check: every seal object's hash is the one its timestamp covers, every restored entry is an entry of a listed seal, and each seal's content hash is covered by an RFC 3161 token, through a renewed-token chain (RFC 4998 style) when the authority's certificate would have expired. The result gains `checks.archiveSeals`.
