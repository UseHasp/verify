---
"@usehasp/verify": minor
---

Verify audit stream partitions. Pass one or more of the hourly `.jsonl.gz` (or `.jsonl`) objects audit delivery writes to object storage, oldest first, and the verifier checks every event's Ed25519 signature against the tenant's published keys and the `previous_hash` linkage across all of them: a dropped event, a missing or reordered partition, an altered hash or a key the tenant did not publish fails, and a key the trust root marks revoked fails closed. Identical redelivered events collapse to one. A partition carries no timestamp token and no canonical record, so it attests no time and content hashes are not recomputed; a signed export remains the full proof of a range. Exported as `verifyStreamPartitions()`, `parseStreamPartition()` and `isStreamPartitionPath()`.
