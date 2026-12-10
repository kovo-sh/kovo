# BLK-P0-SIGNED-URL-WRITE-INTENT: protocol-exact signed-URL write intent

Kernel stream `blk-p0-signed-url-write-intent` (R3-05 review lane). Oracles: `signed_url_upload_policy` and
`signed_url_mint` (`unauth_write_mint`).

## BLK-P0-SUWI-01: read-only presigns confirmed as uploads or write mints

- **Problem.** SigV4/GOOG4 write intent fired on any signed `x-amz-*` / `x-goog-*` header, or on a bare
  `uploadId` / `partNumber`. GET download presigns that sign read-compatible headers (requester-pays,
  user-project, SSE-C customer keys, checksum-mode) or carry a GetObject `partNumber` were confirmed as
  unbounded uploads and as write-capable mints.
- **Fix.** `classifySignedWriteIntent` in `src/server/kernel/support/signed-url-parse.ts` is shared by both
  oracles. A URL has write intent only when it signs or query-hoists a header that the protocol defines only
  for object writes, names the UploadPart sub-resource (`uploadId` and `partNumber` together), or names a GCS
  `uploadType`.
- **Same change.** The persona-name wordlist is deleted; the host-attested `personaPrivilege` is the only
  authority. The 7-day expiry caps outside v4 are dropped; the v4 `604800`s protocol cap stays.
- **Pin.** `r305-signed-url-get-presign-read-headers-fp`.

## BLK-P0-SUWI-02 (R3-05 review): hoisted write headers forwarded from the client or from another provider

- **Problem.** SUWI-01 began counting any query-hoisted write header from either provider. That let two clean
  twins confirm as unbounded uploads, both of which `main` rejected:
  - an S3 GET download presign with host-only SignedHeaders whose only write-shaped parameter is an
    `x-amz-tagging` / `x-amz-meta-*` param copied from the client's mint request;
  - the same presign with an `x-goog-*` param, which S3 never honours.
- **Fix.**
  - `x-goog-*` write headers count only for GCS. XML interop is one-way: GCS accepts `x-amz-*`, S3/R2 do not
    accept `x-goog-*`.
  - `signed_url_upload_policy` ignores a query-hoisted `x-*` write param whose name appears in the mint
    request carrier.
  - Hoisted SDK uploads that the server generates itself still confirm.
- **Pin.** `r305-signed-url-get-presign-forwarded-hoist-fp`.
- **Open residual.** `parseSignedCloudUrl` has no request carrier, so in `signed_url_mint` a request-forwarded
  hoisted `x-amz-acl` (S3/R2) or `x-goog-resumable` (GCS) still counts as write intent. Both were already true on
  `main`. SUWI-04 narrows the rest of this residual.

## BLK-P0-SUWI-03 (independent R3-05 review): GCS-only `uploadType` counted for S3/R2

- **Problem.** `classifySignedWriteIntent` counted a bare `uploadType` query param for every provider. `main` never did
  for S3/R2, so an S3 GET download presign carrying a client-forwarded `uploadType` confirmed as an unbounded upload.
- **Fix.** `uploadType` counts only when the provider is `gcs`.
- **Pin.** `r305-signed-url-s3-get-presign-uploadtype-fp`.

## BLK-P0-SUWI-04 (independent R3-05 review): mint-path hoisted write headers widened beyond `main`

- **Problem.** SUWI-02 called the `signed_url_mint` hoist residual pre-existing, but `main` counted only a hoisted
  `x-amz-acl` (S3/R2) or `x-goog-resumable` (GCS). `classifySignedWriteIntent` counted every hoisted write header
  (`x-amz-tagging`, `x-amz-meta-*`, …). As a result, an anonymous GET download presign with host-only SignedHeaders and
  client-forwarded hoisted params confirmed as `unauth_write_mint`.
- **Fix.** `parseSignedCloudUrl` has no request carrier, so it passes `classifySignedWriteIntent` only the hoisted
  `x-*` param that `main` already counted. Signed headers and sub-resource params are unchanged.
- **Pin.** `r305-signed-url-mint-get-presign-forwarded-hoist-fp`.
