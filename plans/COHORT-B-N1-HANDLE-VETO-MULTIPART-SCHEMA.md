# COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA

Two over-triggering `intervening_share_or_grant` false vetoes in `victimIssuedHandle`
(`src/server/kernel/oracles/tenancy-handle-veto.ts`): Cohort B 2-strike N1 (on-wire HE-001, 15/15 hits vetoed) and
distilled v4 `go-equal-rank-peer-write`.

## Defects

- `HV-MP-01` (Cohort B N1): the issuer plane seeds each principal_b hop with its own request free text (`argText`). REST
  multipart args never decode, so that text is the raw wire body, including every `filename=` part's file bytes and the
  boundary delimiter lines. A fixture file that both principals upload (PDF xref offsets such as `0000000063`, a shared
  boundary) then reads as a principal_b-issued handle that principal_a "redeemed". A principal_b download served as
  `application/pdf` (or another binary file media type) did the same through the response body.
- `HV-SK-01` (distilled v4): the key-only redeemer plane `k` matched any issued value, so a principal_b CSV export whose
  header row names a schema field (`amountCents`) vetoed a principal_a write that sent that field as a JSON key, even
  though principal_b's own create declared that key.

## Fix

- Issuer plane only (`issuerArgText`): when `argText` falls back to the raw body of a header-boundary
  `multipart/form-data` envelope with at least one file part, the issuer text is the decoded envelope re-joined
  WITHOUT delimiter lines or file-part bytes. The preamble, every part header (names, filenames), every non-file part
  body and the epilogue stay. Decoded args, an undecodable envelope or a body-inferred boundary strip nothing.
- Issuer plane only (`respToks(..., issuer)`): a response whose single declared media type is `application/pdf` or a
  non-`+xml` image / audio / video / font type contributes no body tokens. The untyped `application/octet-stream` fallback
  stays issued (R3-05 review pin `r305-handle-veto-octet-stream-text-invite-fp`: a plain-text invite file downloaded under it). Its header
  values (for example the `Content-Disposition` filename) stay issued. SVG and other `+xml` types stay text, and a body
  that parsed as JSON stays issued under any label.
- Key plane only (`schemaKeys`): body keys (`bodyPlanes(f)[1]`) that a principal_b-side WRITE sent are skipped from `k`.
  Values, keys principal_b never sent, and keys principal_b named only in a read stay redeemable.
- Redeemer planes are untouched: a handle principal_a sends inside an uploaded file still vetoes. Public-before-issue,
  static-hop and `redeems` classification still use the full response text.

## Pins

- `tests/kernel-handle-veto-multipart-and-schema.test.ts` (<1s, through `evaluateTenancyCanary`):
  - TPs: a shared multipart upload (one or two file parts); a binary file-media download; a principal_b-write JSON key
    matching a CSV header, sent as a JSON key or a probe query key.
  - Rejecting FPs: a JSON-issued token redeemed as a value, as a multipart text part, or inside an uploaded file; a
    principal_b text part beside a file part; a text part equal to a file body; a `Content-Disposition` filename on a
    binary response; an SVG body; a parsed JSON body labelled `application/octet-stream`; a key principal_b never sent;
    a key principal_b named only in a read query.
- `tests/parity/corpus/r305-handle-veto-json-share-and-unsent-key-fp.json` (pin signature
  `tenancy_canary/intervening_share_or_grant`): a JSON-issued workspace code redeemed as a JSON key principal_b never
  sent, beside a principal_b-write schema key, a principal_b file upload and a CSV export. Without the code key the
  same transcript confirms.

## Notes

- A raw body with a bare `%` (a real PDF header `%PDF-`) reads as a malformed percent run in the separate
  `canary_provenance_tainted` reflection stage (`hasReflectionInRequest`) when the upload sits in the transcript. That
  stage is outside this lease; check whether HE-001 hits reach it once this veto clears.
