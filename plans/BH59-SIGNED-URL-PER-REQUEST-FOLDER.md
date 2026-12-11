# BH59 bug hunt: signed-URL key_traversal derives per-request folders structurally (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/support/signed-url-parse.ts` (`extractBucketAndKey`, `ParsedSignedCloudUrl`) and
  `src/server/kernel/support/signed-url-traversal.ts` (`scanKeyTraversalEscapes`). This is a confirmation-kernel change,
  so the R3-05 review lane applies.
- Framing: defensive verification-kernel QA. Bug-hunt 58863afe6, fingerprint
  `src/server/kernel/support/signed-url-parse.ts:extractBucketAndKey:lossy-normalizer-fail-open`.

## Audit IDs

| ID                                 | Surface                                                       | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH59-SIGNED-URL-PER-REQUEST-FOLDER | `extractBucketAndKey` normalizer -> `scanKeyTraversalEscapes` | Parent segments were normalized through an id-shape table (`DYNAMIC_PATH_SEG_RE`: UUID, 16+ hex, 6+ digits, 24+ chars). A fresh per-request random folder outside that table (a default 21-char nanoid) stayed literal. So a safe presign endpoint that writes to `uploads/<random id>/<sanitized name>` re-minted under a new folder for the probe, and `inPrefix` saw a parent_prefix_escape. `verifySignedUrlMintPair` calls the evaluator with no ablation arm, and its `any_component` re-check is satisfied by the separator, so key_traversal confirmed. The same table also hid real escapes. A probe that named a sibling UUID folder was normalized into the control prefix. A benign ablation arm under its own random folder was read as escaped. | The id-shape table and `normalizedParentDir` are deleted. `underControlPrefix` matches the control's parent segments in place against the candidate URL (same host and bucket, at least as deep). A segment that differs counts as the same folder only when neither request names it: the control request does not carry the control segment and the candidate's own request (probe or ablation) does not carry its segment, checked against the raw and decoded carrier. That segment was minted by the server per request. Any segment the input names stays literal, so a steered move into a sibling folder or id is still an escape. A malformed carrier names every segment (fail closed). Ablation URLs are checked against the ablation request carrier. |

## Pins

- Rejecting FP corpus pin (proofReceipt path, `verifySignedUrlMintPair`):
  `tests/parity/corpus/bh59-signed-url-per-request-folder-fp.json`. It confirms on main and rejects after the fix.
  Clean twin: `bh59-signed-url-per-request-folder-escape-twin-tp.json`, an escape from the per-request folder to the
  bucket root.
- Unit pins with clean twins: `tests/signed-url-key-traversal-per-request-folder.test.ts`.
  - FP: the stripped filename re-minted under a new folder, the kept separator under a new folder, and the same with
    an in-prefix ablation arm under its own folder.
  - TP: bucket root, out of the per-request folder into `uploads/`, a key outside `uploads/`, a sibling folder named
    by the input, and an escape with an ablation arm under its own folder. The last one was rejected on main as
    `signed_url_ablation_escaped`.
  - TP: a sibling UUID folder named by the probe input. On main the id-shape table masked this escape.

## Notes

- A random segment that happens to appear as a substring of the request is kept literal. This is the same verdict as
  before the fix, not a new false positive.
- Residual: a server that derives the folder from the filename itself (`uploads/<sanitized name>/…`) puts a segment
  the probe names into the key, so it stays literal and can still look like an escape. Telling that apart needs a
  second benign mint with the same name, which the current `key_traversal` input does not carry.

## R3-05 review (claude-opus-5-5)

- The first cut called a segment "named" if it was a substring of the raw carrier, headers included. A per-request
  header id the server reuses as the folder (an idempotency key, a request id) became literal and confirmed on a sanitized
  filename, where main rejected it. Now a segment is steered only when it is a path component of a request parameter whose
  value differs from the control's. Headers never enter `params`. Pin: `r305-bh59-signed-url-header-id-folder-fp`.
- The wildcard also loosened the ablation in-prefix check. A benign ablation that lands in the same folder as the probe
  (type-routed `docs/` vs `images/`) passed as in-prefix and confirmed, where main rejected it as `signed_url_ablation_escaped`.
  When matching an ablation URL, a segment the probe also lands in is never wildcarded. Unit pin in
  `tests/signed-url-key-traversal-per-request-folder.test.ts`.
- Known FN (fail-closed direction): a differing static root that the probe did not steer is wildcarded, so an
  unsteered move from `uploads/` to another root at the same depth is not counted as an escape.
- Rejection-reason precedence: a probe without a bound traversal input that leaves the control prefix literally still
  reports `signed_url_no_traversal_input` (the R4-C-6 benign multi-folder pin in `tests/r4-proof-kernel.test.ts`),
  even when the moved segment is a per-request folder. This only changes the rejection reason. It never confirms.

## R3-05 independent review (claude-opus-5-5, second pass)

- Audited both kernel files. `normalizedParentDir` and `DYNAMIC_PATH_SEG_RE` have no remaining readers. The ablation
  `ablCarrier` null branch fails closed (`signed_url_ablation_escaped`) and is unreachable after the
  `signed_url_ablation_unusable` gate. `single_param` keeps the steered set to the one differing parameter.
- Probe-side delta vs main: the only new accept path is a differing parent segment that is a path component of the
  probe's own differing parameter and was id-shaped on main. That includes a control that names its own id folder and
  a probe that steers to a sibling id through a traversal construct. This has the same structure as the pinned BLK-P0
  TP (`folder=reports` -> `reports/../invoices`), so it stays an escape. Main's rejection came from the lossy table.
  A trailing control-named trim was tried and reverted because it turned that TP into an FN.
- Near-miss pin: `r305-bh59-signed-url-steered-subdir-under-fresh-folder-fp`. The sanitizer drops only the leading
  traversal construct, so the probe-named directory lands deeper, inside a fresh per-request folder. In-place matching
  must keep it in-prefix. Main confirmed it.
