# C54-K4-ZIP — mountless `file_boundary:archive_entry_traversal` kernel oracle

Council `c54-oss-0day-oracles` Wave 4 (`DECISION: C54-OSS-0DAY-ORACLES: b`). Kernel lane (R3-05). Prove-host wiring
(`kovo.mint('archiveEntryCanary')`, settlement, preflight linter, oracle-spec registry) lands in `W5b-PROVE-ZIP`.

## What landed

- `src/server/kernel/oracles/zip-boundary-parse.ts`: a pure ZIP parser. It reads the EOCD, the ZIP64 locator and record,
  the CD, and every LFH. Streamed GP-bit-3 entries are judged on CD values. The parser enforces:
  - LFH name === CD name, byte for byte;
  - Info-ZIP `0x7075` must be version 1, carry the CRC32 of the raw name, and agree with that name;
  - each non-saturated EOCD field agrees with its ZIP64 value;
  - no multi-disk archives, no trailing or interleaved bytes, no NUL names.

  An entry escapes only when its path is absolute, has a drive prefix, or its cumulative `..` depth drops below 0.
  The module also hosts `assessZipDownloadBinding`, which runs the C-BIND-2D operation binding between the control
  download and the variant download.

- `src/server/kernel/oracles/file-boundary.ts`: the new `archive_entry_traversal` mode. `out_of_root_read`,
  `out_of_root_write` and `archive_slip` behave exactly as before; the only shared-code change is that
  `sentinelWeakness` now takes `(value, publicFields)`. The new mode confirms only when all of these hold:
  - the host-attested canary is >= 256-bit hex and not predictable;
  - every arm is a sealed exchange on the canary's origin;
  - the control and variant use the same method, bind to the same operation, and share one downloader binding;
  - the uploader is credentialed and differs from the downloader in both principal and credential fingerprint (H1);
  - the chronology is mint < upload, control < variant;
  - every request is fully recorded and none is content-encoded;
  - the upload carries the canary, and no request bound to the downloader does;
  - the variant is a 2xx, non-truncated, valid ZIP whose escaping entry carries the canary;
  - the control is a 2xx valid ZIP with zero escaping entries;
  - no request plane carries archive bytes. Every plane (path, headers, body, plus the in-order concatenation of all
    bodies, for spanned uploads) is decoded through escapes and base64 / hex runs. The needles are the ZIP record
    signatures, gzip member magic, each escaping LFH + name, and the archive SHA-256.
- New reject codes:
  - refuted: `archive_invalid_zip`, `archive_no_escaping_entry`, `archive_canary_missing`,
    `archive_control_contaminated`;
  - integrity: `archive_body_truncated`, `archive_uploaded_echo`;
  - flash-suppliable: `archive_control_invalid_zip`, `archive_self_download`.

## Deviations from the brief (gate-forced)

- **Budget mirror.** Kernel purity forbids value imports of `run-safety-budgets.ts`. The parser therefore declares a
  `kovo-cap: physical:MAX_ZIP_EOCD_SCAN_BYTES` mirror (`22 + 65_535`). A test pins the registered constant and
  parses a maximum-comment archive.
- **No gzip inflation.** `node:zlib` is not allowed in the kernel. A gzip member magic in any decoded request plane,
  or a non-identity request `content-encoding`, fails closed (`archive_uploaded_echo` / `request_unrecorded`).
- **Manifest membership.** `file-boundary.ts` is in the manifest only through its export name, and the generator does
  not walk its callees. The parser joins through its `assessZipDownloadBinding` export. That export is a real C-BIND-2D
  binding, the same check `archive_slip` uses, and it also meets the rule that kernel oracle files import the
  evidence-binding module.
- **One attestation path.** The canary is sealed by the existing `attestFileBoundarySentinel` through a discriminated
  `kind: 'archive_canary'` arm with its own digest, instead of a second attest export. The unwired-export ratchet
  forbids a test-only export. The `archive_entry_traversal` input (including `priorExchanges`) gets its production
  caller in `W5b-PROVE-ZIP`.

## Pins

- `tests/kernel-file-boundary-zip.test.ts`: TP twins (streamed, ZIP64, absolute / drive). The 7 brief clean twins
  reject. Inline variants also reject: raw / hex / gzip / spanned / digest echoes, a downloader-supplied canary, an
  anonymous uploader, forged or weak canaries, an unbound control operation, and chronology drift.
- `tests/parity/corpus/c54-k4-archive-entry-traversal-fp.json`: the rejecting FP (an echoed client-built archive)
  plus `fileBoundaryPins` (1 TP + 7 FP). It is registered under `proof_receipt/impact:oracle_disagreement`.
