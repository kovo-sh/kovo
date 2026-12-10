/**
 * Structural secret-scan ceilings for `core/redact/redact-scan.ts` (the ZDR redaction scanner).
 *
 * - `maxBodyScanBytes`: text prefix scanned for credential shapes (the tail is not scanned).
 * - `defaultMaxMatches` / `defaultMaxCountPerMatch`: distinct fingerprints reported and per-fingerprint occurrence
 *   count when the caller passes no `SecretScanOptions` bound (counting stops, the match is still reported).
 * - `maxScannedMatchLength`: chars of one candidate value fingerprinted.
 * - `maxJsonBodyScanBytes` / `maxJsonNodes` / `maxJsonDepth` / `maxFieldPathLength`: JSON field-path attribution walk;
 *   an oversized body attributes its matches to `body`, and past the node / depth / path bounds the walk stops.
 * - `maxHeaderScanLength`: chars of one header line scanned.
 */
// kovo-cap: physical:REDACT_SCAN_BUDGETS (bytes / chars / JSON nodes / depth of the secret-shape scan)
export const REDACT_SCAN_BUDGETS = Object.freeze({
  maxBodyScanBytes: 2_097_152,
  defaultMaxMatches: 64,
  defaultMaxCountPerMatch: 1_000,
  maxScannedMatchLength: 16_384,
  maxJsonBodyScanBytes: 262_144,
  maxJsonNodes: 4_000,
  maxJsonDepth: 8,
  maxFieldPathLength: 256,
  maxHeaderScanLength: 8_192,
} as const)
