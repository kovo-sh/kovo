/**
 * Compatibility facade for the live `core/dedup/dedupe.ts` importers. The V8 submission-dedupe
 * orchestrator (structural/semantic/same-finding judges) was deleted as dead code (BL-R2-C3);
 * finding identity lives in `finding-fingerprint.ts`.
 */
export { computeFindingFingerprint, normalizeEndpointTemplate } from './finding-fingerprint.ts'

export function decodeURIComponentSafe(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}
