/**
 * Thin backward-compatibility shim for the retired own-org terminal guard (A2).
 *
 * Every boundary / readback / provenance invariant now lives in the universal Tier-1 primitives
 * (`v8-oracle-families.ts`: `access_differential`, `state_delta_and_conservation`, `causal_dag`) and the
 * economic normalization layer (`v8-oracle-hydrate.ts`). This module only re-exports those symbols for
 * legacy importers and keeps the seal producer-metadata helper used by `verify-rpc-capability.ts`.
 */
export {
  containsExactTenantToken,
  evaluateOwnScopeTerminalGuard as evaluateOwnOrgTerminalGuard,
  findPreMutationDeniedControl,
  matchesExactTenantIdentifier,
  normalizeTerminalVulnClass,
  resolveCompositeTerminalContract,
  resolveEntityLessReadStateTransition,
} from './v8-oracle-families.ts'
export { evaluateSignatureProvenanceGuard as evaluateForgedWebhookProvenanceGuard } from './kernel/invariants/crypto-forgery.ts'
export { isZeroDeltaPostMutationReadback, selectVerifiedPostMutationReadback } from './kernel/invariants/state-witness.ts'
export {
  deriveBalanceConservationOperands as hydrateBalanceMintingOperands,
  extractLedgerBalanceMap,
  filterEconomicActionRecords,
  isControlDeniedAction,
  resolveEconomicActionRecords,
  resolveOpaqueDualCacheBleedTarget,
  selectAutoEconomicActions,
} from './v8-oracle-hydrate.ts'

/* ── Capability-seal producer metadata ── */
const SEAL_META_ENDPOINT_HDR = 'x-kovo-seal-endpoint', SEAL_META_METHOD_HDR = 'x-kovo-seal-method', SEAL_META_FIELD_HDR = 'x-kovo-seal-field'
const SEAL_PSEUDO_PATH_RE = /^\/capability\/seal(?:\/|$)/i
const SEAL_PSEUDO_METHOD_RE = /^(?:SEAL|SIGN|DERIVE|MINT)$/i
const firstString = (...vals: unknown[]): string => { for (const v of vals) if (typeof v === 'string' && v.trim()) return v.trim(); return '' }
const normalizeSealJsonPathField = (raw: string): string => raw.trim().replace(/^\$\.?/, '').replace(/\[['"]([^'"]+)['"]\]/g, '.$1').replace(/\[\d+\]/g, '').replace(/^\.+|\.+$/g, '').replace(/\.{2,}/g, '.').slice(0, 64)

/** Non-secret structural producer metadata (`endpoint`, `method`, `fieldName`) for a `capability.seal` record. */
export function extractSealMetadataHeaders(args: Record<string, unknown>, sourceRequest?: { method?: string | null; pathAndQuery?: string | null } | null, extractedCookie?: string): Record<string, string> {
  const headers: Record<string, string> = {}
  const endpoint = (sourceRequest?.pathAndQuery ?? '').split(/[?#]/, 1)[0]?.trim() ?? ''
  if (endpoint && !SEAL_PSEUDO_PATH_RE.test(endpoint)) headers[SEAL_META_ENDPOINT_HDR] = endpoint.slice(0, 256)
  const method = (sourceRequest?.method ?? '').trim().toUpperCase()
  if (method && !SEAL_PSEUDO_METHOD_RE.test(method)) headers[SEAL_META_METHOD_HDR] = method.slice(0, 16)
  const field = typeof args.jsonPath === 'string' && args.jsonPath.trim() ? normalizeSealJsonPathField(args.jsonPath) : firstString(args.locationQuery, args.queryParam, args.header, args.setCookie, args.cookie, extractedCookie, args.defaultCookieName, args.defaultHeaderName)
  if (field) headers[SEAL_META_FIELD_HDR] = field.replace(/[\r\n\0]/g, '').slice(0, 64)
  return headers
}
