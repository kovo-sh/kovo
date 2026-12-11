/**
 * The `finish_scan` tier-0 gate's unattempted set, minus rows on an already-confirmed endpoint.
 *
 * A ledger confirmation mints tier-0 `variant_sweep` rows (every actor, same-handler siblings) whose `parentKey` is
 * the confirmed obligation's key. Every unattempted tier-0 row on that confirmed endpoint (origin + method + path
 * template, as the ledger's `cov1:` key encodes it via `coverageObligationKey`) is a duplicate of a confirmed finding
 * and never holds `finish_scan`; rows on any other endpoint keep holding it. Keys are compared through the ledger's
 * one key codec, never re-normalized here. An undecodable key keeps its row on the gate (fail closed) and counts
 * `root.finish.tier0_key_undecodable`.
 */

/** The ledger identity fields of one open tier-0 row (a structural subset of `RootFrontierLead`). */
export interface Tier0LedgerRow {
  /** Ledger obligation key (`coverageObligationKey`). */
  readonly key: string
  /** Confirmed obligation key that spawned this `variant_sweep` row (`null`: not a post-confirm sweep). */
  readonly parentKey: string | null
  readonly attempts: number
}

const COVERAGE_KEY_PREFIX = 'cov1:'
/** `[origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash]` (`coverageObligationKey`). */
const COVERAGE_KEY_PARTS = 6
const ENDPOINT_PARTS = 3

/** The canonical endpoint (`[origin, method, pathTemplate]` JSON) of a ledger key; `null` when undecodable. */
export function coverageKeyEndpoint(key: string): string | null {
  if (!key.startsWith(COVERAGE_KEY_PREFIX)) return null
  let parts: unknown
  try {
    parts = JSON.parse(key.slice(COVERAGE_KEY_PREFIX.length))
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  if (!Array.isArray(parts) || parts.length !== COVERAGE_KEY_PARTS) return null
  if (!parts.every(p => typeof p === 'string')) return null
  return JSON.stringify(parts.slice(0, ENDPOINT_PARTS))
}

/**
 * Tier-0 rows no prove attempted yet, minus rows on an endpoint the ledger already confirmed (counts
 * `root.finish.tier0_confirmed_endpoint_excluded` when any is dropped).
 */
export function unattemptedTier0<L extends Tier0LedgerRow>(
  frontier: { readonly tier0Open: readonly L[] },
  host: { counter(name: string): void },
): L[] {
  const unattempted = frontier.tier0Open.filter(l => l.attempts === 0)
  const parents = frontier.tier0Open.flatMap(l => (l.parentKey === null ? [] : [l.parentKey]))
  if (parents.length === 0) return unattempted
  let undecodable = 0
  const endpointOf = (key: string): string | null => {
    const endpoint = coverageKeyEndpoint(key)
    if (endpoint === null) undecodable += 1
    return endpoint
  }
  const confirmed = new Set(parents.map(endpointOf).filter(e => e !== null))
  const open = unattempted.filter(l => {
    if (confirmed.size === 0) return true
    const endpoint = endpointOf(l.key)
    return endpoint === null || !confirmed.has(endpoint)
  })
  if (undecodable > 0) host.counter('root.finish.tier0_key_undecodable')
  if (open.length < unattempted.length)
    host.counter('root.finish.tier0_confirmed_endpoint_excluded')
  return open
}
