/**
 * B3 public-sibling scope (R3-05 confirmation kernel, `tenancy_canary` publicness veto input): drop from the anchor's
 * response JSON every embedded record the wire proves is per-response page chrome, never a stable relation of the principal_b
 * object, so its audience flags cannot poison the principal_b record's own scope. Credit-only narrowing of the veto input; it
 * never adds a confirmation path and every other gate still runs on the full exchange.
 *
 * A sub-record (a plain object at a non-root, array-free key path of the anchor's response JSON) is volatile only when ALL
 * hold:
 *   - it owns a record id (`recordIdValues`), none of which is the bound principal_b id, and its serialized subtree never
 *     carries the principal_b canary (an ancestor or the principal_b record itself always contains the canary, so neither drops);
 *   - another read of the anchor's exact target (same origin, method, path + query, bound decoded operation, persona and
 *     tenant; a substantive 2xx JSON read) holds, at the same array-free key path, a canary-free record whose ids are
 *     disjoint from the anchor's;
 *   - R3-05 review: host order places that read and the anchor in a mutation-free window (one strictly precedes the other
 *     and no non-read exchange, any principal, may lie between them), so the rotation is per-response, never caused by an
 *     intervening write (an update that re-mints a public share relation under a new id keeps vetoing);
 *   - no recorded request (any exchange: the probe, controls, principal_b's own) names any of those ids
 *     (`requestContainsLiteral`, fail-closed on an unreadable request), so no caller re-pointed the relation.
 * A record that keeps its identity across reads (a parent project, a share grant, a stable public notice) stays in scope
 * and keeps vetoing; so does anything inside an array (positions are not identities) or past the depth bound.
 */
import { safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { normStr } from './tenant-identity.ts'

/**
 * The calling `tenancy_canary` oracle's own record-id and request-literal readers (required, no default), so this k2
 * primitive never imports an oracle.
 */
export interface VolatileRecordReaders {
  /** `rec` holds `id` under one of its own record-id keys. */
  readonly ownsId: (rec: Record<string, unknown>, id: string) => boolean
  /** `fact`'s request names `token` (fail closed: an unreadable request counts as naming it). */
  readonly requestContainsLiteral: (fact: FactExchange, token: string) => boolean
  /** The caller's sealed host-order custody over `exchanges` (`null`: unsealable, nothing ever drops). */
  readonly custody: VolatileRecordCustody | null
}

/** Host-order custody reads (the oracle's sealed fact custody view; structural so no evidence-view edge). */
export interface VolatileRecordCustody {
  /** `a` surely completed before `b` was sent. */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** `x` may have taken effect inside the window `open`..`close` (veto polarity: unordered counts). */
  readonly mayLieIn: (
    x: FactExchange,
    open: FactExchange,
    close: FactExchange,
    cited: readonly FactExchange[],
  ) => boolean
}

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)
/** The non-empty scalar values `rec` holds under its own record-id keys (`id`, `uuid`, `recordId`, ...). */
const recordIdValues = (rec: Rec, ownsId: VolatileRecordReaders['ownsId']): string[] =>
  Object.values(rec).flatMap(v => {
    const t = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : ''
    return t !== '' && ownsId(rec, t) ? [t] : []
  })

/** The plain object at array-free key path `path` of `root`, else null. */
function recordAt(root: unknown, path: readonly string[]): Rec | null {
  let n: unknown = root
  for (const k of path) n = isRec(n) && Object.hasOwn(n, k) ? n[k] : undefined
  return isRec(n) ? n : null
}

/**
 * `anchor` with its volatile embedded records removed from `responseJson` (see the module doc); the same fact object
 * when nothing qualifies (no copy, no field change).
 */
export function withoutVolatileForeignRecords(
  anchor: FactExchange,
  exchanges: readonly FactExchange[],
  victimId: string | null,
  canary: string,
  readers: VolatileRecordReaders,
): FactExchange {
  const root = anchor.responseJson,
    cv = readers.custody
  if (!isRec(root) || victimId === null || cv === null) return anchor
  // R3-05 review: the rotation is witnessed only across a host-ordered window no mutation may lie in.
  const quiet = (e: FactExchange): boolean => {
    const [open, close] = cv.before(anchor, e) ? [anchor, e] : [e, anchor]
    return (
      cv.before(open, close) &&
      exchanges.every(
        x =>
          x.isReadOperation ||
          x.exchangeId === open.exchangeId ||
          x.exchangeId === close.exchangeId ||
          !cv.mayLieIn(x, open, close, []),
      )
    )
  }
  const peers = exchanges.filter(
    e =>
      e.exchangeId !== anchor.exchangeId &&
      e.isReadOperation &&
      e.origin === anchor.origin &&
      e.method === anchor.method &&
      e.pathAndQuery === anchor.pathAndQuery &&
      bindEvidence([operationRequirement(anchor, e)]).bound &&
      normStr(e.actorPersona) === normStr(anchor.actorPersona) &&
      normStr(e.tenant) === normStr(anchor.tenant) &&
      isSubstantiveSuccess(e) &&
      isRec(e.responseJson) &&
      quiet(e),
  )
  if (peers.length === 0) return anchor
  const unaddressed = (id: string): boolean =>
    exchanges.every(e => !readers.requestContainsLiteral(e, id))
  const foreign = (r: Rec): string[] | null => {
    const ids = recordIdValues(r, readers.ownsId)
    return ids.length > 0 && !ids.includes(victimId) && !safeSerialize(r).includes(canary)
      ? ids
      : null
  }
  const volatile = (r: Rec, path: readonly string[]): boolean => {
    const ids = foreign(r)
    return (
      ids !== null &&
      ids.every(unaddressed) &&
      peers.some(p => {
        const other = recordAt(p.responseJson, path),
          theirs = other && foreign(other)
        return !!theirs && theirs.every(unaddressed) && theirs.every(id => !ids.includes(id))
      })
    )
  }
  let dropped = false
  const prune = (r: Rec, path: readonly string[]): Rec =>
    Object.fromEntries(
      Object.entries(r).flatMap(([k, v]): [string, unknown][] => {
        const at = [...path, k]
        // kovo-cap: physical:JSON_WALK_DEPTH — same depth-8 bound as the kernel JSON walks; deeper nodes never drop.
        if (!isRec(v) || at.length > 8) return [[k, v]]
        if (volatile(v, at)) {
          dropped = true
          return []
        }
        return [[k, prune(v, at)]]
      }),
    )
  const pruned = prune(root, [])
  return dropped ? { ...anchor, responseJson: pruned } : anchor
}
