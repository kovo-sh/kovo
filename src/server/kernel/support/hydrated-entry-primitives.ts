/**
 * DJ-BL4 S1 pure leaf: the hydrated-transcript-entry primitives (own-key JSON readers, path / query splitting, the
 * batch-denial envelope test, the legacy host-window view and host-order comparators) the v8 family oracles and the
 * proof kernel's pre-creation control share. Moved verbatim out of `oracles/family-{1,2,3}.ts` (which re-export them)
 * so a k2 support leaf reads them without importing a k3 oracle module.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { SessionCustodyCarrier } from '../../core/ports/session-custody-port.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import {
  clockArmOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from './host-order.ts'
import {
  ablationCustodyOf,
  creditsClean,
  type CustodyArm,
  type CustodyOf,
} from './session-custody.ts'
import { partReadings } from './decoded-request-plane.ts'
import { evaluateOriginParity } from './v8-family-evidence.ts'

type HEntry = HydratableEntry

export const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/
export const normStr = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim() : ''
export const normKey = (v: string | null | undefined): string => normStr(v).toLowerCase()
export const isOk = isHttp2xx
export const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
export const hasOwnSafe = (obj: object, k: string): boolean =>
  !PROTO_KEY_RE.test(k) && Object.hasOwn(obj, k)
export const ownEntries = (v: unknown): [string, unknown][] =>
  isObj(v) ? Object.entries(v).filter(([k]) => !PROTO_KEY_RE.test(k)) : []
export const ownVal = (obj: Record<string, unknown>, k: string): unknown =>
  hasOwnSafe(obj, k) ? obj[k] : undefined
/** Strict (a broken escape keeps the whole raw text): for a match that credits; a veto reads {@link targetReadings}. */
export const tryDecodeSeg = (s: string): string => {
  if (!s.includes('%')) return s
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
/** Path and query of a target, split at the FIRST `?` (a later `?` is query text, never dropped); fragment cut. */
export const splitPq = (raw: string | null | undefined): [string, string] => {
  const t = (raw ?? '').split('#', 1)[0]!,
    q = t.indexOf('?')
  return q < 0 ? [t, ''] : [t.slice(0, q), t.slice(q + 1)]
}
/**
 * Every reading a server may give a target's path segments (whole, and without `;matrix` params) and query values: for
 * a veto that must find a value the request sent, never for a match that credits.
 */
export function targetReadings(target: string): string[] {
  const [p, q] = splitPq(target)
  return [
    ...p
      .split('/')
      // `&` is escaped first: in a path it is text, never a separator to drop.
      .flatMap(s => [s, ...partReadings(s.replaceAll('&', '%26'), 'literal')])
      .flatMap(r => [r, r.split(';', 1)[0]!]),
    ...new URLSearchParams(q).values(),
    ...q.split('&').flatMap(pair => {
      const eq = pair.indexOf('=')
      return eq < 0 ? [] : partReadings(pair.slice(eq + 1), 'form')
    }),
  ].filter(r => r.trim() !== '')
}
export const stepPq = (e: HEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''
export const uwords = (s: string): ReadonlySet<string> =>
  new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '')] : [w])))
export const B_FALSE =
  'ok success allowed is_allowed authorized is_authorized permitted is_permitted granted is_granted has_access'
export const B_TRUE =
  'denied is_denied access_denied forbidden is_forbidden unauthorized is_unauthorized rejected is_rejected failed is_failed'
export const B_ERR = 'error err error_code err_code error_message err_msg'
const BATCH_FALSE_KEYS = uwords(B_FALSE),
  BATCH_TRUE_KEYS = uwords(B_TRUE),
  BATCH_ERR_KEYS = uwords(B_ERR)
const BATCH_ST_NUM_KEYS = uwords('status status_code http_status code error_code')
const BATCH_ST_STR_KEYS = uwords('status state result outcome reason code error_code http_status')
const BATCH_DENIED_VALS = uwords(
  'denied forbidden unauthorized unauthorised rejected refused failed error not_found blocked disallowed skipped',
)
export function isErrorOrDeniedBatchObj(obj: Record<string, unknown>): boolean {
  const errs = ownVal(obj, 'errors')
  if (Array.isArray(errs) && errs.length > 0) return true
  for (const [k, v] of ownEntries(obj)) {
    const lk = k.trim().toLowerCase()
    if ((BATCH_FALSE_KEYS.has(lk) && v === false) || (BATCH_TRUE_KEYS.has(lk) && v === true))
      return true
    if (BATCH_ERR_KEYS.has(lk) && (v === true || (v !== null && typeof v === 'object'))) return true
    if (BATCH_ERR_KEYS.has(lk) && typeof v === 'string' && v.trim().length > 0) return true
    if (typeof v === 'number' && v >= 400 && v <= 599 && BATCH_ST_NUM_KEYS.has(lk)) return true
    if (typeof v === 'string' && BATCH_ST_STR_KEYS.has(lk)) {
      if (BATCH_DENIED_VALS.has(v.trim().toLowerCase())) return true
    }
  }
  return false
}
const LEGACY_ENTRIES = {
  kind: 'hydratable_entries',
  epoch: Object.freeze({ id: 'v8-family-transcript' }),
  custody: 'legacy_host_window',
} as const
/** One legacy host-window view of `es`, last id wins (`null`: the seal rejects it, e.g. a malformed `seq`). */
export function entriesView(es: Iterable<HEntry>): EvidenceView | null {
  const entries = [...new Map([...es].map(e => [e.exchangeId, e])).values()]
  try {
    return sealLiveEvidenceView({ ...LEGACY_ENTRIES, entries })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
export const refIn = (v: EvidenceView | null, id: string): AttestedExchangeRef | null => {
  const r = v?.ref(id)
  return r && !('kind' in r) ? r : null
}
export const DYNAMIC_SEG_RE =
  /^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}|[a-z]+[_-][\w-]*\d[\w-]*|:id|<scrubbed>)$/i
export type GuardChronoEntry = HEntry &
  SessionCustodyCarrier & {
    origin?: string
    replayAttempt?: string
  }
/**
 * L9-05 K1: clean credit of ablation `ab` for terminal `t`: its own single-arm credit AND the pair's custody, so a stamp
 * only ever removes credit (an `attested_clean` pair whose ablation lacks the legacy flag earns nothing).
 */
export function creditsCleanAblation(ab: CustodyArm, t: CustodyArm, custodyOf: CustodyOf): boolean {
  if (!creditsClean(ab, custodyOf)) return false
  const paired = ablationCustodyOf(ab, t, custodyOf)
  switch (paired) {
    case 'attested_clean':
    case 'legacy_clean':
      return true
    case 'poisoned':
    case 'unattested':
      return false
    default:
      return assertNeverCustody(paired)
  }
}
function assertNeverCustody(value: never): never {
  throw new TypeError(`unknown ablation custody ${String(value)}`)
}
export const finiteNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const ORDER_STEP = Object.freeze({
  arm: '',
  method: 'GET',
  pathAndQuery: '/',
  status: 0,
  actor: {},
})
const sealOrder = (es: Iterable<HEntry>) =>
  entriesView([...es].map(e => ({ ...e, step: ORDER_STEP })))
/**
 * C60-S8b + QA-A1A78DA5D n5 host order (never raw `seq`): two entries order only by host-span causal order
 * (`host-order.ts`: `a` completed strictly before `b` was sent; an overlapping / straddling, malformed or one-sided span
 * never orders) on top of the base custody order: two sequenced entries through `view.order()` under a host clock that
 * never inverts it; a mixed pair (one side unsequenced) or a view the seal rejects never orders; a wholly unsequenced
 * pair keeps the strictly earlier clock. Completion order alone never credits a straddle.
 */
export const hostBefore = (es: Iterable<HEntry>, v = sealOrder(es)) => {
  type Arm = ClockArm & { readonly e: GuardChronoEntry }
  const arm = (e: GuardChronoEntry): Arm => ({ ...clockArmOf(e), e })
  const custody = (a: Arm, b: Arm): boolean => {
    const [ra, rb] = [refIn(v, a.e.exchangeId), refIn(v, b.e.exchangeId)]
    if (!v || !legacyClockBefore(a, b)) return false
    return ra && rb ? v.order(ra, rb) === 'before' : !ra && !rb && !legacyClockBefore(b, a)
  }
  return (a: GuardChronoEntry, b: GuardChronoEntry): boolean =>
    strictlyBeforeByHostOrder(arm(a), arm(b), custody)
}
/** Host clock ascending; a clock tie orders through the view (an unsequenced entry sorts last). */
export const compareChronoAsc = (a: GuardChronoEntry, b: GuardChronoEntry): number => {
  const ts = (e: GuardChronoEntry) =>
    finiteNum(e.timestampMs) ? e.timestampMs : Number.MAX_SAFE_INTEGER
  const v = ts(a) === ts(b) ? sealOrder([a, b]) : null,
    [ra, rb] = [refIn(v, a.exchangeId), refIn(v, b.exchangeId)],
    o = ra && rb ? v!.order(ra, rb) : null
  return (
    ts(a) - ts(b) || (o ? (o === 'before' ? -1 : Number(o === 'after')) : Number(!ra) - Number(!rb))
  )
}
export const originsCompat = (a?: string, b?: string): boolean =>
  evaluateOriginParity({ origin: a }, { origin: b }).ok
