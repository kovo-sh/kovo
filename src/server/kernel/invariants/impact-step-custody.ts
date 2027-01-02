/**
 * C60-1FILE-ORACLE-INVARIANTS: EvidenceView custody for `oracle-invariants.ts` impact steps.
 *
 * - Request bodies: the wire text (`stepRequestBody`: raw text first, a pre-parsed record only when it re-serializes
 *   losslessly) and its one reading. A body lost to a lossy record, or one repeating a JSON key (the record folded one
 *   reading away, BH67 / BH88), is `UNREAD_BODY`: it never classifies, binds or attributes.
 * - Host order: completion order through one sealed legacy host-window view (raw `seq` is never read outside the seal),
 *   plus transcript order for transcripts the view cannot fully place (C60-S10 n5).
 */
import type { HostOrderRelation, OutcomeOracleSealExchange } from '../evidence-view/types.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'

/** The request planes of one impact step, as custody recorded them (read only through `stepRequestBody`). */
export interface StepBody {
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}

/** The request body as the wire carried it (raw text first; a record only when lossless). `''` = none, `null` = lost. */
export const stepBodyText = (step: StepBody): string | null => stepRequestBody({ step })

/** A request body with no single reading (lost to a lossy record, or a repeated JSON key). */
export const UNREAD_BODY: unique symbol = Symbol('unread_request_body')

function bodyReading(step: StepBody, onText: (text: string) => unknown): unknown {
  const text = stepBodyText(step)
  if (text === null || repeatsJsonKey(text)) return UNREAD_BODY
  try {
    return text === '' ? undefined : (JSON.parse(text) as unknown)
  } catch (err) {
    if (err instanceof SyntaxError) return onText(text)
    throw err
  }
}

/** The body's one reading: its JSON, else its text (`undefined` = no body). Lost or a repeated JSON key: `UNREAD_BODY`. */
export const stepBodyJson = (step: StepBody): unknown => bodyReading(step, text => text)

/**
 * The body's JSON fields only (`undefined` = no body, non-JSON text, or an unread body). For JSON-record consumers
 * (field attribution, mass-assignment fields, resource ids, boundary preconditions): a form / text body is never one
 * opaque leaf, so its key names and noise fields never attribute a delta or form a precondition differential (R3-05,
 * H-17 class). A consumer that must tell an unread body apart checks `stepBodyJson(step) === UNREAD_BODY` first.
 */
export function stepBodyFields(step: StepBody): unknown {
  const json = bodyReading(step, () => undefined)
  return json === UNREAD_BODY ? undefined : json
}

/** QA-9F2B16C94 (n5): a readback whose wire text repeats a JSON key has two readings (the host record folds it last-wins,
 *  a first-wins reader sees the other value). Read through the request-body custody, it is unread: it never binds a field. */
export const foldedReadback = (r: { readonly body?: string } | null): boolean =>
  typeof r?.body === 'string' && stepBodyJson({ requestBody: r.body }) === UNREAD_BODY

/** The step fields the order seal takes (`seq` rides the spread into the seal: only the seal reads it). */
export interface OrderStep {
  readonly id: string
  readonly method: string
  readonly pathAndQuery?: string
  readonly status: number | null
  readonly seq?: number
}

/**
 * One host-order domain. `own`: completion order through the sealed view (`'partial'` when only some transcript steps
 * seal: an unplaced step may lie anywhere); `false`: transcript order.
 */
export interface OrderDomain<S extends OrderStep> {
  readonly own: boolean | 'partial'
  readonly placed: (s: S) => boolean
  readonly rel: (a: S, b: S) => HostOrderRelation
}

const STEP_ORDER_EPOCH = Object.freeze({ id: 'impact-step-custody' })

function domainOf<S extends OrderStep, K>(
  own: boolean | 'partial',
  key: (s: S) => K | null,
  cmp: (x: K, y: K) => HostOrderRelation,
): OrderDomain<S> {
  const rel = (x: K | null, y: K | null) => (x === null || y === null ? 'unordered' : cmp(x, y))
  return { own, placed: s => key(s) !== null, rel: (a, b) => rel(key(a), key(b)) }
}

/**
 * Host order by step id (transcript copy first, else the step's own copy). No transcript: own order over `cited`. Every
 * transcript step sealed: own order. Else transcript order, plus partial own order when some transcript step sealed.
 * A step the seal does not admit (unsequenced) is unplaced in the own domain.
 */
export function orderDomains<S extends OrderStep>(
  transcript: readonly S[] | null | undefined,
  cited: readonly S[],
): OrderDomain<S>[] {
  const t = transcript ?? []
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: STEP_ORDER_EPOCH,
    custody: 'legacy_host_window',
    // Order only: the request planes stay out of the view.
    exchanges: [...t, ...cited].map(
      (s, i) =>
        ({
          ...s,
          exchangeId: `s${i}`,
          requestJson: undefined,
          requestBody: undefined,
          pathAndQuery: s.pathAndQuery || '/',
          status: s.status ?? 0,
        }) as OutcomeOracleSealExchange,
    ),
  })
  const refAt = (i: number) => {
    const r = view.ref(`s${i}`)
    return 'kind' in r ? null : r
  }
  const sealed = t.map((_, i) => refAt(i))
  const byId = new Map(t.flatMap((s, i) => (sealed[i] ? [[s.id, sealed[i]] as const] : [])))
  const self = new Map(cited.map((s, i) => [s, refAt(t.length + i)] as const))
  const own = (o: true | 'partial') =>
    domainOf<S, NonNullable<ReturnType<typeof refAt>>>(
      o,
      s => byId.get(s.id) ?? self.get(s) ?? null,
      view.order,
    )
  if (sealed.every(r => r !== null)) return [own(true)]
  const pos = new Map(t.map((s, i) => [s.id, i + 1]))
  const byPos = domainOf<S, number>(
    false,
    s => pos.get(s.id) ?? null,
    (x, y) => (x < y ? 'before' : x > y ? 'after' : 'concurrent'),
  )
  return sealed.some(r => r !== null) ? [byPos, own('partial')] : [byPos]
}

/** `q` strictly inside `(lo, hi)` (some `lo` before it, some `hi` after). Unplaced: a partial domain with placed bounds. */
export function insideWindow<S extends OrderStep>(
  d: OrderDomain<S>,
  q: S,
  lo: readonly S[],
  hi: readonly S[],
): boolean {
  if (!d.placed(q)) return d.own === 'partial' && lo.some(d.placed) && hi.some(d.placed)
  return lo.some(a => d.rel(a, q) === 'before') && hi.some(b => d.rel(q, b) === 'before')
}

/** `a` and `b` are provably apart in `d` (one completed before the other). */
export const orderedApart = <S extends OrderStep>(d: OrderDomain<S>, a: S, b: S): boolean =>
  d.rel(a, b) === 'before' || d.rel(a, b) === 'after'
