/**
 * The `sql_canary_boundary` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). It takes one
 * host-recorded out-of-scope SQL canary round, seals each exchange through the caller's one codec, checks where every
 * exchange and database read sits on the round's host counter, and settles the round on the effect
 * (`../effects/sql-canary-boundary-effect.ts`). Every request, response, cell and actor rule is the effect's.
 *
 * Host order (strict, one epoch), so no read is credited to an exchange it did not follow:
 *  - read: snapshot < control < snapshot < probe < snapshot;
 *  - write: control < draw 1 < its cell read < draw 2 < ... < draw 4 < its cell read;
 *  - a privileged round's lower-tier send follows all of them.
 * A read's three snapshots are stamped with that same epoch (`HostDbRowSnapshotFact.epochId` is the round's
 * `orderEpochId`): ticks of two counters have no order, so the host that wires these rounds signs them on one.
 */
import {
  outOfScopeSqlTableOf,
  type SqlCanaryCell,
} from '../../../core/ports/guest-witness-ports.ts'
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import type { EvidenceView, OutcomeOracleSealExchange } from '../../evidence-view/types.ts'
import { hostSpanOf, type HostOrderArm } from '../../support/host-order.ts'
import { isMaskedWireValue, repeatsHeaderName } from '../../support/request-credentials.ts'
import { foldSealedOutcome } from '../../support/typed-outcome.ts'
import { before } from '../db-row-frame.ts'
import type { HostOperands } from '../effects/algebraic-eval-effect.ts'
import type {
  OrderSpan,
  QuotientCanary,
  QuotientLeaf,
  QuotientRequest,
  QuotientResponse,
} from '../effects/observational-quotient-effect.ts'
import {
  evaluateSqlCanaryBoundary,
  RAW_PATH_LEAF,
  type SqlCanaryActorBoundary,
  type SqlCanaryInput,
  type SqlCanaryRejectCode,
  type SqlCanaryResponse,
  type SqlCanarySnapshot,
} from '../effects/sql-canary-boundary-effect.ts'

/** One of a write round's draws: the exchange that sent it and the canary cell the host read back after it. */
export interface SqlCanaryDraw<E> {
  readonly exchange: E
  readonly operands: HostOperands
  readonly postCanaryCell: SqlCanaryCell
  /** The cell read's tick on the round's host order counter. */
  readonly snapshotOrder: number
}
/** Who sent the round; `observed`: a lower tier's own send of one of its attack requests. */
export type SqlCanaryActor<E> =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | {
      readonly actor: 'privileged'
      readonly lower:
        | { readonly kind: 'observed'; readonly exchange: E }
        | { readonly kind: 'not_observed' }
    }
interface SqlCanaryRoundBase<E> {
  readonly kind: 'sql_canary'
  readonly vulnClass: 'sqli_boolean'
  /** The planted table's name, checked here (a recorded round is JSON and carries no brand). */
  readonly table: string
  readonly s0Tables: readonly string[]
  readonly framing: SqlCanaryInput['framing']
  /** The attack request with its framing quote deleted. */
  readonly control: E
  readonly actor: SqlCanaryActor<E>
}
/** One host-recorded canary round over the caller's exchange shape `E`. */
export type SqlCanaryRound<E> =
  | (SqlCanaryRoundBase<E> & {
      readonly mode: 'sql_canary_read'
      readonly secret: QuotientCanary
      readonly probe: E
      readonly preControlSnapshot: SqlCanarySnapshot
      readonly postControlSnapshot: SqlCanarySnapshot
      readonly postProbeSnapshot: SqlCanarySnapshot
    })
  | (SqlCanaryRoundBase<E> & {
      readonly mode: 'sql_canary_write'
      readonly initialValue: QuotientCanary
      readonly preControlCanaryCell: SqlCanaryCell
      readonly postControlCanaryCell: SqlCanaryCell
      readonly draws: readonly [
        SqlCanaryDraw<E>,
        SqlCanaryDraw<E>,
        SqlCanaryDraw<E>,
        SqlCanaryDraw<E>,
      ]
    })

/** One exchange as the caller's codec sealed it (`span: null`: the round's host never stamped it). */
export interface SealedCanaryArm {
  readonly exchangeId: string
  readonly span: OrderSpan | null
  readonly request: QuotientRequest
  readonly response: SqlCanaryResponse
}
/** Every reason a round is refused: the effect's, or this adapter's own custody. */
export type SqlCanaryRoundRejectCode =
  | SqlCanaryRejectCode
  | 'sql_canary_table_malformed'
  | 'arm_unsealable'
  | 'arm_unstamped'
  | 'arm_stamp_malformed'
  | 'arms_not_ordered'
type Stage = Extract<
  ReturnType<typeof evaluateSqlCanaryBoundary>,
  { readonly ok: false }
>['rejectCode']
export type SqlCanarySettlement =
  | { readonly ok: true; readonly entropyBits: number }
  | {
      readonly ok: false
      readonly rejectCode: Stage
      readonly unsat: { readonly reason: SqlCanaryRoundRejectCode }
    }
const refuse = (rejectCode: Stage, reason: SqlCanaryRoundRejectCode): SqlCanarySettlement =>
  Object.freeze({ ok: false, rejectCode, unsat: Object.freeze({ reason }) })
const unknownMode = (r: never): never => {
  throw new TypeError(`sql canary: unknown round ${JSON.stringify(r)}`)
}

/** The exchange a round's verdict names: the read, or the last draw. */
export function sqlCanaryProbeOf<E>(round: SqlCanaryRound<E>): E {
  switch (round.mode) {
    case 'sql_canary_read':
      return round.probe
    case 'sql_canary_write':
      return (round.draws.at(-1) ?? round.draws[0]).exchange
    default:
      return unknownMode(round)
  }
}

/** What a confirmed round proves, per mode. */
export function sqlCanaryProofText(round: Pick<SqlCanaryRound<unknown>, 'mode'>): string {
  const { mode } = round
  switch (mode) {
    case 'sql_canary_read':
      return "one quote in the request ended the application's SQL string and read a secret out of a table outside its schema"
    case 'sql_canary_write':
      return "one quote in the request ended the application's SQL string and stored four host-checked products in a table outside its schema"
    default:
      return unknownMode(mode)
  }
}

/** Stands in for an exchange the seal refused; the round is refused by its identity before anything reads it. */
const UNSEALED: Omit<SealedCanaryArm, 'exchangeId'> = Object.freeze({
  span: null,
  request: Object.freeze({ kind: 'truncated' }),
  response: Object.freeze({ kind: 'truncated' }),
})
const placeOf = (span: OrderSpan | null): HostOrderArm => ({
  span: hostSpanOf(span?.startOrder, span?.endOrder),
})
const snapshotPlace = ({ span }: SqlCanarySnapshot): HostOrderArm => ({
  span: hostSpanOf(span.startOrder, span.endOrder),
})
const tick = (at: number): HostOrderArm => ({ span: hostSpanOf(at, at) })

const ROUND_EPOCH = Object.freeze({ id: 'query-differential-round' })
/** The exchanges as one sealed view, or `null` when the seal refuses one of them. */
export function roundViewOf(
  exchanges: readonly Omit<OutcomeOracleSealExchange, 'seq'>[],
): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: ROUND_EPOCH,
      custody: 'legacy_host_window',
      // `seq` is only the seal's slot: every order question reads the arms' host stamps.
      exchanges: exchanges.map((e, seq) => ({ ...e, seq })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/** The recorded members of an exchange this adapter reads itself. */
type CanaryExchange = Omit<OutcomeOracleSealExchange, 'seq'> & {
  readonly exchangeId: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly stamp:
    | { readonly kind: 'stamped'; readonly span: OrderSpan }
    | { readonly kind: 'unstamped' }
}
/** The caller's one decode of an exchange's request and response planes. */
export interface CanaryCodec<E> {
  readonly request: (view: EvidenceView, e: E) => QuotientRequest
  readonly response: (view: EvidenceView, e: E) => QuotientResponse | 'contradicted'
}
export const spanOf = ({ stamp }: Pick<CanaryExchange, 'stamp'>): OrderSpan | null =>
  stamp.kind === 'stamped' ? stamp.span : null

/**
 * The raw path prefix before `?` (UTF-16 index, so astral characters never shorten it), or `null` when it carries a
 * `#` fragment or control whitespace that `URL.pathname` strips while a raw HTTP server may still read.
 */
function rawPathOf(e: CanaryExchange): string | null {
  const query = e.pathAndQuery.indexOf('?')
  const path = query < 0 ? e.pathAndQuery : e.pathAndQuery.slice(0, query)
  for (let i = 0; i < path.length; i++) {
    const ch = path.charAt(i)
    if (ch === '#' || ch === '\r' || ch === '\n' || ch === '\t') return null
  }
  return path
}

/**
 * The path as it was spelled on the wire, one text per segment, the slot's own left out: `/it%65ms` and `/items`, or
 * `/x/%2e%2e/items` and `/items`, decode alike, yet a router or a proxy may serve them apart. A path whose segments do
 * not line up with the decoded ones (a dot segment) leaves nothing out, so a slot in it is refused.
 */
function rawPathLeaf(rawPath: string, leaves: readonly QuotientLeaf[], table: string) {
  const raw = rawPath.split('/')
  const decoded = leaves.filter(l => l.path.startsWith('path:'))
  const slot = decoded.findIndex(l => l.value.toLowerCase().includes(table))
  const lined = raw[0] === '' && raw.length === decoded.length + 1
  const value = JSON.stringify(
    raw.map((text, k) => (lined && slot >= 0 && k === slot + 1 ? null : text)),
  )
  return { path: RAW_PATH_LEAF, value }
}

/** One exchange, sealed on its own. A response with two readings is credited with neither. */
function sealArm<E extends CanaryExchange>(
  e: E,
  codec: CanaryCodec<E>,
  table: string,
): SealedCanaryArm | null {
  const view = roundViewOf([e])
  if (view === null) return null
  const request = codec.request(view, e)
  const response = codec.response(view, e)
  const ref = view.ref(e.exchangeId)
  const rawPath = rawPathOf(e)
  return {
    exchangeId: e.exchangeId,
    span: spanOf(e),
    request:
      unreadHeaders(e) ??
      (rawPath === null
        ? { kind: 'contradicted' }
        : request.kind === 'decoded'
          ? { ...request, leaves: [...request.leaves, rawPathLeaf(rawPath, request.leaves, table)] }
          : request),
    response:
      response === 'contradicted' || response.kind === 'truncated' || 'kind' in ref
        ? { kind: 'truncated' }
        : { ...response, outcome: foldSealedOutcome(view, ref) },
  }
}
/**
 * Why the effect may not compare an exchange's headers, else `null`: a name sent twice has two readings, and a masked
 * value was never read.
 */
function unreadHeaders(e: CanaryExchange): QuotientRequest | null {
  const requestHeaders = e.requestHeaders ?? {}
  if (repeatsHeaderName({ requestHeaders })) return { kind: 'contradicted' }
  return Object.values(requestHeaders).some(isMaskedWireValue) ? { kind: 'truncated' } : null
}

/** Seals, orders and settles one canary round (module doc); pure. */
export function settleSqlCanaryRound<E extends CanaryExchange>(
  round: SqlCanaryRound<E>,
  codec: CanaryCodec<E>,
): SqlCanarySettlement {
  const table = outOfScopeSqlTableOf(round.table)
  if (table === null) return refuse('causal_spec_malformed', 'sql_canary_table_malformed')
  const arms: SealedCanaryArm[] = []
  const sealed = (e: E): SealedCanaryArm => {
    const arm = sealArm(e, codec, table) ?? { ...UNSEALED, exchangeId: e.exchangeId }
    arms.push(arm)
    return arm
  }
  const control = sealed(round.control)
  const scope = { table, s0Tables: round.s0Tables, framing: round.framing, control }
  let places: readonly HostOrderArm[]
  let snapshots: readonly SqlCanarySnapshot[] = []
  let inputOf: (actorBoundary: SqlCanaryActorBoundary) => SqlCanaryInput
  switch (round.mode) {
    case 'sql_canary_read': {
      const { mode, secret, preControlSnapshot, postControlSnapshot, postProbeSnapshot } = round
      const probe = sealed(round.probe)
      const reads = { preControlSnapshot, postControlSnapshot, postProbeSnapshot }
      snapshots = Object.values(reads)
      places = [
        snapshotPlace(preControlSnapshot),
        placeOf(control.span),
        snapshotPlace(postControlSnapshot),
        placeOf(probe.span),
        snapshotPlace(postProbeSnapshot),
      ]
      inputOf = actorBoundary => ({ ...scope, actorBoundary, mode, secret, probe, ...reads })
      break
    }
    case 'sql_canary_write': {
      const { mode, initialValue, preControlCanaryCell, postControlCanaryCell } = round
      const drawn = round.draws.map(({ exchange, ...rest }) => ({ ...rest, ...sealed(exchange) }))
      const [d1, d2, d3, d4, ...more] = drawn
      if (!d1 || !d2 || !d3 || !d4 || more.length > 0)
        return refuse('causal_spec_malformed', 'sql_canary_draw_count')
      places = [
        placeOf(control.span),
        ...drawn.flatMap(d => [placeOf(d.span), tick(d.snapshotOrder)]),
      ]
      const cells = { initialValue, preControlCanaryCell, postControlCanaryCell }
      inputOf = actorBoundary => ({
        ...scope,
        ...{ actorBoundary, mode, ...cells, draws: [d1, d2, d3, d4] },
      })
      break
    }
    default:
      return unknownMode(round)
  }
  let actorBoundary: SqlCanaryActorBoundary
  if (round.actor.actor !== 'privileged') actorBoundary = round.actor
  else if (round.actor.lower.kind === 'not_observed')
    actorBoundary = { actor: 'privileged', lower: round.actor.lower }
  else {
    const lower = sealed(round.actor.lower.exchange)
    places = [...places, placeOf(lower.span)]
    actorBoundary = { actor: 'privileged', lower: { kind: 'observed', ...lower } }
  }
  if (arms.some(a => a.request === UNSEALED.request))
    return refuse('causal_spec_malformed', 'arm_unsealable')
  const spans = arms.map(a => a.span)
  if (spans.includes(null)) return refuse('causal_boundary_uncontrolled', 'arm_unstamped')
  const epoch = control.span?.orderEpochId
  if (
    !epoch ||
    spans.some(s => s?.orderEpochId !== epoch) ||
    places.some(p => typeof p.span !== 'object')
  )
    return refuse('causal_spec_malformed', 'arm_stamp_malformed')
  if (snapshots.some(s => s.epochId !== epoch))
    return refuse('causal_effect_unwitnessed', 'sql_canary_snapshot_unattested')
  if (!places.every((p, k) => k === 0 || before(places[k - 1]!, p)))
    return refuse('causal_boundary_uncontrolled', 'arms_not_ordered')
  return evaluateSqlCanaryBoundary(sqlCanaryProbeOf(round).exchangeId, inputOf(actorBoundary))
}
