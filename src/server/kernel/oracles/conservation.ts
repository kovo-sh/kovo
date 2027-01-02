/**
 * Pure R3-05 universal impact oracle: economic / quota conservation under concurrency (Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. NEVER accepts caller-supplied balances or deltas: every number is
 * read from Plane-1 host-witnessed read responses via `extractWireLeafSet` at ONE declared canonical leaf path (exactly
 * one numeric leaf per read, else reject). Requires:
 *   - host-excluded intervening writes (`zeroInterveningMutations`) and host event order (`before < every mutation < after` per
 *     twin, serial mutations strictly sequential, the two twins' windows never interleave). `seq` is completion-ordered,
 *     so once any arm carries prove-host stamps every compared pair needs `done < sent` (BH94 `host-window.ts`); a
 *     completion-order straddle or a one-sided stamp rejects (C60-S5). C60-BATCH-6-ECON-CONSERVATION: every arm is
 *     read through one sealed `EvidenceView` (`legacy_host_window` custody: order is C78 `Before` obligations,
 *     request bodies `view.rawBodyText`), so a twin whose arms carry only malformed stamps never falls back to `seq`;
 *   - four reads (GET/HEAD, or a POST decoding to one GraphQL / tRPC query) with one principal, credential fingerprint and
 *     non-volatile header set, every mutation sharing that principal + fingerprint (`read_binding_mismatch`);
 *   - a SERIAL control twin and a CONCURRENT burst issuing the same mutation multiset (surface, principal, credential
 *     fingerprint, request headers and body) against the same read surface from the same starting leaf value; the
 *     serial twin establishes the per-unit delta `d = Δserial / serialSuccesses` (non-zero); async `202`
 *     acknowledgements are never counted as settled;
 *   - R305-CW-CRITICAL traps: with a host round `transcript`, stamped burst mutations need `>= 2` host-overlapping
 *     spans (`burst_not_overlapping`); an optional settled tail read `afterConfirm` strictly after `after` must read the
 *     same surface / binding and leaf value (`after_read_unsettled`: a lagging replica is no lost update); `transcript` puts
 *     every uncited exchange strictly outside both `[before, afterConfirm ?? after]` windows through the sealed `quiet`
 *     obligation unless it is a bodiless, query-free read (`intervening_mutations_not_excluded`); an unsettled one
 *     (`202` / unanswered, c60-907f3cacc0) must be sent after the window, since its effect may land after its response;
 *   - twins on their own fresh objects (`binding`) compare with each twin's own server-minted id read as one placeholder,
 *     only on their own forks and only when both setups re-prove it (`support/twin-state-binding.ts`);
 *   - a burst with `concurrency >= 2` and `>= 2` successful (200/201/204) mutations whose observed delta is a whole
 *     multiple `k·d` with `k ≠ min(burstSuccesses, serialSuccesses)` and `0 <= k <= burstSuccesses`:
 *     `k < min` is a lost update (unless one commit answered several writes, {@link coalesced}), `k > serialSuccesses`
 *     is over-admission. Non-multiples (unexplained drift) reject.
 *     Over-admission reads `serialSuccesses` as the state limit, so no serial write may be refused before an
 *     identical settled write, and one refusal must be no `429` (a rate limiter need not send `Retry-After`).
 * The per-unit delta (and so the count comparison) is only sound for a STRICTLY HOMOGENEOUS workload: byte-identical
 * mutations, or one identical host-witnessed committed amount per accepted operation. Equal success counts never imply
 * equal committed value for heterogeneous amounts (a legal reordering admits a different subset), so heterogeneous
 * workloads need `committedAmountLeafPath` on EVERY accepted operation's witnessed response and reconcile exactly:
 * the serial twin must satisfy `Δserial = ±Σcommitted`, every burst-accepted request must also be serial-accepted as
 * often (multiset: an extra acceptance may be a coalesced idempotent replay with no leaf effect), and
 * the burst confirms `lost_update` only for a non-zero residual with `0 <= effect < Σcommitted`. Unattributed
 * heterogeneous commits fail closed.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { classifyErrorEnvelope, MAX_JSON_PARSE_CHARS } from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  quiet,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { isVolatileTransportHeader } from '../support/request-credentials.ts'
import { rpcReadTransport } from '../support/protocol-state-arms-view.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsMalformedRefusal,
  outcomeIsOk,
  outcomeIsRefusalControl,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
import { isUnsettledWriteStatus } from '../support/unsettled-write.ts'
import {
  actorOf,
  excludesInterveningWrites,
  freshTokenAbstraction,
  resolveTwinStates,
  type InterveningWriteExclusion,
  type RaceIsolationCustody,
  type TwinStateBinding,
  type TwinStates,
} from '../support/twin-state-binding.ts'
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  isReadMethod,
  responseWireLeaves,
  wireHeaderValues,
  wireLeafNumberAt,
  witnessedExchangesError,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

/** Type-only: the reject codes `leads/reject-codes/conservation.ts` must classify (it fails `tsc` on a gap). */
export type ConservationRejectCode =
  | 'after_read_unsettled'
  | 'async_mutation_unsettled'
  | 'burst_conserved'
  | 'burst_delta_not_unit_multiple'
  | 'burst_delta_outside_admitted_range'
  | 'burst_insufficient_successes'
  | 'burst_not_concurrent'
  | 'burst_not_overlapping'
  | 'conservation_leaf_missing_or_non_numeric'
  | 'intervening_mutations_not_excluded'
  | 'invalid_leaf_path'
  | 'missing_concurrent_burst'
  | 'missing_serial_twin'
  | 'mutation_is_read_surface'
  | 'read_binding_mismatch'
  | 'read_surface_mismatch'
  | 'serial_twin_no_success'
  | 'serial_twin_no_unit_effect'
  | 'serial_twin_unreconciled'
  | 'setup_request_mismatch'
  | 'twin_size_out_of_bounds'
  | 'twin_state_unbound'
  | 'twin_windows_interleave'
  | 'twin_workload_mismatch'
  | 'twins_start_state_mismatch'
  | 'unattributed_heterogeneous_commits'

export interface ConservationTwin {
  readonly before: WitnessedWireExchange
  readonly mutations: readonly WitnessedWireExchange[]
  readonly after: WitnessedWireExchange
  /**
   * Trap A1 settled tail read: a second read of the `after` surface strictly after `after` (sealed host order). When
   * present, its leaf must equal `after`'s, so a lagging replica or an unsettled write never reads as a lost update.
   */
  readonly afterConfirm?: WitnessedWireExchange
  /** The state this twin's requests address (absent on a frozen pre-binding capsule: `shared_surface`, byte-identical). */
  readonly binding?: TwinStateBinding
}
export interface ConcurrentBurstTwin extends ConservationTwin {
  /** Host barrier width the burst was released with. */
  readonly concurrency: number
}
export interface EconomicConservationInput {
  /** Canonical wire-leaf path of the conserved balance / quota (e.g. `json:$.wallet.balance`). */
  readonly leafPath: string
  /**
   * Canonical wire-leaf path of the per-operation committed amount on each accepted mutation's witnessed RESPONSE.
   * Required for heterogeneous workloads (absent => they fail closed as `unattributed_heterogeneous_commits`).
   * Trust boundary: the path must name the amount the server COMMITTED, not an echo of the requested amount; an echo
   * path on a partial-fill ledger can mislabel a partial fill as lost value.
   */
  readonly committedAmountLeafPath?: string
  /** Host custody: no mutation outside the twins touched the leaf during either window (`unisolated` always rejects). */
  readonly zeroInterveningMutations: InterveningWriteExclusion
  readonly serialTwin: ConservationTwin
  readonly concurrentBurst: ConcurrentBurstTwin
  /**
   * Trap A2 host-complete round transcript: when present, every exchange it holds that no twin cites must lie strictly
   * outside both twin windows `[before, afterConfirm ?? after]` (sealed `quiet` obligation) or be a bodiless,
   * query-free read; the `zeroInterveningMutations` assertion alone never excludes a mid-window writer.
   */
  readonly transcript?: readonly WitnessedWireExchange[]
}
/** The live prove-host input: a whole transcript, fork custody, and both twins' settled tail read and state binding. */
export type LiveEconomicConservationInput = EconomicConservationInput & {
  readonly transcript: readonly WitnessedWireExchange[]
  readonly zeroInterveningMutations: RaceIsolationCustody
  readonly serialTwin: Required<ConservationTwin>
  readonly concurrentBurst: Required<ConcurrentBurstTwin>
}
export type EconomicConservationVerdict = UniversalImpactVerdict & {
  readonly oracleId: 'economic_conservation'
  /** C85-W1-K3B: present only on a host-order reject whose gate is one sealed obligation (its frozen UNSAT diff). */
  readonly unsat?: ConservationOrderUnsat
}

// kovo-cap: physical:CONSERVATION_BURST_REQUESTS — burst / serial twins larger than this are not evaluated.
const MAX_TWIN_REQUESTS = 256
const SETTLED_SUCCESS: ReadonlySet<number> = new Set([200, 201, 204])
const LEAF_PATH_RE = /^(?:json|flight|form|multipart|xml|sse|hdr|cookie):\S+$/
const MULTIPLE_EPSILON = 1e-9
const near = (a: number, b: number): boolean =>
  Math.abs(a - b) <= MULTIPLE_EPSILON * Math.max(1, Math.abs(a), Math.abs(b))
/** True for JSON-shaped text past the protocol codec's parse ceiling (envelope cannot be checked). */
const isOversizedJson = (text: string): boolean => {
  if (text.length <= MAX_JSON_PARSE_CHARS) return false
  const t = text.trimStart()
  return t.startsWith('{') || t.startsWith('[')
}
const isSettledOutcome = (o: TypedOutcome | null): boolean =>
  o !== null && outcomeIsOk(o) && o.status !== null && SETTLED_SUCCESS.has(o.status)
/**
 * C-01: one mutation's leaf effect. `refused` has none: a wire 403/409/429/well-formed 422 (a 429 still proves no limit),
 * or a `400` whose byte-identical sibling settled in the same twin and none after it (a later success shows a passing
 * fault). `unsettled`: an unknown effect, never zero, or a refusal of any status whose `Retry-After` asks for a retry.
 */
type MutationSettlement =
  | { readonly kind: 'settled' }
  | { readonly kind: 'refused'; readonly basis: 'control' | 'well_formed_400_sibling' }
  | { readonly kind: 'unsettled' }

const verdict = (
  confirmed: boolean,
  subRule: string | null,
  rejectedBy: string | null,
  reason: string,
  evidence: Record<string, unknown> = {},
): EconomicConservationVerdict =>
  Object.freeze({
    confirmed,
    oracleId: 'economic_conservation' as const,
    subRule,
    rejectedBy,
    reason,
    evidence: Object.freeze(evidence),
  })
const reject = (
  rejectedBy: string,
  reason: string,
  evidence?: Record<string, unknown>,
): EconomicConservationVerdict =>
  verdict(false, null, rejectedBy, `Conservation violation not proven: ${reason}`, evidence)

const isTwin = (t: unknown): t is ConservationTwin =>
  Boolean(t && typeof t === 'object' && Array.isArray((t as ConservationTwin).mutations))
/**
 * Actor + every request header of a twin's read: any of them may pick the persona (BH6-C23) or the wallet behind one
 * path (c60-dd9047d485). Volatile transport / trace headers never count; the twin's own object id reads as one
 * placeholder wherever a value spells it (a `Referer` of its page), by the surface comparison's token-boundary rule.
 */
const readBinding = (r: WitnessedWireExchange, { binding }: ConservationTwin): string => {
  const abstract = freshTokenAbstraction(binding?.kind === 'own_object' ? binding.token : null)
  const headers = [...wireHeaderValues(r.requestHeaders).values]
    .filter(([name]) => !isVolatileTransportHeader(name))
    .map(([name, vs]) => [name, vs.map(v => abstract(v.trim())).sort()])
  return JSON.stringify([actorOf(r), headers])
}
/** Every arm of one evaluation, read only through its sealed `EvidenceView`. */
interface ConservationCustody {
  readonly view: EvidenceView
  /** The sealed ref of an arm (`null`: the seal left it out, e.g. no response status: never ordered). */
  readonly ref: (x: WitnessedWireExchange) => AttestedExchangeRef | null
  /** Request surface under the arm's twin state binding (`null`: unobservable). */
  readonly surface: (x: WitnessedWireExchange) => string | null
  /** Surface + actor + headers + body likewise: a surface alone hides another persona, amount or idempotency key. */
  readonly identity: (m: WitnessedWireExchange) => string | null
  /** Settled 200/201/204 mutation whose response body is observable and not contradicted by its protocol envelope. */
  readonly settled: (m: WitnessedWireExchange) => boolean
  /** The mutation's leaf effect beside its own twin's mutations (an auth-expired envelope is never a refusal). */
  readonly settlement: (
    m: WitnessedWireExchange,
    twin: readonly WitnessedWireExchange[],
  ) => MutationSettlement
  /** C-04: a read method, or an RPC `POST` decoding to one observed, non-batch query. */
  readonly reads: (x: WitnessedWireExchange) => boolean
  /** A read-method exchange with no query and a sealed, recorded-empty request body (it carries no write input). */
  readonly bodilessRead: (x: WitnessedWireExchange) => boolean
}
const CUSTODY_EPOCH = Object.freeze({ id: 'economic-conservation' })

/** Seals the arms under legacy host-window custody (`null` when the seal refuses an id or sequence: fail closed). */
function conservationCustody(
  arms: readonly WitnessedWireExchange[],
  states: Extract<TwinStates, { kind: 'bound' }>,
): ConservationCustody | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges: arms,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (x: WitnessedWireExchange): AttestedExchangeRef | null => {
    const r = view.ref(x.hostWitness.signedExchangeId)
    return 'kind' in r ? null : r
  }
  /** Raw wire text of one plane: `''` only when no body was sent; a lossy / truncated / unsealed body is `null`. */
  const bodyText = (m: WitnessedWireExchange, plane: 'request' | 'response'): string | null => {
    const r = ref(m),
      t = r === null ? null : view.rawBodyText(r, plane)
    if (t === null) return null
    return 'kind' in t ? (t.suffix === 'envelope_absent' ? '' : null) : view.read(t)
  }
  const flatHeaders = (
    h: WitnessedWireExchange['requestHeaders'],
  ): Record<string, string> | null => {
    const parsed = wireHeaderValues(h)
    return parsed.malformed
      ? null
      : Object.fromEntries([...parsed.values].map(([k, v]) => [k, v.join(', ')]))
  }
  const outcomes = new WeakMap<WitnessedWireExchange, TypedOutcome | null>()
  const outcome = (m: WitnessedWireExchange): TypedOutcome | null => {
    if (outcomes.has(m)) return outcomes.get(m) ?? null
    const reqBody = bodyText(m, 'request'),
      resBody = bodyText(m, 'response'),
      reqHeaders = flatHeaders(m.requestHeaders),
      resHeaders = flatHeaders(m.responseHeaders)
    // Oversized bodies bypass protocol-codec parsing and repeated JSON keys fold last-wins: fail closed.
    const folded =
      reqBody === null ||
      resBody === null ||
      reqHeaders === null ||
      resHeaders === null ||
      reqBody.length > MAX_JSON_PARSE_CHARS ||
      isOversizedJson(resBody) ||
      repeatsJsonKey(reqBody) ||
      repeatsJsonKey(resBody)
        ? null
        : foldOutcome({
            status: m.status,
            origin: m.origin,
            method: m.method,
            pathAndQuery: m.path,
            requestHeaders: reqHeaders,
            requestBody: reqBody,
            responseHeaders: resHeaders,
            responseBody: resBody,
          })
    outcomes.set(m, folded)
    return folded
  }
  const responseJsonItems = (m: WitnessedWireExchange): readonly unknown[] => {
    const r = ref(m),
      res = r === null ? null : view.responseJson(r)
    if (res === null || 'kind' in res) return []
    const parsed = view.read(res)
    return Array.isArray(parsed) ? parsed : [parsed]
  }
  /** Non-empty `errors[]` in a 2xx JSON response (e.g. GraphQL partial-error read or mutation): never settled. */
  const hasResponseErrors = (m: WitnessedWireExchange): boolean =>
    responseJsonItems(m).some(
      it =>
        it !== null &&
        typeof it === 'object' &&
        !Array.isArray(it) &&
        Object.entries(it).some(
          ([k, v]) => k.toLowerCase() === 'errors' && Array.isArray(v) && v.length > 0,
        ),
    )
  /** Non-REST 422s (GraphQL/tRPC/JSON-RPC) and 403/409/429s carrying an unauthenticated envelope are never business refusals. */
  const hasUnauthenticatedEnvelope = (m: WitnessedWireExchange): boolean =>
    responseJsonItems(m).some(it => {
      const env = classifyErrorEnvelope(it)
      return env?.outcome === 'denied' && env.denial.kind === 'unauthenticated'
    })
  const surface = (x: WitnessedWireExchange) => states.read(x, bodyText(x, 'request')).surface
  const identity = (m: WitnessedWireExchange) => states.read(m, bodyText(m, 'request')).identity
  const settled = (m: WitnessedWireExchange): boolean =>
    isSettledOutcome(outcome(m)) && !hasResponseErrors(m)
  const settlement = (
    m: WitnessedWireExchange,
    twin: readonly WitnessedWireExchange[],
  ): MutationSettlement => {
    if (settled(m)) return { kind: 'settled' }
    const o = outcome(m)
    const asksForRetry = wireHeaderValues(m.responseHeaders).values.has('retry-after')
    if (o === null || asksForRetry || hasUnauthenticatedEnvelope(m)) return { kind: 'unsettled' }
    // The wire status and the envelope fold independently: a `400` may carry a typed `forbidden` envelope.
    const folds = [foldStatus(m.status), o]
    if (folds.every(outcomeIsRefusalControl)) return { kind: 'refused', basis: 'control' }
    const id = identity(m)
    const siblings =
      id === null ? [] : twin.filter(x => x !== m && settled(x) && identity(x) === id)
    const refusedByState = siblings.length > 0 && !siblings.some(x => precedesIn({ view }, m, x))
    return refusedByState &&
      folds.every(x => outcomeIsRefusalControl(x) || outcomeIsMalformedRefusal(x))
      ? { kind: 'refused', basis: 'well_formed_400_sibling' }
      : { kind: 'unsettled' }
  }
  return Object.freeze({
    view,
    ref,
    surface,
    identity,
    settled,
    settlement,
    reads: (x: WitnessedWireExchange): boolean => {
      const r = isReadMethod(x.method) ? null : ref(x)
      return isReadMethod(x.method) || (r !== null && rpcReadTransport(view, r) !== null)
    },
    bodilessRead: (x: WitnessedWireExchange): boolean =>
      isReadMethod(x.method) && !x.path.includes('?') && bodyText(x, 'request') === '',
  })
}
/** C78-W3A `Before`: sealed host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'conservation_arm_not_before')
/** C78-W3A: a twin mutation strictly inside its read window (`placeIn` `inside` = both `Before` legs). */
const INSIDE_READ_WINDOW = all(
  need({ kind: 'before', a: 'open', b: 'm' }, 'mutation_not_after_read'),
  need({ kind: 'before', a: 'm', b: 'close' }, 'mutation_not_before_read'),
)
/** Trap A2: no uncited transcript exchange inside one twin's `[before, afterConfirm ?? after]` window (`quiet`). */
const QUIET_WINDOW = quiet('open', 'close', 'uncited', 'intervening_mutations_not_excluded')
/** The UNSAT diff of a failed `BEFORE` or `INSIDE_READ_WINDOW` obligation (both fail only with `before` causes). */
type ConservationOrderUnsat = ObligationUnsat<
  CodesOf<typeof BEFORE> | CodesOf<typeof INSIDE_READ_WINDOW>,
  CausesOf<typeof INSIDE_READ_WINDOW>
>
/** A twin order reject: the code and, when one obligation is its gate, that obligation's UNSAT diff. */
type TwinOrderError = { readonly code: string; readonly unsat: ConservationOrderUnsat | null }
/** `Before(a, b)` over the sealed custody view, the whole result (`ok` or its frozen UNSAT diff). */
const orderIn = (
  c: Pick<ConservationCustody, 'view'>,
  a: WitnessedWireExchange,
  b: WitnessedWireExchange,
) =>
  evaluateObligationTree(BEFORE, c.view, {
    arms: { a: exchangeIdOf(a), b: exchangeIdOf(b) },
    groups: {},
  })
/** `a` surely completed before `b` was sent (`Before`): unsealed, mixed-stamped or malformed arms never order. */
const precedesIn = (
  c: Pick<ConservationCustody, 'view'>,
  a: WitnessedWireExchange,
  b: WitnessedWireExchange,
) => orderIn(c, a, b).ok
/**
 * Host stamps prove `a` and `b` in flight together (`s_a < e_b && s_b < e_a`): the sealed `Before(a, b)` obligation is
 * UNSAT with relation `concurrent` (an unsealed, `unordered` or one-sided-stamp pair never overlaps).
 */
const overlapsIn = (c: ConservationCustody, a: WitnessedWireExchange, b: WitnessedWireExchange) => {
  const r = orderIn(c, a, b)
  return !r.ok && r.cause.kind === 'not_before' && r.cause.relation === 'concurrent'
}
/** Any host event-order stamp on the arm (a malformed or one-sided stamp still counts: the seal never orders it). */
const isStamped = (x: WitnessedWireExchange): boolean =>
  (x.sentOrder !== undefined && x.sentOrder !== null) ||
  (x.doneOrder !== undefined && x.doneOrder !== null)
/** The twin's closing read: its settled tail read when present, else `after`. */
const closeOf = (t: ConservationTwin): WitnessedWireExchange => t.afterConfirm ?? t.after
/** Every arm one twin cites. */
const armsOf = (t: ConservationTwin): readonly WitnessedWireExchange[] => [
  t.before,
  t.after,
  ...t.mutations,
  ...(t.afterConfirm === undefined ? [] : [t.afterConfirm]),
]
const mutationMultiset = (c: ConservationCustody, t: ConservationTwin): string =>
  t.mutations
    .map(m => c.identity(m))
    .sort()
    .join('\n')
const exchangeIdOf = (x: WitnessedWireExchange): string => x.hostWitness.signedExchangeId

/** Witnessed committed amount of one accepted operation: exactly one numeric response leaf at the path, else `null`. */
function committedAmount(m: WitnessedWireExchange, path: string): number | null {
  const set = responseWireLeaves(m)
  return set.truncated ? null : wireLeafNumberAt(set.leaves, path)
}

const isLetter = (c: string) => c >= 'a' && c <= 'z'
const isDigit = (c: string) => c >= '0' && c <= '9'
const UUID_PART_LENGTHS = '8,4,4,4,12'

/**
 * A minted id: a letter prefix and its serial (`tx_3`, `txn-b0`), or a version 4 / 7 UUID (RFC 9562). Numbers, versions,
 * hashes, money and clock text are none: two separate writes that read one stale state may share them.
 */
function isMintedId(value: string): boolean {
  const text = value.toLowerCase()
  const parts = text.split('-')
  if (parts.map(part => part.length).join() === UUID_PART_LENGTHS)
    return (
      (parts[2]![0] === '4' || parts[2]![0] === '7') &&
      parts.every(part => [...part].every(c => isDigit(c) || (c >= 'a' && c <= 'f')))
    )
  const [prefix, serial, ...more] = text.replaceAll('_', '-').split('-')
  return (
    more.length === 0 &&
    prefix!.length > 1 &&
    [...prefix!].every(isLetter) &&
    serial !== undefined &&
    [...serial].some(isDigit) &&
    [...serial].every(c => isLetter(c) || isDigit(c))
  )
}

/** A response's body leaves, `[path, value]` in order (`null`: not read whole). */
function bodyLeaves(m: WitnessedWireExchange): readonly (readonly [string, string])[] | null {
  const { leaves, truncated } = responseWireLeaves(m)
  const body = leaves.filter(l => l.format !== 'hdr' && l.format !== 'cookie')
  return truncated ? null : body.map(l => [l.path, l.value] as const)
}

/**
 * FP-36: the server answered several burst writes with ONE commit's reply, so the leaf moved for every commit made and
 * nothing was lost. Equal replies alone never show that: two writes that read the same stale state answer the same
 * balance, running total, row version or second. It takes one minted id ({@link isMintedId}) that every serial commit
 * drew anew, that no serial reply and no settled read carries, and distinct whole replies worth exactly what the leaf moved.
 * One commit answers one request and creates one resource: equal replies to different requests (a transfer to each of two
 * payees), or that name different `Location`s, are separate commits.
 */
function coalesced(
  c: Pick<ConservationCustody, 'identity'>,
  serial: readonly WitnessedWireExchange[],
  burst: readonly WitnessedWireExchange[],
  settledRead: WitnessedWireExchange,
  moved: readonly number[],
  effect: number,
): boolean {
  const [drawn, answered, state] = [
    serial.map(bodyLeaves),
    burst.map(bodyLeaves),
    bodyLeaves(settledRead),
  ]
  if (serial.length < 2 || state === null || [...drawn, ...answered].includes(null)) return false
  const replies = burst.map((m, i) => ({
    text: JSON.stringify([c.identity(m), answered[i]]),
    created: wireHeaderValues(m.responseHeaders).values.get('location')?.join(),
  }))
  const repeats = (i: number) =>
    replies.slice(0, i).some(({ text, created }) => {
      const [own, at] = [replies[i]!.text, replies[i]!.created]
      return text === own && (created === undefined || at === undefined || created === at)
    })
  const named = moved.reduce((a, d, i) => (repeats(i) ? a : a + d), 0)
  if (!near(named, effect)) return false
  const seen = new Set(state.map(([, value]) => value))
  const valuesAt = (rs: typeof drawn, path: string) => rs.map(leaves => new Map(leaves).get(path))
  return (answered[0] ?? []).some(([path]) => {
    const before = new Set(valuesAt(drawn, path))
    return (
      before.size === serial.length &&
      !before.has(undefined) &&
      valuesAt(answered, path).every(
        id => id !== undefined && isMintedId(id) && !before.has(id) && !seen.has(id),
      )
    )
  })
}
const coalescedReject = (evidence: Record<string, unknown>): EconomicConservationVerdict =>
  reject(
    'burst_insufficient_successes',
    'one commit answered several burst writes, and the leaf moved for every commit made',
    evidence,
  )

/**
 * Exact per-commit reconciliation of a workload with an attested committed-amount path. Returns `null` only for
 * byte-identical requests whose accepted operations all committed the SAME amount, with an exactly reconciling serial
 * twin (strictly homogeneous: the caller's unit-multiple logic is then sound); otherwise the final verdict.
 */
function reconcileCommitted(
  c: ConservationCustody,
  path: string,
  s: ConservationTwin,
  b: ConservationTwin,
  dS: number,
  dB: number,
  ev: Record<string, unknown>,
): EconomicConservationVerdict | null {
  const okS = s.mutations.filter(c.settled),
    okB = b.mutations.filter(c.settled)
  const amtS = okS.map(m => committedAmount(m, path)),
    amtB = okB.map(m => committedAmount(m, path))
  const all = [...amtS, ...amtB]
  if (
    all.some(a => a === null || a === 0) ||
    new Set(all.map(a => Math.sign(a as number))).size !== 1
  ) {
    return reject(
      'unattributed_heterogeneous_commits',
      'an accepted operation has no single non-zero, same-signed committed amount',
      ev,
    )
  }
  const sum = (xs: readonly (number | null)[]): number =>
    xs.reduce<number>((acc, x) => acc + (x as number), 0)
  const cS = sum(amtS),
    cB = sum(amtB)
  const sign = near(dS, cS) ? 1 : near(dS, -cS) ? -1 : 0
  const evidence = { ...ev, committedAmountLeafPath: path, serialCommitted: cS, burstCommitted: cB }
  if (sign === 0)
    return reject(
      'serial_twin_unreconciled',
      'the serial twin delta is not the exact sum of its committed amounts',
      evidence,
    )
  // Identical amounts with DIFFERENT requests can still admit a different count under a legal reordering (R3-05 review).
  if (new Set(all).size === 1 && new Set(s.mutations.map(m => c.identity(m))).size === 1)
    return null
  // A request the serial twin never admitted has an unwitnessed leaf effect (another account, self-transfer, credit).
  const pool = okS.map(m => c.identity(m))
  if (
    !okB.every(m => {
      const i = pool.indexOf(c.identity(m))
      return i >= 0 && pool.splice(i, 1).length === 1
    })
  ) {
    return reject(
      'unattributed_heterogeneous_commits',
      'a burst-accepted request was never reconciled by the serial twin',
      evidence,
    )
  }
  const effect = sign * dB,
    residual = effect - cB
  const full = { ...evidence, burstEffect: effect, residual }
  if (near(effect, cB))
    return reject(
      'burst_conserved',
      'every committed burst amount reconciles exactly (zero residual)',
      full,
    )
  if (!(Math.sign(effect) !== -Math.sign(cB) && Math.abs(effect) < Math.abs(cB))) {
    return reject(
      'burst_delta_outside_admitted_range',
      'the burst residual is not explained by lost committed amounts',
      full,
    )
  }
  const moved = amtB.map(a => sign * (a as number))
  if (coalesced(c, okS, okB, closeOf(b), moved, dB)) return coalescedReject(full)
  return verdict(
    true,
    'lost_update',
    null,
    'Concurrent burst lost committed value: delta falls short of the exact committed sum.',
    full,
  )
}

/** C60-S5: every arm must host-precede the next (`seq` alone never orders a stamped twin: completion straddle). */
function twinOrderError(
  c: ConservationCustody,
  t: ConservationTwin,
  label: string,
): TwinOrderError | null {
  // An unsealed read (no response status) bounds nothing: never an open-ended window.
  if (c.ref(t.before) === null || c.ref(t.after) === null)
    return { code: `${label}_reads_not_monotonic`, unsat: null }
  const [open, close] = [exchangeIdOf(t.before), exchangeIdOf(t.after)]
  let prev = t.before
  for (const m of t.mutations) {
    const arms = { open, close, m: exchangeIdOf(m) }
    const inside = evaluateObligationTree(INSIDE_READ_WINDOW, c.view, { arms, groups: {} })
    if (!inside.ok) return { code: `${label}_mutation_outside_read_window`, unsat: inside }
    const sequential = label === 'serial' ? orderIn(c, prev, m) : null
    if (sequential?.ok === false)
      return { code: 'serial_mutations_not_sequential', unsat: sequential }
    prev = m
  }
  const reads = orderIn(c, t.before, t.after)
  return reads.ok ? null : { code: `${label}_reads_not_monotonic`, unsat: reads }
}
/** A twin order reject; the obligation's frozen UNSAT diff rides along only when one obligation is its gate. */
function twinOrderReject(e: TwinOrderError): EconomicConservationVerdict {
  const v = reject(e.code, 'host event order is not monotonic')
  return e.unsat === null ? v : Object.freeze({ ...v, unsat: e.unsat })
}

/** Economic conservation verdict over a serial control twin and a concurrent burst. */
export function evaluateEconomicConservation(
  input: EconomicConservationInput,
): EconomicConservationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (typeof input.leafPath !== 'string' || !LEAF_PATH_RE.test(input.leafPath))
    return reject('invalid_leaf_path', 'no canonical leaf path declared')
  if (!excludesInterveningWrites(input.zeroInterveningMutations ?? false))
    return reject(
      'intervening_mutations_not_excluded',
      'the host could not exclude intervening mutations',
    )
  const s = input.serialTwin,
    b = input.concurrentBurst
  if (!isTwin(s)) return reject('missing_serial_twin', 'a serial control twin is required')
  if (!isTwin(b)) return reject('missing_concurrent_burst', 'a concurrent burst is required')
  if (
    s.mutations.length === 0 ||
    s.mutations.length > MAX_TWIN_REQUESTS ||
    b.mutations.length > MAX_TWIN_REQUESTS
  ) {
    return reject('twin_size_out_of_bounds', 'twin mutation counts are out of bounds')
  }
  const exErr = witnessedExchangesError([
    ...(s.afterConfirm === undefined ? [] : [[s.afterConfirm, 'serial_after_confirm'] as const]),
    ...(b.afterConfirm === undefined ? [] : [[b.afterConfirm, 'burst_after_confirm'] as const]),
    [s.before, 'serial_before'],
    [s.after, 'serial_after'],
    [b.before, 'burst_before'],
    [b.after, 'burst_after'],
    ...s.mutations.map((m, i) => [m, `serial_mutation_${i}`] as const),
    ...b.mutations.map((m, i) => [m, `burst_mutation_${i}`] as const),
  ])
  if (exErr)
    return reject(exErr, 'every read and mutation must be a distinct host-witnessed exchange')
  const transcript = input.transcript
  let uncited: readonly WitnessedWireExchange[] = []
  if (transcript !== undefined) {
    if (
      !Array.isArray(transcript) ||
      witnessedExchangesError(transcript.map((x, i) => [x, `transcript_${i}`] as const)) !== null
    )
      return reject('intervening_mutations_not_excluded', 'the host round transcript is malformed')
    const citedIds = new Set([...armsOf(s), ...armsOf(b)].map(exchangeIdOf))
    uncited = transcript.filter(x => !citedIds.has(exchangeIdOf(x)))
  }
  if (
    !Number.isSafeInteger(b.concurrency) ||
    b.concurrency < 2 ||
    b.concurrency > b.mutations.length
  ) {
    return reject(
      'burst_not_concurrent',
      'the burst needs concurrency >= 2 within its mutation count',
    )
  }
  const states = resolveTwinStates(
    { binding: s.binding, arms: armsOf(s) },
    { binding: b.binding, arms: armsOf(b) },
    input.zeroInterveningMutations,
    uncited,
  )
  if (states.kind === 'unbound') return reject(states.code, states.reason)
  const c = conservationCustody([...armsOf(s), ...armsOf(b), ...uncited], states)
  if (c === null) return reject('twin_windows_interleave', 'the host arms could not be sealed')
  const orderErr = twinOrderError(c, s, 'serial') ?? twinOrderError(c, b, 'burst')
  if (orderErr) return twinOrderReject(orderErr)
  // The setup may be another persona's (an admin issues the card), but it must have settled before its twin opened.
  if (states.setups.some((x, i) => !c.settled(x) || !precedesIn(c, x, [s, b][i]!.before)))
    return reject('twin_state_unbound', 'a twin setup did not settle before its before read')
  if ([s, b].some(t => t.afterConfirm !== undefined && !precedesIn(c, t.after, t.afterConfirm)))
    return reject('after_read_unsettled', 'a settled tail read does not follow its after read')
  // Trap: a "burst" of sequential requests is a serial twin; on the live contract (a host round transcript) stamped
  // spans must prove two mutations in flight together. Frozen pre-transcript c23 capsules keep their verdicts.
  const bm = b.mutations
  if (
    transcript !== undefined &&
    bm.some(isStamped) &&
    !bm.some((m, i) => bm.slice(i + 1).some(o => overlapsIn(c, m, o)))
  )
    return reject('burst_not_overlapping', 'no two burst mutations were in flight together')
  if (!precedesIn(c, closeOf(s), b.before) && !precedesIn(c, closeOf(b), s.before))
    return reject('twin_windows_interleave', 'the serial and burst windows overlap')
  if (transcript !== undefined) {
    const writers = uncited.filter(x => !c.bodilessRead(x))
    const group = writers.map(exchangeIdOf)
    const unsettled = writers.filter(x => isUnsettledWriteStatus(x.status))
    const intruded = [s, b].some(t => {
      const arms = { open: exchangeIdOf(t.before), close: exchangeIdOf(closeOf(t)) }
      return (
        !evaluateObligationTree(QUIET_WINDOW, c.view, { arms, groups: { uncited: group } }).ok ||
        unsettled.some(x => !precedesIn(c, closeOf(t), x))
      )
    })
    if (intruded)
      return reject(
        'intervening_mutations_not_excluded',
        'an uncited transcript exchange lies, or may still commit, inside a twin window',
      )
  }
  const readSurface = c.surface(s.before)
  if (
    readSurface === null ||
    [s.after, b.before, b.after].some(r => c.surface(r) !== readSurface) ||
    ![s.before, s.after, b.before, b.after].every(c.settled)
  ) {
    return reject('read_surface_mismatch', 'all four reads must be successful reads of one surface')
  }
  if (
    s.mutations.length !== b.mutations.length ||
    [...s.mutations, ...b.mutations].some(m => c.identity(m) === null) ||
    mutationMultiset(c, s) !== mutationMultiset(c, b)
  ) {
    return reject(
      'twin_workload_mismatch',
      'serial twin and burst must issue identical request multisets',
    )
  }
  // Persona A's serial view vs persona B's burst view (per-user quotas) fakes a lost update / over-admission.
  const bind = readBinding(s.before, s)
  if (
    [s, b].some(t => [t.before, t.after].some(r => !c.reads(r) || readBinding(r, t) !== bind)) ||
    ![...s.mutations, ...b.mutations].every(m => actorOf(m) === actorOf(s.before))
  ) {
    return reject(
      'read_binding_mismatch',
      'all four reads must send one principal and header binding, and every mutation that principal',
    )
  }
  if (s.mutations.some(m => c.surface(m) === readSurface))
    return reject('mutation_is_read_surface', 'a mutation hit the read surface')
  const vals = [s.before, s.after, b.before, b.after].map(r => {
    const set = responseWireLeaves(r)
    return set.truncated ? null : wireLeafNumberAt(set.leaves, input.leafPath)
  })
  if (vals.some(v => v === null))
    return reject(
      'conservation_leaf_missing_or_non_numeric',
      'each read needs exactly one numeric leaf at the path',
    )
  const [sb, sa, bb, ba] = vals as [number, number, number, number]
  for (const [t, settledValue] of [
    [s, sa],
    [b, ba],
  ] as const) {
    const tail = t.afterConfirm
    if (tail === undefined) continue
    const set = responseWireLeaves(tail)
    const leaf = set.truncated ? null : wireLeafNumberAt(set.leaves, input.leafPath)
    if (
      leaf !== settledValue ||
      !c.reads(tail) ||
      c.surface(tail) !== readSurface ||
      readBinding(tail, t) !== bind ||
      !c.settled(tail)
    )
      return reject('after_read_unsettled', 'the settled tail read does not confirm the after read')
  }
  if (sb !== bb)
    return reject(
      'twins_start_state_mismatch',
      'serial twin and burst start from different leaf values',
    )
  // Every mutation (serial or burst) must be settled or definitively refused; 5xx, 3xx, async 202 / 206, 200 error
  // envelopes, auth-expired 422s and a `400` no settled sibling vouches for have an unknown leaf effect, never zero.
  if ([s, b].some(t => t.mutations.some(m => c.settlement(m, t.mutations).kind === 'unsettled')))
    return reject(
      'async_mutation_unsettled',
      'a mutation was neither settled nor definitively refused',
    )
  const sOk = s.mutations.filter(c.settled).length,
    bOk = b.mutations.filter(c.settled).length
  if (sOk < 1) return reject('serial_twin_no_success', 'the serial twin admitted no mutation')
  if (bOk < 2)
    return reject('burst_insufficient_successes', 'the burst needs >= 2 successful mutations')
  // Equal success counts never imply equal committed value: only a strictly homogeneous workload may use the unit delta.
  const amountPath = input.committedAmountLeafPath,
    base = { leafPath: input.leafPath, serialSuccesses: sOk, burstSuccesses: bOk }
  if (amountPath !== undefined) {
    if (typeof amountPath !== 'string' || !LEAF_PATH_RE.test(amountPath)) {
      return reject('invalid_leaf_path', 'invalid committed-amount leaf path')
    }
    const settledVerdict = reconcileCommitted(c, amountPath, s, b, sa - sb, ba - bb, base)
    if (settledVerdict) return settledVerdict
  } else if (new Set(s.mutations.map(m => c.identity(m))).size !== 1) {
    return reject(
      'unattributed_heterogeneous_commits',
      'heterogeneous operations carry no host-witnessed committed amount',
      base,
    )
  }
  const unit = (sa - sb) / sOk
  if (!Number.isFinite(unit) || unit === 0)
    return reject('serial_twin_no_unit_effect', 'the serial twin established no per-unit delta')
  const k = (ba - bb) / unit,
    kr = Math.round(k)
  const evidence = { ...base, unitMultiple: k, concurrency: b.concurrency }
  if (!Number.isFinite(k) || Math.abs(k - kr) > MULTIPLE_EPSILON * Math.max(1, Math.abs(k))) {
    return reject(
      'burst_delta_not_unit_multiple',
      'the burst delta is not explained by the per-unit delta (unattributed drift)',
      evidence,
    )
  }
  if (kr === Math.min(bOk, sOk))
    return reject(
      'burst_conserved',
      'the concurrent burst conserved the balance / quota (clean twin)',
      evidence,
    )
  if (kr < 0 || kr > bOk)
    return reject(
      'burst_delta_outside_admitted_range',
      'the burst delta exceeds what its successes can explain',
      evidence,
    )
  const subRule = kr > sOk ? 'over_admission' : 'lost_update'
  // Only a held state refusal bounds what the state admits: a throttle or a later identical success proves no limit,
  // but a throttle beside a held refusal of the same request leaves that refusal's limit proven.
  const refusals = s.mutations.filter(m => !c.settled(m))
  if (
    subRule === 'over_admission' &&
    (refusals.every(m => foldStatus(m.status).kind === 'throttled') ||
      refusals.some(m => {
        const id = c.identity(m)
        return s.mutations.some(x => c.settled(x) && c.identity(x) === id && precedesIn(c, m, x))
      }))
  )
    return reject(
      'async_mutation_unsettled',
      'every serial refusal was a throttle, or one passed before an identical write settled: no state limit is proven',
      evidence,
    )
  const [okS, okB] = [s.mutations.filter(c.settled), b.mutations.filter(c.settled)]
  const moved = okB.map(() => unit)
  if (subRule === 'lost_update' && coalesced(c, okS, okB, closeOf(b), moved, ba - bb))
    return coalescedReject(evidence)
  return verdict(
    true,
    subRule,
    null,
    `Concurrent burst violated conservation (${subRule}) relative to the serial control twin.`,
    {
      ...evidence,
      serialWindow: [exchangeIdOf(s.before), exchangeIdOf(s.after)],
      burstWindow: [exchangeIdOf(b.before), exchangeIdOf(b.after)],
    },
  )
}
