/**
 * Prove-host `protocol_state` race arm shaping (`layer: verify`) for the two untouched kernel race sub-oracles:
 *   - `serial_twin_race`: two fresh-state twins (a `role:'parallel'` burst vs `role:'serial'` awaits) bracketed by
 *     readbacks (`serialTwinRaceCustodyRequest`);
 *   - `mixed_op_race` (C56 M8): runs in host seq order, each opened by its own `role:'freshState'` setup, holding race
 *     arms (`role:'parallel'` released together by ONE `kovo.sync([...])` barrier, or `role:'serial'` awaited one by one) and
 *     closed by a `role:'afterRead'` GET readback. An arm's effect witness is the ONE host-minted `mutationCanary` its
 *     request carried beyond its run's fresh-state handle (`persisted_canary`); the overlapping run is the probe and
 *     the serial run(s) are its controls (`count_exceeds_serial`: one same-op serial twin; `mutually_exclusive_ops`:
 *     A->B and B->A).
 * Every field is a host fact (fact-log timing, host mints, recorded exchanges) or stays absent so the kernel rejects
 * fail-closed; the host never decides a verdict. Choreography gaps return as a typed `RaceShapeGap` the settlement
 * maps onto its classified reject codes.
 */
import { createHash } from 'node:crypto'
import type {
  ProtocolReadArm,
  ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import {
  serialTwinRaceCustodyRequest,
  type ProtocolCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import type { RaceExchangeRecord, RaceTranscript } from '../inline/race-twin-request-identity.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { HANDSHAKE_HOP_ROLE, sealedRoundFactOf } from './prove-handshake-ledger.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  originDispatchLedgerOf,
  type ReadWindow,
  type UnrecordedDispatch,
} from './prove-origin-dispatch-ledger.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { servedFreshStateValue } from './prove-race-fresh-state.ts'
import { unequalSecondOriginOf } from './prove-race-second-origin-parity.ts'
import type { RoundState } from './prove-round-state.ts'
import { forkFreshStateOf, type ForkScopedExchange } from './prove-fork-universe.ts'
import {
  roundTwinsOf,
  serialFirstLiveRace,
  type ProveCallTwins,
  type ProveTwinKind,
} from './prove-sealed-round-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'

type MixedOpRaceInput = Extract<ProtocolStateOracleRequest, { oracle: 'mixed_op_race' }>['input']
type MixedRaceRun = MixedOpRaceInput['parallel']

/** A choreography gap the host names before the kernel runs (the kernel would reject it anyway, less precisely). */
export type RaceShapeGap =
  | { readonly kind: 'burst_missing'; readonly gap: string }
  | { readonly kind: 'fresh_state_unbound'; readonly gap: string }
  | { readonly kind: 'witness_unbound'; readonly gap: string }
  | { readonly kind: 'param_malformed'; readonly gap: string }
  /** A twin's `after` readback and its settled tail re-read disagree: a lagging replica or an async commit. */
  | { readonly kind: 'after_read_unsettled'; readonly gap: string }

export type RaceShape =
  | {
      readonly kind: 'shaped'
      readonly request: ProtocolCustodyRequest
      readonly cited: readonly (RecordedRoundExchange | undefined)[]
    }
  /** The run has no recording fact log: host custody unavailable. */
  | { readonly kind: 'no_custody' }
  | RaceShapeGap

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** Case-insensitive header lookup over a recorded header record (`null` = absent). */
const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? null

/** One race-transcript entry: a round exchange or a run-wide fact-log write witness, under its own host id and `seq`. */
interface RaceTranscriptEntry {
  readonly record: RaceExchangeRecord
  readonly body: string
  readonly requestBody: string
}

const spanOf = (fact: Readonly<HostExchangeFact> | undefined) => ({
  startedAt: fact?.startedAt ?? Number.NaN,
  durationMs: (fact?.endedAt ?? Number.NaN) - (fact?.startedAt ?? Number.NaN),
})

function roundEntryOf(
  core: ProveHostCore,
  ex: RecordedRoundExchange,
  fact: Readonly<HostExchangeFact> | undefined,
): RaceTranscriptEntry {
  return {
    record: {
      exchangeId: ex.exchangeId,
      seq: fact?.seq ?? ex.seq,
      ...spanOf(fact),
      request: {
        origin: ex.origin,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        headers: { ...ex.requestHeaders },
        bodyBytes: Buffer.byteLength(ex.requestBody ?? ''),
        bodySha256: sha256(ex.requestBody ?? ''),
        personaHandle: personaInfoOf(core, ex.actorPersona).authenticated ? ex.actorPersona : null,
        nonce: '',
      },
      response: {
        status: ex.status,
        headers: { ...ex.responseHeaders },
        bodyBytes: Buffer.byteLength(ex.responseBody),
        bodySha256: sha256(ex.responseBody),
        mediaType: headerOf(ex.responseHeaders, 'content-type') ?? '',
      },
    },
    body: ex.responseBody,
    requestBody: ex.requestBody ?? '',
  }
}

/** A run-wide sealed fact the round never cited: recorded verbatim so the readback-window veto sees its write. */
function foreignEntryOf(fact: Readonly<HostExchangeFact>): RaceTranscriptEntry {
  const requestBody = fact.rawRequestBody ?? ''
  const responseBody = fact.rawResponseBody ?? ''
  return {
    record: {
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      ...spanOf(fact),
      request: {
        origin: fact.origin,
        method: fact.method,
        pathAndQuery: fact.pathAndQuery,
        headers: { ...fact.requestHeaders },
        bodyBytes: Buffer.byteLength(requestBody),
        bodySha256: sha256(requestBody),
        personaHandle: null,
        nonce: '',
      },
      ...(fact.status === null
        ? {}
        : {
            response: {
              status: fact.status,
              headers: { ...fact.responseHeaders },
              bodyBytes: Buffer.byteLength(responseBody),
              bodySha256: sha256(responseBody),
              mediaType: headerOf(fact.responseHeaders, 'content-type') ?? '',
            },
          }),
    },
    body: responseBody,
    requestBody,
  }
}

/**
 * A fact that completed (`seq`) and ended (host clock) strictly before the round's first exchange started can sit in no
 * readback window of the round; every other run-wide fact (concurrent sibling rounds / workers, unstamped spans) stays.
 */
function precedesRound(
  fact: Readonly<HostExchangeFact>,
  firstSeq: number,
  firstStart: number,
): boolean {
  const ended = fact.endedAt ?? Number.NaN
  return (
    fact.seq < firstSeq &&
    Number.isFinite(ended) &&
    Number.isFinite(firstStart) &&
    ended < firstStart
  )
}

/** Whether `ex` is a handshake ledger row whose own request the run fact log sealed (its recorder id names the fact). */
function sealedSignInHop(
  ex: RecordedRoundExchange,
  factLog: Pick<HostFactLog, 'getExchange'>,
): boolean {
  return ex.roleTag === HANDSHAKE_HOP_ROLE && sealedRoundFactOf(ex, factLog) !== undefined
}

/**
 * The race custody view: the round's host facts (start time + duration from the run fact log) merged in host `seq`
 * order with every run-wide sealed exchange the round did not record (sibling rounds / workers), so the readback-window
 * write-quiescence veto (`readbackWindowQuiescent`) inspects every write inside a twin's window. It reads the sealed
 * facts directly and holds all of them: a bounded copy would evict the very write the veto exists to see. A write the
 * run dispatched but has not recorded (a sibling hop in flight at settlement, an abandoned hop, an evicted abandoned
 * span) overlapping the round's window has no sealed fact the veto could read, so the view fails closed (a typed
 * `witness_unbound` gap): the
 * veto reads the same window the quiesce credit reads (`unrecordedInWindow`), in-flight dispatches included. A write on
 * a universe no round exchange reached (a sibling fork) is in no window of the round. A WebSocket the app never closed has
 * a sealed fact, but the app may write for it after that fact landed, so it fails the view closed too.
 * A sign-in of the host is the one exception to the round's window. Whoever asked for it, it does not count if the app had
 * answered it before the setup of the first twin was sent, or if it began after the last twin's `after` readback: then every
 * twin met the same app. One between the twins counts: it may give one twin what the other had used up. Twins on forks of
 * their own share no app, so there every sign-in counts.
 */
function raceTranscriptOf(
  core: ProveHostCore,
  exchanges: readonly RecordedRoundExchange[],
  twins: ProveCallTwins | null,
):
  | RaceTranscript
  | { readonly kind: 'no_custody' }
  | Extract<RaceShapeGap, { kind: 'witness_unbound' }> {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return { kind: 'no_custody' }
  // A sign-in hop is recorded twice: its sealed fact stands for it below, on the host clock its ledger row lacks.
  const own = exchanges.filter(ex => !sealedSignInHop(ex, factLog))
  const round = own.map(ex => roundEntryOf(core, ex, factLog.getExchange(ex.exchangeId)))
  const roundIds = new Set(own.map(ex => ex.exchangeId))
  const first = round.reduce<RaceExchangeRecord | null>(
    (a, { record }) => (a && a.seq <= record.seq ? a : record),
    null,
  )
  const dispatches = originDispatchLedgerOf(factLog)
  const universes = dispatches.universesOf(exchanges)
  const window = { anchorSeq: first?.seq ?? 0, endSeq: Number.POSITIVE_INFINITY }
  if (dispatches.unfinishedInWindow(window, universes))
    return { kind: 'witness_unbound', gap: UNFINISHED_SOCKET_GAP }
  const unrecorded = dispatches.unrecordedInWindow(window, universes)
  const runs = twins?.kind === 'twins' ? twins.runs : []
  const windows = runs.map((run): ReadWindow | null => {
    const [first, last] = [run.setupFrom, run.after].map(id => factLog.getExchange(id))
    return first && last ? { first, last } : null
  })
  const isOneApp = runs.every(run => run.universe.kind === 'live_fresh_state')
  const isOutsideTwins = (d: UnrecordedDispatch): boolean => {
    const places = new Set(windows.map(w => (w === null ? 'during' : dispatches.placeOf(d, w))))
    return isOneApp && places.size === 1 && !places.has('during')
  }
  const blocking = unrecorded.spans.filter(d => {
    if (isReplaySafeReadMethod(d.method)) return false
    return d.sentBy.kind === 'request' || !isOutsideTwins(d)
  })
  if (unrecorded.abandonedOverflowed || blocking.some(d => d.sentBy.kind === 'request'))
    return { kind: 'witness_unbound', gap: UNRECORDED_WRITE_GAP }
  if (blocking.length > 0)
    return { kind: 'witness_unbound', gap: isOneApp ? SIGN_IN_GAP : FORKED_SIGN_IN_GAP }
  const foreign = factLog
    .orderedExchanges()
    .filter(f => !roundIds.has(f.exchangeId) && dispatches.mayReach(f, universes))
    .filter(f => !first || !precedesRound(f, first.seq, first.startedAt))
    .map(foreignEntryOf)
  const entries = [...round, ...foreign].sort((a, b) => a.record.seq - b.record.seq)
  const byId = new Map(entries.map(e => [e.record.exchangeId, e]))
  const records = entries.map(e => e.record)
  return {
    get: id => byId.get(id)?.record,
    body: id => byId.get(id)?.body,
    requestBody: id => byId.get(id)?.requestBody,
    list: () => records,
  }
}

const UNRECORDED_WRITE_GAP =
  'a state-changing request of this run was still in flight (or abandoned unanswered) inside the race readback ' +
  'window, so its write has no sealed fact the readback-window veto can read: settle the race after every sibling ' +
  'request has answered (await it before the twins run)'

const UNFINISHED_SOCKET_GAP =
  'a WebSocket of this run ended without a close frame from the app during the race, so the app may still write for it and ' +
  'no record says when: race in a script that opens no WebSocket, or only one that the app itself closes'

const SIGN_IN_GAP =
  "a sign-in ran between the setup of the race's first twin and the last readback, or had no answer by then, and no record " +
  'says what it wrote: call user.loginAs before kovo.setup, never inside it (each twin runs the setup again), and await it. ' +
  'If this script signs nobody in, the host renewed a session meanwhile: run the proof again'

const FORKED_SIGN_IN_GAP =
  'a sign-in ran in a race whose twins each have a fork of their own, and no record says what it wrote there: race with ' +
  'the sessions the users already have, without user.loginAs. If this script signs nobody in, the host renewed a session ' +
  'meanwhile: run the proof again'

/** Plaintext of every host-minted `mutationCanary` handle of the round. */
export const mutationCanariesOf = (state: RoundState): ReadonlyMap<string, string> =>
  new Map(state.canaries.filter(c => c.kind === 'mutationCanary').map(c => [c.handle, c.plaintext]))

/**
 * The fresh-state identity a `role:'freshState'` setup minted: the host-minted `mutationCanary` handle its request
 * carried, else the ONE value its own 2xx JSON response served that every race arm of its run transmits
 * (`servedFreshStateValue`). P5C: a run wholly on one `kovo.prove({ twins })` twin fork is identified by that host-checked-out
 * fork (`fork:<forkId>`, the token unchanged); a run straddling universes binds nothing (`forkFreshStateOf`).
 */
export function freshStateOf(
  fresh: RecordedRoundExchange,
  arms: readonly RecordedRoundExchange[],
  canaryPlaintexts: ReadonlyMap<string, string>,
  forkScopes: readonly ForkScopedExchange[],
): { readonly id: string; readonly token: string } | null {
  const own = ownFreshStateOf(fresh, arms, canaryPlaintexts)
  if (own === null) return null
  const fork = forkFreshStateOf(forkScopes, [fresh, ...arms])
  switch (fork.kind) {
    case 'unforked':
      return own
    case 'split':
      return null
    case 'forked':
      return { id: fork.freshStateId, token: own.token }
    default:
      return assertNever(fork)
  }
}

function ownFreshStateOf(
  fresh: RecordedRoundExchange,
  arms: readonly RecordedRoundExchange[],
  canaryPlaintexts: ReadonlyMap<string, string>,
): { readonly id: string; readonly token: string } | null {
  const minted = fresh.usedHandles.find(h => canaryPlaintexts.has(h))
  if (minted !== undefined) return { id: minted, token: canaryPlaintexts.get(minted)! }
  const served = servedFreshStateValue(fresh, arms)
  // The served VALUE is the identity: two twins served one value share one state (the kernel rejects it).
  return served === null ? null : { id: `served:${served}`, token: served }
}

/** The one host twin custody that runs a race's twins (the host stamps every slot below itself). */
const TWINS_RACE_FIX =
  'await kovo.setup(() => owner.fetch(createUrl, init)); await kovo.probe(s => kovo.sync([() => ' +
  'owner.fetch(opUrl, init), ...]), { observe: s => owner.fetch(readUrl) }) runs the burst ' +
  'twin and its serial twin on fresh target copies'

const FRESH_STATE_FIX =
  `${TWINS_RACE_FIX}; setup's last request is each twin's fresh state (a fresh kovo.mint('mutationCanary') handle, or a ` +
  '2xx JSON response that serves ONE value every arm of the twin sends)'

type RoundTwins = Extract<ProveCallTwins, { kind: 'twins' }>

/**
 * Whether `race` twins settle as `serial_twin_race`: the host ran them in place, serial first, or each on its own fork
 * (no shared budget there, so either order is sound), and no arm carried an own
 * `mutationCanary` effect witness (one its twin's setup did not mint), so only the conserved readback number can count
 * their effects.
 */
export function readbackSerialTwinRace(
  twins: RoundTwins,
  state: Pick<RoundState, 'exchanges' | 'canaries'>,
): boolean {
  const canaries = new Set(
    state.canaries.filter(c => c.kind === 'mutationCanary').map(c => c.handle),
  )
  const handlesOf = (id: string): readonly string[] =>
    state.exchanges.find(e => e.exchangeId === id)?.usedHandles ?? []
  const carriesWitness = (run: RoundTwins['runs'][number]): boolean => {
    const setup = new Set(handlesOf(run.fresh))
    return run.arms.some(id => handlesOf(id).some(h => canaries.has(h) && !setup.has(h)))
  }
  const isolated = twins.of === 'race' && twins.runs.every(r => r.universe.kind === 'fork')
  return (serialFirstLiveRace(twins) || isolated) && !twins.runs.some(carriesWitness)
}

interface NumberLeaf {
  readonly path: readonly string[]
  readonly value: number
}

/** Every finite number of a JSON document, keyed by its member path. */
function numberLeavesOf(json: unknown): ReadonlyMap<string, NumberLeaf> {
  const out = new Map<string, NumberLeaf>()
  const open: { readonly path: readonly string[]; readonly value: unknown }[] = [
    { path: [], value: json },
  ]
  for (let node = open.pop(); node !== undefined; node = open.pop()) {
    const { path, value } = node
    if (typeof value === 'number' && Number.isFinite(value))
      out.set(JSON.stringify(path), { path, value })
    else if (value !== null && typeof value === 'object')
      for (const [k, v] of Object.entries(value)) open.push({ path: [...path, k], value: v })
  }
  return out
}

/**
 * Whether two reads of one surface hold numbers at the same paths and agree (no tolerance) on the one at `statePath`, the
 * only number the kernel reads: a server clock beside it may tick. An empty `statePath` names none, so all must agree.
 */
function sameNumbers(a: unknown, b: unknown, statePath: readonly string[]): boolean {
  const [x, y] = [numberLeavesOf(a), numberLeavesOf(b)]
  const named = statePath.length === 0 ? null : JSON.stringify(statePath)
  return (
    x.size === y.size &&
    [...x].every(([key, { value }]) => {
      const other = y.get(key)
      return other !== undefined && (other.value === value || (named !== null && key !== named))
    })
  )
}

/**
 * The conserved-state path of a host-run race that named none: the ONE number the serial twin's arms moved between its
 * own readbacks. None or several read as no path (the host never picks among candidates), and so does an `after` its
 * settled tail re-read (`afterConfirm`) disagrees with, so the host never derives a path from an unsettled read.
 */
export function movedStatePathOf(state: RoundState): readonly string[] {
  const serial = roundTwinsOf(state.proveCalls)?.runs.find(r => r.role === 'serial')
  if (serial === undefined) return []
  const read = (id: string): unknown => state.exchanges.find(e => e.exchangeId === id)?.responseJson
  const { after: afterId, afterConfirm } = serial
  if (afterConfirm !== null && !sameNumbers(read(afterId), read(afterConfirm), [])) return []
  const after = numberLeavesOf(read(afterId))
  const moved = [...numberLeavesOf(read(serial.before))].flatMap(([key, { path, value }]) => {
    const settled = after.get(key)
    return settled === undefined || settled.value === value ? [] : [path]
  })
  return moved.length === 1 ? moved[0]! : []
}

/** A twin's settled tail re-read; `unrecorded`: its twin run names one the round holds no exchange of. */
type SettledTail =
  | { readonly kind: 'none' }
  | { readonly kind: 'unrecorded'; readonly exchangeId: string }
  | { readonly kind: 'read'; readonly exchange: RecordedRoundExchange }

/**
 * The settled tail of one `after` readback: its host twin run's `afterConfirm`, else (script-tagged twins) the next
 * role-tagged exchange when it is an `afterRead` repeating the same read. Any other tagged exchange belongs to the next
 * twin or to another surface, so it confirms nothing.
 */
function settledTailOf(state: RoundState, after: RecordedRoundExchange): SettledTail {
  const xs = state.exchanges
  const run = roundTwinsOf(state.proveCalls)?.runs.find(r => r.after === after.exchangeId)
  if (run !== undefined) {
    const id = run.afterConfirm
    if (id === null) return { kind: 'none' }
    const exchange = xs.find(e => e.exchangeId === id)
    return exchange ? { kind: 'read', exchange } : { kind: 'unrecorded', exchangeId: id }
  }
  const next = xs.find(e => e.seq > after.seq && e.roleTag !== undefined)
  const repeats =
    next?.roleTag === 'afterRead' &&
    next.origin === after.origin &&
    next.method === after.method &&
    next.pathAndQuery === after.pathAndQuery &&
    next.actorPersona === after.actorPersona
  return repeats ? { kind: 'read', exchange: next } : { kind: 'none' }
}

/**
 * Why `side`'s `after` readback is unsettled (`null`: its settled tail agrees, or it has none): both reads serve the
 * same number at `statePath` (empty: the same numbers everywhere) and list the same `witnesses` (the arms' persisted
 * effects a mixed race counts).
 */
function unsettledAfterOf(
  state: RoundState,
  side: 'parallel' | 'serial',
  after: RecordedRoundExchange | undefined,
  statePath: readonly string[],
  witnesses: readonly string[],
): string | null {
  if (after === undefined) return null
  const tail = settledTailOf(state, after)
  switch (tail.kind) {
    case 'none':
      return null
    case 'unrecorded':
      return `the ${side} twin's settled tail re-read ${tail.exchangeId} was not recorded`
    case 'read': {
      const [read, reread] = [after, tail.exchange]
      const pair = `the ${side} twin's after readback ${read.exchangeId} and its re-read ${reread.exchangeId}`
      if (!sameNumbers(read.responseJson, reread.responseJson, statePath))
        return `${pair} serve different numbers`
      const lists = (ex: RecordedRoundExchange, w: string) => ex.responseBody.includes(w)
      return witnesses.every(w => lists(read, w) === lists(reread, w))
        ? null
        : `${pair} list different race effects`
    }
    default:
      return assertNever(tail)
  }
}

const SETTLED_READ_FIX =
  'a lagging replica or an async commit is no race effect: read back a surface whose numbers have settled once the ' +
  'probe has answered and change only with the raced operation'

/** The gap of forked twins a live second origin served differently (`null`: none; no fact log is `no_custody`). */
function secondOriginGapOf(
  core: ProveHostCore,
  state: RoundState,
): Extract<RaceShapeGap, { kind: 'witness_unbound' }> | null {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const twins = roundTwinsOf(state.proveCalls)
  const gap = unequalSecondOriginOf(twins, state.exchanges, core.targetOrigin, factLog)
  return gap === null ? null : { kind: 'witness_unbound', gap }
}

/** Twin custody: each burst's bracketing readbacks and the fresh state its own setup minted (handle or adopt). */
export function shapeSerialTwinRace(
  core: ProveHostCore,
  state: RoundState,
  statePath: () => readonly string[],
): RaceShape {
  const xs = state.exchanges
  const parallel = xs.filter(e => e.roleTag === 'parallel')
  const serial = xs.filter(e => e.roleTag === 'serial')
  const emptyBurst = [
    ...(parallel.length === 0 ? ['parallel'] : []),
    ...(serial.length === 0 ? ['serial'] : []),
  ]
  if (emptyBurst.length > 0) {
    const gap =
      `no ${emptyBurst.join(' / ')} burst exchange was recorded: ${TWINS_RACE_FIX} (the probe fires ` +
      'its race as ONE kovo.sync([...]) barrier)'
    return { kind: 'burst_missing', gap }
  }
  const transcript = raceTranscriptOf(core, xs, roundTwinsOf(state.proveCalls))
  if ('kind' in transcript) return transcript
  const unequal = secondOriginGapOf(core, state)
  if (unequal !== null) return unequal
  const idOf = (ex: RecordedRoundExchange | undefined): string => ex?.exchangeId ?? ''
  const canaryPlaintexts = mutationCanariesOf(state)
  const twin = (batch: readonly RecordedRoundExchange[]) => {
    const lo = Math.min(...batch.map(e => e.seq))
    const hi = Math.max(...batch.map(e => e.seq))
    const before = xs.filter(e => e.roleTag === 'beforeRead' && e.seq < lo).at(-1)
    const after = xs.find(e => e.roleTag === 'afterRead' && e.seq > hi)
    const fresh = xs.filter(e => e.roleTag === 'freshState' && e.seq < (before?.seq ?? lo)).at(-1)
    const freshState = fresh
      ? freshStateOf(fresh, batch, canaryPlaintexts, state.fork.scopes)
      : null
    return { before, after, fresh, freshState }
  }
  const [p, s] = [twin(parallel), twin(serial)]
  const unbound = (['parallel', 'serial'] as const).flatMap((side, i) => {
    const t = i === 0 ? p : s
    if (t.freshState !== null) return []
    return [
      t.fresh
        ? `the ${side} twin's freshState ${t.fresh.exchangeId} carried no host-minted mutationCanary ` +
          'handle and its response served no one value every arm sends'
        : `the ${side} twin has no freshState exchange before its burst`,
    ]
  })
  if (unbound.length > 0)
    return { kind: 'fresh_state_unbound', gap: `${unbound.join('; ')}: ${FRESH_STATE_FIX}` }
  const path = statePath()
  const unsettled = [
    unsettledAfterOf(state, 'parallel', p.after, path, []),
    unsettledAfterOf(state, 'serial', s.after, path, []),
  ].filter(why => why !== null)
  if (unsettled.length > 0)
    return { kind: 'after_read_unsettled', gap: `${unsettled.join('; ')}: ${SETTLED_READ_FIX}` }
  const request = serialTwinRaceCustodyRequest({
    transcript,
    batchId: `${core.runId}:r${state.round}:race`,
    burst: parallel.map(e => ({ exchangeId: idOf(e), status: e.status })),
    serial: serial.map(e => ({ exchangeId: idOf(e), status: e.status })),
    state: {
      kind: 'fresh_twins',
      statePath: path,
      parallel: {
        freshStateId: p.freshState!.id,
        freshStateToken: p.freshState!.token,
        beforeReadId: idOf(p.before),
        afterReadId: idOf(p.after),
      },
      serial: {
        freshStateId: s.freshState!.id,
        freshStateToken: s.freshState!.token,
        beforeReadId: idOf(s.before),
        afterReadId: idOf(s.after),
      },
    },
  })
  const cited = [p.fresh, p.before, ...parallel, p.after, s.fresh, s.before, ...serial, s.after]
  return { kind: 'shaped', request, cited }
}

/** The declared `mixed_op_race` invariant (`--args` / `kovo.bind({ params })`). */
type MixedInvariant =
  | { readonly invariant: 'count_exceeds_serial'; readonly allowedLimit: number }
  | { readonly invariant: 'mutually_exclusive_ops' }

const MIXED_INVARIANTS = ['count_exceeds_serial', 'mutually_exclusive_ops'] as const
/** Serial control runs each invariant compares the overlapping run against. */
const SERIAL_RUNS: Readonly<Record<MixedInvariant['invariant'], number>> = {
  count_exceeds_serial: 1,
  mutually_exclusive_ops: 2,
}

/** The invariant a host twin custody's run shape is (`race`: one serial twin, `race_mutual`: A->B and B->A). */
const TWIN_INVARIANTS: Readonly<Record<ProveTwinKind, MixedInvariant['invariant'] | null>> = {
  race: 'count_exceeds_serial',
  race_mutual: 'mutually_exclusive_ops',
  prerequisite: null,
}

function mixedInvariantOf(state: RoundState): MixedInvariant | RaceShapeGap {
  const params = effectiveProveArgs(state.bindings)
  const twins = roundTwinsOf(state.proveCalls)
  const ran = twins === null ? undefined : (TWIN_INVARIANTS[twins.of] ?? undefined)
  // A twins round's run shape IS its invariant: a declared param must agree with it.
  if (ran !== undefined && params['invariant'] !== undefined && params['invariant'] !== ran)
    return {
      kind: 'param_malformed',
      gap: `param invariant ${JSON.stringify(params['invariant'])}: twins '${twins!.of}' runs ${ran}`,
    }
  const inv = ran ?? params['invariant']
  if (inv === 'mutually_exclusive_ops') return { invariant: inv }
  // A non-integer / absent limit reaches the kernel as NaN, which refuses it (`invalid_limit`).
  const limit = params['allowedLimit']
  if (inv === 'count_exceeds_serial')
    return { invariant: inv, allowedLimit: typeof limit === 'number' ? limit : Number.NaN }
  return {
    kind: 'param_malformed',
    gap: `param invariant ${JSON.stringify(inv)}: expected one of [${MIXED_INVARIANTS.join(', ')}]`,
  }
}

/**
 * Whether the round's declared invariant is a single-winner one (`mutually_exclusive_ops`, or `count_exceeds_serial` at
 * `allowedLimit: 1`): the only rounds the causal `single_winner` request states. A larger limit lawfully admits several
 * sequential winners, which that request would refuse (`sequential_also_violates`).
 */
export function singleWinnerRound(state: RoundState): boolean {
  const inv = mixedInvariantOf(state)
  if ('kind' in inv) return false
  switch (inv.invariant) {
    case 'mutually_exclusive_ops':
      return true
    case 'count_exceeds_serial':
      return inv.allowedLimit === 1
    default:
      return assertNever(inv)
  }
}

export interface MixedRun {
  readonly fresh: RecordedRoundExchange
  readonly arms: RecordedRoundExchange[]
  after: RecordedRoundExchange | undefined
}

/** Runs in host seq order: each `freshState` opens one, race arms join it, its first later `afterRead` closes it. */
export function mixedRunsOf(xs: readonly RecordedRoundExchange[]) {
  const runs: MixedRun[] = []
  const stray: RecordedRoundExchange[] = []
  let cur: MixedRun | undefined
  for (const ex of [...xs].sort((a, b) => a.seq - b.seq)) {
    if (ex.roleTag === 'freshState') runs.push((cur = { fresh: ex, arms: [], after: undefined }))
    else if (ex.roleTag === 'parallel' || ex.roleTag === 'serial') {
      if (cur !== undefined && cur.after === undefined) cur.arms.push(ex)
      else stray.push(ex)
    } else if (ex.roleTag === 'afterRead' && cur?.after === undefined && cur?.arms.length)
      cur.after = ex
  }
  return { runs: runs.filter(r => r.arms.length > 0), stray }
}

const runKindOf = (r: MixedRun): 'parallel' | 'serial' | null => {
  const tags = new Set(r.arms.map(a => a.roleTag))
  return tags.size !== 1 ? null : tags.has('parallel') ? 'parallel' : 'serial'
}

/**
 * A race arm in the kernel's declared plain `ProtocolExchange` shape: its body is the host-decoded `requestJson`
 * reading, never the raw wire `requestBody` (the kernel's header-only canary scan blanks `requestJson` and the target,
 * so a raw body would read as a header-borne canary). A canary a folded duplicate key hides is simply absent: the
 * kernel then rejects the arm (`probe_missing_canary`), never confirms on it.
 */
export function raceArmOf(arm: ProtocolReadArm): ProtocolReadArm {
  const { requestBody: _rawWireBody, ...exchange } = arm
  return exchange
}

/**
 * The effect witness of one race arm: the ONE host-minted `mutationCanary` it carried that no setup did (`null`: none, or
 * several).
 */
export function armWitnessOf(
  ex: RecordedRoundExchange,
  canaryPlaintexts: ReadonlyMap<string, string>,
  setupHandles: ReadonlySet<string>,
): string | null {
  const own = [...new Set(ex.usedHandles)].filter(
    h => canaryPlaintexts.has(h) && !setupHandles.has(h),
  )
  return own.length === 1 ? canaryPlaintexts.get(own[0]!)! : null
}

const MIXED_RUN_FIX =
  `${TWINS_RACE_FIX} (a kovo.sync([...]) of two different requests also runs the reversed serial order; count_exceeds_serial reads ` +
  "params.allowedLimit); every probe arm carries ONE own kovo.mint('mutationCanary') handle"

/**
 * `mixed_op_race` custody over the round's runs (`timed` = the settlement's host-timed kernel arm of one exchange).
 * Exactly one overlapping run plus the invariant's serial control runs, each on its own fresh state (its setup and
 * the token that setup minted ride the run for kernel attestation); every arm's witness is the single
 * `mutationCanary` handle it carried that its run's setup did not.
 */
export function shapeMixedOpRace(
  core: ProveHostCore,
  state: RoundState,
  timed: (ex: RecordedRoundExchange) => ProtocolReadArm,
): RaceShape {
  const inv = mixedInvariantOf(state)
  if ('kind' in inv) return inv
  if (!evidenceFactLog(core.evidence)) return { kind: 'no_custody' }
  const unequal = secondOriginGapOf(core, state)
  if (unequal !== null) return unequal
  const { runs, stray } = mixedRunsOf(state.exchanges)
  if (stray.length > 0) {
    const ids = stray.map(e => e.exchangeId).join(', ')
    return {
      kind: 'fresh_state_unbound',
      gap: `race arm(s) ${ids} follow no open run: ${MIXED_RUN_FIX}`,
    }
  }
  const kinds = runs.map(runKindOf)
  const parallel = runs.filter((_, i) => kinds[i] === 'parallel')
  const serials = runs.filter((_, i) => kinds[i] === 'serial')
  const want = SERIAL_RUNS[inv.invariant]
  if (kinds.includes(null) || parallel.length !== 1 || serials.length !== want) {
    const gap =
      `${inv.invariant} needs exactly 1 overlapping run and ${want} serial run(s) (recorded ` +
      `${parallel.length} / ${serials.length}${kinds.includes(null) ? ', a run mixes both tags' : ''}): ` +
      MIXED_RUN_FIX
    return { kind: 'burst_missing', gap }
  }
  const canaries = mutationCanariesOf(state)
  const fresh = new Map(
    runs.map(r => [r, freshStateOf(r.fresh, r.arms, canaries, state.fork.scopes)] as const),
  )
  const unfresh = runs.filter(r => fresh.get(r) === null).map(r => r.fresh.exchangeId)
  if (unfresh.length > 0) {
    const gap =
      `freshState ${unfresh.join(', ')} carried no host-minted mutationCanary handle and served no one ` +
      `value every arm of its run sends: ${MIXED_RUN_FIX}`
    return { kind: 'fresh_state_unbound', gap }
  }
  const setupHandles = new Set(runs.flatMap(r => r.fresh.usedHandles))
  const witnessOf = (ex: RecordedRoundExchange) => armWitnessOf(ex, canaries, setupHandles)
  const unwitnessed = runs.flatMap(r => r.arms.filter(a => witnessOf(a) === null))
  if (unwitnessed.length > 0) {
    const ids = unwitnessed.map(e => e.exchangeId).join(', ')
    const gap = `race arm(s) ${ids} must each carry exactly one own kovo.mint('mutationCanary') handle`
    return { kind: 'witness_unbound', gap }
  }
  const witnesses = runs.flatMap(r => r.arms.map(a => witnessOf(a)!))
  const unsettled = runs.flatMap(
    (r, i) => unsettledAfterOf(state, kinds[i]!, r.after, [], witnesses) ?? [],
  )
  if (unsettled.length > 0)
    return { kind: 'after_read_unsettled', gap: `${unsettled.join('; ')}: ${SETTLED_READ_FIX}` }
  const runOf = (r: MixedRun, i: number): MixedRaceRun => ({
    batchId: `${core.runId}:r${state.round}:mixed:${i}`,
    freshStateId: fresh.get(r)!.id,
    // RACE-FRESH-STATE-FP: the run's own setup + the token it minted (the kernel attests, folds, and vetoes reuse).
    freshSetup: { exchange: raceArmOf(timed(r.fresh)), token: fresh.get(r)!.token },
    arms: r.arms.map(ex => ({
      exchange: raceArmOf(timed(ex)),
      witnessValue: witnessOf(ex),
      redemption: null,
    })),
    afterReadback: r.after ? timed(r.after) : null,
  })
  const ordered = [parallel[0]!, ...serials]
  const [par, s1, s2] = ordered.map(runOf)
  const base = {
    witness: { kind: 'persisted_canary' } as const,
    parallel: par!,
    transcript: state.exchanges.map(timed),
  }
  const input: MixedOpRaceInput =
    inv.invariant === 'count_exceeds_serial'
      ? { ...base, invariant: inv.invariant, allowedLimit: inv.allowedLimit, serial: s1! }
      : { ...base, invariant: inv.invariant, orderAB: s1!, orderBA: s2! }
  const cited = ordered.flatMap(r => [r.fresh, ...r.arms, r.after])
  return {
    kind: 'shaped',
    request: { family: 'protocol_state', input: { oracle: 'mixed_op_race', input } },
    cited,
  }
}
