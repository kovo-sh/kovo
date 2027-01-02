/**
 * KU-3 live producer (`layer: verify`): the host's DB row-insert bracket around a credential-free create whose wire
 * carries no plaintext canary (an opaque binary / multipart upload), settled through the untouched kernel's
 * `missing_authentication` `create` arm (`kernel/causal/db-row-insert-stage.ts`): {@link armDbInsertBracket} is the host's
 * preparation (every send and read), {@link judgeDbInsertBracket} the synchronous kernel evaluation.
 *
 * The round's own recorded exchanges name the operation (never a route, table or column name):
 *  - the probe: the round's credential-free accepted write (`missing_authentication` settlement's probe);
 *  - the authenticated create: the round's credentialed accepted write of the same method and path (its control);
 *  - the owner readback: the round's last credentialed served `GET` on the probe's origin (the caller's own read of
 *    where the created entity shows up);
 *  - the sibling guard: the round's last credential-free same-verb direct-sibling write the kernel's wire fold reads as an
 *    auth denial (a typed denial status or an auth-sink redirect; never another redirect or a body-read denial).
 *
 * The host then replays them on the round's one host counter, every replay its own demand, with seven whole-scope
 * lab DB reads (`DbSnapshotPort.captureScope`, host-signed with no bracket phase) interleaved:
 *   siblingGuardServed (the guard's authenticated twin) < [cursor] < ownerBefore < sWarm0 < anonSafeGet < sWarm1 < s0 <
 *   authControl < s1 < negControl (the guard's credential-free replay) < s2 < probe < s3 < s4 <
 *   ownerAfter < anonReadback < outsiderReadback,
 * every read covering each lab database that holds a table; the bracket cites the ONE database that moved across the
 * window (`movedPlantOf`: several moving, or any candidate unread, arms nothing);
 * then seals the round's ledger with the broker's quiescence over the cursor span (`sealedRoundLedgerOf`). Every rule
 * is the kernel's: this module picks, sends, reads and cites, and never decides a verdict. An unbound DB port, a
 * missing round role, an incomplete read or a failed send leaves the bracket unarmed (the caller keeps its own verdict).
 * A round with every role but the guard is read all the same (`no_sibling_guard`): the two guard replays are not sent, and the
 * request cites none ({@link NO_GUARD}), so the kernel refuses it and only the sealed reads reach policy review
 * ({@link captureUnguardedInsertReads}, which counts that expected refusal apart from a vetoed bracket).
 */
import { ANONYMOUS_PERSONA } from '../../core/ports/kernel-host-ports.ts'
import {
  verifyHostDbRowSnapshotFact,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { MissingAuthnCausalRequest } from '../../kernel/causal/adapters/missing-authn-causal-adapter.ts'
import { namesUncitedSlots } from '../../kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts'
import { isDirectSiblingRoute } from '../../kernel/causal/anon-create-entitlement.ts'
import type { DbRowInsertBracket } from '../../kernel/causal/db-row-diff-types.ts'
import { isErr } from '../../core/fx/result.ts'
import type { DbScopeRead, DbSnapshotReadOutcome } from '../../runtime/lab/db-row-snapshot.ts'
import type { evaluateDbRowInsertStage } from '../../kernel/causal/db-row-insert-stage.ts'
import { pathOf } from '../../kernel/support/missing-authentication-anon-carriers.ts'
import {
  runArmSandwich,
  type CausalArm,
  type CounterSink,
} from './choreography/control-arm-builders.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'
import {
  openDbBracketCursor,
  sealedRoundLedgerOf,
  timedRoundDbRead,
  type TimedRoundDbRead,
} from './prove-db-bracket-scope.ts'
import { sealedCapture, signRoundDbFact } from './prove-db-bracket-seal.ts'
import { snapshotPortOfRound } from './prove-db-universe-port.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { ROUND_DIAL } from './prove-fork-universe.ts'
import { hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'
import { UNPLANTED_HOP } from './prove-quiet-window.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { isServedOk, mayHaveLandedWrite, wireAuthDenialOf } from './support/wire-reading.ts'

/** The KU-3 stage's closed reject codes (the facade's `unsat.reason` of a vetoed insert bracket). */
export type DbRowInsertRejectReason = Extract<
  ReturnType<typeof evaluateDbRowInsertStage>,
  { readonly confirmed: false }
>['reasonCode']

/**
 * The insert bracket's outcome: not applicable to the round, a named host producer miss, the reads of a round that refused
 * no sibling route (never a verdict), or the armed kernel request.
 */
export type DbInsertBracketArming =
  | { readonly kind: 'not_applicable'; readonly reason: string }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'no_sibling_guard'
      readonly reason: 'db_insert_sibling_guard_missing'
      readonly request: MissingAuthnCausalRequest
    }
  | {
      readonly kind: 'armed'
      readonly request: MissingAuthnCausalRequest
      readonly exchangeIds: readonly string[]
    }

/** The id cited where the round has no sibling guard: it names no exchange, so the kernel reads it as uncited. */
const NO_GUARD = ''

/** The request slots a round with no sibling guard leaves uncited, as the kernel's `arm_uncited` refusal names them. */
const GUARD_SLOTS: ReadonlySet<string> = new Set([
  'mutation.bracket.negControlExchangeId',
  'mutation.siblingGuard',
  'mutation.siblingGuardServed',
])

const SLOTS = [
  'sWarm0',
  'sWarm1',
  's0PreControl',
  's1PostControl',
  's2PostNeg',
  's3PostProbe',
  's4Persist',
] as const
type Slot = (typeof SLOTS)[number]

const isAnon = (e: RecordedProveExchange): boolean => e.actorPersona === ANONYMOUS_PERSONA
const verb = (e: RecordedProveExchange): string => e.method.toUpperCase()

/** The sibling write the round saw refused to an anonymous caller, or none. */
type SiblingGuard =
  | { readonly kind: 'refused'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'missing' }

/** The round's recorded roles the bracket replays (module doc), or why the round names none. */
type RoundRoles =
  | {
      readonly kind: 'roles'
      readonly probe: RecordedProveExchange
      readonly control: RecordedProveExchange
      readonly readback: RecordedProveExchange
      readonly guard: SiblingGuard
    }
  | { readonly kind: 'none'; readonly reason: string }

function roundRolesOf(state: RoundState, probe: RecordedProveExchange): RoundRoles {
  const round = state.exchanges
  const same = (e: RecordedProveExchange) => e.origin === probe.origin && verb(e) === verb(probe)
  const control = round.findLast(
    e =>
      !isAnon(e) &&
      same(e) &&
      e.path === probe.path &&
      mayHaveLandedWrite(e) &&
      e.exchangeId !== probe.exchangeId,
  )
  if (control === undefined) return { kind: 'none', reason: 'db_insert_auth_create_missing' }
  const readback = round.findLast(
    e => !isAnon(e) && e.origin === probe.origin && verb(e) === 'GET' && isServedOk(e),
  )
  if (readback === undefined) return { kind: 'none', reason: 'db_insert_owner_readback_missing' }
  const refused = round.findLast(
    e =>
      isAnon(e) &&
      same(e) &&
      wireAuthDenialOf(e).kind === 'denied' &&
      isDirectSiblingRoute(pathOf(probe.pathAndQuery), pathOf(e.pathAndQuery)),
  )
  const guard: SiblingGuard =
    refused === undefined ? { kind: 'missing' } : { kind: 'refused', exchange: refused }
  return { kind: 'roles', probe, control, readback, guard }
}

/**
 * The authenticated persona of the outsider readback, or `null`: one of another tenant than the owner's; when the target
 * has none (a single tenant, or no attested tenants), the lowest-ranked other persona (an undeclared rank last), the one
 * least likely to be entitled to the owner's read. A peer the app serves only makes the kernel veto.
 */
function outsiderOf(core: ProveHostCore, owner: string): string | null {
  const ownerInfo = core.personaMap.get(owner)
  if (ownerInfo === undefined) return null
  const others = [...core.personaMap.values()].filter(p => p.authenticated && p.id !== owner)
  const foreign = others.find(
    p => ownerInfo.tenant !== null && p.tenant !== null && p.tenant !== ownerInfo.tenant,
  )
  if (foreign !== undefined) return foreign.id
  const rankOf = (p: (typeof others)[number]) => declaredPersonaRank(p) ?? Number.MAX_SAFE_INTEGER
  return others.sort((a, b) => rankOf(a) - rankOf(b))[0]?.id ?? null
}

type ScopeByPlant = Extract<DbScopeRead, { readonly kind: 'complete' }>['byPlant']

/** One slot's whole-scope read: its span on the round's host counter and every lab database's own read. */
interface ScopeRead {
  readonly span: TimedRoundDbRead<unknown>['span']
  readonly byPlant: ScopeByPlant
}

/**
 * The ONE lab database whose keyed rows moved across the bracket's reads, as its read of each slot. A lone database is
 * its own answer (the kernel judges a bracket nothing moved in). Several moving is ambiguous: the create may have
 * landed in either, so neither is cited.
 */
function movedPlantOf(
  slots: readonly ScopeByPlant[],
):
  | { readonly kind: 'moved'; readonly reads: readonly DbSnapshotReadOutcome[] }
  | { readonly kind: 'none'; readonly reason: string } {
  const plants = [...new Set(slots.flatMap(s => [...s.keys()]))].map(at =>
    slots.flatMap(s => s.get(at) ?? []),
  )
  if (plants.some(reads => reads.length !== slots.length))
    return { kind: 'none', reason: 'db_insert_database_unread' }
  const digestOf = ({ capture }: DbSnapshotReadOutcome): string | null => {
    const sealed = sealedCapture(capture)
    return sealed.kind === 'complete' ? sealed.digest : null
  }
  const moving =
    plants.length === 1 ? plants : plants.filter(reads => new Set(reads.map(digestOf)).size > 1)
  const [only, ...more] = moving
  if (only === undefined) return { kind: 'none', reason: 'db_insert_no_database_moved' }
  if (more.length > 0) return { kind: 'none', reason: 'db_insert_multiple_databases_moved' }
  return { kind: 'moved', reads: only }
}

/**
 * Arm the host's DB row-insert bracket around the round's credential-free create (module doc). `not_applicable`: no
 * lab DB port on the round's universe (`snapshotPortOfRound`) or a probe that is no credential-free accepted write;
 * `unarmed`: the round or a bracket member is missing; `no_sibling_guard`: only the sibling guard is; `armed`: the sealed
 * request {@link judgeDbInsertBracket} evaluates.
 */
export async function armDbInsertBracket(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<DbInsertBracketArming> {
  if (!isAnon(probe) || verb(probe) === 'GET' || !mayHaveLandedWrite(probe))
    return { kind: 'not_applicable', reason: 'db_insert_probe_not_anonymous_write' }
  const port = snapshotPortOfRound(core, state)
  if (port === null) return { kind: 'not_applicable', reason: 'db_snapshot_port_unbound' }
  const roles = roundRolesOf(state, probe)
  if (roles.kind === 'none') return { kind: 'unarmed', reason: roles.reason }
  const owner = roles.readback.actorPersona
  const outsider = outsiderOf(core, owner)
  if (outsider === null) return { kind: 'unarmed', reason: 'db_insert_outsider_unresolved' }
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const signal = effectiveRoundSignal(state.signal)
  const dispatch = hostPreProbeArmDispatch(core, state, 'round', ROUND_DIAL)
  const ledger = state.dbRowSnapshots
  /**
   * Replay `ex`'s resolved wire request (its content type and body, a multipart / binary one byte for byte) as `persona`, credentials stripped
   * (a persona's are the broker's), each bracket member its own demand per `tag`.
   */
  const send = async (tag: string, ex: RecordedProveExchange, persona: string) => {
    const url = `${ex.origin}${ex.pathAndQuery}`
    const body = ex.requestBody
    const arm: CausalArm = {
      code: 'db_insert_bracket_arm',
      placement: 'sandwich_replay',
      persona,
      role: `db_insert_${tag}`,
      request: {
        method: ex.method,
        url,
        headers: scriptAnonReplayHeaders(core, ex.actorPersona, ex.requestHeaders),
        ...(body === undefined ? {} : { body }),
        ...replayProveWireBody(ex),
        role: `db_insert_${tag}`,
      },
      demandKey: `db_insert\0${tag}\0${ledger.epochId}`,
    }
    const [sent] = await runArmSandwich(
      state,
      { intent: state.settlementIntent, arms: [arm], onCounter },
      dispatch,
    )
    return sent?.kind === 'dispatched' ? sent.exchange.exchangeId : null
  }
  const reads = new Map<Slot, ScopeRead>()
  /** One whole-scope read timed on the round's host counter (`false`: some lab database was not read whole). */
  const read = async (slot: Slot): Promise<boolean> => {
    const timed = await timedRoundDbRead(core, state, 'round_tick', () => port.captureScope(signal))
    onCounter(`coding_prove.db_row_insert.read.${timed?.value.kind ?? 'unplaced'}`)
    if (timed === null || timed.value.kind !== 'complete') return false
    reads.set(slot, { span: timed.span, byPlant: timed.value.byPlant })
    return true
  }
  const { control, readback, guard } = roles
  /** A replay of the sibling guard; a round that has none sends nothing and cites nothing. */
  const sendGuard = async (tag: string, persona: string) =>
    guard.kind === 'refused' ? await send(tag, guard.exchange, persona) : NO_GUARD
  const served = await sendGuard('sibling_guard_served', control.actorPersona)
  const cursor = await openDbBracketCursor(core, state, probe.origin, signal, UNPLANTED_HOP)
  if (isErr(cursor)) return { kind: 'unarmed', reason: 'db_insert_hold_refused' }
  const ownerBefore = await send('owner_before', readback, owner)
  if (served === null || ownerBefore === null || !(await read('sWarm0')))
    return { kind: 'unarmed', reason: 'db_insert_bracket_open_failed' }
  const anonSafeGet = await send('anon_safe_get', readback, ANONYMOUS_PERSONA)
  if (anonSafeGet === null || !(await read('sWarm1')) || !(await read('s0PreControl')))
    return { kind: 'unarmed', reason: 'db_insert_calibration_failed' }
  const authControl = await send('auth_control', control, control.actorPersona)
  if (authControl === null || !(await read('s1PostControl')))
    return { kind: 'unarmed', reason: 'db_insert_auth_create_failed' }
  const negControl = await sendGuard('neg_control', ANONYMOUS_PERSONA)
  if (negControl === null || !(await read('s2PostNeg')))
    return { kind: 'unarmed', reason: 'db_insert_neg_control_failed' }
  const probeId = await send('probe', probe, ANONYMOUS_PERSONA)
  if (probeId === null || !(await read('s3PostProbe')) || !(await read('s4Persist')))
    return { kind: 'unarmed', reason: 'db_insert_probe_failed' }
  const ownerAfter = await send('owner_after', readback, owner)
  const anonRead = await send('anon_readback', readback, ANONYMOUS_PERSONA)
  const outsiderRead = await send('outsider_readback', readback, outsider)
  if (ownerAfter === null || anonRead === null || outsiderRead === null)
    return { kind: 'unarmed', reason: 'db_insert_readback_failed' }
  const sealed = sealedRoundLedgerOf(core, state, cursor.value)
  if (sealed.kind === 'unarmed') return sealed
  if (sealed.raced) onCounter('coding_prove.db_row_insert.quiesce_raced')
  const moved = movedPlantOf(SLOTS.map(slot => reads.get(slot)!.byPlant))
  if (moved.kind === 'none') return { kind: 'unarmed', reason: moved.reason }
  const facts = new Map(
    SLOTS.map((slot, i) => {
      const id = { kind: 'scope', snapshotId: `${ledger.epochId}:insert:${slot}` } as const
      return [slot, signRoundDbFact(core, state, id, reads.get(slot)!.span, moved.reads[i]!)]
    }),
  )
  const s = (slot: Slot) => facts.get(slot)!
  // CO-S2 (R3-05): the kernel's keyless replay checks only signature shape, so every read's HMAC is verified here
  // under the round's host key before it is cited (as `buildDbRowDiffBracket` / the read bracket do).
  const key = state.dbRowSnapshots.signingKey
  if (!SLOTS.every(slot => verifyHostDbRowSnapshotFact(s(slot), key)))
    return { kind: 'unarmed', reason: 'db_insert_snapshot_unsigned' }
  const bracket: DbRowInsertBracket = {
    kind: 'db_row_insert',
    sWarm0: s('sWarm0'),
    sWarm1: s('sWarm1'),
    s0PreControl: s('s0PreControl'),
    s1PostControl: s('s1PostControl'),
    s2PostNeg: s('s2PostNeg'),
    s3PostProbe: s('s3PostProbe'),
    s4Persist: s('s4Persist'),
    anonSafeGetExchangeId: anonSafeGet,
    negControlExchangeId: negControl,
    originQuiesce: sealed.originQuiesce,
  }
  const request: MissingAuthnCausalRequest = {
    family: 'missing_authentication',
    ledger: sealed.ledger,
    premises: [],
    probe: probeId,
    control: { kind: 'anon_read_denied', anonRead, outsiderRead },
    mutation: {
      kind: 'create',
      create: authControl,
      bracket,
      ownerBefore,
      ownerAfter,
      ownerAuthAfter: ownerAfter,
      siblingGuard: guard.kind === 'refused' ? guard.exchange.exchangeId : NO_GUARD,
      siblingGuardServed: served,
    },
  }
  if (guard.kind === 'missing')
    return { kind: 'no_sibling_guard', reason: 'db_insert_sibling_guard_missing', request }
  const exchangeIds = [
    served,
    ownerBefore,
    anonSafeGet,
    authControl,
    negControl,
    probeId,
    ownerAfter,
    anonRead,
    outsiderRead,
  ]
  return { kind: 'armed', request, exchangeIds }
}

/** The kernel's verdict over a bracket request, captured (confirmed AND rejected) by the causal KIS codec (synchronous). */
function evaluateInsertRequest(
  core: ProveHostCore,
  request: MissingAuthnCausalRequest,
): CausalProofFacadeResult {
  return judgeKernelWithKis(core, {
    family: 'missing_authentication',
    evaluate: () => core.kernel.evaluateCausalProof(request),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: port => port.onCausalProofEvaluated(request, verdict),
    }),
  }).verdict
}

const countVerdict = (core: ProveHostCore, result: CausalProofFacadeResult): void =>
  core.onCounter?.(
    `coding_prove.db_row_insert.${result.ok ? 'confirmed' : `vetoed.${vetoReasonOf(result)}`}`,
  )

/** The kernel's verdict over an armed bracket, counted and captured (synchronous). */
export function judgeDbInsertBracket(
  core: ProveHostCore,
  request: MissingAuthnCausalRequest,
): CausalProofFacadeResult {
  const result = evaluateInsertRequest(core, request)
  countVerdict(core, result)
  return result
}

/**
 * Capture the reads of a `no_sibling_guard` round for policy review; it returns no verdict, so it can never confirm. The
 * kernel's refusal of the absent guard alone is expected and counted as such; any other answer is counted as a verdict,
 * so another uncited exchange still reads as the host defect it is.
 */
export function captureUnguardedInsertReads(
  core: ProveHostCore,
  request: MissingAuthnCausalRequest,
): void {
  const result = evaluateInsertRequest(core, request)
  if (!result.ok && refusesGuardAlone(result.unsat))
    core.onCounter?.('coding_prove.db_row_insert.no_sibling_guard_captured')
  else countVerdict(core, result)
}

const refusesGuardAlone = (
  unsat: Extract<CausalProofFacadeResult, { readonly ok: false }>['unsat'],
): boolean => namesUncitedSlots(unsat) && unsat.uncited.every(u => GUARD_SLOTS.has(u.slot))

/** The KU-3 stage's reject code of a vetoed verdict (a primitive miss's `reason`), else the causal reject code. */
function vetoReasonOf(
  verdict: Extract<CausalProofFacadeResult, { readonly ok: false }>,
): DbRowInsertRejectReason | string {
  const u = verdict.unsat
  return 'reason' in u ? u.reason : verdict.rejectCode
}
