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
 * then seals the round's ledger with the broker's quiescence over the cursor span (`sealedRoundLedgerOf`). Every rule
 * is the kernel's: this module picks, sends, reads and cites, and never decides a verdict. An unbound DB port, a
 * missing round role, an incomplete read or a failed send leaves the bracket unarmed (the caller keeps its own verdict).
 */
import { ANONYMOUS_PERSONA } from '../../core/ports/kernel-host-ports.ts'
import {
  verifyHostDbRowSnapshotFact,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { MissingAuthnCausalRequest } from '../../kernel/causal/adapters/missing-authn-causal-adapter.ts'
import { isDirectSiblingRoute } from '../../kernel/causal/anon-create-entitlement.ts'
import type { DbRowInsertBracket } from '../../kernel/causal/db-row-diff-types.ts'
import type { evaluateDbRowInsertStage } from '../../kernel/causal/db-row-insert-stage.ts'
import { pathOf } from '../../kernel/support/missing-authentication-anon-carriers.ts'
import { foldOutcome, outcomeIsAuthDenial } from '../../kernel/support/typed-outcome.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich } from './prove-arm-sandwich.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import { GENERATED_ORACLE_PROJECTORS } from './oracles/generated-oracle-projectors.ts'
import { evaluateIdSlotRequest } from './projector/live-settlement.ts'
import { citedLedgerFactsOf } from './projector/live-slot-facts.ts'
import {
  openDbBracketCursor,
  signRoundDbRead,
  sealedRoundLedgerOf,
} from './prove-db-bracket-scope.ts'
import { snapshotPortOfRound } from './prove-db-universe-port.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { ROUND_DIAL } from './prove-fork-universe.ts'
import { hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import { UNPLANTED_HOP } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** The KU-3 stage's closed reject codes (the facade's `unsat.reason` of a vetoed insert bracket). */
export type DbRowInsertRejectReason = Extract<
  ReturnType<typeof evaluateDbRowInsertStage>,
  { readonly confirmed: false }
>['reasonCode']

/** The insert bracket's outcome: not applicable to the round, a named host producer miss, or the armed kernel request. */
export type DbInsertBracketArming =
  | { readonly kind: 'not_applicable'; readonly reason: string }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'armed'
      readonly request: MissingAuthnCausalRequest
      readonly exchangeIds: readonly string[]
    }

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
const ok = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status < 300
const accepted = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status < 400
/** The kernel's wire-credited auth denial. Envelope denials stay out: the insert stage never credits one as a guard. */
const authDenied = (e: RecordedProveExchange): boolean => {
  const o = foldOutcome(e, { envelope: false })
  return outcomeIsAuthDenial(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink')
}
const verb = (e: RecordedProveExchange): string => e.method.toUpperCase()

/** The round's recorded roles the bracket replays (module doc), or why the round names none. */
type RoundRoles =
  | {
      readonly kind: 'roles'
      readonly probe: RecordedProveExchange
      readonly control: RecordedProveExchange
      readonly readback: RecordedProveExchange
      readonly guard: RecordedProveExchange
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
      accepted(e) &&
      e.exchangeId !== probe.exchangeId,
  )
  if (control === undefined) return { kind: 'none', reason: 'db_insert_auth_create_missing' }
  const readback = round.findLast(
    e => !isAnon(e) && e.origin === probe.origin && verb(e) === 'GET' && ok(e),
  )
  if (readback === undefined) return { kind: 'none', reason: 'db_insert_owner_readback_missing' }
  const guard = round.findLast(
    e =>
      isAnon(e) &&
      same(e) &&
      authDenied(e) &&
      isDirectSiblingRoute(pathOf(probe.pathAndQuery), pathOf(e.pathAndQuery)),
  )
  if (guard === undefined) return { kind: 'none', reason: 'db_insert_sibling_guard_missing' }
  return { kind: 'roles', probe, control, readback, guard }
}

/** One authenticated persona whose tenant differs from the owner's (the outsider readback), or `null`. */
function outsiderOf(core: ProveHostCore, owner: string): string | null {
  const ownerTenant = core.personaMap.get(owner)?.tenant ?? null
  if (ownerTenant === null) return null
  const outsiders = [...core.personaMap.values()].filter(
    p => p.authenticated && p.id !== owner && p.tenant !== null && p.tenant !== ownerTenant,
  )
  return outsiders[0]?.id ?? null
}

/**
 * Arm the host's DB row-insert bracket around the round's credential-free create (module doc). `not_applicable`: no
 * lab DB port on the round's universe (`snapshotPortOfRound`) or a probe that is no credential-free accepted write;
 * `unarmed`: the round or a bracket member is missing; `armed`: the sealed request {@link judgeDbInsertBracket} evaluates.
 */
export async function armDbInsertBracket(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<DbInsertBracketArming> {
  if (!isAnon(probe) || verb(probe) === 'GET' || !accepted(probe))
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
   * Replay `ex`'s resolved wire request (its transport-set content type and body) as `persona`, credentials stripped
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
        role: `db_insert_${tag}`,
      },
      demandKey: `db_insert\0${tag}\0${ledger.epochId}`,
    }
    const [sent] = await runArmSandwich(
      state.exchanges,
      { intent: state.settlementIntent, arms: [arm], onCounter },
      dispatch,
    )
    return sent?.kind === 'dispatched' ? sent.exchange.exchangeId : null
  }
  const facts = new Map<Slot, HostDbRowSnapshotFact>()
  /** One whole-scope read signed on the round's host counter with no bracket phase (`false`: not complete). */
  const read = async (slot: Slot): Promise<boolean> => {
    const snapshotId = `${ledger.epochId}:insert:${slot}`
    const signed = await signRoundDbRead(
      core,
      state,
      { kind: 'scope', snapshotId },
      'round_tick',
      () => port.captureScope(signal),
    )
    const kind = signed?.plane.capture.kind ?? 'unplaced'
    onCounter(`coding_prove.db_row_insert.read.${kind}`)
    if (signed === null || signed.fact.capture.kind !== 'complete') return false
    facts.set(slot, signed.fact)
    return true
  }
  const { control, readback, guard } = roles
  const served = await send('sibling_guard_served', guard, control.actorPersona)
  const cursor = await openDbBracketCursor(core, state, probe.origin, signal, UNPLANTED_HOP)
  const ownerBefore = await send('owner_before', readback, owner)
  if (served === null || ownerBefore === null || !(await read('sWarm0')))
    return { kind: 'unarmed', reason: 'db_insert_bracket_open_failed' }
  const anonSafeGet = await send('anon_safe_get', readback, ANONYMOUS_PERSONA)
  if (anonSafeGet === null || !(await read('sWarm1')) || !(await read('s0PreControl')))
    return { kind: 'unarmed', reason: 'db_insert_calibration_failed' }
  const authControl = await send('auth_control', control, control.actorPersona)
  if (authControl === null || !(await read('s1PostControl')))
    return { kind: 'unarmed', reason: 'db_insert_auth_create_failed' }
  const negControl = await send('neg_control', guard, ANONYMOUS_PERSONA)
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
  const sealed = sealedRoundLedgerOf(core, state, cursor)
  if (sealed.kind === 'unarmed') return sealed
  if (sealed.raced) onCounter('coding_prove.db_row_insert.quiesce_raced')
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
      siblingGuard: guard.exchangeId,
      siblingGuardServed: served,
    },
  }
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

/** The kernel's verdict over an armed bracket, through the `missing_authentication` projector (synchronous, KIS-tapped). */
export function judgeDbInsertBracket(
  core: ProveHostCore,
  { ledger, ...custody }: MissingAuthnCausalRequest,
): CausalProofFacadeResult {
  const { missing_authentication: projector } = GENERATED_ORACLE_PROJECTORS
  const facts = citedLedgerFactsOf(projector.intentKeys, custody, ledger)
  const { result } = evaluateIdSlotRequest(core, projector, facts, custody)
  core.onCounter?.(
    `coding_prove.db_row_insert.${result.ok ? 'confirmed' : `vetoed.${vetoReasonOf(result)}`}`,
  )
  return result
}

/** The KU-3 stage's reject code of a vetoed verdict (a primitive miss's `reason`), else the causal reject code. */
function vetoReasonOf(
  verdict: Extract<CausalProofFacadeResult, { readonly ok: false }>,
): DbRowInsertRejectReason | string {
  const u = verdict.unsat
  return 'reason' in u ? u.reason : verdict.rejectCode
}
