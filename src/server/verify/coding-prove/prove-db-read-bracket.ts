/**
 * DJ-DB-OWNERSHIP-PLANE S2: the host's DB read bracket around a cross-tenant `read` tenancy probe (`layer: verify`).
 * Core law: the DB proves ownership, the wire proves non-entitlement. With a bound lab DB snapshot port, a `read`
 * round's `role: 'probe'` hop that addresses exactly ONE row holding a host canary of another principal (a planted
 * marker still in its sealed row, or the round's own `victimCanary` minted into a freshly HTTP-created row: both
 * located DB-wide through `dbSnapshots.locate`, `locatedTargetsOf`) is bracketed on the round's one host counter
 * (DBOP M2, the sealed window): the round's own pre-probe arms < the round's lease + the broker's seq cursor < `sPre` <
 * the probe's anonymous and third-tenant replays < probe < `sPost` (read the moment the probe lands,
 * `captureReadBracketPostSnapshot`) < `peerOwn`.
 * Addressing: a high-entropy key through the kernel's own row-address judge (`probeAddressSlot`); a small integer key
 * through the kernel's own slot judge (`hopSmallIntAddresses`: one query value or the path's deepest key slot, G5a).
 * Both reads cover the live scope (`buildLiveDbBracketScope`), each resolving custody against every round persona's
 * live identity, and are sealed as signed `HostDbRowSnapshotFact`s stamped `sPre` / `sPost` with the live
 * `ownershipDigest`. At settlement (`settleBracketedDbRowRead`) the host sends the peer's own-row run of the probe's
 * request (`peerOwn`: the victim key swapped for the peer's own row key in the request target only), cites every round
 * exchange inside `(sPre, probe)` as a control, and hands the kernel a `CrossTenantDbBracketRequest` carrying a
 * `db_row_read` bracket (`evaluateDbRowReadStage` judges it alone, KIS captured by `evaluateCausalProofWithKis`). A
 * seq-span race (`db_row_diff_origin_not_quiesced` on a raced span) marks the round for its one quiet-window replay.
 * The round's bracket state rides its own ledger (`RoundState.dbRowSnapshots.read`, disposed with the round).
 * G5b: a `kovo.bind({ probe: await kovo.http(...) })` read is sent before any bracket can open around it, so at
 * settlement (`replayBracketedDbRowRead`) the host re-sends that served read once, byte-exact as its own actor (a
 * bodiless replay-safe read, or a wire-attested GraphQL query with its body), as the round's `probe` hop: the same
 * pre-window above opens around the replay and the same settlement judges it.
 * Never branches on a route, table or column name.
 */
import {
  verifyHostDbRowSnapshotFact,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import type { DbRowReadBracket, HostCanary } from '../../kernel/causal/db-row-diff-types.ts'
import { probeAddressSlot } from '../../kernel/causal/db-row-diff-request-values.ts'
import type { CrossTenantDbBracketRequest } from '../../kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { comparePrivilege, normalizeRole } from '../../kernel/invariants/oracle-invariants-1.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type {
  DbPlantChoice,
  DbRowTarget,
  DbSnapshotOwnershipContext,
} from '../../runtime/lab/db-row-snapshot.ts'
import {
  peerControlArm,
  preProbeAnonArm,
  runArmSandwich,
  type ArmDispatch,
  type CausalArm,
  type CounterSink,
  type PreProbeHop,
} from './choreography/control-arm-builders.ts'
import { causalMissRejection, evaluateCausalProofWithKis } from './causal/producer-kit.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { captureOn } from './prove-db-bracket-peer.ts'
import { bracketPlantOf } from './prove-db-bracket-plant.ts'
import {
  buildLiveDbBracketScope,
  dbBracketRequestOf,
  exchangesBetween,
  filterCanariesInResponse,
  hostCanaryOf,
  hopRequestValues,
  hopSmallIntAddresses,
  liveRowGrantPremiseOf,
  locatedTargetsOf,
  actorUnresolved,
  norm,
  openDbBracketCursor,
  signRoundDbRead,
  sealedRoundLedgerOf,
  swapTargetSlot,
  type DbBracketQuiesceCursor,
  type DbPeerReplay,
  type LocatedTarget,
  type SignedBracketRead,
} from './prove-db-bracket-scope.ts'
import { boundSnapshotPort, snapshotPortOfRound, snapshotPortOn } from './prove-db-universe-port.ts'
import { isWireAttestedGraphqlRead } from './graphql-read-wire-attestation.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { ROUND_DIAL, type HopDial } from './prove-fork-universe.ts'
import { hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { noteQuietWindowRace, type HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { HeldJudgment, JudgeBuffer } from './projector/judge-buffer.ts'
import { hopSettlementIntentOf } from './prove-universal-intent.ts'
import { confirmedSettlement } from './prove-terminal-evidence.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'

type ReadPhase = 'sPre' | 'sPost'

/**
 * One read bracket of a round (`RoundState.dbRowSnapshots.read`): its target row, kernel canary token, live scope, the
 * broker seq cursor opened before `sPre`, its peer replay and its signed reads (each beside its live plane).
 */
export interface ReadBracketState {
  readonly target: DbRowTarget
  readonly canary: HostCanary
  readonly targets: readonly DbRowTarget[]
  readonly ownership: DbSnapshotOwnershipContext
  /** The lab database both reads ride: the one the target's canary was located in. */
  readonly plant: DbPlantChoice
  readonly cursor: DbBracketQuiesceCursor
  peer: DbPeerReplay | null
  readonly reads: Map<ReadPhase, SignedBracketRead>
  settled: SettledReadBracket | null
}

/**
 * The canaries a G5b replay already located for its own probe (`replayBracketedDbRowRead`) and the ONE row among
 * them whose canary that probe disclosed, handed to the pre-window the replay's dispatch opens so the round locates
 * once (`RoundState.dbRowSnapshots.replayLocated`): consumed by the first eligible pre-window, and always cleared
 * when the replay's dispatch returns.
 */
export interface ReplayLocated {
  /** Every located row: the bracket's live scope, so the kernel still checks DB-wide canary uniqueness. */
  readonly located: readonly LocatedTarget[]
  /** The probe-disclosed row the replay addresses (`readTargetOf` over the disclosed rows only). */
  readonly target: LocatedTarget
}

/** The pre-window's located rows: a pending replay's own locate (its disclosed target), or a fresh locate. */
type PreWindowLocated =
  | {
      readonly kind: 'replay'
      readonly located: readonly LocatedTarget[]
      readonly target: LocatedTarget
    }
  | { readonly kind: 'fresh'; readonly located: readonly LocatedTarget[] }

/** The settlement of a round's read bracket: none opened, a named host producer miss, or the kernel's verdict. */
export type DbRowReadSettleOutcome =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'refuted' | 'confirmed'; readonly result: RoundExecutionResult }

/** A bracket's one settlement and the kernel evaluation it rests on (`null`: a host gap, no kernel ran). */
export interface SettledReadBracket {
  readonly outcome: DbRowReadSettleOutcome
  readonly held: HeldJudgment<unknown> | null
}

/** The round whose read bracket settles, its ONE bound `role: 'probe'` exchange, and the route template its result names. */
export interface DbReadBracketSettleInput {
  readonly core: ProveHostCore
  /** The settlement pass the kernel's evaluation joins. */
  readonly buffer: JudgeBuffer
  readonly state: RoundState
  readonly pathTemplate: string | undefined
  /** The round's one `role: 'probe'` exchange (a `kovo.bind` / `kovo.diff` slot; `null`: none or several). */
  readonly probe: RecordedProveExchange | null
}

/** The hop addresses the row keyed `pk` (module doc): a high-entropy key's slot, or a small integer's ONE target slot. */
function addresses(hop: PreProbeHop, pk: string): boolean {
  if (!isValidBaselineObjectId(pk)) return hopSmallIntAddresses(hop, pk)
  const values = hopRequestValues(hop)
  return values !== null && probeAddressSlot(values, pk) !== null
}

/** The ONE located row of another principal the hop addresses (`null`: none, several, or a key two rows share). */
function readTargetOf(located: readonly LocatedTarget[], hop: PreProbeHop): LocatedTarget | null {
  const actor = norm(hop.persona)
  const hits = located.filter(l => addresses(hop, l.target.pk))
  const [hit] = hits
  if (hits.length !== 1 || hit === undefined) return null
  if (hit.target.owner === null || hit.target.owner.principal === actor) return null
  return located.some(l => l !== hit && l.target.pk === hit.target.pk) ? null : hit
}

/** The persona's host-custodied role as the one privilege comparator's identity (no attested tier). */
const rankOf = (role: string | null) =>
  ({
    handle: null,
    role: normalizeRole(role),
    tenant: null,
    auth: 'unknown',
    sameSite: null,
  }) as const

/** The peer's own row of the target's table in the live scope (`null`: none), the row its `peerOwn` runs on. */
function peerRowOf(
  b: Pick<ReadBracketState, 'target' | 'targets'>,
  peer: string,
): DbRowTarget | null {
  const own = b.targets.filter(
    t => t.table === b.target.table && t.pk !== b.target.pk && t.owner?.principal === norm(peer),
  )
  return own[0] ?? null
}

/**
 * The ONE third-tenant persona (neither the owner's nor the actor's live tenant) ranked at least as the actor
 * (`comparePrivilege`) and owning a row of the target's table in the live scope, the bracket's outsider.
 */
function readPeerOf(
  core: ProveHostCore,
  b: Pick<ReadBracketState, 'target' | 'targets'>,
  actor: string,
): string | null {
  const owner = b.target.owner
  const ownerPersona =
    owner === null
      ? undefined
      : [...core.personaMap.values()].find(p => norm(p.id) === owner.principal)
  const ownerTenant =
    ownerPersona === undefined ? null : liveTenantOf(core.personaMap, ownerPersona.id)
  const actorTenant = liveTenantOf(core.personaMap, actor)
  const prober = core.personaMap.get(actor) ?? core.personaMap.get(canonicalPersonaId(actor))
  const eligible = (id: string): boolean => {
    const peer = core.personaMap.get(id)
    if (peer === undefined || prober === undefined || peer.id === prober.id) return false
    const order = comparePrivilege(rankOf(peer.role), rankOf(prober.role))
    return (order === 'above' || order === 'equal') && peerRowOf(b, peer.id) !== null
  }
  const peers = new Map(
    [...core.personaMap].filter(
      ([id]) => id === actor || id === canonicalPersonaId(actor) || eligible(id),
    ),
  )
  return ownerTenant === null || actorTenant === null
    ? null
    : thirdTenantPeerOf(peers, ownerTenant, actorTenant, actor)
}

/** Read and sign one read-bracket snapshot on the round's host counter (`sPost` only after `sPre`). */
async function captureRead(
  core: ProveHostCore,
  state: RoundState,
  b: ReadBracketState,
  phase: ReadPhase,
  signal: AbortSignal,
): Promise<HostDbRowSnapshotFact | null> {
  const port = boundSnapshotPort(core, state)
  if (port === null || b.reads.has(phase) || (phase === 'sPost' && !b.reads.has('sPre')))
    return null
  const signed = await signRoundDbRead(core, state, { kind: 'phase', phase }, 'round_tick', () =>
    captureOn(port, b.plant, b.targets, b.ownership, signal),
  )
  // A `round_tick` read always places (only a `run_axis` read needs the run fact log).
  if (signed === null) return null
  const { fact, plane } = signed
  core.onCounter?.(`coding_prove.db_row_read.${phase}.${fact.capture.kind}`)
  b.reads.set(phase, { fact, plane })
  return fact
}

/** The pre-window's located canaries: the replay's own locate when one is pending (consumed once), else a fresh one. */
async function preWindowLocated(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
): Promise<PreWindowLocated> {
  const replayed = state.dbRowSnapshots.replayLocated
  // No fresh canary and no planted key the hop addresses: `readTargetOf` could name no row, so nothing is read.
  const gate = { kind: 'when_addressed', addresses: (pk: string) => addresses(hop, pk) } as const
  if (replayed === null)
    return { kind: 'fresh', located: await locatedTargetsOf(core, state, signal, gate) }
  state.dbRowSnapshots.replayLocated = null
  return { kind: 'replay', ...replayed }
}

/**
 * The pre-window's bracket target: a replay's disclosed row (re-checked against this hop: addressed, another
 * principal's), else the ONE located row the hop addresses (`readTargetOf`).
 */
function preWindowTargetOf(found: PreWindowLocated, hop: PreProbeHop): LocatedTarget | null {
  switch (found.kind) {
    case 'replay':
      return readTargetOf([found.target], hop)
    case 'fresh':
      return readTargetOf(found.located, hop)
    default: {
      const unknown: never = found
      throw new TypeError(`unknown pre-window locate ${JSON.stringify(unknown)}`)
    }
  }
}

/** The pre-window's legs: the hop's abort signal and dial, the round's own pre-probe arms, the bracket's dispatch and plant. */
export interface ReadPreWindowLegs {
  readonly signal: AbortSignal
  readonly arms: () => Promise<void>
  readonly dispatch: ArmDispatch<CausalArm>
  /** The probe hop's host plant provenance (its lease admission's isolation witness input). */
  readonly plant: HopPlantProvenance
  /** Where the probe hop's socket dials: a fork-dialed probe opens no bracket (`snapshotPortOn`). */
  readonly dial: HopDial
}

/**
 * Bracket a `read` round's probe hop (module doc): the round's own pre-probe arms (`arms`) first, so their reads never
 * land inside `(sPre, probe)`; then the round's lease and the broker's seq cursor, `sPre`, and the probe's anonymous
 * replay and third-tenant peer replay (each adopted when an arm already sent that demand). Any other hop, an unbound
 * port, or a probe addressing no single located row of another principal only runs `arms`.
 */
export async function bracketDbRowReadPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  legs: ReadPreWindowLegs,
): Promise<void> {
  const { signal, arms, dispatch } = legs
  const intent = hopSettlementIntentOf(core, state, hop)
  const eligible =
    hop.role === 'probe' &&
    !state.explore &&
    state.dbRowSnapshots.read === null &&
    intent.kind === 'tenancy' &&
    intent.mode === 'read' &&
    snapshotPortOn(core, state, legs.dial) !== null
  const found: PreWindowLocated = eligible
    ? await preWindowLocated(core, state, hop, signal)
    : { kind: 'fresh', located: [] }
  const located = found.located
  const hit = preWindowTargetOf(found, hop)
  // Located rows the probe names none (or several) of exactly: never bracketed, and the miss is named.
  if (located.length > 0 && hit === null) core.onCounter?.('coding_prove.db_row_read.unaddressed')
  const canary = hit === null ? null : hostCanaryOf(hit.plaintext)
  const scope =
    hit === null
      ? null
      : buildLiveDbBracketScope(
          core,
          state,
          located.map(l => l.target),
        )
  const placed =
    hit === null || scope === null ? null : bracketPlantOf(located, hit.target, scope.targets)
  if (
    hit === null ||
    canary === null ||
    scope === null ||
    placed === null ||
    intent.kind !== 'tenancy'
  )
    return arms()
  // M2: the round's own pre-probe arms (an owner re-read, the actor's baseline) finish before the window opens.
  await arms()
  const cursor = await openDbBracketCursor(core, state, hop.resolvedUrl.origin, signal, legs.plant)
  const b: ReadBracketState = {
    target: hit.target,
    canary,
    ownership: scope.ownership,
    ...placed,
    cursor,
    peer: null,
    reads: new Map(),
    settled: null,
  }
  state.dbRowSnapshots.read = b
  core.onCounter?.('coding_prove.db_row_read.opened')
  const sPre = await captureRead(core, state, b, 'sPre', signal)
  // An unreadable lab DB opens no claim: the round's own arms ran, nothing more is sent or read.
  if (sPre?.capture.kind !== 'complete') return
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  const anon = preProbeAnonArm(core, state, hop, decoded.operationKey, 'bracket_anon', onCounter)
  const peer = readPeerOf(core, b, hop.persona)
  const peerArm =
    peer === null
      ? null
      : await peerControlArm(
          state,
          hop,
          {
            peer,
            peerCredential: credentialFingerprintOf(core, peer),
            headers: scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders),
            operationKey: decoded.operationKey,
            demandKey: `${decoded.operationKey}\0${hop.resolvedHref}`,
            selfSuccess: 'post_persist',
          },
          dispatch,
          onCounter,
        )
  if (peerArm === null) core.onCounter?.('coding_prove.db_row_read.peer_unarmed')
  else b.peer = { arm: peerArm, dispatch }
  const controls = peerArm === null ? [anon] : [anon, peerArm]
  await runArmSandwich(state, { intent, arms: controls, onCounter }, dispatch)
}

/** The peer's served own-row run of the probe's request, sent right after `sPost` (module doc). */
async function sendPeerOwn(
  core: ProveHostCore,
  state: RoundState,
  b: ReadBracketState,
): Promise<void> {
  const replay = b.peer
  if (replay === null) return
  const own = peerRowOf(b, replay.arm.persona)
  if (own === null) return core.onCounter?.('coding_prove.db_row_read.peer_own_row_missing')
  const { request } = replay.arm
  const body =
    request.body === undefined || !isValidBaselineObjectId(b.target.pk)
      ? request.body
      : request.body.replaceAll(b.target.pk, own.pk)
  const arm: CausalArm = {
    ...replay.arm,
    placement: 'post_probe',
    request: {
      ...request,
      url: swapTargetSlot(request.url, b.target.pk, own.pk),
      ...(body === undefined ? {} : { body }),
      role: 'peer_own',
    },
    demandKey: `${replay.arm.demandKey}\0peer_own\0${own.pk}`,
  }
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  await runArmSandwich(
    state,
    { intent: state.settlementIntent, arms: [arm], onCounter },
    replay.dispatch,
  )
  core.onCounter?.('coding_prove.db_row_read.peer_own_sent')
}

/**
 * DBOP M2 (E8): read the bracket's `sPost` the moment its probe lands (`prove-host-dispatch-db.ts`: a hop dispatched
 * as the round's `probe`, whose settlement tag a claimed `kovo.diff` probe binds only after it is recorded), so no
 * later host send (a fallback control, the settlement's own legs) ever sits inside `[probe, sPost]`. Only the first
 * probe hop sent after the open bracket's whole `sPre` seals it (once); anything else reads nothing (`null`). The
 * settlement still requires exactly ONE bracketed probe (`probeOf`), and the kernel re-judges `probe ≺ sPost`.
 */
export async function captureReadBracketPostSnapshot(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  signal: AbortSignal,
): Promise<HostDbRowSnapshotFact | null> {
  const b = state.dbRowSnapshots.read
  const sPre = b?.reads.get('sPre')?.fact
  if (b === null || sPre === undefined || sPre.capture.kind !== 'complete') return null
  const sent = roundHostOrder(state, probe.exchangeId).sentOrder
  if (sent === null || sent <= sPre.span.endOrder) return null
  return captureRead(core, state, b, 'sPost', signal)
}

/** The bracketed probe: the round's ONE `role: 'probe'` exchange sent after `sPre` (`null`: none or several). */
function probeOf(state: RoundState, sPre: HostDbRowSnapshotFact): RecordedProveExchange | null {
  const probes = state.exchanges.filter(e => {
    const sent = roundHostOrder(state, e.exchangeId).sentOrder
    return e.roleTag === 'probe' && sent !== null && sent > sPre.span.endOrder
  })
  return probes.length === 1 ? probes[0]! : null
}

async function settleOnce(
  input: DbReadBracketSettleInput,
  b: ReadBracketState,
): Promise<SettledReadBracket> {
  const { core, buffer, state, pathTemplate } = input
  const unarmed = (reason: string): SettledReadBracket => {
    core.onCounter?.(`coding_prove.db_row_read.unarmed.${reason}`)
    return { outcome: { kind: 'unarmed', reason }, held: null }
  }
  const sPre = b.reads.get('sPre')?.fact
  if (sPre === undefined || sPre.capture.kind !== 'complete')
    return { outcome: { kind: 'not_applicable' }, held: null }
  const probe = probeOf(state, sPre)
  const probeOrder = probe === null ? null : roundHostOrder(state, probe.exchangeId).sentOrder
  if (probe === null || probeOrder === null) return unarmed('db_read_probe_unbracketed')
  // The probe's own dispatch sealed `sPost` on arrival (E8); a probe no host dispatch recorded is read late.
  const sealedOnArrival = b.reads.get('sPost')?.fact
  if (sealedOnArrival === undefined) core.onCounter?.('coding_prove.db_row_read.sPost.late')
  const sPost =
    sealedOnArrival ??
    (await captureRead(core, state, b, 'sPost', effectiveRoundSignal(state.signal)))
  if (sPost === null) return unarmed('db_read_post_snapshot_missing')
  await sendPeerOwn(core, state, b)
  const controls = exchangesBetween(state, sPre.span.endOrder, probeOrder)
  const anon = controls.find(e => e.roleTag === 'anon')
  if (anon === undefined) return unarmed('db_bracket_anon_control_missing')
  const peer = readPeerOf(core, b, probe.actorPersona)
  const outsider = controls.find(e => e.roleTag === 'control' && e.actorPersona === peer)
  if (peer === null || outsider === undefined) return unarmed('db_bracket_outsider_control_missing')
  const owner = b.target.owner
  const ownerPersona =
    owner === null
      ? undefined
      : [...core.personaMap.values()].find(p => norm(p.id) === owner.principal)
  if (ownerPersona === undefined) return unarmed('db_bracket_owner_unresolved')
  const tenancy = derivePersonaTenancy(core.personaMap, probe.actorPersona, ownerPersona.id)
  if (!tenancy.ok) return unarmed(`tenancy_${tenancy.reason}`)
  // CE-2 / CE-8: an actor the live plane cannot pin to one identity row may be linked to the row unseen.
  const first = b.reads.get('sPre')
  if (first === undefined || actorUnresolved(first.plane, probe.actorPersona))
    return unarmed('db_bracket_actor_identity_unresolved')
  const key = state.dbRowSnapshots.signingKey
  if (!verifyHostDbRowSnapshotFact(sPre, key) || !verifyHostDbRowSnapshotFact(sPost, key))
    return unarmed('db_bracket_incomplete')
  const sealed = sealedRoundLedgerOf(core, state, b.cursor)
  if (sealed.kind === 'unarmed') return unarmed(sealed.reason)
  const dbRowDiff: DbRowReadBracket = {
    kind: 'db_row_read',
    canary: b.canary,
    sPre,
    sPost,
    controlsInPreWindow: controls.map(e => e.exchangeId),
    probeExchangeId: probe.exchangeId,
    originQuiesce: sealed.originQuiesce,
    grantPremise: liveRowGrantPremiseOf(core, first, b.target, 'db_row_read'),
  }
  const request: CrossTenantDbBracketRequest = {
    ...dbBracketRequestOf({
      sealed,
      probe: probe.exchangeId,
      outsider: outsider.exchangeId,
      anon: anon.exchangeId,
      tenancy: tenancy.tenancy,
    }),
    dbRowDiff,
  }
  const exchangeIds = [...dbRowDiff.controlsInPreWindow, probe.exchangeId]
  const held = buffer.hold(
    (port): { readonly miss: string | null; readonly result: RoundExecutionResult } => {
      const verdict = evaluateCausalProofWithKis(port, request)
      if (!verdict.ok) {
        const miss = vetoCodeOf(verdict)
        port.onCounter?.(`coding_prove.db_row_read.vetoed.${miss}`)
        return { miss, result: causalMissRejection(pathTemplate, verdict) }
      }
      port.onCounter?.('coding_prove.db_row_read.confirmed')
      const { verdict: witness, family } = verdict
      const receipt = {
        ...{ oracle: 'tenancy_canary', mode: 'read', causalFamily: family, plane: 'db_row_read' },
        exchangeIds,
      }
      return {
        miss: null,
        result: confirmedSettlement(witness, pathTemplate, witness.reason, receipt),
      }
    },
  )
  const { miss, result } = held.value
  // E10: a seq span a foreign writer (or a yielded hold) raced marks the round for its quiet-window replay.
  if (miss !== null) noteQuietWindowRace(core, state.session, sealed.raced ? miss : null)
  return { outcome: { kind: result.confirmed ? 'confirmed' : 'refuted', result }, held }
}

/** The bracket's one settlement, joined to this pass: a later pass adopts the evaluation an earlier one made. */
async function settledOf(
  input: DbReadBracketSettleInput,
  b: ReadBracketState,
): Promise<DbRowReadSettleOutcome> {
  b.settled ??= await settleOnce(input, b)
  const { outcome, held } = b.settled
  if (held !== null && 'result' in outcome) input.buffer.adopt(held, outcome.result)
  return outcome
}

/** The stage's own closed reject (`db_row_diff_*`) names the veto; an obligation miss names its family code. */
const vetoCodeOf = (miss: Extract<CausalProofFacadeResult, { readonly ok: false }>): string =>
  'cause' in miss.unsat ? miss.rejectCode : miss.unsat.reason

/**
 * The served probe's wire read class: a bodiless replay-safe read, a wire-attested GraphQL query (`POST` carrying its
 * body: every operation a query whose response answers it, `isWireAttestedGraphqlRead`), else not a read (never
 * replayed: a mutation re-sent would write twice).
 */
function replayableReadOf(probe: RecordedProveExchange): 'bodiless' | 'graphql_read' | null {
  const body = probe.requestBody ?? ''
  if (isReplaySafeReadMethod(probe.method) && body === '') return 'bodiless'
  const fact = {
    origin: probe.origin,
    method: probe.method,
    pathAndQuery: probe.pathAndQuery,
    requestHeaders: probe.requestHeaders,
    rawRequestBody: probe.requestBody ?? null,
    rawResponseBody: probe.responseBody,
  }
  return body !== '' && isWireAttestedGraphqlRead(fact) ? 'graphql_read' : null
}

/**
 * G5b (module doc): replay a `kovo.bind` read probe no bracket opened around, once, byte-exact as its own actor and
 * tagged the round's `probe` hop, so the host's pre-window brackets it (the round's arms, `sPre`, the anonymous and
 * third-tenant replays) and the one settlement judges the replay (`sPost`, `peerOwn`, `evaluateDbRowReadStage`). Only a
 * served (2xx) read (`replayableReadOf`: bodiless, or a wire-attested GraphQL query with its body forwarded) on a bound
 * lab DB that addresses exactly ONE located row of another principal is ever re-sent: anything else sends nothing
 * (`not_applicable`, the miss counted).
 */
export async function replayBracketedDbRowRead(
  args: DbReadBracketSettleInput & { readonly probe: RecordedProveExchange },
): Promise<DbRowReadSettleOutcome> {
  const { core, state, probe } = args
  const intent = state.settlementIntent
  const read = replayableReadOf(probe)
  const replayable =
    !state.explore &&
    intent.kind === 'tenancy' &&
    intent.mode === 'read' &&
    probe.status >= 200 &&
    probe.status < 300 &&
    read !== null &&
    snapshotPortOfRound(core, state) !== null
  if (!replayable || intent.kind !== 'tenancy') return { kind: 'not_applicable' }
  core.onCounter?.(`coding_prove.db_row_read.replay.${read}`)
  const headers = probeAnonReplayHeaders(core, probe).headers
  const url = new URL(probe.pathAndQuery, probe.origin)
  const body = read === 'graphql_read' ? probe.requestBody : undefined
  const hop: PreProbeHop = {
    persona: probe.actorPersona,
    role: 'probe',
    method: probe.method,
    resolvedHref: url.href,
    resolvedUrl: url,
    query: probe.query,
    resolvedHeaders: headers,
    resolvedBody: body,
    resolvedWireBody: undefined,
    usedHandles: new Set(probe.usedHandles),
  }
  // Nothing is re-sent unless the probe addresses exactly one located row of another principal (the bracket's own bar)
  // among the rows whose canary the served probe disclosed (the kernel judges the replay's response for that canary):
  // rows of other tables sharing the addressed key stay in the live scope but never block that row. A probe that
  // disclosed no round canary locates nothing at all; 0 or >= 2 disclosed rows on the addressed key fail closed.
  const located = await locatedTargetsOf(core, state, effectiveRoundSignal(state.signal), {
    kind: 'when_disclosed_by',
    probe,
  })
  const disclosed = filterCanariesInResponse(located, probe)
  const target = readTargetOf(
    located.filter(l => disclosed.has(l.plaintext)),
    hop,
  )
  if (target === null) {
    core.onCounter?.('coding_prove.db_row_read.replay.unaddressed')
    return { kind: 'not_applicable' }
  }
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const replay: CausalArm = {
    code: 'db_read_probe_replay',
    placement: 'sandwich_replay',
    persona: probe.actorPersona,
    role: 'probe',
    request: {
      method: probe.method,
      url: url.href,
      headers,
      ...(body === undefined ? {} : { body }),
    },
    demandKey: `${probe.actorPersona}\0${probe.method}\0${url.href}\0${body ?? ''}`,
  }
  const dispatch = hostPreProbeArmDispatch(core, state, 'round', ROUND_DIAL)
  // The replay's pre-window reuses this locate (one locate per replay), never a stale one past this dispatch.
  state.dbRowSnapshots.replayLocated = { located, target }
  const [sent] = await runArmSandwich(
    state,
    { intent, arms: [replay], onCounter },
    dispatch,
  ).finally(() => (state.dbRowSnapshots.replayLocated = null))
  if (sent?.kind === 'dispatched') core.onCounter?.('coding_prove.db_row_read.replay.sent')
  // A bracket that opened settles fail closed even when the replay itself failed (`db_read_probe_unbracketed`).
  const b = state.dbRowSnapshots.read
  if (b === null) {
    core.onCounter?.('coding_prove.db_row_read.replay.unbracketed')
    return { kind: 'not_applicable' }
  }
  return settledOf(args, b)
}

/**
 * DBOP M2 (E9): settle the round's ALREADY-OPEN read bracket before any HTTP-canary settlement sends its post-probe
 * fallback legs (`not_applicable` when none opened: nothing is sent, the G5b replay stays post-fallback). One
 * settlement per round: a resettle adopts it.
 */
export async function settleOpenDbRowRead(
  input: DbReadBracketSettleInput,
): Promise<DbRowReadSettleOutcome> {
  const b = input.state.dbRowSnapshots.read
  if (b === null) return { kind: 'not_applicable' }
  return settledOf(input, b)
}

/**
 * Settle the round's read bracket (module doc): `not_applicable` when none was opened (or its `sPre` read failed), a
 * named host producer miss as `unarmed`, else the kernel's verdict. A round whose bound probe no bracket opened around
 * replays it first (`replayBracketedDbRowRead`, G5b). One settlement per round: a resettle adopts it.
 */
export async function settleBracketedDbRowRead(
  input: DbReadBracketSettleInput,
): Promise<DbRowReadSettleOutcome> {
  if (input.state.dbRowSnapshots.read !== null) return settleOpenDbRowRead(input)
  return input.probe === null
    ? { kind: 'not_applicable' }
    : replayBracketedDbRowRead({ ...input, probe: input.probe })
}
