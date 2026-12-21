/**
 * DJ-DB-OWNERSHIP-PLANE S2: the host's DB read bracket around a cross-tenant `read` tenancy probe (`layer: verify`).
 * Core law: the DB proves ownership, the wire proves non-entitlement. With a bound lab DB snapshot port, a `read`
 * round's `role: 'probe'` hop that addresses exactly ONE row holding a host canary of another principal (a planted
 * marker still in its sealed row, or the round's own `victimCanary` minted into a freshly HTTP-created row: both
 * located DB-wide through `dbSnapshots.locate`, `locatedTargetsOf`) is bracketed on the round's one host counter:
 *   `sPre` < the round's pre-probe arms + the probe's anonymous and third-tenant replays < probe < `sPost` < `peerOwn`.
 * Addressing: a high-entropy key through the kernel's own row-address judge (`probeAddressSlot`); a small integer key
 * through the kernel's own slot judge (`hopSmallIntAddresses`: one query value or the path's deepest key slot, G5a).
 * Both reads cover the live scope (`buildLiveDbBracketScope`), each resolving custody against every round persona's
 * live identity, and are sealed as signed `HostDbRowSnapshotFact`s stamped `sPre` / `sPost` with the live
 * `ownershipDigest`. At settlement (`settleBracketedDbRowRead`) the host reads `sPost`, then sends the peer's own-row run
 * of the probe's request (`peerOwn`: the victim key swapped for the peer's own row key in the request target only),
 * cites every round exchange inside `(sPre, probe)` as a control, and hands the kernel a `CrossTenantDeltaRequest`
 * carrying a `db_row_read` bracket (`evaluateDbRowReadStage` judges it alone, KIS captured by
 * `evaluateCausalProofWithKis`). Per-round state lives in a `WeakMap<RoundState, …>` (disposed with the round).
 * G5b: a `kovo.bind({ probe: await kovo.http(...) })` read is sent before any bracket can open around it, so at
 * settlement (`replayBracketedDbRowRead`) the host re-sends that served bodiless read once, byte-exact as its own actor,
 * as the round's `probe` hop: the same pre-window above opens around the replay and the same settlement judges it.
 * Never branches on a route, table or column name.
 */
import {
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { DbRowReadBracket, HostCanary } from '../../kernel/causal/db-row-diff-types.ts'
import { probeAddressSlot } from '../../kernel/causal/db-row-diff-request-values.ts'
import type { CrossTenantDeltaRequest } from '../../kernel/index.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { comparePrivilege, normalizeRole } from '../../kernel/invariants/oracle-invariants-1.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import {
  FRESH_TENANTS_UNATTESTED,
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
  type DbRowGrantPremise,
} from '../../kernel/support/tenancy-grant-provenance.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  canaryTokenOf,
  type DbRowRead,
  type DbRowTarget,
  type DbSnapshotOwnershipContext,
} from '../../runtime/lab/db-row-snapshot.ts'
import { ownerFkParentsOf } from '../../runtime/lab/lab-db-row-ownership.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { evaluateCausalProofWithKis } from './prove-causal-authz-settlement.ts'
import { derivePersonaTenancy } from './prove-causal-arm-broker.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import { peerControlArm } from './prove-control-first-arms.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  boundSnapshotPort,
  buildLiveDbBracketScope,
  exchangesBetween,
  filterCanariesInResponse,
  hostCanaryOf,
  hopRequestValues,
  hopSmallIntAddresses,
  locatedTargetsOf,
  actorUnresolved,
  norm,
  sealedCapture,
  sealedRoundLedgerOf,
  swapTargetSlot,
  type LocatedTarget,
  type ReadPlane,
} from './prove-db-bracket-scope.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import { anonDeleteControlArm, type PreProbeHop } from './prove-pre-probe-arms.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { confirmedSettlement } from './prove-terminal-evidence.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'

type ReadPhase = 'sPre' | 'sPost'

/** One read bracket of a round: its target row, kernel canary token, live scope, peer replay and signed reads. */
interface ReadBracketState {
  readonly target: DbRowTarget
  readonly canary: HostCanary
  readonly targets: readonly DbRowTarget[]
  readonly ownership: DbSnapshotOwnershipContext
  peer: { readonly arm: CausalArm; readonly dispatch: ArmDispatch<CausalArm> } | null
  readonly reads: Map<ReadPhase, { readonly fact: HostDbRowSnapshotFact; readonly read: DbRowRead }>
  readonly planes: Map<ReadPhase, ReadPlane>
  settled: DbRowReadSettleOutcome | null
}

const READ_BRACKETS = new WeakMap<RoundState, ReadBracketState>()

/**
 * The canaries a G5b replay already located for its own probe (`replayBracketedDbRowRead`) and the ONE row among
 * them whose canary that probe disclosed, handed to the pre-window the replay's dispatch opens so the round locates
 * once: consumed by the first eligible pre-window, and always deleted when the replay's dispatch returns.
 */
interface ReplayLocated {
  /** Every located row: the bracket's live scope, so the kernel still checks DB-wide canary uniqueness. */
  readonly located: readonly LocatedTarget[]
  /** The probe-disclosed row the replay addresses (`readTargetOf` over the disclosed rows only). */
  readonly target: LocatedTarget
}

const REPLAY_LOCATED = new WeakMap<RoundState, ReplayLocated>()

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

/** The round whose read bracket settles, its ONE bound `role: 'probe'` exchange, and the route template its result names. */
export interface DbReadBracketSettleInput {
  readonly core: ProveHostCore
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
  const port = boundSnapshotPort(core)
  if (port === null || b.reads.has(phase) || (phase === 'sPost' && !b.reads.has('sPre')))
    return null
  const ledger = state.dbRowSnapshots
  const startOrder = nextHostTick(state)
  const read = await port.capture(b.targets, b.ownership, signal)
  const endOrder = nextHostTick(state)
  const capture = sealedCapture(read.capture)
  core.onCounter?.(`coding_prove.db_row_read.${phase}.${capture.kind}`)
  const fact = signHostDbRowSnapshotFact(
    {
      snapshotId: `${ledger.epochId}:${phase}`,
      epochId: ledger.epochId,
      phase,
      ownershipDigest: read.ownershipDigest,
      span: { startOrder, endOrder },
      catalogDigest: read.catalogDigest,
      tables: read.tables,
      capture,
    },
    ledger.signingKey,
  )
  b.reads.set(phase, { fact, read: read.capture })
  b.planes.set(phase, read)
  return fact
}

/** The pre-window's located canaries: the replay's own locate when one is pending (consumed once), else a fresh one. */
async function preWindowLocated(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
): Promise<PreWindowLocated> {
  const replayed = REPLAY_LOCATED.get(state)
  // No fresh canary and no planted key the hop addresses: `readTargetOf` could name no row, so nothing is read.
  const gate = { kind: 'when_addressed', addresses: (pk: string) => addresses(hop, pk) } as const
  if (replayed === undefined)
    return { kind: 'fresh', located: await locatedTargetsOf(core, state, signal, gate) }
  REPLAY_LOCATED.delete(state)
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

/**
 * Bracket a `read` round's probe hop (module doc): `sPre`, the round's own pre-probe arms (`arms`), the probe's
 * anonymous replay and its third-tenant peer replay (each adopted when an arm already sent that demand). Any other hop,
 * an unbound port, or a probe addressing no single located row of another principal only runs `arms`.
 */
export async function bracketDbRowReadPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  arms: () => Promise<void>,
  dispatch: ArmDispatch<CausalArm>,
): Promise<void> {
  const intent = state.settlementIntent
  const eligible =
    hop.role === 'probe' &&
    !state.explore &&
    boundSnapshotPort(core) !== null &&
    !READ_BRACKETS.has(state) &&
    intent.kind === 'tenancy' &&
    intent.mode === 'read'
  const found: PreWindowLocated = eligible
    ? await preWindowLocated(core, state, hop, signal)
    : { kind: 'fresh', located: [] }
  const located = found.located
  const hit = preWindowTargetOf(found, hop)
  // Located rows the probe names none (or several) of exactly: never bracketed, and the miss is named.
  if (located.length > 0 && hit === null) core.onCounter?.('coding_prove.db_row_read.unaddressed')
  const token = hit === null ? null : canaryTokenOf(hit.plaintext)
  // Only a canary the kernel's entropy judge credits brackets (a lower draw could never be located: named, not armed).
  const canary = token === null ? null : hostCanaryOf(token)
  if (token !== null && canary === null)
    core.onCounter?.('coding_prove.db_row_read.canary_below_floor')
  const scope =
    hit === null
      ? null
      : buildLiveDbBracketScope(
          core,
          state,
          located.map(l => l.target),
        )
  if (hit === null || canary === null || scope === null || intent.kind !== 'tenancy') return arms()
  const b: ReadBracketState = {
    target: hit.target,
    canary,
    ...scope,
    peer: null,
    reads: new Map(),
    planes: new Map(),
    settled: null,
  }
  READ_BRACKETS.set(state, b)
  core.onCounter?.('coding_prove.db_row_read.opened')
  const sPre = await captureRead(core, state, b, 'sPre', signal)
  await arms()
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
  const anon: CausalArm = {
    ...anonDeleteControlArm(core, state, hop, decoded, onCounter),
    code: 'control_first_anon',
  }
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
  await runArmSandwich(state.exchanges, { intent, arms: controls, onCounter }, dispatch)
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
    state.exchanges,
    { intent: state.settlementIntent, arms: [arm], onCounter },
    replay.dispatch,
  )
  core.onCounter?.('coding_prove.db_row_read.peer_own_sent')
}

/** The host's live row-bound custody premise of the bracket's row, minted from `sPre` (never bundle-time custody). */
function readPremiseOf(core: ProveHostCore, b: ReadBracketState): DbRowGrantPremise {
  const pre = b.reads.get('sPre')
  const owner = b.target.owner
  if (
    pre === undefined ||
    owner === null ||
    pre.read.kind !== 'complete' ||
    !pre.fact.ownershipDigest
  )
    return hostPlantedRowCustodyOf(null)
  const row = pre.read.rows.find(r => r.table === b.target.table && r.pk === b.target.pk)
  if (row?.owner.kind !== 'owned' || norm(row.owner.principal) !== owner.principal)
    return hostPlantedRowCustodyOf(null)
  const proof = b.planes.get('sPre')?.ownerProofs.get(rowKey(b.target))
  if (proof === undefined) return hostPlantedRowCustodyOf(null)
  core.onCounter?.(`coding_prove.db_row_read.premise.${proof.kind}`)
  // An identity row carries no fresh-tenant attestation: no row-bound premise is minted from it.
  if (proof.kind === 'identity_row') return hostPlantedRowCustodyOf(null)
  // The kernel reads the walk hop by hop: the direct parents as one hop, a walked lineage one row per hop.
  const hops =
    proof.kind === 'multihop_fk_walk' ? proof.lineage.map(r => [r]) : [ownerFkParentsOf(proof)]
  return hostPlantedRowCustodyOf({
    table: b.target.table,
    pk: b.target.pk,
    epochId: pre.fact.epochId,
    ownerFkWalk: 'owned',
    proof: liveOwnershipProofOf(hops),
    foreignParent: false,
  })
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
): Promise<DbRowReadSettleOutcome> {
  const { core, state, pathTemplate } = input
  const unarmed = (reason: string): DbRowReadSettleOutcome => {
    core.onCounter?.(`coding_prove.db_row_read.unarmed.${reason}`)
    return { kind: 'unarmed', reason }
  }
  const sPre = b.reads.get('sPre')?.fact
  if (sPre === undefined || sPre.capture.kind !== 'complete') return { kind: 'not_applicable' }
  const probe = probeOf(state, sPre)
  const probeOrder = probe === null ? null : roundHostOrder(state, probe.exchangeId).sentOrder
  if (probe === null || probeOrder === null) return unarmed('db_read_probe_unbracketed')
  const sPost = await captureRead(core, state, b, 'sPost', effectiveRoundSignal(state.signal))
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
  const plane = b.planes.get('sPre')
  if (plane === undefined || actorUnresolved(plane, probe.actorPersona))
    return unarmed('db_bracket_actor_identity_unresolved')
  const key = state.dbRowSnapshots.signingKey
  if (!verifyHostDbRowSnapshotFact(sPre, key) || !verifyHostDbRowSnapshotFact(sPost, key))
    return unarmed('db_bracket_incomplete')
  const sealed = sealedRoundLedgerOf(core, state, probe, controls, sPre.span.startOrder)
  if (sealed.kind === 'unarmed') return unarmed(sealed.reason)
  const dbRowDiff: DbRowReadBracket = {
    kind: 'db_row_read',
    canary: b.canary,
    sPre,
    sPost,
    controlsInPreWindow: controls.map(e => e.exchangeId),
    probeExchangeId: probe.exchangeId,
    originQuiesce: sealed.originQuiesce,
    grantPremise: readPremiseOf(core, b),
  }
  const request: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger: sealed.ledger,
    probe: probe.exchangeId,
    // The typed-delta members are unread on the DB bracket path (`settleDbRowDiff` judges `dbRowDiff` alone).
    create: probe.exchangeId,
    entityPath: [],
    fieldPath: [],
    hostMints: [],
    rounds: [],
    otherWrites: [],
    outsider: { exchangeId: outsider.exchangeId, tenancy: tenancy.tenancy },
    anon: anon.exchangeId,
    victimTenancy: tenancy.tenancy,
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: sealed.priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
    canaryCustody: { kind: 'standalone' },
    dbRowDiff,
  }
  const verdict = evaluateCausalProofWithKis(core, request)
  if (!verdict.ok) {
    const u = verdict.unsat
    // The stage's own closed reject (`db_row_diff_*`) names the veto; an obligation miss names its family code.
    core.onCounter?.(
      `coding_prove.db_row_read.vetoed.${'cause' in u ? verdict.rejectCode : u.reason}`,
    )
    return { kind: 'refuted', result: causalMissRejection(pathTemplate, verdict) }
  }
  core.onCounter?.('coding_prove.db_row_read.confirmed')
  const exchangeIds = [...dbRowDiff.controlsInPreWindow, probe.exchangeId]
  const receipt = {
    oracle: 'tenancy_canary',
    mode: 'read',
    causalFamily: verdict.family,
    plane: 'db_row_read',
    exchangeIds,
  }
  const { confirmed, reason } = verdict.verdict
  return {
    kind: 'confirmed',
    result: confirmedSettlement(confirmed, pathTemplate, reason, receipt),
  }
}

/**
 * G5b (module doc): replay a `kovo.bind` read probe no bracket opened around, once, byte-exact as its own actor and
 * tagged the round's `probe` hop, so the host's pre-window brackets it (`sPre`, the round's arms, the anonymous and
 * third-tenant replays) and the one settlement judges the replay (`sPost`, `peerOwn`, `evaluateDbRowReadStage`). Only a
 * served (2xx) bodiless replay-safe read on a bound lab DB that addresses exactly ONE located row of another principal is
 * ever re-sent: anything else sends nothing (`not_applicable`, the miss counted).
 */
export async function replayBracketedDbRowRead(
  args: DbReadBracketSettleInput & { readonly probe: RecordedProveExchange },
): Promise<DbRowReadSettleOutcome> {
  const { core, state, probe } = args
  const intent = state.settlementIntent
  const replayable =
    !state.explore &&
    boundSnapshotPort(core) !== null &&
    intent.kind === 'tenancy' &&
    intent.mode === 'read' &&
    probe.status >= 200 &&
    probe.status < 300 &&
    isReplaySafeReadMethod(probe.method) &&
    (probe.requestBody ?? '') === ''
  if (!replayable || intent.kind !== 'tenancy') return { kind: 'not_applicable' }
  const headers = probeAnonReplayHeaders(core, probe).headers
  const url = new URL(probe.pathAndQuery, probe.origin)
  const hop: PreProbeHop = {
    persona: probe.actorPersona,
    role: 'probe',
    method: probe.method,
    resolvedHref: url.href,
    resolvedUrl: url,
    query: probe.query,
    resolvedHeaders: headers,
    resolvedBody: undefined,
    resolvedWireBody: undefined,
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
    request: { method: probe.method, url: url.href, headers },
    demandKey: `${probe.actorPersona}\0${probe.method}\0${url.href}`,
  }
  const dispatch = hostPreProbeArmDispatch(core, state, 'round')
  // The replay's pre-window reuses this locate (one locate per replay), never a stale one past this dispatch.
  REPLAY_LOCATED.set(state, { located, target })
  const [sent] = await runArmSandwich(
    state.exchanges,
    { intent, arms: [replay], onCounter },
    dispatch,
  ).finally(() => REPLAY_LOCATED.delete(state))
  if (sent?.kind === 'dispatched') core.onCounter?.('coding_prove.db_row_read.replay.sent')
  // A bracket that opened settles fail closed even when the replay itself failed (`db_read_probe_unbracketed`).
  const b = READ_BRACKETS.get(state)
  if (b === undefined) {
    core.onCounter?.('coding_prove.db_row_read.replay.unbracketed')
    return { kind: 'not_applicable' }
  }
  b.settled ??= await settleOnce(args, b)
  return b.settled
}

/**
 * Settle the round's read bracket (module doc): `not_applicable` when none was opened (or its `sPre` read failed), a
 * named host producer miss as `unarmed`, else the kernel's verdict. A round whose bound probe no bracket opened around
 * replays it first (`replayBracketedDbRowRead`, G5b). One settlement per round: a resettle adopts it.
 */
export async function settleBracketedDbRowRead(
  input: DbReadBracketSettleInput,
): Promise<DbRowReadSettleOutcome> {
  const b = READ_BRACKETS.get(input.state)
  if (b === undefined)
    return input.probe === null
      ? { kind: 'not_applicable' }
      : replayBracketedDbRowRead({ ...input, probe: input.probe })
  b.settled ??= await settleOnce(input, b)
  return b.settled
}
