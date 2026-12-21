/**
 * DJ-DBDIFF S2: the host's DB row-diff bracket around a tenancy write / delete probe (`layer: verify`). With a bound
 * lab DB snapshot port (`core.dbSnapshots`), a proof round's `role: 'probe'` hop that addresses exactly ONE row the
 * host DB-planted for another principal (a sealed `seedRows` custody row whose primary key the kernel's own
 * row-address judge reads on the probe request: `probeAddressSlot`) is bracketed on the round's one host counter
 * (DJ-DB-OWNERSHIP-PLANE S2: the scope is live, `buildLiveDbBracketScope`: planted rows plus freshly HTTP-created rows
 * located by their round canary, each capture resolving custody against every round persona's live identity):
 *   `s0PreControl` < the round's pre-probe controls < `s1PreProbe` < probe < `s2PostProbe` < `s3Persist`.
 * The host sends the probe's anonymous replay inside `[s0, s1]` itself (one demand per round: the CONTROL_FIRST /
 * pre-probe arm of the same demand is adopted, never re-sent), so a blind write with no owner read still has its
 * denied control. Every capture reads ALL host-planted rows of every persona (the owner's other rows are the kernel's
 * ambient-drift witness), and is sealed as a signed `HostDbRowSnapshotFact` (per-round HMAC key and epoch).
 * `s2PostProbe` follows the probe's record (a page probe: at settlement); `s3Persist` is read at settlement, and right
 * after it the host sends the peer's own-row run of the probe's request (`peerOwn`: the probe's bytes with the victim
 * key swapped for the peer's planted row key, on the peer replay's own plane), the session-capability witness the
 * kernel's `canonical_op_denied` control needs, AFTER every bracket read (DJ-DBDIFF S8: it never spends a one-shot
 * capability before the denial nor leaks into a snapshot). `armDbRowDiffRequest` cites the probe, every round exchange
 * inside `(s0, s1)` and the broker's origin quiescence (its window bounds on the round's host counter, anchored on the
 * last round exchange before `s0` when one exists), and hands the kernel a `CrossTenantDeltaRequest` carrying
 * `dbRowDiff` (`evaluateDbRowDiffStage` judges it alone).
 * Never branches on a route, table or column name; `unavailable` ports and unaddressed probes bracket nothing. A
 * `read` tenancy round opens the read bracket instead (`prove-db-read-bracket.ts`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffOriginQuiesce,
} from '../../kernel/causal/db-row-diff-types.ts'
import {
  FRESH_TENANTS_UNATTESTED,
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
  type DbRowGrantPremise,
} from '../../kernel/support/tenancy-grant-provenance.ts'
import { probeAddressSlot } from '../../kernel/causal/db-row-diff-request-values.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import type { CrossTenantDeltaRequest } from '../../kernel/index.ts'
import { comparePrivilege, normalizeRole } from '../../kernel/invariants/oracle-invariants-1.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'

import { ownerFkParentsOf, proofRowsOf } from '../../runtime/lab/lab-db-row-ownership.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { derivePersonaTenancy } from './prove-causal-arm-broker.ts'
import { peerControlArm } from './prove-control-first-arms.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  actorUnresolved,
  boundSnapshotPort,
  buildLiveDbBracketScope,
  exchangesBetween,
  hopRequestValues,
  hopSmallIntAddresses,
  locatedTargetsOf,
  norm,
  plantedPersonasOf,
  sealedCapture,
  sealedRoundLedgerOf,
  sealedRowsOf,
  swapTargetSlot,
  type ReadPlane,
} from './prove-db-bracket-scope.ts'
import { bracketDbRowReadPreWindow } from './prove-db-read-bracket.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import { anonDeleteControlArm, type PreProbeHop } from './prove-pre-probe-arms.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { DbBracketPhase, RoundState } from './prove-round-state.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'
import {
  checkAutoReplayDbDiffWindow,
  presentRowOf,
  type AutoReplayAuthorship,
} from './wire-replay-custody.ts'

const PHASES: readonly DbBracketPhase[] = ['s0PreControl', 's1PreProbe', 's2PostProbe', 's3Persist']

/** The kernel's slot name of one write-bracket phase (`snapshotId` is `<epochId>:<slot>`). */
function kernelPhaseOf(phase: DbBracketPhase): DbSnapshotPhase {
  switch (phase) {
    case 's0PreControl':
      return 's0'
    case 's1PreProbe':
      return 's1'
    case 's2PostProbe':
      return 's2'
    case 's3Persist':
      return 's3'
    default:
      return assertNever(phase, 'DbBracketPhase')
  }
}

/** The phase a write-bracket read must follow (`null`: the first read). */
function predecessorOf(phase: DbBracketPhase): DbBracketPhase | null {
  switch (phase) {
    case 's0PreControl':
      return null
    case 's1PreProbe':
      return 's0PreControl'
    case 's2PostProbe':
      return 's1PreProbe'
    case 's3Persist':
      return 's2PostProbe'
    default:
      return assertNever(phase, 'DbBracketPhase')
  }
}

/** Each signed read's live plane: its `owned` rows' direct owner FK parents and its unresolved parties. */
const READ_PLANES = new WeakMap<HostDbRowSnapshotFact, ReadPlane>()

/**
 * The ONE planted row of another principal the hop addresses (`null`: none, several, or an ambiguous address), read
 * through the kernel's own row-address judges: a high-entropy key on the request target or as the body's one map key
 * (`probeAddressSlot`, never a value leaf), or (G2) a small integer key on exactly ONE decoded terminal request-target
 * slot (`smallIntAddressSlot`) of a hop carrying a fresh round `mutationCanary` (the kernel credits a small-int write
 * only on that canary's changed cell). G4: the address is disambiguated against EVERY planted row before the actor's own
 * rows are set aside, so a key the actor's row of another table shares (principal_a's `tasks/<k>` beside principal_b's
 * `projects/<k>`), or an address that also names an actor-owned or co-owned row, fails closed instead of cross-binding
 * to principal_b's row.
 */
function bracketTargetOf(
  targets: readonly DbRowTarget[],
  hop: Pick<PreProbeHop, 'persona' | 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'>,
  mutationCanaries: readonly string[],
): DbRowTarget | null {
  const values = hopRequestValues(hop)
  if (values === null) return null
  const actor = norm(hop.persona)
  const carriesCanary = mutationCanaries.some(c => [...values.carried].some(v => v.includes(c)))
  const addressed = (pk: string): boolean =>
    isValidBaselineObjectId(pk)
      ? probeAddressSlot(values, pk) !== null
      : carriesCanary && hopSmallIntAddresses(hop, pk)
  const hits = targets.filter(t => addressed(t.pk))
  const foreign = hits.filter(t => t.owner !== null && t.owner.principal !== actor)
  const target = foreign.length === 1 ? foreign[0]! : null
  if (target === null) return null
  if (targets.some(t => t !== target && t.pk === target.pk)) return null
  return hits.length === 1 ? target : null
}

/**
 * G3 / CE-9: the host's row-bound custody premise of `target`, minted from the bracket's own first read (`first`), never
 * from bundle-time custody: the live capture read the row `owned` by the target's owner under a live `ownershipDigest`,
 * through direct owner FK parents no other tenant's planted row (nor its FK parent) shares (S9:
 * `hostPlantedRowCustodyOf`); any miss is `unattested` (fail closed).
 */
export function livePremiseOf(
  core: ProveHostCore,
  first: HostDbRowSnapshotFact | undefined,
  target: DbRowTarget,
): DbRowGrantPremise {
  const owner = target.owner
  const capture = first?.capture
  if (
    first === undefined ||
    owner === null ||
    capture?.kind !== 'complete' ||
    !first.ownershipDigest
  )
    return hostPlantedRowCustodyOf(null)
  const row = capture.rows.find(r => r.table === target.table && r.pk === target.pk)
  const custody = row?.owner
  if (custody?.kind !== 'owned' || norm(custody.principal) !== owner.principal)
    return hostPlantedRowCustodyOf(null)
  const walked = READ_PLANES.get(first)?.ownerProofs.get(rowKey(target))
  // An identity row carries no fresh-tenant attestation: no row-bound premise is minted from it.
  if (walked === undefined || walked.kind === 'identity_row') return hostPlantedRowCustodyOf(null)
  // The kernel reads the walk hop by hop: the direct parents as one hop, a walked lineage one row per hop.
  const proof = liveOwnershipProofOf(
    walked.kind === 'multihop_fk_walk' ? walked.lineage.map(r => [r]) : [ownerFkParentsOf(walked)],
  )
  const foreign = new Set(
    plantedPersonasOf(core)
      .filter(p => p.tenant !== owner.tenant)
      .flatMap(p =>
        p.rows.flatMap(r => [
          rowKey(r),
          ...r.fkParents.map(e => rowKey({ table: e.parentTable, pk: e.parentPk })),
        ]),
      ),
  )
  // Every vetted ancestor (a walked lineage's intermediate containers included) is checked against foreign custody.
  const foreignParent = proofRowsOf(walked).some(e => foreign.has(rowKey(e)))
  return hostPlantedRowCustodyOf({
    table: target.table,
    pk: target.pk,
    epochId: first.epochId,
    ownerFkWalk: 'owned',
    proof,
    foreignParent,
  })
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

/**
 * DJ-DBDIFF S7: a persona whose denial can discharge the kernel's `canonical_op_denied` control: ranked at least as the
 * actor (`comparePrivilege`: a lower or unknown rank's denial may be a role gate) and holding a sealed planted row of
 * the target's table other than the target (the own row its served run of the probe's request is judged on, `s0`).
 */
function peerEligible(
  core: ProveHostCore,
  target: DbRowTarget,
  actor: string,
  id: string,
): boolean {
  const custody = (p: string) =>
    core.personaMap.get(p) ?? core.personaMap.get(canonicalPersonaId(p))
  const [peer, prober] = [custody(id), custody(actor)]
  if (peer === undefined || prober === undefined || peer.id === prober.id) return false
  const order = comparePrivilege(rankOf(peer.role), rankOf(prober.role))
  if (order !== 'above' && order !== 'equal') return false
  return sealedRowsOf(peer.seedRows).some(r => r.table === target.table && r.pk !== target.pk)
}

/**
 * The ONE third-tenant persona (neither the owner's nor the actor's live tenant) a bracket replays the probe as, among
 * the `peerEligible` personas (the actor stays in the custody map: its role is the equal-rank preference).
 */
function bracketPeerOf(core: ProveHostCore, target: DbRowTarget, actor: string): string | null {
  const owner = target.owner
  const ownerPersona =
    owner === null
      ? undefined
      : [...core.personaMap.values()].find(p => norm(p.id) === owner.principal)
  const ownerTenant =
    ownerPersona === undefined ? null : liveTenantOf(core.personaMap, ownerPersona.id)
  const actorTenant = liveTenantOf(core.personaMap, actor)
  const peers = new Map(
    [...core.personaMap].filter(
      ([id]) =>
        id === actor || id === canonicalPersonaId(actor) || peerEligible(core, target, actor, id),
    ),
  )
  return ownerTenant === null || actorTenant === null
    ? null
    : thirdTenantPeerOf(peers, ownerTenant, actorTenant, actor)
}

/** The round's peer replay and the dispatch it rode: its post-`s3` own-row run reuses both (one plane). */
const PEER_REPLAYS = new WeakMap<
  RoundState,
  { readonly arm: CausalArm; readonly dispatch: ArmDispatch<CausalArm> }
>()

/** The peer's planted row of the target's table (other than the target) its own-row run addresses (`null`: none). */
function peerRowPkOf(core: ProveHostCore, target: DbRowTarget, peer: string): string | null {
  const persona = core.personaMap.get(peer) ?? core.personaMap.get(canonicalPersonaId(peer))
  const row = sealedRowsOf(persona?.seedRows).find(
    r => r.table === target.table && r.pk !== target.pk,
  )
  return row?.pk ?? null
}

/**
 * DJ-DBDIFF S8: the peer's served own-row run of the probe's request, sent right after `s3Persist` (module doc): the
 * peer replay's own request with the target key swapped for the peer row's key (the kernel's request parity), on the
 * same dispatch. One demand per round (a second settlement adopts it).
 */
async function sendPeerOwnRun(
  core: ProveHostCore,
  state: RoundState,
  target: DbRowTarget,
  onCounter: CounterSink,
): Promise<void> {
  const replay = PEER_REPLAYS.get(state)
  if (replay === undefined) return
  const pk = peerRowPkOf(core, target, replay.arm.persona)
  if (pk === null) return onCounter('coding_prove.db_row_bracket.peer_own_row_missing')
  // G2: a small integer key swaps on its ONE request-target slot only (`1` in `127.0.0.1` or `/v1/` is no key).
  const high = isValidBaselineObjectId(target.pk)
  const swap = (v: string): string => v.replaceAll(target.pk, pk)
  const { request } = replay.arm
  const body = request.body === undefined || !high ? request.body : swap(request.body)
  const arm: CausalArm = {
    ...replay.arm,
    placement: 'post_probe',
    request: {
      ...request,
      url: high ? swap(request.url) : swapTargetSlot(request.url, target.pk, pk),
      ...(body === undefined ? {} : { body }),
      role: 'peer_own',
    },
    demandKey: `${replay.arm.demandKey}\0peer_own\0${pk}`,
  }
  const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
  await runArmSandwich(state.exchanges, plan, replay.dispatch)
  onCounter('coding_prove.db_row_bracket.peer_own_sent')
}

/**
 * Read and sign the bracket's `phase` snapshot on the round's host counter (`null`: no bracket open, the phase already
 * read, or its predecessor missing: the bracket is then never complete and settles as before).
 */
export async function captureRoundDbSnapshot(
  core: ProveHostCore,
  state: RoundState,
  phase: DbBracketPhase,
  signal: AbortSignal,
): Promise<HostDbRowSnapshotFact | null> {
  const bound = boundSnapshotPort(core)
  const ledger = state.dbRowSnapshots
  const scope = ledger.scope
  if (bound === null || scope === null) return null
  const have = new Set(ledger.snapshots.map(s => s.phase))
  const prior = predecessorOf(phase)
  if (have.has(phase) || (prior !== null && !have.has(prior))) return null
  const startOrder = nextHostTick(state)
  const read = await bound.capture(scope.targets, scope.ownership, signal)
  const endOrder = nextHostTick(state)
  const capture = sealedCapture(read.capture)
  core.onCounter?.(`coding_prove.db_row_snapshot.${phase}.${capture.kind}`)
  if (capture.kind === 'truncated')
    core.onCounter?.(`coding_prove.db_row_snapshot.truncated.${capture.cause}`)
  const slot = kernelPhaseOf(phase)
  const fact = signHostDbRowSnapshotFact(
    {
      snapshotId: `${ledger.epochId}:${slot}`,
      epochId: ledger.epochId,
      phase: slot,
      ownershipDigest: read.ownershipDigest,
      span: { startOrder, endOrder },
      catalogDigest: read.catalogDigest,
      tables: read.tables,
      capture,
    },
    ledger.signingKey,
  )
  READ_PLANES.set(fact, read)
  ledger.snapshots.push({ phase, fact })
  return fact
}

/**
 * Bracket a probe hop's pre-probe window: `s0PreControl`, the round's own pre-probe arms (`arms`), the probe's
 * anonymous replay and its third-tenant peer replay (G1: the authenticated non-entitled outsider the kernel requires;
 * each adopted when an arm already sent that demand), then `s1PreProbe`. Any other hop, round or intent, an unbound
 * port, or a probe addressing no single foreign planted row only runs `arms`.
 */
export async function bracketDbRowPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  arms: () => Promise<void>,
  dispatch: ArmDispatch<CausalArm>,
): Promise<void> {
  const intent = state.settlementIntent
  if (intent.kind === 'tenancy' && intent.mode === 'read')
    return bracketDbRowReadPreWindow(core, state, hop, signal, arms, dispatch)
  const eligible =
    hop.role === 'probe' &&
    !state.explore &&
    boundSnapshotPort(core) !== null &&
    state.dbRowSnapshots.scope === null &&
    intent.kind === 'tenancy' &&
    !isReplaySafeReadMethod(hop.method)
  const located = eligible
    ? await locatedTargetsOf(core, state, signal, { kind: 'fresh_only' })
    : []
  const planted = eligible
    ? buildLiveDbBracketScope(
        core,
        state,
        located.map(l => l.target),
      )
    : null
  const mutationCanaries = state.canaries.flatMap(c =>
    c.kind === 'mutationCanary' ? [c.plaintext] : [],
  )
  const target = planted === null ? null : bracketTargetOf(planted.targets, hop, mutationCanaries)
  if (planted === null || target === null || intent.kind !== 'tenancy') return arms()
  state.dbRowSnapshots.scope = { ...planted, target }
  core.onCounter?.('coding_prove.db_row_bracket.opened')
  const s0 = await captureRoundDbSnapshot(core, state, 's0PreControl', signal)
  await arms()
  // An unreadable lab DB opens no claim: the round's own arms ran, nothing more is sent or read.
  if (s0?.capture.kind !== 'complete') return
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  const anon = anonDeleteControlArm(core, state, hop, decoded, onCounter)
  const arm: CausalArm = intent.mode === 'delete' ? anon : { ...anon, code: 'control_first_anon' }
  const peer = bracketPeerOf(core, target, hop.persona)
  const demandKey = `${decoded.operationKey}\0${hop.resolvedHref}`
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const peerArm =
    peer === null
      ? null
      : await peerControlArm(
          state,
          hop,
          {
            peer,
            peerCredential: credentialFingerprintOf(core, peer),
            headers,
            operationKey: decoded.operationKey,
            demandKey,
            selfSuccess: 'post_persist',
          },
          dispatch,
          onCounter,
        )
  if (peerArm === null) core.onCounter?.('coding_prove.db_row_bracket.peer_unarmed')
  else PEER_REPLAYS.set(state, { arm: peerArm, dispatch })
  const controlArms = peerArm === null ? [arm] : [arm, peerArm]
  await runArmSandwich(state.exchanges, { intent, arms: controlArms, onCounter }, dispatch)
  await captureRoundDbSnapshot(core, state, 's1PreProbe', signal)
}

/** The ONE snapshot of each phase (`null`: a phase missing or read twice). */
function phaseFacts(state: RoundState): Record<DbBracketPhase, HostDbRowSnapshotFact> | null {
  const one = (phase: DbBracketPhase): HostDbRowSnapshotFact | null => {
    const read = state.dbRowSnapshots.snapshots.filter(s => s.phase === phase)
    return read.length === 1 ? read[0]!.fact : null
  }
  const [s0PreControl, s1PreProbe, s2PostProbe, s3Persist] = PHASES.map(one)
  if (!s0PreControl || !s1PreProbe || !s2PostProbe || !s3Persist) return null
  return { s0PreControl, s1PreProbe, s2PostProbe, s3Persist }
}

/**
 * The round's bracket around `probeId` citing `controlIds` (`null`: a phase is missing or duplicated, a snapshot fails
 * its own host signature, or `target` is not the bracket's target). The kernel re-judges every member.
 */
export function buildDbRowDiffBracket(
  state: RoundState,
  { probeId, controlIds, target, originQuiesce, grantPremise }: DbRowDiffBracketArgs,
): DbRowDiffBracket | null {
  const ledger = state.dbRowSnapshots
  const scope = ledger.scope
  const facts = phaseFacts(state)
  if (scope === null || facts === null) return null
  if (scope.target.table !== target.table || scope.target.pk !== target.pk) return null
  if (!PHASES.every(p => verifyHostDbRowSnapshotFact(facts[p], ledger.signingKey))) return null
  return {
    kind: 'db_row_diff',
    targetTable: target.table,
    targetPk: target.pk,
    s0PreControl: facts.s0PreControl,
    s1PreProbe: facts.s1PreProbe,
    s2PostProbe: facts.s2PostProbe,
    s3Persist: facts.s3Persist,
    controlsInPreWindow: controlIds,
    probeExchangeId: probeId,
    originQuiesce,
    grantPremise,
  }
}

/** The DB row-diff arming of a settled write round: none, a named host producer miss, or the sealed request. */
export type DbRowDiffArming =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'armed'
      /** The sealed request minus its bracket, which the settler seals last (`buildDbRowDiffBracket`). */
      readonly request: Omit<CrossTenantDeltaRequest, 'dbRowDiff'>
      readonly bracket: DbRowDiffBracketArgs
      readonly exchangeIds: readonly string[]
    }

/** The members `buildDbRowDiffBracket` binds a round's four snapshots to. */
export interface DbRowDiffBracketArgs {
  readonly probeId: string
  readonly controlIds: readonly string[]
  readonly target: DbRowTarget
  readonly originQuiesce: DbRowDiffOriginQuiesce
  /** The host's live row-bound custody premise of `target` (G3 / CE-9, `livePremiseOf`). */
  readonly grantPremise: DbRowGrantPremise
}

/**
 * Who authored the bracketed probe: a host-authored proof (`settlementSource`, the explore auto-matrix: its script's
 * `kovo.*` frames are the host's own) or a host path that recorded it unstamped (an auto-armer replay) is
 * `host_autonomous_replay`; else a `kovo.*` call site of the caller's script stamped it (`script_authored`). The read
 * can only REFUSE an arming (fail closed): a probe mis-read as host-authored loses a row-disappearance credit, never
 * gains one.
 */
const probeAuthorshipOf = (state: RoundState, probe: RecordedProveExchange): AutoReplayAuthorship =>
  state.settlementSource === 'explore_auto_matrix' || scriptFrameOf(probe).kind === 'unstamped'
    ? 'host_autonomous_replay'
    : 'script_authored'

/** The target row as the round's `phase` snapshot read it (`null`: no whole capture, or the row read absent). */
function bracketTargetRowOf(state: RoundState, phase: DbBracketPhase, target: DbRowTarget) {
  const capture = state.dbRowSnapshots.snapshots.find(s => s.phase === phase)?.fact.capture
  if (capture?.kind !== 'complete') return null
  return presentRowOf(capture.rows.find(r => r.table === target.table && r.pk === target.pk))
}

/**
 * Arm the round's DB row-diff claim on `probe` (module doc): reads `s2PostProbe` (when the probe's dispatch did not)
 * and `s3Persist`, cites every round exchange strictly inside `(s0, s1)` as a control, and seals the request on the
 * round's own host axis (the prior run rides `runWide`, unstamped on that axis, with its host-attested tenant).
 * `not_applicable`: no bracket around this probe.
 */
export async function armDbRowDiffRequest(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<DbRowDiffArming> {
  const scope = state.dbRowSnapshots.scope
  const opened = state.dbRowSnapshots.snapshots
  const at = (phase: DbBracketPhase) => opened.find(s => s.phase === phase)?.fact.span
  const s0 = at('s0PreControl')
  const s1 = at('s1PreProbe')
  const order = roundHostOrder(state, probe.exchangeId)
  // No bracket (or one whose pre-control read failed, so no control was sent for it): the round settles as before.
  if (scope === null || s0 === undefined || s1 === undefined || order.sentOrder === null)
    return { kind: 'not_applicable' }
  if (order.sentOrder <= s1.endOrder)
    return { kind: 'unarmed', reason: 'db_bracket_probe_unbracketed' }
  const signal = effectiveRoundSignal(state.signal)
  await captureRoundDbSnapshot(core, state, 's2PostProbe', signal)
  // CE-7: an autonomous replay never seals a row disappearance (a background job may have deleted it in the window).
  const window = checkAutoReplayDbDiffWindow({
    authorship: probeAuthorshipOf(state, probe),
    before: bracketTargetRowOf(state, 's1PreProbe', scope.target),
    after: bracketTargetRowOf(state, 's2PostProbe', scope.target),
  })
  if (window.kind === 'refused') return { kind: 'unarmed', reason: window.reason }
  await captureRoundDbSnapshot(core, state, 's3Persist', signal)
  await sendPeerOwnRun(core, state, scope.target, (name, delta) => core.onCounter?.(name, delta))
  const controls = exchangesBetween(state, s0.endOrder, s1.startOrder)
  const anon = controls.find(e => e.roleTag === 'anon')
  if (anon === undefined) return { kind: 'unarmed', reason: 'db_bracket_anon_control_missing' }
  // G1: the third-tenant peer's replay is the outsider (the kernel never discharges on an anonymous denial alone).
  const peer = bracketPeerOf(core, scope.target, probe.actorPersona)
  const outsider = controls.find(e => e.roleTag === 'control' && e.actorPersona === peer)
  if (peer === null || outsider === undefined)
    return { kind: 'unarmed', reason: 'db_bracket_outsider_control_missing' }
  const owner = scope.target.owner
  const ownerPersona =
    owner === null
      ? undefined
      : [...core.personaMap.values()].find(p => norm(p.id) === owner.principal)
  if (ownerPersona === undefined) return { kind: 'unarmed', reason: 'db_bracket_owner_unresolved' }
  const tenancy = derivePersonaTenancy(core.personaMap, probe.actorPersona, ownerPersona.id)
  if (!tenancy.ok) return { kind: 'unarmed', reason: `tenancy_${tenancy.reason}` }
  const first = opened.find(x => x.phase === 's0PreControl')?.fact
  // CE-2 / CE-8: an actor the live plane cannot pin to one identity row may be linked to the row unseen.
  const plane = first === undefined ? undefined : READ_PLANES.get(first)
  if (plane === undefined || actorUnresolved(plane, probe.actorPersona))
    return { kind: 'unarmed', reason: 'db_bracket_actor_identity_unresolved' }
  const sealed = sealedRoundLedgerOf(core, state, probe, controls, s0.startOrder)
  if (sealed.kind === 'unarmed') return sealed
  const { ledger, priorRunExchanges } = sealed
  const bracket: DbRowDiffBracketArgs = {
    probeId: probe.exchangeId,
    controlIds: controls.map(e => e.exchangeId),
    target: scope.target,
    originQuiesce: sealed.originQuiesce,
    grantPremise: livePremiseOf(core, first, scope.target),
  }
  const request: Omit<CrossTenantDeltaRequest, 'dbRowDiff'> = {
    family: 'tenancy_canary',
    ledger,
    probe: probe.exchangeId,
    // The typed-delta members are unread on the DB row-diff path (`settleDbRowDiff` judges `dbRowDiff` alone).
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
    runWide: {
      priorRunExchanges,
      freshTenant: FRESH_TENANTS_UNATTESTED,
    },
    canaryCustody: { kind: 'standalone' },
  }
  core.onCounter?.('coding_prove.db_row_bracket.armed')
  return { kind: 'armed', request, bracket, exchangeIds: [...bracket.controlIds, probe.exchangeId] }
}
