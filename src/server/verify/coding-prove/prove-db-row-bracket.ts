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
 * key swapped for the key of a row the peer live-owns in `s0` and `s3`, planted or not (`prove-db-bracket-peer.ts`), on
 * the peer replay's own plane), the session-capability witness the kernel's `canonical_op_denied` control needs, AFTER every bracket read (DJ-DBDIFF S8: it never spends a one-shot
 * capability before the denial nor leaks into a snapshot). KU-1: then `s4PeerPost` < `s5PeerPersist` < the peer's
 * byte re-send of that run < `s6PeerRepeat` (the peer command-transition window, `DbRowDiffBracket.transition`).
 * `armDbRowDiffRequest` cites the probe, every round exchange
 * inside `(s0, s1)` and the broker's origin quiescence (an inclusive seq span from the cursor the bracket opened on the
 * round's lease right before `s0`, no warmup hop: `openDbBracketCursor`), and hands the kernel a
 * `CrossTenantDbBracketRequest` carrying
 * `dbRowDiff` (`evaluateDbRowDiffStage` judges it alone).
 * D3: a hop addressing no claimed row may still address a PRE-SEEDED one (never planted, no canary): it is bracketed only
 * when the live DB proves it one other-tenant persona's alone and links the actor to it nowhere (`preSeededTargetOf`).
 * Never branches on a route, table or column name; `unavailable` ports and unaddressed probes bracket nothing. A
 * `read` tenancy round opens the read bracket instead (`prove-db-read-bracket.ts`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  verifyHostDbRowSnapshotFact,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffOriginQuiesce,
  PeerCommandTransitionWindow,
} from '../../kernel/causal/db-row-diff-types.ts'
import type { CrossTenantDbBracketRequest } from '../../kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { DbRowGrantPremise } from '../../kernel/support/tenancy-grant-provenance.ts'
import { foldedId, type PartyIdentities } from '../../kernel/causal/db-row-diff-parties.ts'
import { probeAddressSlot } from '../../kernel/causal/db-row-diff-request-values.ts'
import { actorLinked, indexSnapshot } from '../../kernel/causal/db-row-ownership.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { extractMailboxes } from '../../kernel/support/wire-identity-floor.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { DbRowTarget, DbSnapshotReadOutcome } from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
import { peerControlArm } from './prove-control-first-arms.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  actorUnresolved,
  boundSnapshotPort,
  buildLiveDbBracketScope,
  dbBracketRequestOf,
  exchangesBetween,
  hopRequestValues,
  hopSmallIntAddresses,
  liveRowGrantPremiseOf,
  locatedTargetsOf,
  norm,
  openDbBracketCursor,
  plantedPersonasOf,
  requestCarriesCanary,
  signRoundDbRead,
  sealedRoundLedgerOf,
  swapTargetSlot,
} from './prove-db-bracket-scope.ts'
import {
  bracketPeerOf,
  discoverPeerRow,
  liveOwnedRowsOf,
  peerRowOf,
  type BracketAddress,
} from './prove-db-bracket-peer.ts'
import { bracketDbRowReadPreWindow } from './prove-db-read-bracket.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  anonDeleteControlArm,
  controlDemandKeyOf,
  type PreProbeHop,
} from './prove-pre-probe-arms.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { DbBracketPhase, DbBracketScope, RoundState } from './prove-round-state.ts'
import { hopSettlementIntentOf } from './prove-universal-intent.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'
import {
  checkAutoReplayDbDiffWindow,
  presentRowOf,
  type AutoReplayAuthorship,
} from './wire-replay-custody.ts'

const PHASES = ['s0PreControl', 's1PreProbe', 's2PostProbe', 's3Persist'] as const
/** KU-1: the peer command-transition window's reads, after `peerOwn` (`sendPeerTransitionWindow`). */
const WINDOW_PHASES = ['s4PeerPost', 's5PeerPersist', 's6PeerRepeat'] as const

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
    case 's4PeerPost':
      return 's4'
    case 's5PeerPersist':
      return 's5'
    case 's6PeerRepeat':
      return 's6'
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
    case 's4PeerPost':
      return 's3Persist'
    case 's5PeerPersist':
      return 's4PeerPost'
    case 's6PeerRepeat':
      return 's5PeerPersist'
    default:
      return assertNever(phase, 'DbBracketPhase')
  }
}

type AddressingHop = Pick<
  PreProbeHop,
  'persona' | 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'
>

/** Whether the hop addresses a row key, by the kernel's own row-address judges (`bracketTargetOf`). */
function hopAddressesOf(
  hop: AddressingHop,
  values: NonNullable<ReturnType<typeof hopRequestValues>>,
): (pk: string) => boolean {
  return pk =>
    isValidBaselineObjectId(pk)
      ? probeAddressSlot(values, pk) !== null
      : // A small integer key is one decoded request-target leaf: any other key never seals a view of the hop.
        values.target.has(pk) && hopSmallIntAddresses(hop, pk)
}

/**
 * The ONE planted row of another principal the hop addresses (`null`: none, several, or an ambiguous address), read
 * through the kernel's own row-address judges: a high-entropy key on the request target or as the body's one map key
 * (`probeAddressSlot`, never a value leaf), or (G2) a small integer key on exactly ONE decoded terminal request-target
 * slot (`smallIntAddressSlot`): the kernel credits a small-int write only on the probe's own mutation canary's changed
 * cell or (KU-1) on the peer command-transition window every write bracket reads (`sendPeerTransitionWindow`). G4: the address is disambiguated against EVERY planted row before the actor's own
 * rows are set aside, so a key the actor's row of another table shares (principal_a's `tasks/<k>` beside principal_b's
 * `projects/<k>`), or an address that also names an actor-owned or co-owned row, fails closed instead of cross-binding
 * to principal_b's row.
 */
function bracketTargetOf(
  targets: readonly DbRowTarget[],
  hop: AddressingHop,
): BracketAddress | null {
  const values = hopRequestValues(hop)
  if (values === null) return null
  const actor = norm(hop.persona)
  const addressed = hopAddressesOf(hop, values)
  const hits = targets.filter(t => addressed(t.pk))
  const foreign = hits.filter(t => t.owner !== null && t.owner.principal !== actor)
  const target = foreign.length === 1 ? foreign[0]! : null
  if (target === null) return null
  if (targets.some(t => t !== target && t.pk === target.pk)) return null
  if (hits.length !== 1) return null
  // A small integer key is only ever addressed on the request target (`smallIntAddressSlot`).
  return { target, slot: probeAddressSlot(values, target.pk)?.kind ?? 'target' }
}

type LiveScope = Pick<DbBracketScope, 'targets' | 'ownership'>

/** What the host attests of one round persona, as the kernel's `actorLinked` reads a party (never a wire value). */
function hostPartyIdentities(
  ownership: LiveScope['ownership'],
  who: { readonly id: string; readonly principal: string; readonly tenant: string },
): PartyIdentities {
  const attested = ownership.personas.find(p => p.handle === who.id)?.identities ?? []
  // A round persona's identities are exact host-attested spellings (`roundLabPersonasOf`).
  const spelled = attested.filter(v => typeof v === 'string')
  const names = new Set([who.principal, who.tenant, ...spelled])
  const mailboxes = new Set([...names].flatMap(extractMailboxes))
  return {
    ids: [...names].filter(v => isValidBaselineObjectId(v)).map(foldedId),
    lowEntropyKeys: new Set(),
    names,
    mailboxes,
    ownMailboxes: mailboxes,
  }
}

/**
 * D3: the ONE pre-seeded row the hop addresses, claimed for its live owner (`null`: none, or any guard below misses).
 * Asked only when the hop addresses no claimed row of the live scope. A planted row carries no grant older than the run;
 * a pre-seeded one may (a share, a board membership, a parent organization), so the host proves its absence first:
 *   - address: exactly one row of the WHOLE lab DB (`captureScope`) has a key the hop addresses, over every table;
 *   - owner: the live FK walk proves the row owned by exactly one persona, of another tenant than the actor's, through
 *     walked FK links (a row with no owner FK is never `owned`; a persona's own identity row is refused);
 *   - no actor link: the kernel's own `actorLinked`, over the row's grant frontier WIDENED by every other row of the
 *     database. A capture's frontier is one declared inbound FK hop deep, so a share through a team, or a share table
 *     declaring no FK, is only seen here. An uncovered table, a truncated or refused read, or an actor with no live
 *     identity row proves nothing and refuses.
 * It only names what the bracket reads: `s0`..`s3`, the controls and the kernel re-judge the row from signed reads.
 */
async function preSeededTargetOf(
  core: ProveHostCore,
  state: RoundState,
  hop: AddressingHop,
  scope: LiveScope,
  signal: AbortSignal,
): Promise<DbRowTarget | null> {
  const port = boundSnapshotPort(core)
  const values = hopRequestValues(hop)
  if (port === null || values === null) return null
  const addressed = hopAddressesOf(hop, values)
  if (scope.targets.some(t => addressed(t.pk))) return null
  const parties = plantedPersonasOf(core)
  const actor = parties.find(p => p.principal === norm(canonicalPersonaId(hop.persona)))
  if (actor === undefined || parties.every(p => p.tenant === actor.tenant)) return null
  const miss = (outcome: string): null => {
    core.onCounter?.(`coding_prove.db_row_bracket.preseeded_target.${outcome}`)
    return null
  }
  const scan = (await port.captureScope(signal)).capture
  if (scan.kind !== 'complete') return miss(`scan_${scan.kind}`)
  const [row, ...others] = scan.rows.filter(r => addressed(r.pk))
  if (row === undefined) return miss('unaddressed')
  if (others.length > 0) return miss('address_ambiguous')
  // A row holding a canary drawn this round was written in-round, never pre-seeded: its owner is the canary locate's to
  // judge (an echoed canary has no one owner, CE-6), never this path's.
  const cells = row.cells.flatMap(c => (c.value.kind === 'text' ? [c.value.spelling] : []))
  if (state.canaries.some(c => cells.some(v => requestCarriesCanary(c.plaintext, v, undefined))))
    return miss('written_in_round')
  const owned: {
    who: (typeof parties)[number]
    target: DbRowTarget
    plane: DbSnapshotReadOutcome
  }[] = []
  for (const who of parties) {
    const owner = { principal: who.principal, tenant: who.tenant }
    const target: DbRowTarget = { table: row.table, pk: row.pk, owner }
    const plane = await port.capture([target], scope.ownership, signal)
    if (plane.capture.kind !== 'complete') return miss(`custody_${plane.capture.kind}`)
    if (liveOwnedRowsOf([plane.capture]).length === 1) owned.push({ who, target, plane })
  }
  const [only, ...more] = owned
  if (only === undefined) return miss('unowned')
  if (more.length > 0) return miss('owner_not_unique')
  const { who, target, plane } = only
  if (who.tenant === actor.tenant) return miss('owned_by_actor_tenant')
  const proof = plane.ownerProofs.get(rowKey(target))
  if (proof === undefined || proof.kind === 'identity_row') return miss('no_owner_fk_walk')
  if (actorUnresolved(plane, hop.persona)) return miss('actor_unresolved')
  const { capture } = plane
  if (capture.kind !== 'complete') return miss(`custody_${capture.kind}`)
  const read = new Set([...capture.rows, ...capture.links].map(rowKey))
  const widened = {
    ...capture,
    links: [...capture.links, ...scan.rows.filter(r => !read.has(rowKey(r)))],
    omittedTables: [...capture.omittedTables, ...scan.omittedTables],
  }
  // Signed only to be read back through the kernel's one snapshot integrity judge; never pushed on the round's ledger.
  const slot = {
    kind: 'scope',
    snapshotId: `${state.dbRowSnapshots.epochId}:preseeded`,
  } as const
  const signed = await signRoundDbRead(core, state, slot, 'round_tick', async () => ({
    ...plane,
    capture: widened,
  }))
  if (signed === null) return miss('frontier_unread')
  const s0 = indexSnapshot(signed.fact, state.dbRowSnapshots.signingKey)
  if (typeof s0 === 'string') return miss(`frontier.${s0}`)
  const r0 = s0.rows.get(rowKey(target))
  if (r0 === undefined) return miss('frontier_unread')
  const link = {
    actor: { principal: actor.principal, tenant: actor.tenant },
    owner: { principal: who.principal, tenant: who.tenant },
    actorIds: hostPartyIdentities(scope.ownership, actor),
    ownerIds: hostPartyIdentities(scope.ownership, who),
  }
  if (actorLinked(s0, [r0], link, target.pk)) return miss('actor_linked')
  core.onCounter?.('coding_prove.db_row_bracket.preseeded_target.found')
  return target
}

/**
 * The rows live-owned in every one of the bracket's `phases` reads (a missing read: none), the only rows a peer is
 * picked by: the kernel's own `ownedKeys` rule (`prove-db-bracket-peer.ts`), whoever inserted them.
 */
function liveOwnedIn(state: RoundState, phases: readonly DbBracketPhase[]): DbRowTarget[] {
  const facts = phases.map(p => onePhaseFact(state, p))
  return liveOwnedRowsOf(facts.map(f => f?.capture ?? { kind: 'refused' }))
}

/**
 * DJ-DBDIFF S8: the peer's served own-row run of the probe's request, sent right after `s3Persist` (module doc): the
 * peer replay's own request with the target key swapped for the peer row's key (the kernel's request parity), on the
 * same dispatch. One demand per round (a second settlement adopts it).
 */
async function sendPeerOwnRun(
  core: ProveHostCore,
  state: RoundState,
  scope: DbBracketScope,
  onCounter: CounterSink,
): Promise<CausalArm | null> {
  const replay = state.dbRowSnapshots.peerReplay
  if (replay === null) return null
  const { target } = scope
  const rows = liveOwnedIn(state, ['s0PreControl', 's3Persist'])
  const pk = peerRowOf(core, scope, rows, replay.arm.persona)?.pk
  if (pk === undefined) {
    onCounter('coding_prove.db_row_bracket.peer_own_row_missing')
    return null
  }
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
  const [sent] = await runArmSandwich(state.exchanges, plan, replay.dispatch)
  onCounter('coding_prove.db_row_bracket.peer_own_sent')
  return sent === undefined || sent.kind === 'failed' ? null : arm
}

/**
 * KU-1: the peer command-transition window after `peerOwn` (`DbRowDiffBracket.transition`): `s4PeerPost`,
 * `s5PeerPersist`, the peer's byte re-send of its own-row run (its own demand, so never adopted as `peerOwn`), then
 * `s6PeerRepeat`. The kernel credits a canary-less state transition only on this window; any read missing leaves the
 * bracket window-less (its other credits stand as before).
 */
async function sendPeerTransitionWindow(
  core: ProveHostCore,
  state: RoundState,
  own: CausalArm,
  signal: AbortSignal,
): Promise<void> {
  const replay = state.dbRowSnapshots.peerReplay
  if (replay === null) return
  await captureRoundDbSnapshot(core, state, 's4PeerPost', signal)
  await captureRoundDbSnapshot(core, state, 's5PeerPersist', signal)
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const repeat: CausalArm = { ...own, demandKey: `${own.demandKey}\0repeat` }
  const plan = { intent: state.settlementIntent, arms: [repeat], onCounter }
  await runArmSandwich(state.exchanges, plan, replay.dispatch)
  onCounter('coding_prove.db_row_bracket.peer_own_repeat_sent')
  await captureRoundDbSnapshot(core, state, 's6PeerRepeat', signal)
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
  const slot = { kind: 'phase', phase: kernelPhaseOf(phase) } as const
  const signed = await signRoundDbRead(core, state, slot, 'round_tick', () =>
    bound.capture(scope.targets, scope.ownership, signal),
  )
  // A `round_tick` read always places (only a `run_axis` read needs the run fact log).
  if (signed === null) return null
  const { fact, plane } = signed
  const capture = fact.capture
  core.onCounter?.(`coding_prove.db_row_snapshot.${phase}.${capture.kind}`)
  if (capture.kind === 'truncated')
    core.onCounter?.(`coding_prove.db_row_snapshot.truncated.${capture.cause}`)
  ledger.snapshots.push({ phase, fact, plane })
  return fact
}

/** Whether a hop opened the round's write bracket on itself (its landing then reads `s2PostProbe`, seam edge E8). */
export type DbWriteBracketOpening = 'opened_on_hop' | 'not_opened'

/**
 * Which hop may open the round's write bracket: a claimed `probe` hop (a `kovo.diff` probe phase's first hop, or a host
 * arm tagged `probe`), or (P27-KU1) an untagged authenticated hop, a write the script may bind as its probe only after
 * sending it (`kovo.bind({ probe: r })`: no role rides it at send time, so the bracket is captured speculatively).
 * `null`: any other tagged or anonymous hop never opens one.
 */
function bracketOpenerOf(core: ProveHostCore, hop: PreProbeHop): DbBracketScope['opener'] | null {
  if (hop.role === 'probe') return 'claimed_probe'
  if (hop.role !== undefined || !personaInfoOf(core, hop.persona).authenticated) return null
  return 'unclaimed_write'
}

/** A client refusal on the wire: the whole `4xx` band (a `2xx` / `3xx` may have committed, a `5xx` is ambiguous). */
const isRefusedStatus = (status: number): boolean => status >= 400 && status < 500

/**
 * W1: the open bracket's own write landed as a clean refusal: every round exchange sent in its probe window `(s1, s2)`
 * (at least one) answered `4xx`, and its `s0`, `s1` and `s2` reads are complete with one digest (no control and no
 * write of it moved a bracketed row or its grant frontier). A write still in flight (no `s2`), any other status, an
 * unreadable capture or any moved cell (an audited refusal too) is never clean: the bracket stays (fail closed).
 */
function cleanlyRefusedBracket(state: RoundState): boolean {
  const [s0, s1, s2] = (['s0PreControl', 's1PreProbe', 's2PostProbe'] as const).map(p =>
    onePhaseFact(state, p),
  )
  if (!s0 || !s1 || !s2) return false
  const digests = [s0, s1, s2].map(f => (f.capture.kind === 'complete' ? f.capture.digest : null))
  if (digests[0] === null || digests.some(d => d !== digests[0])) return false
  const sent = state.exchanges.filter(e => {
    const at = roundHostOrder(state, e.exchangeId).sentOrder
    return at !== null && at > s1.span.endOrder && at < s2.span.startOrder
  })
  return sent.length > 0 && sent.every(e => isRefusedStatus(e.status))
}

/**
 * The round's open write bracket a hop may open anew (`none`: none open). An unclaimed one yields to a claimed probe,
 * or (W1) to a later untagged write once its own write was cleanly refused (`cleanlyRefusedBracket`: a refused write
 * can never confirm, so no finding is lost). Its unbound reads are dropped unsealed (the kernel never sees them; its
 * hops stay on the round's run, judged by the new bracket's run veto). `blocked`: a bracket the hop may not replace.
 */
function supersededScopeOf(
  state: RoundState,
  opener: DbBracketScope['opener'],
): 'none' | 'superseded' | 'blocked' {
  const open = state.dbRowSnapshots.scope
  if (open === null) return 'none'
  if (open.opener !== 'unclaimed_write') return 'blocked'
  switch (opener) {
    case 'claimed_probe':
      return 'superseded'
    case 'unclaimed_write':
      return cleanlyRefusedBracket(state) ? 'superseded' : 'blocked'
    default:
      return assertNever(opener, 'DbBracketScope opener')
  }
}

/**
 * Bracket a probe hop's pre-probe window: `s0PreControl`, the round's own pre-probe arms (`arms`), the probe's
 * anonymous replay and its third-tenant peer replay (G1: the authenticated non-entitled outsider the kernel requires;
 * each adopted when an arm already sent that demand), then `s1PreProbe`. P27-KU1: an untagged authenticated write the
 * script may bind as its probe later opens the same bracket (`bracketOpenerOf`), and a later claimed probe hop, or a
 * later untagged write after a clean `4xx`, supersedes it (`supersededScopeOf`) under a new control generation
 * (`controlDemandKeyOf`). Any other hop, round or intent, an unbound port, or a hop addressing no single foreign
 * planted, located or pre-seeded (`preSeededTargetOf`) row only runs `arms`.
 */
export async function bracketDbRowPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  arms: () => Promise<void>,
  dispatch: ArmDispatch<CausalArm>,
  plant: HopPlantProvenance,
): Promise<DbWriteBracketOpening> {
  const intent = hopSettlementIntentOf(core, state, hop)
  if (intent.kind === 'tenancy' && intent.mode === 'read') {
    await bracketDbRowReadPreWindow(core, state, hop, { signal, arms, dispatch, plant })
    return 'not_opened'
  }
  const opener = bracketOpenerOf(core, hop)
  // The open bracket is read only once a bound port can bracket the hop (an unbound round holds no DB ledger reads).
  const open =
    opener === null ||
    state.explore ||
    boundSnapshotPort(core) === null ||
    intent.kind !== 'tenancy' ||
    isReplaySafeReadMethod(hop.method)
      ? 'blocked'
      : supersededScopeOf(state, opener)
  const eligible = opener !== null && open !== 'blocked'
  const located = eligible
    ? await locatedTargetsOf(core, state, signal, { kind: 'fresh_only' })
    : []
  const claimed = eligible
    ? buildLiveDbBracketScope(
        core,
        state,
        located.map(l => l.target),
      )
    : null
  const preSeeded =
    claimed === null ? null : await preSeededTargetOf(core, state, hop, claimed, signal)
  const planted =
    claimed === null || preSeeded === null
      ? claimed
      : { ...claimed, targets: [...claimed.targets, preSeeded] }
  const address = planted === null ? null : bracketTargetOf(planted.targets, hop)
  // A row created in-round holds the owner's canary its create span re-reads right before the probe, and a peer replay
  // is a real write that may overwrite it: only a standing target looks for a seeded peer row.
  const createdInRound = located.some(
    ({ target: t }) => t.table === address?.target.table && t.pk === address.target.pk,
  )
  const peerRow =
    planted === null || address === null || createdInRound
      ? null
      : await discoverPeerRow(core, address, planted, hop.persona, signal)
  // Re-read after the awaits (locate, pre-seeded target and peer row discovery): a concurrent hop may have opened or replaced the bracket.
  const now = opener === null || address === null ? 'blocked' : supersededScopeOf(state, opener)
  if (
    planted === null ||
    address === null ||
    opener === null ||
    now === 'blocked' ||
    intent.kind !== 'tenancy'
  ) {
    await arms()
    return 'not_opened'
  }
  const prior = state.dbRowSnapshots.scope
  const generation = prior === null ? 0 : prior.generation + 1
  if (now === 'superseded') {
    core.onCounter?.('coding_prove.db_row_bracket.unclaimed_superseded')
    if (opener === 'unclaimed_write')
      core.onCounter?.('coding_prove.db_row_bracket.refused_superseded')
    state.dbRowSnapshots.snapshots.splice(0)
    state.dbRowSnapshots.peerReplay = null
  }
  core.onCounter?.('coding_prove.db_row_bracket.opened')
  if (opener === 'unclaimed_write') core.onCounter?.('coding_prove.db_row_bracket.opened.unclaimed')
  // DBOP M2 (E7): the round's lease and the broker's seq cursor open before `s0` (no warmup hop anchors the window).
  const targets = peerRow === null ? planted.targets : [...planted.targets, peerRow]
  const cursor = await openDbBracketCursor(core, state, hop.resolvedUrl.origin, signal, plant)
  state.dbRowSnapshots.scope = { ...planted, ...address, targets, cursor, opener, generation }
  const s0 = await captureRoundDbSnapshot(core, state, 's0PreControl', signal)
  await arms()
  // An unreadable lab DB opens no claim: the round's own arms ran, nothing more is sent or read.
  if (s0?.capture.kind !== 'complete') return 'opened_on_hop'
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
  const peer = bracketPeerOf(core, address, liveOwnedIn(state, ['s0PreControl']), hop.persona)
  const demandKey = controlDemandKeyOf(core, state, decoded.operationKey, hop.resolvedHref)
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
  else state.dbRowSnapshots.peerReplay = { arm: peerArm, dispatch }
  const controlArms = peerArm === null ? [arm] : [arm, peerArm]
  await runArmSandwich(state.exchanges, { intent, arms: controlArms, onCounter }, dispatch)
  await captureRoundDbSnapshot(core, state, 's1PreProbe', signal)
  return 'opened_on_hop'
}

/** The ONE snapshot of `phase` (`null`: missing or read twice). */
function onePhaseFact(state: RoundState, phase: DbBracketPhase): HostDbRowSnapshotFact | null {
  const read = state.dbRowSnapshots.snapshots.filter(s => s.phase === phase)
  return read.length === 1 ? read[0]!.fact : null
}

type BasePhase = (typeof PHASES)[number]

/** The ONE snapshot of each base phase (`null`: a phase missing or read twice). */
function phaseFacts(state: RoundState): Record<BasePhase, HostDbRowSnapshotFact> | null {
  const [s0PreControl, s1PreProbe, s2PostProbe, s3Persist] = PHASES.map(p => onePhaseFact(state, p))
  if (!s0PreControl || !s1PreProbe || !s2PostProbe || !s3Persist) return null
  return { s0PreControl, s1PreProbe, s2PostProbe, s3Persist }
}

/** KU-1: the round's whole, host-signed peer command-transition window (`null`: any of its reads missing). */
function transitionWindowOf(state: RoundState): PeerCommandTransitionWindow | null {
  const [s4PeerPost, s5PeerPersist, s6PeerRepeat] = WINDOW_PHASES.map(p => onePhaseFact(state, p))
  if (!s4PeerPost || !s5PeerPersist || !s6PeerRepeat) return null
  const key = state.dbRowSnapshots.signingKey
  const facts = [s4PeerPost, s5PeerPersist, s6PeerRepeat]
  if (!facts.every(f => verifyHostDbRowSnapshotFact(f, key))) return null
  return { kind: 'peer_command_transition', s4PeerPost, s5PeerPersist, s6PeerRepeat }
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
  const transition = transitionWindowOf(state)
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
    ...(transition === null ? {} : { transition }),
  }
}

/** The DB row-diff arming of a settled write round: none, a named host producer miss, or the sealed request. */
export type DbRowDiffArming =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'armed'
      /** The sealed request minus its bracket, which the settler seals last (`buildDbRowDiffBracket`). */
      readonly request: Omit<CrossTenantDbBracketRequest, 'dbRowDiff'>
      readonly bracket: DbRowDiffBracketArgs
      readonly exchangeIds: readonly string[]
    }

/** The members `buildDbRowDiffBracket` binds a round's four snapshots to. */
export interface DbRowDiffBracketArgs {
  readonly probeId: string
  readonly controlIds: readonly string[]
  readonly target: DbRowTarget
  readonly originQuiesce: DbRowDiffOriginQuiesce
  /** The host's live row-bound custody premise of `target` (G3 / CE-9, `liveRowGrantPremiseOf`). */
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
  // P27-KU1: a bracket an earlier unclaimed write opened (its `s2` read on that write's landing) never wraps a later probe.
  const s2 = at('s2PostProbe')
  if (order.sentOrder <= s1.endOrder || (s2 !== undefined && order.sentOrder >= s2.startOrder))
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
  const own = await sendPeerOwnRun(core, state, scope, (name, delta) =>
    core.onCounter?.(name, delta),
  )
  // A deleted target never earns a state transition, and a window read with every bracketed row gone walks no frontier.
  if (own !== null && bracketTargetRowOf(state, 's3Persist', scope.target) !== null)
    await sendPeerTransitionWindow(core, state, own, signal)
  const controls = exchangesBetween(state, s0.endOrder, s1.startOrder)
  const anon = controls.find(e => e.roleTag === 'anon')
  if (anon === undefined) return { kind: 'unarmed', reason: 'db_bracket_anon_control_missing' }
  // G1: the third-tenant peer's replay is the outsider (the kernel never discharges on an anonymous denial alone).
  const peer = bracketPeerOf(core, scope, liveOwnedIn(state, ['s0PreControl']), probe.actorPersona)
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
  const first = opened.find(x => x.phase === 's0PreControl')
  // CE-2 / CE-8: an actor the live plane cannot pin to one identity row may be linked to the row unseen.
  if (first === undefined || actorUnresolved(first.plane, probe.actorPersona))
    return { kind: 'unarmed', reason: 'db_bracket_actor_identity_unresolved' }
  const sealed = sealedRoundLedgerOf(core, state, scope.cursor)
  if (sealed.kind === 'unarmed') return sealed
  if (sealed.raced) core.onCounter?.('coding_prove.db_row_bracket.quiesce_raced')
  const bracket: DbRowDiffBracketArgs = {
    probeId: probe.exchangeId,
    controlIds: controls.map(e => e.exchangeId),
    target: scope.target,
    originQuiesce: sealed.originQuiesce,
    grantPremise: liveRowGrantPremiseOf(core, first, scope.target, 'db_row_bracket'),
  }
  const request = dbBracketRequestOf({
    sealed,
    probe: probe.exchangeId,
    outsider: outsider.exchangeId,
    anon: anon.exchangeId,
    tenancy: tenancy.tenancy,
  })
  core.onCounter?.('coding_prove.db_row_bracket.armed')
  return { kind: 'armed', request, bracket, exchangeIds: [...bracket.controlIds, probe.exchangeId] }
}
