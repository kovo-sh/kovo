/**
 * DJ-DBDIFF S2: the host's DB row-diff bracket around a tenancy write / delete probe (`layer: verify`). With a bound
 * lab DB snapshot port (`core.dbSnapshots`), a proof round's `role: 'probe'` hop that addresses exactly ONE row the
 * host DB-planted for another principal (a sealed `seedRows` custody row whose primary key the kernel's own
 * row-address judge reads on the probe request: `probeAddressSlot`) is bracketed on the round's one host counter:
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
 * Never branches on a route, table or column name; `unavailable` ports and unaddressed probes bracket nothing.
 */
import { sealedPlantedRowOf, type PersonaPlantedRow } from '../../../domain.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type DbSnapshotCapture,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffOriginQuiesce,
} from '../../kernel/causal/db-row-diff-types.ts'
import {
  FRESH_TENANTS_UNATTESTED,
  hostPlantedRowCustodyOf,
  type DbRowGrantPremise,
} from '../../kernel/support/tenancy-grant-provenance.ts'
import {
  probeAddressSlot,
  probeRequestValues,
  type ProbeRequestValues,
} from '../../kernel/causal/db-row-diff-request-values.ts'
import { sealLiveEvidenceView } from '../../kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { CrossTenantDeltaRequest } from '../../kernel/index.ts'
import { projectFactEvidence } from '../../kernel/support/typed-outcome.ts'
import { comparePrivilege, normalizeRole } from '../../kernel/invariants/oracle-invariants-1.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type {
  DbRowRead,
  DbRowTarget,
  DbSnapshotOwnershipContext,
} from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey, type OwnershipAnchors } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { derivePersonaTenancy } from './prove-causal-arm-broker.ts'
import { peerControlArm } from './prove-control-first-arms.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import {
  credentialFingerprintOf,
  priorRunPersonasOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import { anonDeleteControlArm, type PreProbeHop } from './prove-pre-probe-arms.ts'
import {
  judgedQuiesceSpan,
  proveCausalRunLedger,
  proveOriginQuiesceWindow,
  roundQuiesceScopeOf,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { DbBracketPhase, DbBracketScope, RoundState } from './prove-round-state.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'
import {
  checkAutoReplayDbDiffWindow,
  presentRowOf,
  type AutoReplayAuthorship,
} from './wire-replay-custody.ts'

const PHASES: readonly DbBracketPhase[] = ['s0PreControl', 's1PreProbe', 's2PostProbe', 's3Persist']

const norm = (s: string): string => s.trim().toLowerCase()

/** Every authenticated persona with a tenant: its normalized principal / tenant and its sealed planted rows. */
const plantedPersonasOf = (core: ProveHostCore) =>
  [...core.personaMap.values()].flatMap(p =>
    p.authenticated && p.tenant !== null
      ? [{ principal: norm(p.id), tenant: norm(p.tenant), rows: sealedRowsOf(p.seedRows) }]
      : [],
  )

/** Every host-planted row of every authenticated persona, its sole claimant as owner, and each owner's anchors. */
function plantedScopeOf(core: ProveHostCore): Omit<DbBracketScope, 'target'> {
  const personas = plantedPersonasOf(core)
  const claims = new Map<string, { table: string; pk: string; owners: Set<string> }>()
  for (const p of personas)
    for (const r of p.rows) {
      const key = rowKey(r)
      const claim = claims.get(key) ?? { table: r.table, pk: r.pk, owners: new Set<string>() }
      claim.owners.add(p.principal)
      claims.set(key, claim)
    }
  const tenantOf = new Map(personas.map(p => [p.principal, p.tenant] as const))
  const targets = [...claims.values()].map((c): DbRowTarget => {
    const [only] = c.owners
    const owner = c.owners.size === 1 && only !== undefined ? only : null
    return {
      table: c.table,
      pk: c.pk,
      owner: owner === null ? null : { principal: owner, tenant: tenantOf.get(owner)! },
    }
  })
  const parentsOf = (rows: ReturnType<typeof sealedRowsOf>): string[] =>
    rows.flatMap(r => r.fkParents.map(e => rowKey({ table: e.parentTable, pk: e.parentPk })))
  const anchorsOf = new Map<string, OwnershipAnchors>()
  for (const p of personas) {
    const foreign = new Set(
      personas.filter(q => q.tenant !== p.tenant).flatMap(q => parentsOf(q.rows)),
    )
    const own = new Set(parentsOf(p.rows).filter(k => !foreign.has(k)))
    anchorsOf.set(p.principal, { own, ownRoots: own, foreign, outsiders: { kind: 'all_resolved' } })
  }
  return { targets, ownership: { anchorsOf } }
}

function sealedRowsOf(rows: readonly PersonaPlantedRow[] | undefined) {
  return (rows ?? []).flatMap(r => sealedPlantedRowOf(r) ?? [])
}

/**
 * The hop as the kernel's DB row-diff stage reads its probe (`probeRequestValues`), so the host brackets exactly the
 * rows the kernel can judge addressed. The hop is not sent yet: it is sealed alone in a throwaway request-plane view
 * whose `status: 0` only marks "no response" (the seal admits no status-less envelope; only request planes are read,
 * and the view is never cited). `null`: the request side does not decode whole.
 */
function hopRequestValues(
  hop: Pick<PreProbeHop, 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'>,
): ProbeRequestValues | null {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'db-row-bracket-hop',
        seq: 1,
        status: 0,
        origin: hop.resolvedUrl.origin,
        method: hop.method,
        pathAndQuery: hop.resolvedUrl.pathname + hop.resolvedUrl.search,
        requestHeaders: hop.resolvedHeaders ?? {},
        requestBody: hop.resolvedBody ?? null,
      },
    ],
  })
  const [fact] = graph.exchanges
  const arm =
    fact === undefined ? null : projectFactEvidence([fact], sealLiveEvidenceView)?.arm(fact)
  return arm === null || arm === undefined ? null : probeRequestValues(arm)
}

/**
 * The ONE planted row of another principal the hop addresses (`null`: none, several, or an ambiguous address), read
 * through the kernel's own row-address judge (`probeAddressSlot`: a high-entropy key on the request target or as the
 * body's one map key, never a value leaf or a small integer). G4: the address is disambiguated against EVERY planted
 * row before the actor's own rows are set aside, so a key the actor's row of another table shares (principal_a's
 * `tasks/<k>` beside principal_b's `projects/<k>`), or an address that also names an actor-owned or co-owned row, fails
 * closed instead of cross-binding to principal_b's row.
 */
function bracketTargetOf(
  targets: readonly DbRowTarget[],
  hop: Pick<PreProbeHop, 'persona' | 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'>,
): DbRowTarget | null {
  const values = hopRequestValues(hop)
  if (values === null) return null
  const actor = norm(hop.persona)
  const hits = targets.filter(t => probeAddressSlot(values, t.pk) !== null)
  const foreign = hits.filter(t => t.owner !== null && t.owner.principal !== actor)
  const target = foreign.length === 1 ? foreign[0]! : null
  if (target === null) return null
  if (targets.some(t => t !== target && t.pk === target.pk)) return null
  return hits.length === 1 ? target : null
}

/**
 * DJ-WIRE-REPLAY-MATRIX S2: whether a recorded hop of `actor` addresses exactly ONE host-planted row `actor` solely
 * owns, judged by the bracket's own address rule (`bracketTargetOf`): a replay of the same request by any other
 * principal would bracket that row as its foreign target. An unbound snapshot port brackets nothing (`false`).
 */
export function addressesOwnPlantedRow(
  core: ProveHostCore,
  hop: Pick<PreProbeHop, 'persona' | 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'>,
): boolean {
  if (port(core) === null) return false
  // An anonymous replay of the hop: every owned row it addresses is foreign to it.
  const target = bracketTargetOf(plantedScopeOf(core).targets, { ...hop, persona: '' })
  return target !== null && target.owner?.principal === norm(hop.persona)
}

/**
 * G3: the host's planted-row custody premise of `target`: its owner's sealed `owned` planted row, under declared FK
 * parents no other tenant's planted row shares (`hostPlantedRowCustodyOf`); any miss is `unattested` (fail closed).
 */
function plantedRowPremiseOf(
  core: ProveHostCore,
  target: DbRowTarget,
  epochId: string,
): DbRowGrantPremise {
  const owner = target.owner
  const personas = plantedPersonasOf(core)
  const row =
    owner === null
      ? undefined
      : personas
          .find(p => p.principal === owner.principal)
          ?.rows.find(r => r.table === target.table && r.pk === target.pk)
  if (owner === null || row === undefined) return hostPlantedRowCustodyOf(null)
  // S9: another tenant's planted row itself (not just its FK parents): a row parented under it is that tenant's too.
  const foreign = new Set(
    personas
      .filter(p => p.tenant !== owner.tenant)
      .flatMap(p =>
        p.rows.flatMap(r => [
          rowKey(r),
          ...r.fkParents.map(e => rowKey({ table: e.parentTable, pk: e.parentPk })),
        ]),
      ),
  )
  const foreignParent = row.fkParents.some(e =>
    foreign.has(rowKey({ table: e.parentTable, pk: e.parentPk })),
  )
  return hostPlantedRowCustodyOf({ ...row, foreignParent, epochId })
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

const port = (core: ProveHostCore) => (core.dbSnapshots.kind === 'bound' ? core.dbSnapshots : null)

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
  const swap = (v: string): string => v.replaceAll(target.pk, pk)
  const { request } = replay.arm
  const arm: CausalArm = {
    ...replay.arm,
    placement: 'post_probe',
    request: {
      ...request,
      url: swap(request.url),
      ...(request.body === undefined ? {} : { body: swap(request.body) }),
      role: 'peer_own',
    },
    demandKey: `${replay.arm.demandKey}\0peer_own\0${pk}`,
  }
  const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
  await runArmSandwich(state.exchanges, plan, replay.dispatch)
  onCounter('coding_prove.db_row_bracket.peer_own_sent')
}

/** Seal one read as the kernel's capture: a `complete` read gains its row count and digest. */
function sealedCapture(read: DbRowRead): DbSnapshotCapture {
  if (read.kind !== 'complete') return read
  const rows = read.rows
  return { kind: 'complete', rows, rowCount: rows.length, digest: computeDbSnapshotDigest(rows) }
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
  const bound = port(core)
  const ledger = state.dbRowSnapshots
  const scope = ledger.scope
  if (bound === null || scope === null) return null
  const have = new Set(ledger.snapshots.map(s => s.phase))
  const prior = PHASES[PHASES.indexOf(phase) - 1]
  if (have.has(phase) || (prior !== undefined && !have.has(prior))) return null
  const startOrder = nextHostTick(state)
  const read = await bound.capture(scope.targets, scope.ownership, signal)
  const endOrder = nextHostTick(state)
  const capture = sealedCapture(read.capture)
  core.onCounter?.(`coding_prove.db_row_snapshot.${phase}.${capture.kind}`)
  if (capture.kind === 'truncated')
    core.onCounter?.(`coding_prove.db_row_snapshot.truncated.${capture.cause}`)
  const fact = signHostDbRowSnapshotFact(
    {
      snapshotId: `${ledger.epochId}:${phase}`,
      epochId: ledger.epochId,
      span: { startOrder, endOrder },
      catalogDigest: read.catalogDigest,
      tables: read.tables,
      capture,
    },
    ledger.signingKey,
  )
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
  const eligible =
    hop.role === 'probe' &&
    !state.explore &&
    port(core) !== null &&
    state.dbRowSnapshots.scope === null &&
    intent.kind === 'tenancy' &&
    intent.mode !== 'read' &&
    !isReplaySafeReadMethod(hop.method)
  const planted = eligible ? plantedScopeOf(core) : null
  const target = planted === null ? null : bracketTargetOf(planted.targets, hop)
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
  /** The host's planted-row custody premise of `target` (G3, `plantedRowPremiseOf`). */
  readonly grantPremise: DbRowGrantPremise
}

const UNQUIESCED: DbRowDiffOriginQuiesce = Object.freeze({
  kind: 'unquiesced',
  uncertainEpoch: true,
  foreignMutationsInWindow: 0,
  ownMutatingExchanges: 0,
  epochDelta: 0,
  windowStartOrder: 0,
  windowEndOrder: 0,
})

/**
 * The broker's origin quiescence over `judged` (the bracket's anchor, cited and later round exchanges). Its window runs
 * from the earliest judged fact's landing to the latest's: on the round's host counter, the `doneOrder` of the judged
 * exchange of lowest and highest `seq` (an unstamped one bounds nothing: unquiesced).
 */
function originQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  judged: readonly RecordedProveExchange[],
): DbRowDiffOriginQuiesce {
  const bySeq = [...judged].sort((a, b) => a.seq - b.seq)
  const [first, last] = [bySeq[0], bySeq.at(-1)]
  const start = first === undefined ? null : roundHostOrder(state, first.exchangeId).doneOrder
  const end = last === undefined ? null : roundHostOrder(state, last.exchangeId).doneOrder
  if (start === null || end === null) return UNQUIESCED
  const q = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    judgedQuiesceSpan(judged),
    roundQuiesceScopeOf(core, state.session),
  )
  if (q.kind !== 'run_window' || q.proof.kind !== 'broker_origin_quiesced') return UNQUIESCED
  const p = q.proof
  return {
    kind: 'broker_origin_quiesced',
    uncertainEpoch: p.uncertainEpoch,
    foreignMutationsInWindow: p.foreignMutationsInWindow,
    ownMutatingExchanges: p.ownMutatingExchanges,
    epochDelta: p.epochEnd - p.epochStart,
    windowStartOrder: start,
    windowEndOrder: end,
  }
}

/**
 * Who authored the bracketed probe: a `kovo.*` call site stamped it (`script_authored`), else a host path recorded it
 * (`host_autonomous_replay`: an auto-armer / matrix replay). The read can only REFUSE an arming (fail closed): a probe
 * mis-read as host-authored loses a row-disappearance credit, never gains one.
 */
const probeAuthorshipOf = (probe: RecordedProveExchange): AutoReplayAuthorship =>
  scriptFrameOf(probe).kind === 'unstamped' ? 'host_autonomous_replay' : 'script_authored'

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
    authorship: probeAuthorshipOf(probe),
    before: bracketTargetRowOf(state, 's1PreProbe', scope.target),
    after: bracketTargetRowOf(state, 's2PostProbe', scope.target),
  })
  if (window.kind === 'refused') return { kind: 'unarmed', reason: window.reason }
  await captureRoundDbSnapshot(core, state, 's3Persist', signal)
  await sendPeerOwnRun(core, state, scope.target, (name, delta) => core.onCounter?.(name, delta))
  const controls = state.exchanges.filter(e => {
    const o = roundHostOrder(state, e.exchangeId)
    return (
      o.sentOrder !== null &&
      o.doneOrder !== null &&
      o.sentOrder > s0.endOrder &&
      o.doneOrder < s1.startOrder
    )
  })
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
  const roundLedger = roundFactExchanges(core, state)
  const run = proveCausalRunLedger(
    core.evidence,
    state.exchanges,
    roundLedger,
    priorRunPersonasOf(core),
  )
  if (run.kind === 'round_unstamped')
    return { kind: 'unarmed', reason: 'run_ledger_round_unstamped' }
  // The round's own hops on its host ticks (the one counter the bracket's snapshot spans share), stamped with their
  // round persona custody (tenant / role). Prior-run hops ride `run.priorRunExchanges`, each stamped by
  // `proveCausalRunLedger` with the tenant / role of the persona incarnation it rode (sealed unstamped on the round's
  // axis below); the kernel fails closed on a credentialed hop with no attested tenant.
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const ledger = (run.kind === 'run_window' ? run.ledger : roundLedger).map(raw => {
    const ex = byId.get(raw.exchangeId)
    return {
      ...raw,
      ...roundHostOrder(state, raw.exchangeId),
      tenant: ex?.actorTenant ?? null,
      role: ex?.actorRole ?? null,
    }
  })
  // One host-order axis (the round's counter, shared with the snapshot spans): a prior-run exchange has no stamp on it,
  // so it seals unstamped (never ordered after the probe or a snapshot) instead of on the run-wide axis.
  const priorRunExchanges = (run.kind === 'run_window' ? run.priorRunExchanges : []).map(raw => ({
    ...raw,
    sentOrder: null,
    doneOrder: null,
  }))
  // The quiesce window opens on the last round exchange landed before `s0` (when one exists), so it covers `s0`.
  const anchors = state.exchanges.filter(e => {
    const done = roundHostOrder(state, e.exchangeId).doneOrder
    return done !== null && done < s0.startOrder
  })
  const anchor = anchors.length === 0 ? [] : [Math.max(...anchors.map(e => e.seq))]
  const first = Math.min(probe.seq, ...controls.map(e => e.seq), ...anchor)
  const judged = state.exchanges.filter(e => e.seq >= first)
  const bracket: DbRowDiffBracketArgs = {
    probeId: probe.exchangeId,
    controlIds: controls.map(e => e.exchangeId),
    target: scope.target,
    originQuiesce: originQuiesceOf(core, state, judged),
    grantPremise: plantedRowPremiseOf(core, scope.target, state.dbRowSnapshots.epochId),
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
