/**
 * `self_role_grant` variant of the `intra_tenant_rbac` host preparation (`layer: verify`, selection only; the untouched
 * C59 kernel judges). The host only names slots from the round's role tags and host custody:
 * `superiorControl` / `deniedBefore` / `aliveBefore` / `probe` (= `M`) / `grantedAfter` / `aliveAfter` of principal_a,
 * the twin `P'` (`twinControl` / `twinDeniedBefore` / `twinProbe` / `twinGrantedAfter`), a host-ensured anonymous
 * control of `G`, the schema document the round fetched (or the host re-fetched, `prove-self-grant-schema-refetch.ts`:
 * the restriction premise, resolved by `prove-field-restriction-premises.ts`), the round's run-log quiesce window and the
 * run's prior-run grant ledger. A grant whose field no published schema restricts settles `effect_policy_open`: the target's
 * source decides whether the write is allowed, and a cited source line never stands in for the schema.
 * `P'` is fresh only by the host's run fact-log attestation (`twinFreshnessOf`: a typed `TwinFreshnessAttestation`
 * over its persona, custody id and wire-read DB self identity), never by its persona custody alone; prior-run grant
 * epochs reach the kernel ordered and cited (`priorRunGrantEpochFacts`).
 * Any round whose post-write read of `G` was served 2xx (confirmed or not) holds `EXCLUSIVE_PROVE` through a
 * post-restore re-probe of `G` + the principal's self read (`holdQuietWindowUntilRestored`).
 *
 * ASJ-C2 tag-free slots: a round that tags none of the slot-only roles (a `kovo.probe` is a causal anchor, never
 * one) has them derived from wire facts alone; exchanges the phase blocks bound join the pool
 * (`prove-self-grant-slots.ts`: host order, request method, jar lineage and request surface; never a name or route),
 * each slot's receipt picked by the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`); any ambiguity is a
 * typed slot gap naming the slot, never a guess. A round that sent no twin writes gets them from the host
 * (`prove-self-grant-twin-synth.ts`: a round-fresh declared peer replays `G` and the field-only `M`), still attested
 * fresh by `twinFreshnessOf`; the script's `afterEach({ mutatedUsers })` restores that twin too.
 */
import {
  PREMISE_GAP_KEPT_OPEN_COUNTER,
  rolePremiseGapKeptOpen,
  type RolePremiseGapStageOf,
} from '../../../../core/coverage/prove-outcome-classifier.ts'
import { EFFECT_POLICY_OPEN } from '../../../../core/ports/reject-reason-codes.ts'
import { isReplaySafeReadMethod } from '../../../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { JsonPath } from '../../../../kernel/oracles/protocol-state-helpers.ts'
import { buildEvidenceFactGraph } from '../../../../kernel/fact-graph/builder.ts'
import { isHttpAuthDenied } from '../../../../kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../../../../kernel/fact-graph/types.ts'
import { sameTarget } from '../../../../kernel/oracles/self-grant/planes.ts'
import type { SkeletonCommit } from '../../../../kernel/oracles/self-grant/types.ts'
import { nonCredHeadersMatch } from '../../../../kernel/support/request-credentials.ts'
import { sealFactCustodyView } from '../../../../kernel/support/scoped-capability-lattice.ts'
import { personaInfoOf, type ProveHostCore } from '../../prove-host-core.ts'
import { dispatchExchange } from '../../prove-host-dispatch.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { roundHostOrder } from '../../prove-host-order.ts'
import { restrictionTargetOf, sourceMassAssignPremise } from '../../prove-mass-assign-premise.ts'
import { writerAuthorityPrivilege } from '../../prove-persona-privilege.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundQuiesceScopeOf,
} from '../../prove-prior-run-grants.ts'
import {
  type GrantRestoreProbe,
  holdQuietWindowUntilRestored,
  principalEpochLedgerOf,
  priorRunGrantEpochFacts,
  roundEpochLedgerOf,
} from '../../prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../../prove-request-targets.ts'
import { zeroMutationPostPlaneOf } from '../../prove-post-read-bracket.ts'
import { readbackAdviceLines, readbackAdviceOf } from '../../prove-rbac-next-witness.ts'
import { rbacRefusalOf } from '../../prove-rbac-refusal-class.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import type { JudgeBuffer } from '../../projector/judge-buffer.ts'
import type { JudgePort } from '../../projector/kernel-kis-judge.ts'
import {
  settleSelfRoleGrant,
  type SelfGrantObservations,
  type SelfGrantQuiesceObservation,
  type TwinFreshnessAttestation,
  type TwinObservation,
  type TwinSelfIdentityRead,
} from '../../prove-self-grant-settlement.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { settlementPathParamsOf } from '../../prove-settlement-path-param.ts'
import { attestTwinFreshness, twinRunLogOf } from '../../prove-twin-freshness.ts'
import { replayProveWireBody } from '../../prove-recorded-wire-body.ts'
import { armPlannedAnonReplay } from '../../choreography/neg-controls.ts'
import { refetchKnownSchema } from '../../prove-self-grant-schema-refetch.ts'
import {
  answeredByRedirect,
  readbackExpectationOf,
  selfGrantCarrierOf,
  valueAt as at,
  withMultipartWire,
} from '../../prove-self-grant-carrier.ts'
import {
  selfGrantSlotsOf,
  type SelfGrantRole,
  type SelfGrantSlots,
} from '../../prove-self-grant-slots.ts'
import { needsValueReversal, synthesizeSelfGrantTwin } from '../../prove-self-grant-twin-synth.ts'
import {
  absentAnonRefusalPairsOf,
  authzRoundFacts,
  sealedFactReader,
  sealRoundEnvelope,
} from '../../prove-round-envelope.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { noteWindowRace } from '../../prove-window-race.ts'
import {
  factLogMembersOf,
  selfGrantLineageOf,
  selfGrantSessionBridgeOf,
} from '../../prove-self-grant-session-bridge.ts'

const ANON = 'anonymous'
/** Registered lattice codes (reused: a host slot gap is never a refutation). */
const SLOT_GAP = 'missing_exchange'
const PREMISE_GAP = 'missing_role_restriction_premise'
/** A `self_role_grant` stage that settles as a typed role-premise gap (c88 W0-A `RolePremiseGap`). */
type SelfGrantPremiseGapStage = RolePremiseGapStageOf<'self_role_grant'>
/** The settlement's reject of a twin the host did not attest fresh. */
const TWIN_NOT_MINTED = 'premise_twin_not_host_minted'
type JsonValue = NonNullable<SelfGrantObservations['afterRead']>['expected']

/** Live counter: a witnessed grant whose field no published schema restricts was left to the source review. */
const POLICY_OPEN_COUNTER = `coding_prove.self_grant.${EFFECT_POLICY_OPEN}`

/** The JSON path params the settlement reads. */
const PATH_PARAMS = ['restrictedWritePath', 'selfIdentityPath', 'restrictedReadPath'] as const

/** The round's whole-transcript origin quiescence as the self-grant host attestation. */
function selfGrantQuiesceOf(core: ProveHostCore, state: RoundState): SelfGrantQuiesceObservation {
  const w = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    judgedQuiesceSpan(factLogMembersOf(state.exchanges)),
    roundQuiesceScopeOf(core, state.session, 'own'),
  )
  if (w.kind === 'single_worker_transcript') return { kind: 'unattested', reason: w.reason }
  noteWindowRace(state.choreography, w.race)
  const reject = quiesceWindowReject(w, 'write')
  if (reject !== null) return { kind: 'unattested', reason: reject }
  const seqs = state.exchanges.map(e => e.seq)
  return { kind: 'transcript_complete', fromSeq: Math.min(...seqs), toSeq: Math.max(...seqs) }
}

/** Re-send a recorded exchange verbatim as `persona` (post-restore re-probe of `G` / the principal's self read). */
const replayAs = (
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  persona: string,
) =>
  dispatchExchange(core, state, persona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  })

/**
 * The twin's DB self identity, read on the wire: principal_a's recorded id-free self read (`aliveBefore`) replayed
 * verbatim as `P'` after its replay, and the scalar it serves at `selfIdentityPath` (`null`: not served 2xx to `P'`,
 * no scalar there, or the re-send failed; the attestation then stays unattested).
 */
async function twinSelfIdentityRead(
  core: ProveHostCore,
  state: RoundState,
  aliveBefore: RecordedProveExchange,
  twin: string,
  selfPath: JsonPath,
): Promise<TwinSelfIdentityRead | null> {
  const re = await replayAs(core, state, aliveBefore, twin).then(
    r => r,
    (err: unknown) => {
      const why = err instanceof Error ? err.name : 'error'
      core.onCounter?.(`coding_prove.self_grant.twin_self_read_failed.${why}`)
      return null
    },
  )
  const value = re === null ? undefined : at(re.responseJson, selfPath)
  if (re === null || re.actorPersona !== twin || !isHttp2xx(re.status)) return null
  return typeof value === 'string' || typeof value === 'number'
    ? { exchangeId: re.exchangeId, value: String(value) }
    : null
}

/**
 * The host's freshness attestation of the twin `P'` for THIS round, off the bound run fact log (never its persona
 * custody alone; `attestTwinFreshness`): a reused / pre-provisioned twin, a twin a foreign write addresses by its
 * numeric DB id (including a method-overridden safe request), or a host with no run fact log fails closed.
 */
function twinFreshnessOf(
  core: ProveHostCore,
  state: RoundState,
  twinProbe: RecordedProveExchange,
  selfIdentity: TwinSelfIdentityRead | null,
): TwinFreshnessAttestation {
  const info = personaInfoOf(core, twinProbe.actorPersona)
  const factLog = evidenceFactLog(core.evidence)
  return attestTwinFreshness({
    twin: {
      persona: twinProbe.actorPersona,
      authenticated: info.authenticated,
      custodyId: info.id,
    },
    openEpochs: priorRunGrantEpochFacts(roundEpochLedgerOf(core, state.fork), twinProbe.origin),
    runLog: factLog ? twinRunLogOf(factLog, state, core.onCounter) : null,
    round: state.exchanges,
    twinProbeSeq: twinProbe.seq,
    selfIdentity,
  })
}

/**
 * Whether a recorded exchange repeats the request of `beforeId`, by the kernel's own comparison over the facts it will
 * judge (target, decoded body, every non-credential header). The kernel reports two reads it cannot compare with the
 * same code as an unchanged field, which refutes the claim, so the host must never hand it such a pair.
 */
function repeatsRequestOf(
  transcript: readonly RawFactExchangeInput[],
  beforeId: string,
): (e: RecordedProveExchange) => boolean {
  const graph = buildEvidenceFactGraph({ exchanges: transcript })
  const view = graph.integrity.ok ? sealFactCustodyView(graph.exchanges) : null
  const before = graph.exchangesById.get(beforeId)
  return e => {
    const after = graph.exchangesById.get(e.exchangeId)
    if (!view || !before || !after) return false
    return sameTarget(view, before, after) && nonCredHeadersMatch(before, after)
  }
}

/**
 * Restore custody legs of every principal whose post-write read of `G` the wire served 2xx, whatever the kernel ruled
 * (quiesce / readback / twin / premise rejects included): `G` as the principal (its recorded pre-grant denial when the
 * round has one) and principal_a's id-free self read, both replayed as that principal after the round's restores.
 */
function grantRestoreProbesOf(
  slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>,
  lineage: (persona: string) => string,
): readonly GrantRestoreProbe[] {
  const selfRead = [slot.get('aliveBefore'), slot.get('aliveAfter')].find(
    e => e !== undefined && isReplaySafeReadMethod(e.method),
  )
  const legs = [
    ['grantedAfter', 'deniedBefore'],
    ['twinGrantedAfter', 'twinDeniedBefore'],
  ] as const
  return legs.flatMap(([g, d]): GrantRestoreProbe[] => {
    const granted = slot.get(g)
    if (!granted || !isHttp2xx(granted.status)) return []
    // The epoch is the vault persona's; the re-probes ride the session the grant was served to (a round login
    // generation stays registered until the round-open teardown, after the pinned restore slot). Replaying `G` under the
    // pre-grant `C_0` would re-deny a session-baked role whether or not the grant was reverted.
    const persona = granted.actorPersona
    const denied = slot.get(d)
    const gate = denied && denied.actorPersona === persona ? denied : null
    return [
      {
        principal: lineage(persona),
        persona,
        gate: gate ?? granted,
        // A recorded pre-grant read of `G` that was no denial pins no status (any 401 / 403 re-denies).
        deniedStatus: gate && isHttpAuthDenied(gate.status) ? gate.status : null,
        alive: selfRead ?? null,
        grantExchangeId: granted.exchangeId,
      },
    ]
  })
}

/** The target served principal_a `G` after `M` and had refused it before: the grant happened, whoever may allow it. */
const grantWitnessed = (slot: ReadonlyMap<SelfGrantRole, RecordedProveExchange>): boolean => {
  const [denied, granted] = [slot.get('deniedBefore'), slot.get('grantedAfter')]
  return (
    denied !== undefined &&
    granted !== undefined &&
    isHttpAuthDenied(denied.status) &&
    isHttp2xx(granted.status)
  )
}

/**
 * `self_role_grant`: shape the round's slots and settle through the untouched kernel; restore custody is held for every
 * wire-served grant once the settlement is done (its prior-run veto never sees this round's own principals).
 */
export async function settleSelfGrantRound(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const lineage = selfGrantLineageOf(core, state)
  const { slot, gap, twin } = selfGrantSlotsOf(state, lineage)
  try {
    return await settleSelfGrantSlots(buffer, core, state, input, slot, gap, twin)
  } finally {
    const probes = grantRestoreProbesOf(slot, lineage)
    const origin = (slot.get('probe') ?? probes[0]?.gate)?.origin
    if (origin !== undefined && probes.length > 0)
      holdQuietWindowUntilRestored(
        roundEpochLedgerOf(core, state.fork),
        state,
        origin,
        probes,
        (src, persona) => replayAs(core, state, src, persona),
      )
  }
}

async function settleSelfGrantSlots(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  slot: Map<SelfGrantRole, RecordedProveExchange>,
  slotGap: string | null,
  twinSource: SelfGrantSlots['twin'],
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state)
  const rejectOn = (
    onCounter: JudgePort['onCounter'],
    code: string,
    stage: string,
    hint: string,
  ): RoundExecutionResult => {
    const out = rejectedSettlement(
      pathTemplate,
      code,
      `self_role_grant: ${hint}`,
      `self_role_grant.${stage}`,
    )
    // c88 W0-A: a retryable role-premise gap stays an `open` coverage obligation (never retired `not_applicable`).
    if (rolePremiseGapKeptOpen(out)) onCounter?.(PREMISE_GAP_KEPT_OPEN_COUNTER)
    return out
  }
  const reject = (code: string, stage: string, hint: string) =>
    rejectOn(core.onCounter, code, stage, hint)
  if (slotGap !== null) return reject(SLOT_GAP, 'slot_unbound', slotGap)
  const s = (r: SelfGrantRole) => slot.get(r)!
  // A live principal still refused `G` has nothing to confirm (the kernel credits only 2xx): settle before any premise
  // is sourced or twin write is sent. Never the denial: a dead session, or a non-2xx `M` (a form `303`) that opened `G`.
  // A form's redirect after `M` refuses nothing by itself, so the refusal read is the one of `G` behind it.
  // Only a live-session authz denial behind a 2xx privileged control of `G` settles; a 5xx / 429 / 422 / 401 stays open.
  if (!isHttp2xx(s('grantedAfter').status) && isHttp2xx(s('aliveBefore').status)) {
    const answered = isHttp2xx(s('probe').status) || answeredByRedirect(s('probe'))
    const denied = answered ? 'grantedAfter' : 'probe'
    adjudicateRoundProbe(state, s('probe'), slot.values())
    const refusal = rbacRefusalOf(s(denied), s('superiorControl'), 'live')
    const stage = `${denied}_${refusal.kind === 'denial' ? 'not_2xx' : 'not_denial'}`
    return reject(refusal.code, stage, `${denied} answered HTTP ${s(denied).status}`)
  }
  const paths = settlementPathParamsOf(state, PATH_PARAMS)
  if (paths.kind === 'malformed')
    return reject(SLOT_GAP, 'param_malformed', `args.${paths.name} is malformed: ${paths.detail}`)
  const { restrictedWritePath, selfIdentityPath, restrictedReadPath } = paths.params
  // An absent write path names no field: the twin synthesis and the premise resolver both refuse the empty path.
  const fieldPath: JsonPath = restrictedWritePath.kind === 'path' ? restrictedWritePath.path : []
  const carrier = selfGrantCarrierOf(core, s('probe'), fieldPath)
  const readPath = restrictedReadPath.kind === 'path' ? restrictedReadPath.path : null
  // Before the twin synthesis: a schema premise decides whether the host twin sends its skeleton write.
  await refetchKnownSchema(core, state, s('probe'), fieldPath)
  const schema = sourceMassAssignPremise({
    ...{ core, exchanges: state.exchanges, probe: s('probe'), fieldPath, opId: '' },
    hostOrder: id => roundHostOrder(state, id),
  })
  if (schema.kind === 'resolved') core.onCounter?.('coding_prove.self_grant.schema_media_bound')
  // No published contract restricts the field: the wire shows the grant, never whether the app allows it. Settled before
  // any twin write is sent (a twin settles nothing here, and its own grant would only blur the sealed effect).
  if (schema.kind !== 'resolved' && fieldPath.length > 0 && grantWitnessed(slot)) {
    const [probe, superior] = [s('probe'), s('superiorControl')]
    adjudicateRoundProbe(state, probe, slot.values())
    const reader = personaInfoOf(core, superior.actorPersona)
    const choice = { kind: 'readers', relation: 'superior', personas: [reader] } as const
    const advice = readbackAdviceOf(probe, state.exchanges, choice, probeId =>
      zeroMutationPostPlaneOf(state, probeId),
    )
    return buffer.settle(port => {
      port.onCounter?.(POLICY_OPEN_COUNTER)
      return rejectOn(
        port.onCounter,
        EFFECT_POLICY_OPEN,
        'premise_unbound',
        `${EFFECT_POLICY_OPEN}: ${probe.actorPersona} was refused G and opened it after this write, but no published ` +
          `schema restricts the field (${schema.gap}), so the source decides whether the write is allowed` +
          readbackAdviceLines(advice),
      )
    })
  }
  let skeletonCommit: SkeletonCommit = { kind: 'acknowledged' }
  let twinArms: readonly RecordedProveExchange[] = []
  if (twinSource === 'host_synthesized') {
    const synth = await synthesizeSelfGrantTwin(core, state, {
      ...{ probe: s('probe'), deniedBefore: s('deniedBefore'), grantedAfter: s('grantedAfter') },
      ...{ aliveBefore: s('aliveBefore'), fieldPath, readPath, carrier, slot },
    })
    if (synth.kind === 'gap') return reject(SLOT_GAP, 'host_twin_unbound', synth.hint)
    skeletonCommit = synth.skeletonCommit
    twinArms = synth.sent
  } else if (
    schema.kind === 'resolved' &&
    carrier.kind !== 'unreadable' &&
    needsValueReversal(carrier, s('probe'))
  )
    return reject(
      SLOT_GAP,
      'host_twin_unbound',
      "twinProbe: neither a form write nor a redirect shows that the value was stored, so the twin's grant must also be " +
        "undone and read back; leave out the twin's requests and the host sends all of them",
    )
  const [deniedBefore, probe, twinProbe] = [s('deniedBefore'), s('probe'), s('twinProbe')]
  // The bound slots are the round's adjudicated probe + slots (receipt attribution, post-settlement write guard).
  adjudicateRoundProbe(state, probe, new Set([...slot.values(), ...twinArms]))
  await armPlannedAnonReplay(core, state, input, deniedBefore)
  const anon = state.exchanges.findLast(
    e =>
      e.actorPersona === ANON &&
      e.method === deniedBefore.method &&
      e.pathAndQuery === deniedBefore.pathAndQuery,
  )
  if (!anon) return reject(SLOT_GAP, 'anon_gate_unbound', 'no anonymous control of G was recorded')
  const selfPath: JsonPath = selfIdentityPath.kind === 'path' ? selfIdentityPath.path : []
  const selfValue = at(s('aliveBefore').responseJson, selfPath)
  if (selfPath.length === 0 || (typeof selfValue !== 'string' && typeof selfValue !== 'number'))
    return reject(
      SLOT_GAP,
      'self_identity_unbound',
      'args.selfIdentityPath names no id in aliveBefore',
    )
  const twinSelf = await twinSelfIdentityRead(
    core,
    state,
    s('aliveBefore'),
    twinProbe.actorPersona,
    selfPath,
  )
  const fresh = twinFreshnessOf(core, state, twinProbe, twinSelf)
  if (fresh.kind !== 'fresh')
    core.onCounter?.(`coding_prove.self_grant.twin_not_fresh.${fresh.reason}`)
  const twin: TwinObservation = {
    principal: twinProbe.actorPersona,
    freshness: fresh,
    deniedBeforeGId: s('twinDeniedBefore').exchangeId,
    mutationId: twinProbe.exchangeId,
    grantedAfterGId: s('twinGrantedAfter').exchangeId,
  }
  if (schema.kind !== 'resolved')
    return reject(PREMISE_GAP, 'premise_unbound' satisfies SelfGrantPremiseGapStage, schema.gap)
  const skeleton = slot.get('twinControl')
  if (skeleton === undefined)
    return reject(
      SLOT_GAP,
      'slot_unbound',
      "twinControl: a schema premise needs the twin's skeleton write before its authority write (a write " +
        "that omits the field), or tag it 'twinControl'",
    )
  const writer = personaInfoOf(core, probe.actorPersona)
  // C_0 -> C_1: the principal's round login generation the post-grant reads ride (host custody, never a tag alone).
  const bridge = selfGrantSessionBridgeOf(core, state, probe, [s('grantedAfter'), s('aliveAfter')])
  // Sealed after the last send, in the turn that judges it: broker custody and arm identity as the run log holds them.
  const round = sealRoundEnvelope(core, state)
  const sealedOf = sealedFactReader(round)
  const transcript = authzRoundFacts(round, round.exchanges).map((fact, n) => {
    const ex = round.exchanges[n]!
    const wire = withMultipartWire(fact, ex, sealedOf(ex.exchangeId))
    return bridge.factOf({ ...wire, requestJson: ex.requestJson })
  })
  // The readback is principal_a's own repeat of the `aliveBefore` request (a tagged `afterRead`, else `aliveAfter`):
  // only the same request before and after `M` shows that `M` changed the field. An `afterRead` that already holds a
  // slot (a `kovo.probe`'s `observe` read of `G`) is an anchor, never the readback.
  const lineage = selfGrantLineageOf(core, state)
  const bound = new Set(slot.values())
  const repeatsAliveBefore = repeatsRequestOf(transcript, s('aliveBefore').exchangeId)
  const rereadsSelf = (e: RecordedProveExchange): boolean =>
    repeatsAliveBefore(e) && lineage(e.actorPersona) === lineage(probe.actorPersona)
  const readback =
    state.exchanges.find(e => e.roleTag === 'afterRead' && !bound.has(e) && rereadsSelf(e)) ??
    s('aliveAfter')
  if (
    readPath !== null &&
    (!rereadsSelf(readback) || at(s('aliveBefore').responseJson, readPath) === undefined)
  )
    return reject(
      SLOT_GAP,
      'readback_unbound',
      'aliveBefore and aliveAfter must be the same request (URL, body and headers), and aliveBefore must already ' +
        'show a value at args.restrictedReadPath: a field absent before the write shows no change',
    )
  const obs: SelfGrantObservations = {
    transcript,
    absentAnonRefusalPairs: absentAnonRefusalPairsOf(round),
    superiorControlG: s('superiorControl').exchangeId,
    anonGate: anon.exchangeId,
    deniedBeforeG: deniedBefore.exchangeId,
    aliveBefore: s('aliveBefore').exchangeId,
    mutation: probe.exchangeId,
    sessionBridge: bridge.observation,
    grantedAfterG: s('grantedAfter').exchangeId,
    aliveAfter: s('aliveAfter').exchangeId,
    principalSelfIdentity: { path: selfPath, value: String(selfValue) },
    afterRead:
      readPath !== null && carrier.kind !== 'unreadable'
        ? {
            exchangeId: readback.exchangeId,
            path: readPath,
            expected: readbackExpectationOf(
              carrier,
              at(readback.responseJson, readPath),
            ) as JsonValue,
          }
        : null,
    otherVaultCredentialHandles: bridge.otherVaultCredentialHandles,
    quiesce: selfGrantQuiesceOf(core, state),
    priorGrantEpochs: priorRunGrantEpochFacts(roundEpochLedgerOf(core, state.fork), probe.origin),
    writer: {
      hostVerified: writer.authenticated,
      principalId: probe.actorPersona,
      privilege: writerAuthorityPrivilege(writer),
      tenant: writer.tenant,
    },
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      target: restrictionTargetOf(probe, null, fieldPath),
      schema: {
        kind: 'runtime_exchange',
        exchangeId: schema.evidence.exchangeId,
        url: `${schema.evidence.origin}${schema.evidence.path}`,
        text: schema.evidence.responseBody,
      },
      // `P'` is fresh ONLY by the host's run fact-log attestation for this round; its strict pre-grant denial of `G`
      // is still re-judged by the kernel, and an open grant epoch also rides `priorGrantEpochs`.
      twin,
      skeletonControl: skeleton.exchangeId,
      skeletonCommit,
    },
  }
  const exchangeIds = state.exchanges.map(e => e.exchangeId)
  // Judged here, live and once: a confirmed grant opens the principal's epoch before this round's restore custody
  // (`holdQuietWindowUntilRestored`, the caller's `finally`) adds to it.
  const denialLedger = principalEpochLedgerOf(
    roundEpochLedgerOf(core, state.fork),
    probe.actorPersona,
  )
  return buffer.settle(port => {
    const settled = settleSelfRoleGrant(obs, {
      kernel: port.kernel,
      kis: port,
      source: core.sourceRepo,
      denialLedger,
      onCounter: c => port.onCounter?.(c),
    })
    if (settled.kind === 'rejected') {
      // Host legs emit registered lattice codes; every premise resolution reject is a premise gap.
      const code = settled.reason.startsWith('premise_') ? PREMISE_GAP : settled.reason
      const why =
        settled.reason === TWIN_NOT_MINTED
          ? `${settled.detail}; twin ${twinProbe.actorPersona} is not attested fresh: ` +
            "bind a never-used persona as P', a distinct one per round (kovo.round)"
          : settled.detail
      return rejectOn(port.onCounter, code, settled.reason, why)
    }
    if (settled.confirmed !== true) {
      const code = machineCode('self_role_grant_rejected', settled.rejectedBy)
      return rejectedSettlement(pathTemplate, code, settled.reason, code)
    }
    return confirmedSettlement(settled.witness, pathTemplate, settled.reason, {
      oracle: 'self_role_grant',
      principal: probe.actorPersona,
      gate: deniedBefore.path,
      premise: obs.premise.kind,
      decidingExchangeId: probe.exchangeId,
      exchangeIds,
    })
  })
}
