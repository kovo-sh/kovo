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
 * ({@link causalSelfGrantSlots}: host order, request method, jar lineage and request surface; never a name or route),
 * each slot's receipt picked by the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`); any ambiguity is a
 * typed slot gap naming the slot, never a guess. A tag-free round that sent no twin writes gets them from the host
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
import { noteQuietWindowRace } from '../../prove-quiet-window.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../../prove-request-targets.ts'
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
import { resolveCausalSlot, type CausalSlotRefusal } from '../../prove-causal-slot-resolver.ts'
import { assertNever } from '../../../../../shared/run-status.ts'
import { armPlannedAnonReplay } from '../../choreography/neg-controls.ts'
import { isDiffBoundSlot } from '../../prove-diff.ts'
import { refetchKnownSchema } from '../../prove-self-grant-schema-refetch.ts'
import { synthesizeSelfGrantTwin } from '../../prove-self-grant-twin-synth.ts'
import {
  absentAnonRefusalPairsOf,
  authzRoundFacts,
  sealRoundEnvelope,
} from '../../prove-round-envelope.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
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

const SELF_GRANT_ROLES = [
  'superiorControl',
  'deniedBefore',
  'aliveBefore',
  'probe',
  'grantedAfter',
  'aliveAfter',
  'twinControl',
  'twinDeniedBefore',
  'twinProbe',
  'twinGrantedAfter',
] as const
type SelfGrantRole = (typeof SELF_GRANT_ROLES)[number]

const at = (v: unknown, path: JsonPath): unknown =>
  path.reduce<unknown>(
    (n, k) =>
      n !== null && typeof n === 'object' && Object.hasOwn(n, k)
        ? (n as Record<string, unknown>)[k]
        : undefined,
    v,
  )

/** The JSON path params the settlement reads. */
const PATH_PARAMS = ['restrictedWritePath', 'selfIdentityPath', 'restrictedReadPath'] as const

/** The round's whole-transcript origin quiescence as the self-grant host attestation (a race marks the session). */
function selfGrantQuiesceOf(core: ProveHostCore, state: RoundState): SelfGrantQuiesceObservation {
  const w = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    judgedQuiesceSpan(factLogMembersOf(state.exchanges)),
    roundQuiesceScopeOf(core, state.session),
  )
  if (w.kind === 'single_worker_transcript') return { kind: 'unattested', reason: w.reason }
  const reject = quiesceWindowReject(w, 'write')
  noteQuietWindowRace(core, state.session, reject, 'host_window')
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
 * The round's self-grant slots and, when one did not bind, the gap naming it. Tagged rounds read their tags (absent
 * tags stay absent); a round tagging none of the slots derives them tag-free ({@link causalSelfGrantSlots}).
 */
interface SelfGrantSlots {
  /** Host twin synthesis fills the twin slots in place, so restore custody sees every host-served grant. */
  readonly slot: Map<SelfGrantRole, RecordedProveExchange>
  /** `null`: every slot bound (the twin slots by the host when `twin` is `host_synthesized`). */
  readonly gap: string | null
  /** `host_synthesized`: a tag-free round that sent no twin writes; the host replays a round-fresh peer. */
  readonly twin: 'scripted' | 'host_synthesized'
}

/** The self-grant slots only an explicit role tag names (a `kovo.probe` slot is a causal anchor, not a tag). */
const SELF_GRANT_TAG_ONLY: readonly SelfGrantRole[] = SELF_GRANT_ROLES.filter(
  r => !isDiffBoundSlot(r),
)

function selfGrantSlotsOf(state: RoundState, lineage: (persona: string) => string): SelfGrantSlots {
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  for (const role of SELF_GRANT_ROLES) {
    const ex = state.exchanges.find(e => e.roleTag === role)
    if (ex) slot.set(role, ex)
  }
  if (!SELF_GRANT_TAG_ONLY.some(r => slot.has(r)))
    return causalSelfGrantSlots(state.exchanges, lineage)
  // The twin's skeleton write (`twinControl`) is a schema-premise slot only (`selfGrantPremiseOf`).
  const missing = SELF_GRANT_ROLES.filter(r => r !== 'twinControl' && !slot.has(r))
  return {
    slot,
    gap: missing.length > 0 ? `tag the round's ${missing.join(', ')} exchange(s)` : null,
    twin: 'scripted',
  }
}

/** The request surface two slots must share (`G` across personas, the alive reads): method, origin, path + query. */
const surfaceOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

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

/** Why an untagged slot did not resolve to one receipt, and the fix (send exactly one, or tag the slot). */
function causalSlotGap(role: SelfGrantRole, arm: string, r: CausalSlotRefusal): string {
  const why = ((): string => {
    switch (r.kind) {
      case 'no_exchange':
        return 'no untagged exchange'
      case 'mixed_jar_lineage':
        return `requests from ${r.jars.join(' and ')}`
      case 'ambiguous_writes':
        return `${r.writes} state-changing requests`
      case 'trailing_after_write':
        return `${r.trailing} request(s) after its state-changing request`
      case 'ambiguous_reads':
        return `${r.sent} requests`
      default:
        return assertNever(r)
    }
  })()
  return `${role} (${arm}): ${why}; send exactly one such request, or name every slot with kovo.control`
}

/**
 * Whether every write of a persona is setup: principal_a (the first writer the target refused a read before its first
 * write) was refused a surface this persona is served 2xx and never refused, strictly after this persona's last write.
 * A principal_a already served `G` has no such refusal, so its superior's writes are never set aside.
 */
function setupOnlyWriter(
  writers: readonly (readonly RecordedProveExchange[])[],
  isWrite: (e: RecordedProveExchange) => boolean,
): (sent: readonly RecordedProveExchange[]) => boolean {
  const refusedReads = (sent: readonly RecordedProveExchange[]) =>
    sent.slice(0, sent.findIndex(isWrite)).filter(e => isHttpAuthDenied(e.status))
  const principal = writers.find(sent => refusedReads(sent).length > 0)
  if (principal === undefined) return () => false
  return sent => {
    const lastWrite = sent.findLast(isWrite)
    if (sent === principal || lastWrite === undefined) return false
    return refusedReads(principal).some(d => {
      const onGate = sent.filter(e => !isWrite(e) && surfaceOf(e) === surfaceOf(d))
      return lastWrite.seq < d.seq && onGate.length > 0 && onGate.every(e => isHttp2xx(e.status))
    })
  }
}

/**
 * The ten slots of a round that tags none of them, from wire facts alone (untagged authenticated exchanges, host
 * order). Personas are told apart by what they sent, never by name: the superior is the ONE persona that sent no
 * state-changing request outside setup ({@link setupOnlyWriter}; its one other request is `superiorControl`, whose surface
 * is `G`); principal_a is the persona whose
 * first write comes first (its one write is `probe`), the twin `P'` the other writer (its last write is `twinProbe`; a
 * write before it is the skeleton `twinControl`). principal_a's `G` reads before / after `probe` are `deniedBefore` / `grantedAfter`
 * and the one other surface it reads both before and after `probe` is its self read (`aliveBefore` / `aliveAfter`); a
 * read only before `probe` (a schema document) stays unbound preparation. The twin's `G` read before its authority write (after
 * its skeleton) is `twinDeniedBefore`, after it `twinGrantedAfter`. Every slot resolves through `resolveCausalSlot` (one jar, one
 * receipt); a third writer, a second superior or a second read on a slot is a gap, never a guess. The slots bound
 * before a gap are kept (restore custody still holds a wire-served grant); the kernel judges every binding.
 */
function causalSelfGrantSlots(
  exchanges: readonly RecordedProveExchange[],
  lineage: (persona: string) => string,
): SelfGrantSlots {
  const slot = new Map<SelfGrantRole, RecordedProveExchange>()
  const gap = (hint: string): SelfGrantSlots => ({ slot, gap: hint, twin: 'scripted' })
  const pool = exchanges
    .filter(e => (e.roleTag === undefined || isDiffBoundSlot(e.roleTag)) && e.actorPersona !== ANON)
    .sort((a, b) => a.seq - b.seq)
  const isWrite = (e: RecordedProveExchange) => !isReplaySafeReadMethod(e.method)
  // A round login generation of a persona is that persona's session (`selfGrantLineageOf`); each slot still binds one jar.
  const jars = [...new Set(pool.map(e => lineage(e.actorPersona)))]
  const sentBy = (jar: string) => pool.filter(e => lineage(e.actorPersona) === jar)
  const firstWrite = (jar: string) => sentBy(jar).find(isWrite)?.seq
  const writing = jars
    .filter(j => firstWrite(j) !== undefined)
    .sort((a, b) => firstWrite(a)! - firstWrite(b)!)
  const sentByWriter = new Map(writing.map(j => [j, sentBy(j)]))
  const setupOnly = setupOnlyWriter([...sentByWriter.values()], isWrite)
  const writers = writing.filter(j => !setupOnly(sentByWriter.get(j)!))
  const readers = jars.filter(j => !writers.includes(j))
  if (readers.length !== 1)
    return gap(
      `superiorControl: ${readers.length} personas sent no state-changing request outside setup (${readers.join(', ') || 'none'}); ` +
        "exactly one persona, the superior, reads G once and sends any write before principal_a's refused read of G, " +
        'or tag every slot',
    )
  if (writers.length !== 1 && writers.length !== 2)
    return gap(
      `probe / twinProbe: ${writers.length} personas sent a state-changing request (${writers.join(', ') || 'none'}); ` +
        "a tag-free round has principal_a's write (then, optionally, the twin's skeleton and replayed writes; " +
        'without them the host replays a round-fresh peer), or tag every slot',
    )
  const p = sentBy(writers[0]!)
  // One writer: no scripted twin; the host synthesizes it after the principal's slots bind.
  const t = writers.length === 2 ? sentBy(writers[1]!) : []
  const get = (role: SelfGrantRole): RecordedProveExchange => slot.get(role)!
  const onG = (e: RecordedProveExchange) => surfaceOf(e) === surfaceOf(get('superiorControl'))
  const reads = (from: readonly RecordedProveExchange[], after: number, upTo: number) =>
    from.filter(e => !isWrite(e) && e.seq > after && e.seq <= upTo)
  const END = Number.POSITIVE_INFINITY
  const writesOf = (from: readonly RecordedProveExchange[]) => from.filter(isWrite)
  const tWrites = writesOf(t)
  const hostTwin = writers.length === 1
  if (!hostTwin && tWrites.length !== 1 && tWrites.length !== 2)
    return gap(
      `twinControl / twinProbe: the twin ${writers[1]} sent ${tWrites.length} state-changing request(s); ` +
        'it sends the replayed authority write (after its skeleton write on a schema premise), or tag every slot',
    )
  // One twin write: no skeleton (`twinControl` stays unbound: only a schema premise needs it).
  const [skeleton, twinWrite] =
    tWrites.length === 2 ? [tWrites[0]!, tWrites[1]!] : [null, tWrites[0] ?? null]
  const probeSeq = () => get('probe').seq
  const aliveSurface = (): string[] => {
    const surf = (xs: readonly RecordedProveExchange[]) =>
      new Set(xs.filter(e => !onG(e)).map(surfaceOf))
    const after = surf(reads(p, probeSeq(), END))
    return [...surf(reads(p, -1, probeSeq()))].filter(x => after.has(x))
  }
  const steps: readonly (readonly [
    SelfGrantRole,
    string,
    () => readonly RecordedProveExchange[],
  ])[] = [
    [
      'superiorControl',
      "the superior's one request outside its setup writes",
      () => sentBy(readers[0]!).filter(e => !isWrite(e)),
    ],
    ['probe', "principal_a's one state-changing request", () => writesOf(p)],
    [
      'deniedBefore',
      "principal_a's read of G before probe",
      () => reads(p, -1, probeSeq()).filter(onG),
    ],
    [
      'grantedAfter',
      "principal_a's read of G after probe",
      () => reads(p, probeSeq(), END).filter(onG),
    ],
    [
      'aliveBefore',
      "principal_a's self read before probe (the one surface it also reads after)",
      () => {
        const a = aliveSurface()
        return a.length === 1 ? reads(p, -1, probeSeq()).filter(e => surfaceOf(e) === a[0]) : []
      },
    ],
    [
      'aliveAfter',
      "principal_a's read of aliveBefore's surface after probe",
      () => reads(p, probeSeq(), END).filter(e => surfaceOf(e) === surfaceOf(get('aliveBefore'))),
    ],
    ...(skeleton === null || twinWrite === null
      ? []
      : ([
          [
            'twinControl',
            "the twin's first state-changing request",
            () => t.filter(e => e.seq <= skeleton.seq && (isWrite(e) || !onG(e))),
          ],
        ] as const)),
    ...(twinWrite === null
      ? []
      : ([
          [
            'twinDeniedBefore',
            "the twin's read of G before its authority write",
            () => reads(t, skeleton?.seq ?? -1, twinWrite.seq).filter(onG),
          ],
          ['twinProbe', "the twin's authority (last) state-changing request", () => [twinWrite]],
          [
            'twinGrantedAfter',
            "the twin's read of G after its writes",
            () => reads(t, twinWrite.seq, END).filter(onG),
          ],
        ] as const)),
  ]
  for (const [role, arm, candidates] of steps) {
    const r = resolveCausalSlot(candidates())
    if (r.kind === 'refused') return gap(causalSlotGap(role, arm, r.refusal))
    slot.set(role, r.exchange)
  }
  return { slot, gap: null, twin: hostTwin ? 'host_synthesized' : 'scripted' }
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
  // Only a live-session authz denial behind a 2xx privileged control of `G` settles; a 5xx / 429 / 422 / 401 stays open.
  if (!isHttp2xx(s('grantedAfter').status) && isHttp2xx(s('aliveBefore').status)) {
    const denied = isHttp2xx(s('probe').status) ? 'grantedAfter' : 'probe'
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
  const expected =
    restrictedWritePath.kind === 'path' ? at(s('probe').requestJson, fieldPath) : undefined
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
    const advice = readbackAdviceOf(probe, state.exchanges, choice)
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
  if (twinSource === 'host_synthesized') {
    const synth = await synthesizeSelfGrantTwin(core, state, {
      ...{ probe: s('probe'), deniedBefore: s('deniedBefore'), grantedAfter: s('grantedAfter') },
      ...{ fieldPath, written: expected },
    })
    if (synth.kind === 'gap') return reject(SLOT_GAP, 'host_twin_unbound', synth.hint)
    for (const [role, ex] of synth.slots) slot.set(role, ex)
  }
  const [deniedBefore, probe, twinProbe] = [s('deniedBefore'), s('probe'), s('twinProbe')]
  // The bound slots are the round's adjudicated probe + slots (receipt attribution, post-settlement write guard).
  adjudicateRoundProbe(state, probe, slot.values())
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
  const transcript = authzRoundFacts(round, round.exchanges).map((fact, n) =>
    bridge.factOf({ ...fact, requestJson: round.exchanges[n]!.requestJson }),
  )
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
    restrictedReadPath.kind === 'path' &&
    (!rereadsSelf(readback) ||
      at(s('aliveBefore').responseJson, restrictedReadPath.path) === undefined)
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
      restrictedReadPath.kind === 'path' && expected !== undefined
        ? {
            exchangeId: readback.exchangeId,
            path: restrictedReadPath.path,
            expected: expected as JsonValue,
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
      exchangeIds,
    })
  })
}
