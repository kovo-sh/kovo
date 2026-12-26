/**
 * RBAC role-dominance witness choreography (`layer: verify`; selection + host-brokered reads only, the untouched kernel
 * re-derives every invariant from the transcript it is handed). Two legs ({@link choreography}):
 *
 *   - `beforeProbe`: strictly before a write probe, on the round jar: a `DELETE`'s role-restriction pair (the only effect
 *     `collection_read_gate` licenses), or a marker write's field-mask reads (after that pair, once, while no role denial
 *     names the prober).
 *   - `beforeVerdict` ({@link completeRbacCausalArms}): the probe's live role premise from the run's role-denial ledger,
 *     in order: the resolver itself; a write round's own `wire_role_dominance` arms (zero sends); a `write_field_mask`;
 *     one soft-denial corroboration read; one replayed dominance pair; one `memberAlive` read (a read premise's missing
 *     post-probe re-denial rides it, or goes out alone without a self read), then the markup triad. A premise still
 *     unresolved arms the NEXT round's framing, parent-collection and collection-gate witnesses, never this one.
 *
 * Every read rides the round's one `memberAlive` port (no redirects, no re-auth, inside the held `EXCLUSIVE_PROVE`
 * window, one registered budget per send). What a run already sent is a field of its ledger port
 * (`ProveRoleWitnessPort.attempts`) and what a round sent one of its `RoundState.choreography`, never a module map.
 *
 * Custody invariant: a broker-jar session secret a response hands the client (`Set-Cookie`, anti-forgery token, hidden form
 * input: `sessionSecretValuesOf`) never anchors an actor's identity. It is dropped from each witness's member custody before
 * the resolver and the kernel premise it builds see it.
 *
 * Object-ACL separation (`galois-rbac-calibration.ts`): only a template calibrated for ROLE dominance (object-unscoped, or
 * refused uniformly across >= 2 distinct attested owners) is ever a dominance candidate, so a per-object ownership refusal
 * never becomes a role-dominance witness.
 */
import type { TypedPersonaPrivilege } from '../../../../core/auth/persona-rank.ts'
import { NO_FRAMING_HEADERS, type FramingHeaderSet } from '../../../../core/http/framing-headers.ts'
import { headerCI } from '../../../../core/http/header-read.ts'
import {
  foldSetCookieEntry,
  setCookieAttributes,
  setCookieEntries,
  setCookieExpiresAt,
  type SetCookieIssue,
} from '../../../../core/http/html-wire-codec.ts'
import { isReplaySafeReadMethod } from '../../../../core/http/method-semantics.ts'
import { clearSiteDataCookieDirective } from '../../../../core/http/session-end-wire.ts'
import type { RecordedRequestExchange } from '../../../../core/ports/recorded-exchange.ts'
import { canonicalLeadOperationKey } from '../../../../core/url/lead-operation-key.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../../../kernel/index.ts'
import { collectCollectionItemPrimaryIds } from '../../../../kernel/support/rbac-wire-premise-kit.ts'
import { responseLeaves } from '../../../../kernel/support/response-leaves.ts'
import { assertNever } from '../../../../../shared/run-status.ts'
import {
  isEmptyListing,
  isRoleDenialWitness,
  norm,
  pathSegs,
} from '../../../inline/live-dynamic-role-premises-helpers.ts'
import {
  probeEffectRankOf,
  witnessesBeforeProbe,
  type DynamicPremiseOutcome,
  type DynamicPremiseUnresolvedReason,
  type LiveDynamicDenialWitness,
} from '../../../inline/live-dynamic-role-premises.ts'
import { carrierOf } from '../../../inline/live-dynamic-soft-denial-proof.ts'
import {
  resolveWriteFieldMaskPremise,
  exposesField,
  fieldMaskMiss,
  itemLeafIdOf,
  markedFieldOf,
  redactsField,
  type WriteFieldMaskOutcome,
} from '../../../inline/live-write-field-mask.ts'
import {
  calibrateRoleDominance,
  calibrationTag,
  readOutcomeOf,
  readTemplateOf,
  type CalibrationRead,
} from '../../galois-rbac-calibration.ts'
import { queryPairsOfPathAndQuery, toRbacExchange } from '../../prove-exchange-views.ts'
import {
  preRoundHostOrder,
  preRoundShift,
  type HostOrderFields,
  type WitnessDispatchOrder,
} from '../../prove-host-order.ts'
import type { ProveRoleWitnessPort, SameOriginTranscript } from '../../prove-host-ports.ts'
import {
  dominancePairScopeOf,
  ledgerWitnessesOf,
  resolveProbeLivePremise,
  resolveRoundWireRoleDominance,
  settlementPersonaOrder,
  type DominanceCandidateScope,
  type RbacWitnessAttribution,
} from '../../prove-rbac-premise-query.ts'
import {
  brokeredReadRequest,
  dominanceReplayPeersOf,
  planDenialReplays,
  replayFramingOf,
  selfReadOf,
  sendWithinBudget,
  type AliveProbeRequest,
  type AliveProbeSend,
  type AliveProbeUnavailableReason,
  type MemberAliveOutcome,
  type RbacMemberAlivePort,
  type ReplayHop,
  type ReplayPeerPersona,
} from '../../prove-rbac-replay-peers.ts'
import type { RbacAliveProbeFact } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from '../../prove-request-targets.ts'
import { tryParseJson } from '../../prove-sandbox-api.ts'
import { ProveHttpTransportError } from '../../prove-transport-error.ts'
import { sessionSecretValuesOf } from '../../support/prove-exchange-custody-leaves.ts'
import type { WitnessChoreography } from '../contract.ts'
import {
  idScopedParentCollectionOf,
  observedPrimaryIdsOf,
  type ObservedPrimaryId,
  type ParentCollectionResolution,
} from '../path-parent.ts'
import {
  releaseUnlessSent,
  type OwnerReplayRecord,
  type RoleWitnessAttempts,
} from '../role-witness-attempts.ts'

export const choreography: WitnessChoreography = {
  kind: 'witnesses',
  beforeProbe: witnessWriteProbe,
  beforeVerdict: completeRbacCausalArms,
}

/** The run-scoped inputs a pre-probe leg reads. */
export type PreProbeWitnessDeps = Pick<
  RbacArmBrokerDeps,
  'personas' | 'personaInfoOf' | 'roleWitnesses' | 'memberAlive' | 'onCounter'
>

/** A write probe about to reach the wire, and the role pairs its round already sent. */
export interface PreProbeWrite extends FieldMaskProbe {
  readonly destructive: boolean
  readonly roundPairs: Set<string>
}

/**
 * Last before the probe: no write (a destructive control included) may lie between these reads and it. The
 * parent-collection pair feeds `collection_read_gate`, which licenses only a durable `DELETE`. Any other write needs it
 * once, as the role denial that ranks a field mask's two roles, and only while none is recorded.
 */
async function witnessWriteProbe(
  deps: PreProbeWitnessDeps,
  probe: PreProbeWrite,
  round: readonly RecordedProveExchange[],
): Promise<void> {
  if (probe.destructive || lacksRoleDenial(deps, probe))
    await brokerPreProbeRoleRestriction(deps, probe, probe.roundPairs, round)
  if (!probe.destructive) await brokerPreProbeFieldMaskReads(deps, probe, round)
}

/** Configured persona metadata the RBAC settlement reads (ids, tenants, declared roles; never credentials). */
export interface ProveRbacPersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly tenant: string | null
}

/** The run-scoped inputs the broker reads (a subset of the RBAC settlement deps). */
export interface RbacArmBrokerDeps {
  readonly personas: readonly ProveRbacPersona[]
  readonly personaInfoOf: (persona: string) => ProveRbacPersona
  readonly credentialFingerprintOf: (persona: string) => string | null
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly memberAlive: RbacMemberAlivePort
  readonly factLogSeqOf: (exchangeId: string) => number | null
  readonly onCounter: (name: string, delta?: number) => void
}

/** The live premise a round's brokered arms bound, else why none did (`transcriptMiss`: a fail-closed merge note). */
export type RbacLivePremise =
  | {
      readonly kind: 'bound'
      readonly premise: IntraTenantRolePremise
      readonly merged: Extract<RbacTranscriptMerge, { readonly kind: 'merged' }>
    }
  | { readonly kind: 'unbound'; readonly transcriptMiss: string }

/** The ledger witnesses of the probe's origin + tenant, the resolver's first unresolved check and the live premise. */
export interface RbacCausalArms {
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly unresolved: DynamicPremiseUnresolvedReason | null
  readonly live: RbacLivePremise
  /** The broker's `memberAlive` read outcome (`not_probed`: the resolver named no liveness or re-denial miss). */
  readonly aliveProbe: RbacAliveProbeFact
  /** The before / after reads the settlement hands the kernel. */
  readonly readback: RbacReadbackArms
}

/** A `probeMemberAlive` outcome reduced to host codes + host-minted ids (never the target path or body). */
function aliveProbeFactOf(alive: Awaited<ReturnType<typeof probeMemberAlive>>): RbacAliveProbeFact {
  switch (alive.kind) {
    case 'alive':
      return { kind: 'alive', status: alive.exchange.status, exchangeId: alive.exchange.exchangeId }
    case 'not_alive':
      return { kind: 'not_alive', status: alive.status, exchangeId: alive.exchangeId }
    case 'unavailable':
      return { kind: 'unavailable', reason: alive.reason }
    case 'seam_unavailable':
      return { kind: 'seam_unavailable', reason: alive.reason }
    case 'budget_exhausted':
      return { kind: 'budget_exhausted' }
    default:
      return assertNever(alive, 'member alive outcome')
  }
}

/** The resolver's liveness sub-reasons (no post-denial alive read, or an alive read that anchors no actor subject). */
const isLivenessMiss = (r: DynamicPremiseUnresolvedReason | null): boolean =>
  r === 'missing_member_active_exchange' || r === 'missing_actor_subject'

/** The broker named no self read to lead the re-denial with (none recorded, or a cut transcript). */
const lacksSelfRead = (r: AliveProbeUnavailableReason): boolean => {
  switch (r) {
    case 'no_alive_probe_target':
    case 'alive_transcript_truncated':
      return true
    case 'no_live_role_denial_ledger':
    case 'invalid_budget':
      return false
    default:
      return assertNever(r, 'AliveProbeUnavailableReason')
  }
}

/** A read premise that lacks only its re-denial after the probe: the completion of the alive read supplies it. */
const isPostProbeDenialMiss = (r: DynamicPremiseUnresolvedReason | null): boolean =>
  r === 'read_premise_no_post_probe_denial'

const LIVE_DENIAL_WITNESS_RECORDED = 'coding_prove.rbac.live_denial_witness_recorded'

const PRE_PROBE_WITNESS = 'coding_prove.rbac.pre_probe_witness'

const MARKUP_TRIAD = 'coding_prove.rbac.markup_alive_triad'

/** Witnesses with every session-secret value dropped from their member custody (unchanged witnesses keep identity). */
function custodyWithoutSessionSecrets(
  witnesses: readonly LiveDynamicDenialWitness[],
  round: readonly RecordedProveExchange[],
  onCounter: RbacArmBrokerDeps['onCounter'],
): readonly LiveDynamicDenialWitness[] {
  const secrets = sessionSecretValuesOf([
    ...round,
    ...witnesses.flatMap(w => [
      w.ownerExchange,
      w.memberExchange,
      ...(w.memberAliveExchange ? [w.memberAliveExchange] : []),
    ]),
  ])
  return witnesses.map(w => {
    const kept = w.memberCustody.filter(c => !secrets.has(norm(c)))
    if (kept.length === w.memberCustody.length) return w
    onCounter(
      'coding_prove.rbac.custody_session_secret_excluded',
      w.memberCustody.length - kept.length,
    )
    return { ...w, memberCustody: kept }
  })
}

const wireDominanceLabel = (
  d: Exclude<ReturnType<typeof resolveRoundWireRoleDominance>, { readonly kind: 'not_write' }>,
): string => (d.kind === 'bound' ? `bound.${d.premise.scope.kind}` : d.reason)

const isMarkupRead = (ex: RecordedRequestExchange): boolean =>
  responseLeaves(carrierOf(ex.responseJson, ex.responseBody), 'folded').kind === 'markup'

/**
 * Resolve the probe's live premise, brokering the liveness arms (alive read, then the markup triad) the resolver names
 * missing. `null` = no bound role-denial ledger (only a declared / anchored premise can settle the round).
 */
export async function completeRbacCausalArms(
  deps: RbacArmBrokerDeps,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  tenant: string,
  orderOf: () => (persona: string, than: string, tenant: string | null) => boolean,
  /** The round's host-minted mutation marker (`null`: none was minted). */
  marker: string | null,
): Promise<RbacCausalArms | null> {
  const ledger = ledgerWitnessesOf(deps.roleWitnesses, { origin: probe.origin, tenant })
  if (ledger === null) return null
  let witnesses = ledger.list
  // Every brokered send re-reads both the ledger's witnesses and the persona order before the round is judged again: the
  // send may mint a pair, close a liveness window or teach the ledger the member's login identity (`memberCustody`).
  let outranks = orderOf()
  const refresh = (): void => {
    witnesses =
      ledgerWitnessesOf(deps.roleWitnesses, { origin: probe.origin, tenant })?.list ?? witnesses
    outranks = orderOf()
  }
  const resolve = (): DynamicPremiseOutcome =>
    resolveProbeLivePremise(
      probe,
      exchanges,
      {
        witnesses: custodyWithoutSessionSecrets(witnesses, exchanges, deps.onCounter),
        sameOriginExchanges: ledger.sameOriginExchanges,
      },
      tenant,
      deps,
      (persona, than, t) => outranks(persona, than, t),
    )
  const resolveAfterSend = (): DynamicPremiseOutcome => {
    refresh()
    return resolve()
  }
  let resolved = resolve()
  let aliveProbe: RbacAliveProbeFact = { kind: 'not_probed' }
  const outranksActor = (persona: string) => outranks(persona, probe.actorPersona, tenant)
  if (resolved.premise === null) {
    // KU-2: a write round that already carries a complete wire-dominance arm set binds before any brokered send.
    const dominance = resolveRoundWireRoleDominance(probe, exchanges, tenant)
    if (dominance.kind !== 'not_write')
      deps.onCounter(`coding_prove.rbac.wire_role_dominance.${wireDominanceLabel(dominance)}`)
    if (dominance.kind === 'bound')
      resolved = {
        premise: dominance.premise,
        injectedExchanges: [],
        aliveSource: 'round',
        unresolved: null,
      }
  }
  if (resolved.premise === null) {
    // Track D2: a marker write into a field masked only from the prober's own read binds from the recorded round.
    const resolveMask = () =>
      resolveRoundFieldMask({
        deps,
        probe,
        exchanges,
        tenant,
        marker,
        witnesses: custodyWithoutSessionSecrets(witnesses, exchanges, deps.onCounter),
        transcript: ledger.sameOriginExchanges(probe.origin),
        outranksProbe: outranksActor,
      })
    let mask = resolveMask()
    if (mask.outcome.kind === 'unresolved' && mask.outcome.reason === 'member_alive_missing') {
      const { memberAlive, roleWitnesses } = deps
      aliveProbe = aliveProbeFactOf(
        await probeMemberAlive(memberAlive, roleWitnesses, probe.actorPersona, probe.origin),
      )
      refresh()
      mask = resolveMask()
    }
    const { outcome, witness } = mask
    deps.onCounter(
      `coding_prove.rbac.write_field_mask.${outcome.kind === 'bound' ? 'bound' : outcome.reason}`,
    )
    if (outcome.kind === 'bound')
      resolved = {
        premise: outcome.premise,
        injectedExchanges: witness ? [witness.ownerExchange, witness.memberExchange] : [],
        aliveSource: 'round',
        unresolved: null,
      }
  }
  if (resolved.unresolved === 'soft_denial_single_operation' && deps.memberAlive.kind === 'bound') {
    // One non-adaptive second-operation read; the kernel's >= 2 operation-distinct rule judges the refreshed ledger.
    const corroboration = await corroborateSingleSoftDenial({
      attempts: ledger.attempts,
      port: deps.memberAlive,
      witnesses,
      probe,
      tenant,
      outranks,
    })
    deps.onCounter(
      `coding_prove.rbac.soft_denial_corroboration.${corroborationLabel(corroboration)}`,
    )
    if (corroboration.kind === 'sent') resolved = resolveAfterSend()
  }
  const pairScope = dominancePairScopeOf(resolved.unresolved)
  if (pairScope !== null && deps.memberAlive.kind === 'bound') {
    // PULSE11 / F2: replay the probe persona's recorded denied safe reads as each nominated peer in order (stop on the
    // first `2xx`); the ledger pairs the host-recorded exchange, then the resolver re-judges the refreshed ledger once.
    const outranksProbe = (persona: string) => outranks(persona, probe.actorPersona, tenant)
    const peers = dominanceReplayPeersOf({
      personas: deps.personas,
      actor: deps.personaInfoOf(probe.actorPersona),
      tenant,
      outranksProbe,
    })
    const pair = await brokerDominancePair({
      attempts: ledger.attempts,
      port: deps.memberAlive,
      roleWitnesses: deps.roleWitnesses,
      probe,
      exchanges,
      peers: peers.map(p => p.id),
      scope: pairScope,
      outranksProbe,
      onCounter: name => deps.onCounter(name),
    })
    deps.onCounter(`coding_prove.rbac.dominance_pair.${dominancePairLabel(pair)}`)
    if (pair.kind === 'paired') resolved = resolveAfterSend()
  }
  if (isLivenessMiss(resolved.unresolved) || isPostProbeDenialMiss(resolved.unresolved)) {
    // No post-denial liveness read, or no re-denial after the probe: one host-brokered `memberAlive` read (its completion
    // replays the principal's own refused reads) joins the round, then re-resolve.
    const alive = await probeMemberAlive(
      deps.memberAlive,
      deps.roleWitnesses,
      probe.actorPersona,
      probe.origin,
    )
    aliveProbe = aliveProbeFactOf(alive)
    deps.onCounter(`coding_prove.rbac.member_alive_probe.${alive.kind}`)
    if (alive.kind === 'alive') {
      resolved = resolveAfterSend()
      if (isLivenessMiss(resolved.unresolved))
        if (
          isMarkupRead(alive.exchange) &&
          (await sendMarkupTriad(deps, alive.exchange, probe, tenant, outranks))
        )
          resolved = resolveAfterSend()
    } else if (
      isPostProbeDenialMiss(resolved.unresolved) &&
      alive.kind === 'unavailable' &&
      lacksSelfRead(alive.reason) &&
      deps.memberAlive.kind === 'bound' &&
      deps.roleWitnesses.kind === 'bound'
    ) {
      // A re-denial needs no liveness: without a self read to lead them, the refused reads are replayed on their own.
      const completion = await ensureDenialCompletion({
        roleWitnessPort: deps.roleWitnesses,
        credKey: probe.actorPersona,
        origin: probe.origin,
        budget: { timeoutMs: deps.memberAlive.budgetMs() },
        send: deps.memberAlive.send,
      })
      deps.onCounter(`coding_prove.rbac.post_probe_denial.${completion.kind}`)
      if (completion.kind === 'sent') resolved = resolveAfterSend()
    }
  }
  if (resolved.unresolved !== null && witnesses.length > 0)
    deps.onCounter(`coding_prove.rbac.live_premise_unresolved.${resolved.unresolved}`)
  // C105 W0: a read-framing gap arms the NEXT round's pre-probe denial witness (never re-resolves this round).
  const witnessArm = {
    probe,
    unresolved: resolved.unresolved,
    witnesses,
    ownerCredKey: replayOwnerOf(deps, probe.actorPersona, tenant, outranks),
    attempts: ledger.attempts,
    observedIdsOf: () =>
      observedPrimaryIdsOf(probe.origin, ledger.sameOriginExchanges(probe.origin), exchanges),
    port: deps.memberAlive,
    onCounter: (name: string) => deps.onCounter(name),
  }
  await armNextRound(deps, pairCounterOf('same_handler_read_framing'), () =>
    ensurePreProbeRoleWitness(witnessArm),
  )
  // F2: no pair on an ancestor-prefix read brokers one parent-collection `GET` witness pair for the probes that can spend
  // it: a rank-2 delete (the NEXT round's `collection_read_gate`) or a safe read (`NeedRoleDominanceWitness` re-sends it
  // after the pair). A rank-1 write is neither licensed by that gate nor ever re-sent.
  if (probeEffectRankOf(probe.method) === 2 || isReplaySafeReadMethod(probe.method))
    await armNextRound(deps, pairCounterOf('parent_collection_read'), () =>
      ensureParentCollectionWitness(witnessArm),
    )
  else deps.onCounter('coding_prove.auto_armer.rbac_parent_witness.rank1_write_probe')
  // PULSE5: an unpaired same-actor 403 on the probe's parent collection arms the NEXT round's `collection_read_gate`
  // witness: ONE owner replay of that exact read (a pair after this probe never re-resolves this round).
  const { memberAlive } = deps
  if (resolved.unresolved !== null && memberAlive.kind === 'bound') {
    const transcript = ledger.sameOriginExchanges(probe.origin)
    await armNextRound(deps, GATE_OWNER_REPLAY, async () => {
      const replay = await replayCollectionGateOwner({
        attempts: ledger.attempts,
        port: memberAlive,
        probe,
        tenant,
        exchanges,
        transcript: transcript.kind === 'complete' ? transcript.exchanges : [],
        witnesses,
        personas: deps.personas,
        actor: deps.personaInfoOf(probe.actorPersona),
        outranksProbe: persona => outranks(persona, probe.actorPersona, tenant),
      })
      deps.onCounter(`${GATE_OWNER_REPLAY}.${collectionGateReplayLabel(replay)}`)
    })
  }
  // Before the merge: a brokered after read joins the round the transcript is merged from.
  const readback = await fieldMaskReadbackOf(
    deps,
    resolved.premise,
    probe,
    exchanges,
    outranksActor,
  )
  return {
    witnesses,
    unresolved: resolved.unresolved,
    live: bindLivePremise(deps, resolved, exchanges, ledger),
    aliveProbe,
    readback,
  }
}

const GATE_OWNER_REPLAY = 'coding_prove.rbac.collection_gate_owner_replay'

/**
 * Runs one read that only arms the NEXT round. Its transport failure is counted and never ends this round's settlement,
 * whose judge reads nothing of it; any other error is a host defect and rethrows.
 */
async function armNextRound(
  deps: Pick<RbacArmBrokerDeps, 'onCounter'>,
  counter: string,
  arm: () => Promise<unknown>,
): Promise<void> {
  try {
    await arm()
  } catch (err) {
    if (!(err instanceof ProveHttpTransportError)) throw err
    deps.onCounter(`${counter}.send_failed`)
  }
}

/** The first nominated replay peer of `actor` ({@link dominanceReplayPeersOf}), else `null`. */
function replayOwnerOf(
  deps: Pick<RbacArmBrokerDeps, 'personas' | 'personaInfoOf'>,
  actor: string,
  tenant: string,
  outranks: (persona: string, than: string, tenant: string | null) => boolean,
): string | null {
  const [owner] = dominanceReplayPeersOf({
    personas: deps.personas,
    actor: deps.personaInfoOf(actor),
    tenant,
    outranksProbe: persona => outranks(persona, actor, tenant),
  })
  return owner?.id ?? null
}

/**
 * R1: the role-restriction witness of a `DELETE` probe (the only effect `collection_read_gate` licenses), or of a marker
 * write whose field mask still lacks a role denial (`lacksRoleDenial`), sent on the
 * round jar strictly before it (the owner's, then the low role's own authenticated read of the probe's parent collection), then, once the low role was refused, its id-free
 * `memberAlive` read: an earlier round's witness that already holds one would otherwise hide this round's liveness miss
 * from the settlement. The live ledger pairs the reads (or not) and the settlement's resolver and the untouched kernel
 * judge the pair; without a bound ledger nothing could, so nothing is sent. A failed send is counted, never blocks the
 * probe: the kernel judges a missing witness fail-closed.
 */
export async function brokerPreProbeRoleRestriction(
  deps: PreProbeWitnessDeps,
  probe: Pick<RecordedProveExchange, 'origin' | 'pathAndQuery' | 'actorPersona'>,
  roundPairs: Set<string>,
  round: readonly RecordedProveExchange[],
): Promise<void> {
  const { tenant } = deps.personaInfoOf(probe.actorPersona)
  if (tenant === null || deps.roleWitnesses.kind !== 'bound') return
  const { memberAlive, roleWitnesses } = deps
  try {
    const pair = await brokerPreProbeParentWitness({
      probe,
      ownerCredKeyOf: () =>
        replayOwnerOf(deps, probe.actorPersona, tenant, settlementPersonaOrder(deps).outranks),
      attempts: roleWitnesses.attempts,
      observedIdsOf: () =>
        observedPrimaryIdsOf(probe.origin, roleWitnesses.sameOriginExchanges(probe.origin), round),
      port: memberAlive,
      roundPairs,
      onCounter: name => deps.onCounter(name),
    })
    if (pair.kind !== 'brokered' || (pair.memberStatus >= 200 && pair.memberStatus <= 299)) return
    const alive = await probeMemberAlive(
      memberAlive,
      roleWitnesses,
      probe.actorPersona,
      probe.origin,
    )
    deps.onCounter(`${PRE_PROBE_WITNESS}.member_alive.${alive.kind}`)
  } catch {
    deps.onCounter(`${PRE_PROBE_WITNESS}.send_failed`)
  }
}

/** The first configured same-tenant persona that outranks `actor` (the differential peer / privileged owner). */
function outrankingPeerOf(
  deps: RbacArmBrokerDeps,
  actor: string,
  tenant: string,
  outranks: (persona: string, than: string, tenant: string | null) => boolean,
): ProveRbacPersona | undefined {
  return deps.personas.find(
    p =>
      norm(p.id) !== norm(actor) &&
      norm(p.tenant) === norm(tenant) &&
      outranks(p.id, actor, tenant),
  )
}

/** The markup triad's peer + twin reads (an outranking same-tenant persona is the peer); true when both were sent. */
async function sendMarkupTriad(
  deps: RbacArmBrokerDeps,
  alive: RecordedRequestExchange,
  probe: RecordedProveExchange,
  tenant: string,
  outranks: (persona: string, than: string, tenant: string | null) => boolean,
): Promise<boolean> {
  const port = deps.memberAlive
  const peer = outrankingPeerOf(deps, probe.actorPersona, tenant, outranks)
  if (port.kind !== 'bound' || peer === undefined) {
    deps.onCounter(
      `${MARKUP_TRIAD}.${port.kind !== 'bound' ? 'seam_unavailable' : 'no_outranking_peer'}`,
    )
    return false
  }
  const out = await ensureMarkupAliveTriad({
    alive,
    actorCredKey: probe.actorPersona,
    peerCredKey: peer.id,
    budget: { timeoutMs: port.budgetMs() },
    send: port.send,
  })
  if (out.kind !== 'sent') {
    deps.onCounter(`${MARKUP_TRIAD}.${out.kind === 'unavailable' ? out.reason : out.kind}`)
    return false
  }
  deps.onCounter('coding_prove.rbac.markup_alive_triad_sent')
  return true
}

/** The resolved premise merged into ONE fact-log-ordered kernel transcript (an unsequenced hop fails closed). */
function bindLivePremise(
  deps: RbacArmBrokerDeps,
  resolved: DynamicPremiseOutcome,
  exchanges: readonly RecordedProveExchange[],
  ledger: NonNullable<ReturnType<typeof ledgerWitnessesOf>>,
): RbacLivePremise {
  if (resolved.premise === null) return { kind: 'unbound', transcriptMiss: '' }
  const merge = mergeRbacWitnessTranscript(
    resolved.injectedExchanges,
    exchanges,
    deps.factLogSeqOf,
    ledger.dispatchOrderOf,
    deps,
  )
  if (merge.kind !== 'merged') {
    deps.onCounter(`coding_prove.rbac.live_denial_transcript_${merge.kind}`)
    return {
      kind: 'unbound',
      transcriptMiss: ` live_witness_transcript=${merge.kind} exchange=${merge.exchangeId}`,
    }
  }
  deps.onCounter(LIVE_DENIAL_WITNESS_RECORDED)
  deps.onCounter(`coding_prove.rbac.live_denial_alive.${resolved.aliveSource}`)
  if (merge.inRound > 0) deps.onCounter('coding_prove.rbac.live_denial_witness_in_round')
  return { kind: 'bound', premise: resolved.premise, merged: merge }
}

/** Outcome of the one non-adaptive soft-200 corroboration read. */
type SoftDenialCorroboration =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'skipped'; readonly reason: 'already_corroborated' | 'no_owner_route' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

const corroborationLabel = (c: SoftDenialCorroboration): string =>
  c.kind === 'skipped' ? c.reason : c.kind

/** The pathname of a recorded `pathAndQuery` (cut at the first `?` or `#`). */
function pathOf(pathAndQuery: string): string {
  const cuts = [pathAndQuery.indexOf('?'), pathAndQuery.indexOf('#')].filter(i => i >= 0)
  return cuts.length === 0 ? pathAndQuery : pathAndQuery.slice(0, Math.min(...cuts))
}

const opKeyOf = (method: string, pathAndQuery: string): string =>
  canonicalLeadOperationKey(method, pathOf(pathAndQuery))

const setsCookie = (ex: RecordedRequestExchange): boolean =>
  (ex.setCookies?.length ?? 0) > 0 ||
  Object.keys(ex.responseHeaders ?? {}).some(k => k.toLowerCase() === 'set-cookie')

/**
 * DJ-VIS S3 non-adaptive single-candidate soft-200 corroboration: when the resolver's only gap is a soft-200 template
 * seen on ONE operation, send ONE `GET` as the probe persona on a second operation an outranking same-tenant owner was
 * already served `200` on (the ledger's recorded owner reads). The route is fixed before any response is seen: the
 * lexicographically first eligible owner path (safe `GET`, `200`, no `Set-Cookie`, an operation distinct from the
 * probe's and from every operation the probe persona already holds a ledger receipt on), never chosen by skeleton.
 * At most one answered send per `(origin, member)` per run, on the held `EXCLUSIVE_PROVE` seam under its registered budget.
 * Only sends: the untouched kernel's `>= 2` operation-distinct soft-denial rule judges the refreshed ledger.
 */
export async function corroborateSingleSoftDenial(input: {
  readonly attempts: RoleWitnessAttempts
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly probe: Pick<RecordedProveExchange, 'origin' | 'method' | 'path' | 'actorPersona'>
  readonly tenant: string
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}): Promise<SoftDenialCorroboration> {
  const { port, probe, tenant } = input
  const member = norm(probe.actorPersona)
  const pairKey = JSON.stringify([norm(probe.origin), member])
  if (input.attempts.corroborated.has(pairKey))
    return { kind: 'skipped', reason: 'already_corroborated' }
  const held = new Set([
    opKeyOf(probe.method, probe.path),
    ...input.witnesses
      .filter(w => norm(w.memberExchange.persona) === member)
      .map(w => opKeyOf(w.memberExchange.method, w.memberExchange.pathAndQuery)),
  ])
  const route = input.witnesses
    .map(w => w.ownerExchange)
    .filter(
      o =>
        o.method.trim().toUpperCase() === 'GET' &&
        o.status === 200 &&
        !setsCookie(o) &&
        norm(o.persona) !== member &&
        input.outranks(o.persona ?? '', probe.actorPersona, tenant) &&
        !held.has(opKeyOf('GET', o.pathAndQuery)),
    )
    .map(o => o.pathAndQuery)
    .sort()[0]
  if (route === undefined) return { kind: 'skipped', reason: 'no_owner_route' }
  input.attempts.corroborated.add(pairKey)
  return releaseUnlessSent(
    () => void input.attempts.corroborated.delete(pairKey),
    () =>
      sendWithinBudget(
        port.send,
        brokeredReadRequest({
          origin: probe.origin,
          pathAndQuery: route,
          framingHeaders: NO_FRAMING_HEADERS,
          credKey: probe.actorPersona,
          timeoutMs: port.budgetMs(),
        }),
      ),
  )
}

/* Pre-probe witness pairs. */

/** The two structural candidates a pair of reads can witness (never a search over owner `2xx` routes). */
type WitnessPairShape = 'same_handler_read_framing' | 'parent_collection_read'

const pairCounterOf = (shape: WitnessPairShape): string =>
  `coding_prove.auto_armer.${shape === 'parent_collection_read' ? 'rbac_parent_witness' : 'rbac_witness'}`

type PairNotArmedReason =
  | 'premise_resolved'
  | 'not_read_framing_gap'
  | 'not_parent_collection_gap'
  | 'probe_not_get'
  | 'cookie_mutating_read'
  | 'no_framing_extension'
  | 'no_concrete_id_leaf'
  | 'already_witnessed'
  | 'already_attempted'
  | 'no_outranking_owner'
  | 'seam_unavailable'
  | 'invalid_budget'

type WitnessPairOutcome =
  | {
      readonly kind: 'brokered'
      readonly shape: WitnessPairShape
      readonly ownerExchangeId: string
      readonly memberExchangeId: string
      readonly memberStatus: number
    }
  | { readonly kind: 'not_armed'; readonly reason: PairNotArmedReason }
  | { readonly kind: 'owner_not_served'; readonly status: number }
  | { readonly kind: 'owner_cookie_mutating'; readonly ownerExchangeId: string }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

const pairNotArmed = (reason: PairNotArmedReason) => ({ kind: 'not_armed', reason }) as const

/** Every pair outcome is counted (`<shape counter>_brokered` when sent). */
function countPair(
  shape: WitnessPairShape,
  out: WitnessPairOutcome,
  onCounter: (name: string) => void,
): WitnessPairOutcome {
  const root = pairCounterOf(shape)
  if (out.kind === 'brokered') onCounter(`${root}_brokered`)
  else onCounter(`${root}.${out.kind === 'not_armed' ? out.reason : out.kind}`)
  return out
}

/** What a pair's sends read (a write probe not yet on the wire has no response). */
interface WitnessPairInput {
  readonly probe: Pick<RecordedProveExchange, 'origin' | 'pathAndQuery' | 'actorPersona'>
  /** An outranking same-tenant persona of the probe principal, else `null`. */
  readonly ownerCredKey: string | null
  /** The primary ids the probe's origin served this run: they name an item whose id has no id shape. */
  readonly observedIdsOf: () => ReadonlySet<ObservedPrimaryId>
  /** What the run's witness reads already spent. */
  readonly attempts: RoleWitnessAttempts
  readonly port: RbacMemberAlivePort
  readonly onCounter: (name: string) => void
}

/** A pair that arms the NEXT round: the settled probe and the resolver's verdict on this round's ledger. */
export interface NextRoundPairInput extends WitnessPairInput {
  readonly probe: Pick<
    RecordedProveExchange,
    'origin' | 'method' | 'pathAndQuery' | 'actorPersona' | 'status' | 'responseHeaders'
  >
  readonly unresolved: DynamicPremiseUnresolvedReason | null
  /** The ledger witnesses of the probe's origin + tenant. */
  readonly witnesses: readonly LiveDynamicDenialWitness[]
}

/**
 * The resolver gaps a brokered same-handler denial can close: no witness at all, or none on the probe's handler, and
 * (F2) for a probe whose framing carries a query pair, any dominance-pair miss (`dominancePairScopeOf`: no pair for the
 * probe persona, or none on an ancestor-prefix read), which the probe's own handler at its base framing can close.
 */
function isReadFramingGap(reason: DynamicPremiseUnresolvedReason, pathAndQuery: string): boolean {
  if (reason === 'no_denial_witnesses' || reason === 'read_premise_no_same_handler_denial')
    return true
  return framingWitnessTarget(pathAndQuery) !== null && dominancePairScopeOf(reason) !== null
}

/** The resolver gaps a parent-collection witness pair can close (no pair at all, none for the persona, none on-prefix). */
const isParentCollectionGap = (reason: DynamicPremiseUnresolvedReason): boolean =>
  reason === 'sibling_path_not_prefix' ||
  reason === 'no_denial_witnesses' ||
  reason === 'no_witness_for_probe_persona'

/** Claims `key` on `spent`; `false` when it was already claimed. */
function claim(spent: Set<string>, key: string): boolean {
  if (spent.has(key)) return false
  spent.add(key)
  return true
}

function normOrigin(s: string): string {
  const n = norm(s)
  let end = n.length
  while (end > 0 && n.charCodeAt(end - 1) === 0x2f) end--
  return n.slice(0, end)
}

/** What one `Set-Cookie` line does: names no cookie, clears it (RFC 6265 deletion) or stores a live value. */
function cookieIssueOf(line: string, nowMs: number): SetCookieIssue<boolean> {
  const cookie = setCookieAttributes(line)
  if (cookie === null) return { kind: 'nameless' }
  const expiresAt = setCookieExpiresAt(cookie, nowMs)
  return cookie.value === '' || (expiresAt !== undefined && expiresAt <= nowMs)
    ? { kind: 'dropped', name: cookie.name }
    : { kind: 'stored', name: cookie.name, value: true }
}

/**
 * The response may have ended or replaced the session it was read under: `Clear-Site-Data` clears cookies, a
 * `Set-Cookie` arrived outside a 2xx (a re-auth / sign-out hop), or some reading of one clears a cookie or names none.
 * A 2xx whose every line stores a live value is a rotation the sending principal's own session jar adopts, never a
 * mutation (names are never read); the kernel judges the recorded reads' credential custody either way.
 */
function mutatesSession(ex: {
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>> | undefined
  readonly setCookies?: readonly string[] | undefined
}): boolean {
  if (clearSiteDataCookieDirective(ex.responseHeaders) !== null) return true
  const headers = [headerCI(ex.responseHeaders, 'set-cookie'), ...(ex.setCookies ?? [])]
  const entries = headers.flatMap(setCookieEntries)
  if (entries.length === 0) return false
  if (ex.status < 200 || ex.status >= 300) return true
  const nowMs = Date.now()
  return entries.some(segments => {
    const stored = foldSetCookieEntry(
      segments,
      l => cookieIssueOf(l, nowMs),
      (a, b) => a && b,
      false,
    )
    return stored.size === 0 || [...stored.values()].includes(false)
  })
}

/** `W`: the probe's base path when its framing carries >= 1 query pair, else `null` (nothing to strictly extend). */
function framingWitnessTarget(pathAndQuery: string): string | null {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  if (at < 0 || [...new URLSearchParams(wire.slice(at + 1))].length === 0) return null
  const base = wire.slice(0, at)
  return base.startsWith('/') ? base : null
}

/** `target` is already witnessed for the probe persona by a ledger `GET` pair of an admitted kind. */
const pairWitnessed = (
  input: NextRoundPairInput,
  target: string,
  admits: (w: LiveDynamicDenialWitness) => boolean,
): boolean =>
  input.witnesses.some(
    w =>
      admits(w) &&
      normOrigin(w.origin) === normOrigin(input.probe.origin) &&
      w.method.trim().toUpperCase() === 'GET' &&
      w.pathAndQuery === target &&
      norm(w.memberExchange.persona) === norm(input.probe.actorPersona),
  )

/**
 * C105 W0: broker the pre-probe denial witness `W` of the ONE kernel-bindable read shape, `same_handler_read_framing`
 * (`intra-tenant-rbac-read-premise.ts`), when the resolver names it missing: an outranking same-tenant owner's 2xx and
 * the probe principal's denial on the probe's own handler in a framing the probe strictly extends. `W` is the probe's
 * exact base path with its query dropped. GET probes only; a session-mutating read (`mutatesSession`) is never armed
 * further; at most once per run. The pair arms the agent's NEXT proof round only: it never re-resolves this one.
 */
export async function ensurePreProbeRoleWitness(
  input: NextRoundPairInput,
): Promise<WitnessPairOutcome> {
  const shape = 'same_handler_read_framing'
  return countPair(shape, await framingPair(input, shape), input.onCounter)
}

async function framingPair(
  input: NextRoundPairInput,
  shape: WitnessPairShape,
): Promise<WitnessPairOutcome> {
  const { probe, unresolved } = input
  if (unresolved === null) return pairNotArmed('premise_resolved')
  if (!isReadFramingGap(unresolved, probe.pathAndQuery)) return pairNotArmed('not_read_framing_gap')
  if (probe.method.trim().toUpperCase() !== 'GET') return pairNotArmed('probe_not_get')
  if (mutatesSession(probe)) return pairNotArmed('cookie_mutating_read')
  const target = framingWitnessTarget(probe.pathAndQuery)
  if (target === null) return pairNotArmed('no_framing_extension')
  if (pairWitnessed(input, target, w => w.kind === 'operation_denial'))
    return pairNotArmed('already_witnessed')
  return sendWitnessPair(input, shape, target, [input.attempts.pairs])
}

/**
 * F2: broker ONE safe `GET <parentCollection>` witness pair (the segments above the probe's concrete id, scoping query
 * kept) when the resolver names no dominance pair on an ancestor-prefix read; at most once per
 * `(origin, parentPath, member, owner)` per run. The pair only arms the NEXT round's `collection_read_gate` premise (a
 * post-probe witness never re-resolves this round), whose resolver re-checks the listing names the probe's id.
 */
export async function ensureParentCollectionWitness(
  input: NextRoundPairInput,
): Promise<WitnessPairOutcome> {
  const shape = 'parent_collection_read'
  return countPair(shape, await parentPair(input, shape), input.onCounter)
}

/** Counts a collection only a served primary id named (the id-shaped default stays uncounted). */
function countParentVia(
  input: Pick<WitnessPairInput, 'onCounter'>,
  via: Extract<ParentCollectionResolution, { kind: 'collection' }>['via'],
): void {
  if (via === 'observed_primary_id')
    input.onCounter('coding_prove.auto_armer.rbac_parent_collection.observed_primary_id')
}

async function parentPair(
  input: NextRoundPairInput,
  shape: WitnessPairShape,
): Promise<WitnessPairOutcome> {
  const { probe, unresolved } = input
  if (unresolved === null) return pairNotArmed('premise_resolved')
  if (!isParentCollectionGap(unresolved)) return pairNotArmed('not_parent_collection_gap')
  if (mutatesSession(probe)) return pairNotArmed('cookie_mutating_read')
  const parent = idScopedParentCollectionOf(probe.pathAndQuery, input.observedIdsOf)
  if (parent.kind === 'none') return pairNotArmed('no_concrete_id_leaf')
  if (pairWitnessed(input, parent.path, () => true)) return pairNotArmed('already_witnessed')
  countParentVia(input, parent.via)
  return sendWitnessPair(input, shape, parent.path, [input.attempts.pairs])
}

/**
 * Broker a write probe's parent-collection witness pair before the probe reaches the wire. No resolver gap gates it: an
 * earlier round's pair may predate this round's object or sit behind its privileged control, so only a pair adjacent to
 * the probe is free of an intervening write, and it is sent once per round (`roundPairs`). The owner (a role-denial
 * ledger read) is resolved only for a probe that has a parent collection: a probe with nothing to witness reads no ledger.
 */
export async function brokerPreProbeParentWitness(
  input: Omit<WitnessPairInput, 'ownerCredKey'> & {
    readonly ownerCredKeyOf: () => string | null
    /** The pairs this round already sent (`RoundChoreographyState.rolePairs`). */
    readonly roundPairs: Set<string>
  },
): Promise<WitnessPairOutcome> {
  const shape = 'parent_collection_read'
  const parent = idScopedParentCollectionOf(input.probe.pathAndQuery, input.observedIdsOf)
  if (parent.kind === 'none')
    return countPair(shape, pairNotArmed('no_concrete_id_leaf'), input.onCounter)
  countParentVia(input, parent.via)
  const pair = { ...input, ownerCredKey: input.ownerCredKeyOf() }
  // A pre-probe pair also spends the run's one next-round arm: the same round's settlement never re-sends it.
  const out = await sendWitnessPair(pair, shape, parent.path, [
    input.roundPairs,
    input.attempts.pairs,
  ])
  return countPair(shape, out, input.onCounter)
}

/**
 * The pair's sends: the outranking owner's read, then (only once it was served) the probe persona's. The first record of
 * `spends` gates the pair; an unanswered pair releases every claim it made, so a later round sends it again.
 */
async function sendWitnessPair(
  input: WitnessPairInput,
  shape: WitnessPairShape,
  target: string,
  spends: readonly [gate: Set<string>, ...alsoSpent: Set<string>[]],
): Promise<WitnessPairOutcome> {
  const { probe, port, ownerCredKey: owner } = input
  const member = probe.actorPersona
  if (owner === null || norm(owner) === norm(member)) return pairNotArmed('no_outranking_owner')
  if (port.kind !== 'bound') return pairNotArmed('seam_unavailable')
  const timeoutMs = port.budgetMs()
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return pairNotArmed('invalid_budget')
  const key = JSON.stringify([shape, normOrigin(probe.origin), target, norm(member), norm(owner)])
  if (spends[0].has(key)) return pairNotArmed('already_attempted')
  const claimed = spends.filter(spent => claim(spent, key))
  const read = (credKey: string) =>
    sendWithinBudget(
      port.send,
      brokeredReadRequest({
        origin: probe.origin,
        pathAndQuery: target,
        framingHeaders: NO_FRAMING_HEADERS,
        credKey,
        timeoutMs,
      }),
    )
  return releaseUnlessSent(
    () => claimed.forEach(spent => spent.delete(key)),
    async () => {
      const ownerRead = await read(owner)
      if (ownerRead.kind === 'budget_exhausted') return ownerRead
      const o = ownerRead.exchange
      if (!isHttp2xx(o.status)) return { kind: 'owner_not_served', status: o.status }
      if (mutatesSession(o)) return { kind: 'owner_cookie_mutating', ownerExchangeId: o.exchangeId }
      const memberRead = await read(member)
      if (memberRead.kind === 'budget_exhausted') return memberRead
      return {
        kind: 'brokered',
        shape,
        ownerExchangeId: o.exchangeId,
        memberExchangeId: memberRead.exchange.exchangeId,
        memberStatus: memberRead.exchange.status,
      }
    },
  )
}

/* Dominance pairing and the collection gate. */

/** `sib` is a strict ancestor path prefix of `probe` (the REST sibling tiers' structural precondition). */
export const isStrictAncestorPrefix = (sib: readonly string[], probe: readonly string[]): boolean =>
  sib.length > 0 && sib.length < probe.length && sib.every((s, i) => s === probe[i])

/** Outcome of one dominance-pair brokering pass. */
export type DominancePairOutcome =
  | { readonly kind: 'paired'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'no_candidates' }
  | { readonly kind: 'denied'; readonly sent: number }
  | { readonly kind: 'skipped'; readonly reason: 'seam_unavailable' | 'no_outranking_peer' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const dominancePairLabel = (o: DominancePairOutcome): string =>
  o.kind === 'skipped' ? `skipped.${o.reason}` : o.kind

/** `collection` names the probe's parent collection: exactly one path segment above the probe's own path. */
export function isParentCollection(collection: string, probe: string): boolean {
  const c = pathSegs(collection)
  return isStrictAncestorPrefix(c, pathSegs(probe)) && pathSegs(probe).length === c.length + 1
}

/** The primary ids a recorded listing carries (empty: an empty listing), else `null`: the answer is no listing. */
export const listedIdsOf = (
  ex: Pick<RecordedRequestExchange, 'responseJson' | 'responseBody'>,
): ReadonlySet<string> | null => {
  const { json } = carrierOf(ex.responseJson, ex.responseBody)
  const ids = collectCollectionItemPrimaryIds(json)
  return ids.size > 0 || isEmptyListing(json) ? ids : null
}

/** Why an owner read is replayed: for its outcome alone, or as the parent listing that must carry the probed item. */
export type ReplayPurpose =
  | { readonly kind: 'outcome' }
  | { readonly kind: 'lists_item'; readonly itemId: string }

/** The purpose of replaying `pathAndQuery` for a probe on `probePath`. */
export const replayPurposeOf = (pathAndQuery: string, probePath: string): ReplayPurpose =>
  isParentCollection(pathAndQuery, probePath)
    ? { kind: 'lists_item', itemId: pathSegs(probePath).at(-1) ?? '' }
    : { kind: 'outcome' }

/** A served listing that predates the item, with no send spent on that item yet. */
const mayRefresh = (prior: OwnerReplayRecord, purpose: ReplayPurpose): boolean =>
  purpose.kind === 'lists_item' &&
  prior.listed !== null &&
  !prior.listed.has(purpose.itemId) &&
  !prior.spentOn.has(purpose.itemId)

/** One owner replay through the shared seam: sent, already sent this run, or out of the seam's budget. */
export type OwnerReplaySend =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'already_replayed' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/** A recorded read as it is re-sent: its exact target in the framing it was recorded with. */
export type ReplayableReadTarget = Pick<ReplayHop, 'pathAndQuery' | 'framingHeaders'>

/** One recorded read re-sent as `GET` under `persona` (no redirects, no re-auth, the held exclusive window). */
export const replayRequestOf = (
  port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>,
  origin: string,
  persona: string,
  { pathAndQuery, framingHeaders }: ReplayableReadTarget,
): AliveProbeRequest =>
  brokeredReadRequest({
    origin,
    pathAndQuery,
    framingHeaders,
    credKey: persona,
    timeoutMs: port.budgetMs(),
  })

/** The once-per-run key IS the wire request: derived from the very request object that is sent, never a template. */
const sentRequestKey = (req: AliveProbeRequest): string =>
  JSON.stringify([
    norm(req.origin),
    req.method,
    norm(req.credKey),
    req.pathAndQuery,
    req.framingHeaders.map(([name, value]) => [name.trim().toLowerCase(), value.trim()]).sort(),
  ])

/**
 * Replay a recorded read as `GET` under the outranking `owner`, at most once per exact `(origin, owner, pathAndQuery,
 * framing)` per run (every RBAC owner replay goes through here, so the dedup record is shared across callers), plus one refresh
 * per probed item a served parent listing does not carry yet. An unanswered send spends neither.
 */
export async function replayReadAsOwner(input: {
  readonly attempts: RoleWitnessAttempts
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly origin: string
  readonly owner: string
  readonly read: ReplayableReadTarget
  readonly purpose: ReplayPurpose
}): Promise<OwnerReplaySend> {
  const { port, purpose } = input
  const req = replayRequestOf(port, input.origin, input.owner, input.read)
  const done = input.attempts.ownerReplays
  const key = sentRequestKey(req)
  const prior = done.get(key)
  if (prior !== undefined && !mayRefresh(prior, purpose)) return { kind: 'already_replayed' }
  const record: OwnerReplayRecord = prior ?? { spentOn: new Set(), listed: null }
  done.set(key, record)
  if (purpose.kind === 'lists_item') record.spentOn.add(purpose.itemId)
  const out = await releaseUnlessSent(
    () => {
      if (prior === undefined) done.delete(key)
      else if (purpose.kind === 'lists_item') prior.spentOn.delete(purpose.itemId)
    },
    () => sendWithinBudget(port.send, req),
  )
  if (out.kind === 'sent')
    record.listed = readOutcomeOf(out.exchange) === 'served' ? listedIdsOf(out.exchange) : null
  return out
}

const isSafeRead = (method: string): boolean => {
  const m = method.trim().toUpperCase()
  return m === 'GET' || m === 'HEAD'
}
const sharedPrefix = (a: readonly string[], b: readonly string[]): number => {
  let i = 0
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1
  return i
}

/** A recorded exchange as calibration and replay read it. */
export interface RecordedRead extends RecordedRequestExchange {
  readonly persona: string
  /** The framing a replay carries (`null`: ambiguous, so the read is never replayed; it still calibrates). */
  readonly framingHeaders: FramingHeaderSet | null
}

/**
 * The run's recorded exchanges: the ledger's same-origin transcript, then every round hop it does not hold. A hop in both
 * is read from the ledger, whose request headers are the ones its pairs compare.
 */
export function recordedReadsOf(
  ledgerHops: readonly RecordedRequestExchange[],
  round: readonly RecordedProveExchange[],
): readonly RecordedRead[] {
  const held = new Set(ledgerHops.map(e => e.exchangeId))
  return [
    ...ledgerHops.map(e => ({
      ...e,
      persona: e.persona ?? '',
      framingHeaders: replayFramingOf(e.requestHeaders, 'ledger'),
    })),
    ...round
      .filter(e => !held.has(e.exchangeId))
      .map(e => ({
        exchangeId: e.exchangeId,
        origin: e.origin,
        method: e.method,
        pathAndQuery: e.pathAndQuery,
        persona: e.actorPersona,
        requestHeaders: { ...e.requestHeaders },
        ...(e.requestBody === undefined ? {} : { requestBody: e.requestBody }),
        status: e.status,
        responseHeaders: { ...e.responseHeaders },
        responseBody: e.responseBody,
        timestampMs: e.seq,
        framingHeaders: replayFramingOf(e.requestHeaders, 'round'),
      })),
  ]
}

/** One recorded safe read: what calibration judges, plus the framing its replay carries. */
interface ReadObservation extends CalibrationRead {
  readonly framingHeaders: RecordedRead['framingHeaders']
}

/** The run's recorded safe reads on the probe origin: the ledger's complete same-origin transcript plus the round. */
function observedReads(
  witnesses: ProveRoleWitnessPort,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): ReadObservation[] {
  const transcript = witnesses.kind === 'bound' ? witnesses.sameOriginExchanges(probe.origin) : null
  const ledgerHops = transcript?.kind === 'complete' ? transcript.exchanges : []
  return recordedReadsOf(ledgerHops, exchanges).flatMap(e =>
    norm(e.origin) === norm(probe.origin) && isSafeRead(e.method)
      ? [
          {
            method: e.method,
            pathAndQuery: e.pathAndQuery,
            persona: e.persona,
            outcome: readOutcomeOf(e),
            framingHeaders: e.framingHeaders,
          },
        ]
      : [],
  )
}

/**
 * The probe persona's unpaired denied safe-read requests, one per path template (probe's own path and every template an
 * outranking persona was already served on excluded), closest to the probe's path first, then lexicographic.
 */
function dominanceCandidatesOf(
  reads: readonly ReadObservation[],
  probe: Pick<RecordedProveExchange, 'path' | 'actorPersona'>,
  scope: DominanceCandidateScope,
  outranksProbe: (persona: string) => boolean,
  onCounter: (name: string) => void,
): readonly ReplayableReadTarget[] {
  const member = norm(probe.actorPersona)
  const calibration = calibrateRoleDominance({
    reads: reads.map(r => ({ ...r, persona: norm(r.persona) })),
    probePersona: member,
  })
  for (const c of calibration.values())
    onCounter(`coding_prove.rbac.galois_calibration.${calibrationTag(c)}`)
  const probeTemplate = readTemplateOf(probe.path)
  const served = new Set(
    reads
      .filter(r => r.outcome === 'served' && norm(r.persona) !== member && outranksProbe(r.persona))
      .map(r => readTemplateOf(r.pathAndQuery)),
  )
  const probeSegs = pathSegs(probe.path)
  const inScope = (pq: string): boolean =>
    scope === 'any_template' || isStrictAncestorPrefix(pathSegs(pq), probeSegs)
  const byTemplate = new Map<string, ReplayableReadTarget>()
  for (const r of reads) {
    const t = readTemplateOf(r.pathAndQuery)
    const { pathAndQuery, framingHeaders } = r
    if (
      framingHeaders === null ||
      norm(r.persona) !== member ||
      !inScope(r.pathAndQuery) ||
      r.outcome !== 'refused' ||
      t === probeTemplate ||
      served.has(t) ||
      calibration.get(t)?.kind !== 'calibrated'
    )
      continue
    const kept = byTemplate.get(t)
    // One path refused in several framings: the latest one.
    if (kept === undefined || pathAndQuery <= kept.pathAndQuery)
      byTemplate.set(t, { pathAndQuery, framingHeaders })
  }
  const closeness = (pq: string): number => sharedPrefix(pathSegs(pq), probeSegs)
  return [...byTemplate.values()].sort(
    ({ pathAndQuery: a }, { pathAndQuery: b }) =>
      closeness(b) - closeness(a) || (a < b ? -1 : a > b ? 1 : 0),
  )
}

/** Replay the probe persona's unpaired denied reads as each nominated peer in order until one is served. */
export async function brokerDominancePair(input: {
  readonly attempts: RoleWitnessAttempts
  readonly port: RbacMemberAlivePort
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  /** The nominated replay peers, in try order (`dominanceReplayPeersOf`); empty: none nominated. */
  readonly peers: readonly string[]
  /** Which recorded reads are candidates (`dominancePairScopeOf` of the resolver's miss). */
  readonly scope: DominanceCandidateScope
  readonly outranksProbe: (persona: string) => boolean
  /** Host counter sink (each refused template's Galois calibration is counted). */
  readonly onCounter: (name: string) => void
}): Promise<DominancePairOutcome> {
  const { port, probe, peers } = input
  if (port.kind !== 'bound') return { kind: 'skipped', reason: 'seam_unavailable' }
  if (peers.length === 0) return { kind: 'skipped', reason: 'no_outranking_peer' }
  const candidates = dominanceCandidatesOf(
    observedReads(input.roleWitnesses, probe, input.exchanges),
    probe,
    input.scope,
    input.outranksProbe,
    input.onCounter,
  )
  let sent = 0
  for (const peer of peers)
    for (const read of candidates) {
      const out = await replayReadAsOwner({
        attempts: input.attempts,
        port,
        origin: probe.origin,
        owner: peer,
        read,
        purpose: replayPurposeOf(read.pathAndQuery, probe.path),
      })
      if (out.kind === 'already_replayed') continue
      if (out.kind === 'budget_exhausted') return out
      sent += 1
      if (readOutcomeOf(out.exchange) === 'served')
        return { kind: 'paired', exchange: out.exchange }
    }
  return sent === 0 ? { kind: 'no_candidates' } : { kind: 'denied', sent }
}

/** Outcome of the owner replay of an unpaired same-actor prefix-collection denial. */
export type CollectionGateOwnerReplay =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | {
      readonly kind: 'skipped'
      readonly reason: 'no_unpaired_collection_denial' | 'no_outranking_owner' | 'already_replayed'
    }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const collectionGateReplayLabel = (r: CollectionGateOwnerReplay): string =>
  r.kind === 'skipped' ? r.reason : r.kind

/** What the replay reads of the probe. */
type GateProbe = Pick<RecordedProveExchange, 'exchangeId' | 'origin' | 'path' | 'actorPersona'>

/** One recorded same-origin `GET` the denial scan reads: a round exchange, or a hop of the ledger's same-origin transcript. */
interface CollectionRead extends CalibrationRead {
  readonly exchangeId: string
  readonly origin: string
  readonly framingHeaders: RecordedRead['framingHeaders']
  /** The primary ids the answer lists (`null`: it is no listing). */
  readonly listed: ReadonlySet<string> | null
}

/** An unpaired collection denial; `stale`: an owner was served the same request, on a listing without the probed item. */
interface UnpairedDenial {
  readonly origin: string
  readonly read: ReplayableReadTarget
  readonly stale: boolean
}

/**
 * The latest authz denial of the probe persona on a `GET` of the probe's parent collection (the round's hops outside
 * the ledger first, then the ledger's complete same-origin transcript) that no outranking persona was served on with a listing
 * carrying the probed item (ledger witness, round exchange or transcript hop), else `undefined`.
 */
function unpairedCollectionDenialOf(
  probe: GateProbe,
  reads: readonly CollectionRead[],
  witnesses: readonly LiveDynamicDenialWitness[],
  outranksProbe: (persona: string) => boolean,
): UnpairedDenial | undefined {
  const member = norm(probe.actorPersona)
  const ownerAnswers = (pathAndQuery: string): readonly (ReadonlySet<string> | null)[] => [
    ...witnesses
      .filter(w => norm(w.memberExchange.persona) === member && w.pathAndQuery === pathAndQuery)
      .map(w => listedIdsOf(w.ownerExchange)),
    ...reads
      .filter(
        e => e.pathAndQuery === pathAndQuery && e.outcome === 'served' && outranksProbe(e.persona),
      )
      .map(e => e.listed),
  ]
  const served = (pathAndQuery: string): boolean => {
    const purpose = replayPurposeOf(pathAndQuery, probe.path)
    const answers = ownerAnswers(pathAndQuery)
    const listings = answers.filter(ids => ids !== null)
    // Only a listing goes stale: an entity read never lists the item, so no refresh could ever bind it.
    if (purpose.kind === 'outcome' || listings.length === 0) return answers.length > 0
    return listings.some(ids => ids.has(purpose.itemId))
  }
  const read = reads.findLast(
    e =>
      e.exchangeId !== probe.exchangeId &&
      norm(e.persona) === member &&
      e.outcome === 'refused' &&
      e.framingHeaders !== null &&
      isParentCollection(e.pathAndQuery, probe.path) &&
      !served(e.pathAndQuery),
  )
  if (read === undefined || read.framingHeaders === null) return undefined
  const { origin, pathAndQuery, framingHeaders } = read
  return {
    origin,
    read: { pathAndQuery, framingHeaders },
    stale: ownerAnswers(pathAndQuery).length > 0,
  }
}

/**
 * Replay the unpaired prefix-collection denial's exact request as each nominated same-tenant replay peer
 * (`dominanceReplayPeersOf`) in order, until one is served (each exact request at most once per run and probed item).
 */
export async function replayCollectionGateOwner(input: {
  /** Shared with every other owner replay ({@link replayReadAsOwner} sends each exact request once per run). */
  readonly attempts: RoleWitnessAttempts
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly probe: GateProbe
  /** The probe principal's tenant (the settlement's resolved tenant: replay peers are same-tenant). */
  readonly tenant: string
  readonly exchanges: readonly RecordedProveExchange[]
  /** The ledger's complete same-origin transcript of the probe origin (`[]`: truncated or none). */
  readonly transcript: readonly RecordedRequestExchange[]
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly personas: readonly ReplayPeerPersona[]
  /** The probe persona's configured facts (its declared rank orders the nomination). */
  readonly actor: ReplayPeerPersona
  readonly outranksProbe: (persona: string) => boolean
}): Promise<CollectionGateOwnerReplay> {
  const { port, probe } = input
  const reads: CollectionRead[] = recordedReadsOf(input.transcript, input.exchanges)
    .filter(e => norm(e.origin) === norm(probe.origin) && e.method.toUpperCase() === 'GET')
    .map(e => ({ ...e, outcome: readOutcomeOf(e), listed: listedIdsOf(e) }))
  const denial = unpairedCollectionDenialOf(probe, reads, input.witnesses, input.outranksProbe)
  if (denial === undefined) return { kind: 'skipped', reason: 'no_unpaired_collection_denial' }
  const peers = dominanceReplayPeersOf({
    personas: input.personas,
    actor: input.actor,
    tenant: input.tenant,
    outranksProbe: input.outranksProbe,
  })
  if (peers.length === 0) return { kind: 'skipped', reason: 'no_outranking_owner' }
  const { origin, read } = denial
  const purpose = replayPurposeOf(read.pathAndQuery, probe.path)
  let last: CollectionGateOwnerReplay = { kind: 'skipped', reason: 'already_replayed' }
  for (const peer of peers) {
    const out = await replayReadAsOwner({
      attempts: input.attempts,
      port,
      origin,
      owner: peer.id,
      read,
      purpose,
    })
    if (out.kind === 'already_replayed') continue
    if (out.kind === 'budget_exhausted') return out
    last = out
    if (readOutcomeOf(out.exchange) !== 'served') continue
    const carries =
      purpose.kind === 'lists_item' && listedIdsOf(out.exchange)?.has(purpose.itemId) === true
    if (!denial.stale || !carries) return out
    const reDenial = await sendWithinBudget(
      port.send,
      replayRequestOf(port, origin, probe.actorPersona, read),
    )
    return reDenial.kind === 'budget_exhausted' ? reDenial : out
  }
  return last
}

/* Field mask. */

const PRE_PROBE = 'coding_prove.rbac.field_mask_pre_probe'
const READBACK = 'coding_prove.rbac.field_mask_readback'

type Target = Pick<RecordedProveExchange, 'origin' | 'pathAndQuery'>
const readsTarget = (e: RecordedProveExchange, t: Target): boolean =>
  e.method.toUpperCase() === 'GET' &&
  isHttp2xx(e.status) &&
  norm(e.origin) === norm(t.origin) &&
  e.pathAndQuery === t.pathAndQuery

/** One `GET` of `target` as `credKey` on the round's own dispatch (`null`: no seam, no budget left). */
async function readAs(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive'>,
  target: Target,
  credKey: string,
) {
  const port = deps.memberAlive
  if (port.kind !== 'bound') return null
  const timeoutMs = port.budgetMs()
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return null
  const out = await sendWithinBudget(
    port.send,
    brokeredReadRequest({
      origin: target.origin,
      pathAndQuery: target.pathAndQuery,
      framingHeaders: NO_FRAMING_HEADERS,
      credKey,
      timeoutMs,
    }),
  )
  return out.kind === 'sent' ? out.exchange : null
}

/** A marker write probe about to reach the wire. */
export interface FieldMaskProbe extends Target {
  readonly actorPersona: string
  readonly requestBody: string | undefined
  /** The round's host-minted marker (`null`: none minted, so no field mask can bind). */
  readonly marker: string | null
}

/**
 * The round's `mutationCanary` plaintext the probe's resolved wire body actually carries. A round may mint a control
 * marker beside the probe's own: exactly one mint in the body selects it; none or several (ambiguous) is `null`.
 */
export function probeMutationMarkerOf(
  canaries: readonly { readonly kind: string; readonly plaintext: string }[],
  body: string | undefined,
): string | null {
  if (body === undefined) return null
  const carried = new Set(
    canaries
      .filter(c => c.kind === 'mutationCanary' && c.plaintext !== '' && body.includes(c.plaintext))
      .map(c => c.plaintext),
  )
  const [only] = carried
  return carried.size === 1 && only !== undefined ? only : null
}

/** The record id and marked field of a marker write on one item, else `null`. */
function markedItemOf(
  probe: FieldMaskProbe,
): { readonly id: string; readonly field: string; readonly marker: string } | null {
  const id = itemLeafIdOf(probe.pathAndQuery)
  const { marker } = probe
  const field = marker === null ? null : markedFieldOf(tryParseJson(probe.requestBody), marker)
  return id === null || field === null || marker === null ? null : { id, field, marker }
}

/**
 * A marker write on an item whose prober no recorded role denial names yet. The kernel ranks the two roles, and the host
 * attests the prober's custody, only from such a denial, so a field mask without one can never bind.
 */
function lacksRoleDenial(
  deps: Pick<RbacArmBrokerDeps, 'personaInfoOf' | 'roleWitnesses'>,
  probe: FieldMaskProbe,
): boolean {
  const { tenant } = deps.personaInfoOf(probe.actorPersona)
  const port = deps.roleWitnesses
  if (markedItemOf(probe) === null || tenant === null || port.kind !== 'bound') return false
  return !port
    .witnesses({ origin: probe.origin, tenant, memberCredKey: probe.actorPersona })
    .some(w => isRoleDenialWitness(w) && w.softCorroboration === undefined)
}

type PreProbeOutcome =
  | 'not_marker_item_write'
  | 'no_privileged_peer'
  | 'privileged_unexposed'
  | 'actor_not_masked'
  | 'armed'

/**
 * Broker a non-`DELETE` REST write probe's field-mask reads. A failed send is counted and never blocks the probe: the
 * kernel judges a missing arm fail-closed.
 */
async function brokerPreProbeFieldMaskReads(
  deps: PreProbeWitnessDeps,
  probe: FieldMaskProbe,
  round: readonly RecordedProveExchange[],
): Promise<void> {
  try {
    deps.onCounter(`${PRE_PROBE}.${await sendPreProbeReads(deps, probe, round)}`)
  } catch {
    deps.onCounter(`${PRE_PROBE}.send_failed`)
  }
}

async function sendPreProbeReads(
  deps: PreProbeWitnessDeps,
  probe: FieldMaskProbe,
  round: readonly RecordedProveExchange[],
): Promise<PreProbeOutcome> {
  const actor = deps.personaInfoOf(probe.actorPersona)
  const item = markedItemOf(probe)
  // Without a bound ledger no premise could name the prober's custody, so nothing is sent.
  if (item === null || actor.tenant === null || deps.roleWitnesses.kind !== 'bound')
    return 'not_marker_item_write'
  const { id, field, marker } = item
  const { tenant } = actor
  const lastWrite = round.findLastIndex(e => !decodedRequestOf(e).isReadOperation)
  const fresh = round.slice(lastWrite + 1)
  const jsonAs = async (persona: string): Promise<unknown> => {
    const held = fresh.findLast(
      e => norm(e.actorPersona) === norm(persona) && readsTarget(e, probe),
    )
    const ex = held ?? (await readAs(deps, probe, persona))
    return ex !== null && isHttp2xx(ex.status) ? tryParseJson(ex.responseBody) : undefined
  }
  const { outranks } = settlementPersonaOrder(deps)
  // The persona that already acted on this record (the round's privileged control) reads it first.
  const acted = new Set(
    round.filter(e => e.pathAndQuery === probe.pathAndQuery).map(e => norm(e.actorPersona)),
  )
  const peers = dominanceReplayPeersOf({
    personas: deps.personas,
    actor,
    tenant,
    outranksProbe: persona => outranks(persona, probe.actorPersona, tenant),
  })
    .filter(p => norm(p.tenant) === norm(tenant))
    .sort((a, b) => Number(acted.has(norm(b.id))) - Number(acted.has(norm(a.id))))
  if (peers.length === 0) return 'no_privileged_peer'
  let privileged: unknown
  for (const peer of peers) {
    privileged = await jsonAs(peer.id)
    if (exposesField(privileged, field, id)) break
  }
  if (!exposesField(privileged, field, id)) return 'privileged_unexposed'
  if (fieldMaskMiss(privileged, await jsonAs(probe.actorPersona), field, id, marker) !== null)
    return 'actor_not_masked'
  const self = deps.roleWitnesses.aliveProbeTarget(probe.actorPersona, probe.origin)
  const alive =
    self !== null &&
    round.some(
      e =>
        norm(e.actorPersona) === norm(probe.actorPersona) &&
        readsTarget(e, { origin: probe.origin, pathAndQuery: self }),
    )
  if (!alive) {
    const sent = await probeMemberAlive(
      deps.memberAlive,
      deps.roleWitnesses,
      probe.actorPersona,
      probe.origin,
    )
    deps.onCounter(`${PRE_PROBE}.member_alive.${sent.kind}`)
  }
  return 'armed'
}

/**
 * The `write_field_mask` premise of the recorded round, with the ledger denial pair that orders the two roles on the wire
 * (the kernel ranks roles from recorded traffic only) and attests the prober's custody. `null` witness: no pre-probe
 * role denial names the prober.
 */
export function resolveRoundFieldMask(input: {
  readonly deps: Pick<RbacArmBrokerDeps, 'factLogSeqOf'>
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  readonly tenant: string
  readonly marker: string | null
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly transcript: SameOriginTranscript
  readonly outranksProbe: (persona: string) => boolean
}): {
  readonly outcome: WriteFieldMaskOutcome
  readonly witness: LiveDynamicDenialWitness | null
} {
  const { probe, deps } = input
  const own = witnessesBeforeProbe(input.witnesses, probe.exchangeId, deps.factLogSeqOf).filter(
    w =>
      isRoleDenialWitness(w) &&
      w.softCorroboration === undefined &&
      norm(w.memberExchange.persona) === norm(probe.actorPersona) &&
      input.outranksProbe(w.ownerExchange.persona ?? ''),
  )
  const outcome = resolveWriteFieldMaskPremise({
    probe: toRbacExchange(probe),
    operationKey: decodedRequestOf(probe).operationKey,
    round: input.exchanges.map(e => toRbacExchange(e)),
    mutationMarker: input.marker,
    actorCustody: own.at(-1)?.memberCustody ?? [],
    attestedAuthHeaders: [...new Set(own.flatMap(w => w.attestedAuthHeaders))].sort(),
    outranksProbe: input.outranksProbe,
    tenant: input.tenant,
    transcript: input.transcript,
  })
  if (outcome.kind !== 'bound') return { outcome, witness: null }
  const reader = input.exchanges.find(e => e.exchangeId === outcome.premise.privReadId)
  const sameReader = own.findLast(w => norm(w.ownerExchange.persona) === norm(reader?.actorPersona))
  return { outcome, witness: sameReader ?? own.at(-1) ?? null }
}

/** The before / after reads the kernel's readback judges: the round's own tagged pair, or a field mask's exact pair. */
export type RbacReadbackArms =
  | { readonly kind: 'tagged' }
  | {
      readonly kind: 'field_mask'
      readonly before: RecordedProveExchange
      readonly after: RecordedProveExchange
    }

/**
 * A bound field mask's readback pair: the first privileged persona holding a whole read of the exact target on both sides
 * of the probe, else the premise's own privileged reader, whose after read is sent now. A redacted mask (the actor's read
 * holds a non-null `F` string) also needs the prober's own read of the target after the probe, sent unless recorded.
 */
export async function fieldMaskReadbackOf(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive' | 'onCounter'>,
  premise: IntraTenantRbacInput['premise'],
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  outranksProbe: (persona: string) => boolean,
): Promise<RbacReadbackArms> {
  if (premise?.kind !== 'write_field_mask') return { kind: 'tagged' }
  await ensureActorAfterRead(deps, premise, probe, exchanges)
  const reads = exchanges.filter(
    e =>
      readsTarget(e, probe) && e.actorTenant === probe.actorTenant && outranksProbe(e.actorPersona),
  )
  const beforeOf = (persona: string) =>
    reads.findLast(e => e.seq < probe.seq && norm(e.actorPersona) === norm(persona))
  for (const after of reads.filter(e => e.seq > probe.seq)) {
    const before = beforeOf(after.actorPersona)
    if (before === undefined) continue
    deps.onCounter(`${READBACK}.recorded`)
    return { kind: 'field_mask', before, after }
  }
  const before = exchanges.find(e => e.exchangeId === premise.privReadId)
  const sent = before ? await readAs(deps, probe, before.actorPersona) : null
  const after = exchanges.find(e => e.exchangeId === sent?.exchangeId)
  deps.onCounter(`${READBACK}.${after ? 'brokered' : 'unavailable'}`)
  return before && after ? { kind: 'field_mask', before, after } : { kind: 'tagged' }
}

/** The prober's post-probe read of the target behind a redacted mask (the kernel's `actorHidesMarker` witness). */
async function ensureActorAfterRead(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive' | 'onCounter'>,
  premise: Extract<IntraTenantRbacInput['premise'], { kind: 'write_field_mask' }>,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): Promise<void> {
  const mine = exchanges.find(e => e.exchangeId === premise.actorReadId)
  const id = itemLeafIdOf(probe.pathAndQuery)
  if (mine === undefined || id === null) return
  if (!redactsField(tryParseJson(mine.responseBody), premise.field, id)) return
  const actor = norm(probe.actorPersona)
  if (
    exchanges.some(
      e => e.seq > probe.seq && norm(e.actorPersona) === actor && readsTarget(e, probe),
    )
  ) {
    deps.onCounter(`${READBACK}.actor_after.recorded`)
    return
  }
  const sent = await readAs(deps, probe, probe.actorPersona)
  deps.onCounter(`${READBACK}.actor_after.${sent ? 'brokered' : 'unavailable'}`)
}

/* Alive reads. */

/** The caller's registered per-probe wall-clock budget (operator / `run-safety-budgets.ts`; never invented here). */
export interface AliveProbeBudget {
  readonly timeoutMs: number
}

/** One host-brokered `memberAlive` read of `credKey` on `origin` (nothing is sent without a bound seam + ledger). */
export async function probeMemberAlive(
  port: RbacMemberAlivePort,
  roleWitnessPort: ProveRoleWitnessPort,
  credKey: string,
  origin: string,
): Promise<MemberAliveOutcome | { readonly kind: 'seam_unavailable'; readonly reason: string }> {
  if (port.kind === 'unavailable') return { kind: 'seam_unavailable', reason: port.reason }
  return ensureMemberAlive({
    roleWitnessPort,
    credKey,
    origin,
    budget: { timeoutMs: port.budgetMs() },
    send: port.send,
  })
}

/**
 * Send one `memberAlive` read for `(credKey, origin)` under `budget`. The ledger names the target (its custody-anchored,
 * already-observed id-free self read for that principal), else the principal's own latest one stands in; no target, no ledger or a non-positive budget sends nothing.
 * The planned denial replays ride the same send, so one deadline bounds the whole completion.
 */
export async function ensureMemberAlive(input: {
  readonly roleWitnessPort: ProveRoleWitnessPort
  readonly credKey: string
  readonly origin: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<MemberAliveOutcome> {
  const { roleWitnessPort: port, credKey, origin, budget } = input
  if (port.kind !== 'bound') return { kind: 'unavailable', reason: 'no_live_role_denial_ledger' }
  if (!Number.isFinite(budget.timeoutMs) || budget.timeoutMs <= 0)
    return { kind: 'unavailable', reason: 'invalid_budget' }
  const self = selfReadOf(port, credKey, origin)
  if (self.kind === 'transcript_truncated')
    return { kind: 'unavailable', reason: 'alive_transcript_truncated' }
  if (self.kind === 'none_recorded') return { kind: 'unavailable', reason: 'no_alive_probe_target' }
  const req: AliveProbeRequest = {
    ...brokeredReadRequest({ ...self.read, origin, credKey, timeoutMs: budget.timeoutMs }),
    completion: planDenialReplays(port, credKey, origin),
  }
  const sent = await sendWithinBudget(input.send, req)
  if (sent.kind === 'budget_exhausted') return sent
  const ex = sent.exchange
  return isHttp2xx(ex.status)
    ? { kind: 'alive', exchange: ex }
    : { kind: 'not_alive', status: ex.status, exchangeId: ex.exchangeId }
}

/** Outcome of a read premise's post-probe re-denial when the principal has no self read to lead it. */
export type DenialCompletionOutcome =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'no_denial_to_replay' }
  | { readonly kind: 'invalid_budget' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * The planned denial replays of `credKey` on `origin` without a leading alive read: the first replay leads the one send,
 * the rest ride as its completion under the same deadline. A read premise's re-denial needs no liveness, so a principal
 * with no self read still gets it. Only re-sends this principal's own refused reads; one served now binds no premise.
 */
export async function ensureDenialCompletion(input: {
  readonly roleWitnessPort: Extract<ProveRoleWitnessPort, { kind: 'bound' }>
  readonly credKey: string
  readonly origin: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<DenialCompletionOutcome> {
  const { credKey, origin } = input
  const { timeoutMs } = input.budget
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return { kind: 'invalid_budget' }
  const [replay, ...completion] = planDenialReplays(input.roleWitnessPort, credKey, origin)
  if (replay === undefined) return { kind: 'no_denial_to_replay' }
  const { method, pathAndQuery, framingHeaders, body } = replay
  return sendWithinBudget(input.send, {
    ...brokeredReadRequest({ origin, pathAndQuery, framingHeaders, credKey, timeoutMs }),
    method,
    body,
    lead: { kind: 'denial_replay', replay },
    completion,
  })
}

/** Outcome of the C93 M4 markup `memberAlive` triad's two extra reads (the alive read itself is the first). */
export type MarkupAliveTriadOutcome =
  | { readonly kind: 'sent'; readonly exchanges: readonly RecordedRequestExchange[] }
  | { readonly kind: 'unavailable'; readonly reason: 'invalid_budget' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * C93 M4 custody-anchored 3-read SSR liveness: an id-free markup `memberAlive` anchors only as a differential, stable
 * leaf (`markupAliveSelf`), which needs a same-page read by a distinct same-tenant principal (`peer`) and a second read
 * by the alive principal itself. Both go out on the alive read's exact request shape (same origin + path, no redirects,
 * no auto re-auth, inside the held `EXCLUSIVE_PROVE` window), peer first, under one registered budget each; nothing is
 * replayed. The resolver re-derives the anchor from the recorded reads; this only sends them.
 */
export async function ensureMarkupAliveTriad(input: {
  readonly alive: Pick<RecordedRequestExchange, 'origin' | 'pathAndQuery' | 'requestHeaders'>
  readonly actorCredKey: string
  readonly peerCredKey: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<MarkupAliveTriadOutcome> {
  const { budget } = input
  if (!Number.isFinite(budget.timeoutMs) || budget.timeoutMs <= 0)
    return { kind: 'unavailable', reason: 'invalid_budget' }
  const framingHeaders = replayFramingOf(input.alive.requestHeaders, 'ledger') ?? NO_FRAMING_HEADERS
  const sent: RecordedRequestExchange[] = []
  for (const credKey of [input.peerCredKey, input.actorCredKey]) {
    const out = await sendWithinBudget(
      input.send,
      brokeredReadRequest({
        origin: input.alive.origin,
        pathAndQuery: input.alive.pathAndQuery,
        framingHeaders,
        credKey,
        timeoutMs: budget.timeoutMs,
      }),
    )
    if (out.kind === 'budget_exhausted') return out
    sent.push(out.exchange)
  }
  return { kind: 'sent', exchanges: sent }
}

/* Transcript merge. */

const UNSTAMPED: HostOrderFields = Object.freeze({ sentOrder: null, doneOrder: null })

type RbacTranscriptMerge =
  | {
      readonly kind: 'merged'
      /** exchange id -> kernel `seq` (merged fact-log position) for every round + injected exchange. */
      readonly seqOf: ReadonlyMap<string, number>
      /** Injected witnesses the round does not already carry, as kernel exchanges. */
      readonly injected: readonly IntraTenantRbacExchange[]
      /** Witness hops the round already carried under the same fact-log id (kept as the round's own copy). */
      readonly inRound: number
      /** Shift of the round's host stamps past every pre-round witness span (`afterPreRound`). */
      readonly roundShift: number
    }
  | { readonly kind: 'unsequenced' | 'seq_collision'; readonly exchangeId: string }

/**
 * The kernel target of an injected witness in the round's own H0b view (`toRbacExchange`): bare pathname + `query`
 * record, or the lossless raw wire query in `path` (plus the last-value record) when a key repeats.
 */
function kernelTargetOf(pathAndQuery: string): Pick<IntraTenantRbacExchange, 'path' | 'query'> {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const pairs = queryPairsOfPathAndQuery(wire)
  if (pairs.length === 0) return { path: wire.split('?', 1)[0] ?? wire }
  const query = Object.fromEntries(pairs)
  const repeated = new Set(pairs.map(([k]) => k)).size !== pairs.length
  return { path: repeated ? wire : (wire.split('?', 1)[0] ?? wire), query }
}

type MergeItem = { readonly exchangeId: string; readonly inj: RecordedRequestExchange | null }

export function mergeRbacWitnessTranscript(
  injected: readonly RecordedRequestExchange[],
  round: readonly RecordedProveExchange[],
  factLogSeqOf: (exchangeId: string) => number | null,
  dispatchOrderOf: (exchange: RecordedRequestExchange) => WitnessDispatchOrder | null,
  who: RbacWitnessAttribution,
): RbacTranscriptMerge {
  const roundIds = new Set(round.map(e => e.exchangeId))
  const merged = mergeTranscriptByFactLogSeq<MergeItem>(
    injected.map(inj => ({ exchangeId: inj.exchangeId, inj })),
    round.map(e => ({ exchangeId: e.exchangeId, inj: null })),
    factLogSeqOf,
  )
  if (merged.kind === 'unsequenced') return merged
  if (merged.kind === 'seq_collision')
    return { kind: 'seq_collision', exchangeId: merged.exchangeIds.join(',') }
  let roundStart = Number.POSITIVE_INFINITY
  for (const id of roundIds) roundStart = Math.min(roundStart, factLogSeqOf(id) ?? roundStart)
  const seqOf = new Map<string, number>()
  const views: IntraTenantRbacExchange[] = []
  for (const [seq, item] of merged.transcript.entries()) {
    seqOf.set(item.exchangeId, seq)
    if (item.inj === null) continue
    const inj = item.inj
    const info = who.personaInfoOf(inj.persona ?? 'anonymous')
    views.push({
      exchangeId: inj.exchangeId,
      seq,
      origin: inj.origin,
      method: inj.method,
      ...kernelTargetOf(inj.pathAndQuery),
      ...(inj.requestHeaders ? { requestHeaders: inj.requestHeaders } : {}),
      ...(inj.requestBody !== undefined ? { requestBody: inj.requestBody } : {}),
      status: inj.status,
      ...(inj.responseHeaders ? { responseHeaders: inj.responseHeaders } : {}),
      ...(inj.responseBody !== undefined ? { responseBody: inj.responseBody } : {}),
      responseJson: inj.responseJson ?? tryParseJson(inj.responseBody),
      actorPersona: inj.persona ?? null,
      actorTenant: info.tenant,
      actorRole: info.role,
      credentialFingerprint: inj.persona ? who.credentialFingerprintOf(inj.persona) : null,
      // BH83: only a hop the fact log recorded before the round's first hop is stamped pre-round (its own ledger span).
      ...((factLogSeqOf(inj.exchangeId) ?? roundStart) < roundStart
        ? preRoundHostOrder(dispatchOrderOf(inj))
        : UNSTAMPED),
    })
  }
  const inRound = injected.filter(inj => roundIds.has(inj.exchangeId)).length
  return { kind: 'merged', seqOf, injected: views, inRound, roundShift: preRoundShift(views) }
}

export type FactLogMerge<T> =
  | { readonly kind: 'merged'; readonly transcript: readonly T[] }
  | { readonly kind: 'unsequenced'; readonly exchangeId: string }
  | {
      readonly kind: 'seq_collision'
      readonly seq: number
      readonly exchangeIds: readonly string[]
    }

/**
 * Merge injected ledger witnesses with the round's exchanges strictly by host fact-log `seq`. A witness the round
 * already carries under the same fact-log id stays the round's own copy (a duplicate id voids both in the kernel's
 * transcript index); the caller numbers kernel `seq` by the returned position.
 */
export function mergeTranscriptByFactLogSeq<T extends { readonly exchangeId: string }>(
  injected: readonly T[],
  round: readonly T[],
  factLogSeqOf: (exchangeId: string) => number | null,
): FactLogMerge<T> {
  const byId = new Map<string, T>()
  for (const e of injected) if (!byId.has(e.exchangeId)) byId.set(e.exchangeId, e)
  for (const e of round) byId.set(e.exchangeId, e)
  const keyed: { readonly seq: number; readonly item: T }[] = []
  for (const [id, item] of byId) {
    const seq = factLogSeqOf(id)
    if (seq === null || !Number.isFinite(seq)) return { kind: 'unsequenced', exchangeId: id }
    keyed.push({ seq, item })
  }
  keyed.sort((a, b) => a.seq - b.seq)
  for (let i = 1; i < keyed.length; i += 1)
    if (keyed[i]!.seq === keyed[i - 1]!.seq)
      return {
        kind: 'seq_collision',
        seq: keyed[i]!.seq,
        exchangeIds: [keyed[i - 1]!.item.exchangeId, keyed[i]!.item.exchangeId],
      }
  return { kind: 'merged', transcript: keyed.map(k => k.item) }
}
