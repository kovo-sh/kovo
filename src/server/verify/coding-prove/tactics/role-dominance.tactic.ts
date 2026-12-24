/**
 * RBAC role-dominance witness (`layer: verify`; selection + host-brokered liveness reads only, the untouched kernel re-derives
 * every invariant from the transcript it is handed).
 *
 * {@link completeRbacCausalArms} resolves the probe's live role premise from the run's role-denial ledger, in order: the
 * resolver itself; a write round's own `wire_role_dominance` arms (zero sends); a `write_field_mask`; one soft-denial
 * corroboration read; one replayed dominance pair; one `memberAlive` read (a read premise's missing post-probe re-denial
 * rides it, or goes out alone without a self read), then the markup triad. A premise still unresolved
 * arms the NEXT round's pre-probe, parent-collection and collection-gate witnesses, never this one.
 * {@link brokerPreProbeRoleRestriction} sends a delete probe's role-restriction witness before the probe itself.
 *
 * Custody invariant: a broker-jar session secret a response hands the client (`Set-Cookie`, anti-forgery token, hidden form
 * input: `sessionSecretValuesOf`) never anchors an actor's identity. It is dropped from each witness's member custody before
 * the resolver and the kernel premise it builds see it.
 */
import { NO_FRAMING_HEADERS } from '../../../core/http/framing-headers.ts'
import { norm } from '../../inline/live-tenancy-baseline-helpers.ts'
import { assertNever } from '../../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import { canonicalLeadOperationKey } from '../../../core/url/lead-operation-key.ts'
import type { IntraTenantRolePremise } from '../../../kernel/index.ts'
import { responseLeaves } from '../../../kernel/support/response-leaves.ts'
import {
  probeEffectRankOf,
  type DynamicPremiseOutcome,
  type DynamicPremiseUnresolvedReason,
  type LiveDynamicDenialWitness,
} from '../../inline/live-dynamic-role-premises.ts'
import { carrierOf } from '../../inline/live-dynamic-soft-denial-proof.ts'
import type { ProveRoleWitnessPort } from '../prove-host-ports.ts'
import type { RbacAliveProbeFact } from '../prove-reject-facts-types.ts'
import {
  mergeRbacWitnessTranscript,
  probeMemberAlive,
  resolveProbeLivePremise,
  resolveRoundWireRoleDominance,
  type RbacMemberAlivePort,
} from '../prove-rbac-cutover-wiring.ts'
import {
  fieldMaskReadbackOf,
  resolveRoundFieldMask,
  type RbacReadbackArms,
} from '../prove-rbac-field-mask-arms.ts'
import { ledgerWitnessesOf, settlementPersonaOrder } from '../prove-rbac-premise-query.ts'
import type { TypedPersonaPrivilege } from '../../../core/auth/persona-rank.ts'
import {
  brokeredReadRequest,
  ensureDenialCompletion,
  ensureMarkupAliveTriad,
  sendWithinBudget,
} from '../prove-rbac-witness-plumbing.ts'
import {
  collectionGateReplayLabel,
  replayCollectionGateOwner,
} from '../prove-rbac-collection-gate-replay.ts'
import {
  brokerPreProbeParentWitness,
  ensureParentCollectionWitness,
  ensurePreProbeRoleWitness,
} from '../auto-armer/families/rbac.ts'
import {
  brokerDominancePair,
  dominancePairLabel,
  dominancePairScopeOf,
} from '../prove-rbac-dominance-pair.ts'
import { dominanceReplayPeersOf } from '../prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { sessionSecretValuesOf } from '../support/prove-exchange-custody-leaves.ts'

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

type RbacTranscriptMerge = Extract<
  ReturnType<typeof mergeRbacWitnessTranscript>,
  { readonly kind: 'merged' }
>

/** The live premise a round's brokered arms bound, else why none did (`transcriptMiss`: a fail-closed merge note). */
export type RbacLivePremise =
  | {
      readonly kind: 'bound'
      readonly premise: IntraTenantRolePremise
      readonly merged: RbacTranscriptMerge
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
  // The persona order is re-read whenever a brokered arm grows the ledger: a witness-only order snapshotted before the
  // broker ran never sees the pair it just minted (the empty-ledger dominance deadlock).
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
    // Run scope: the bound ledger port's `dispatchOrderOf` passes through every per-round `roleWitnesses` wrapper
    // (`epochFilteredRoleWitnesses`) unchanged, unlike `memberAlive.send`, which each round allocates fresh.
    const corroboration = await corroborateSingleSoftDenial({
      runScope: ledger.dispatchOrderOf,
      port: deps.memberAlive,
      witnesses,
      probe,
      tenant,
      outranks,
    })
    deps.onCounter(
      `coding_prove.rbac.soft_denial_corroboration.${corroborationLabel(corroboration)}`,
    )
    if (corroboration.kind === 'sent') {
      refresh()
      resolved = resolve()
    }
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
      runScope: ledger.dispatchOrderOf,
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
    if (pair.kind === 'paired') {
      refresh()
      resolved = resolve()
    }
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
      outranks = orderOf()
      resolved = resolve()
      if (isLivenessMiss(resolved.unresolved))
        if (
          isMarkupRead(alive.exchange) &&
          (await sendMarkupTriad(deps, alive.exchange, probe, tenant, outranks))
        ) {
          outranks = orderOf()
          resolved = resolve()
        }
    } else if (
      isPostProbeDenialMiss(resolved.unresolved) &&
      alive.kind === 'unavailable' &&
      alive.reason === 'no_alive_probe_target' &&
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
      if (completion.kind === 'sent') {
        outranks = orderOf()
        resolved = resolve()
      }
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
    runScope: ledger.dispatchOrderOf,
    port: deps.memberAlive,
    onCounter: (name: string) => deps.onCounter(name),
  }
  await ensurePreProbeRoleWitness(witnessArm)
  // F2: no pair on an ancestor-prefix read brokers one parent-collection `GET` witness pair for the probes that can spend
  // it: a rank-2 delete (the NEXT round's `collection_read_gate`) or a safe read (`NeedRoleDominanceWitness` re-sends it
  // after the pair). A rank-1 write is neither licensed by that gate nor ever re-sent.
  if (probeEffectRankOf(probe.method) === 2 || isReplaySafeReadMethod(probe.method))
    await ensureParentCollectionWitness(witnessArm)
  else deps.onCounter('coding_prove.auto_armer.rbac_parent_witness.rank1_write_probe')
  // PULSE5: an unpaired same-actor 403 on the probe's parent collection arms the NEXT round's `collection_read_gate`
  // witness: ONE owner replay of that exact read (a pair after this probe never re-resolves this round).
  if (resolved.unresolved !== null && deps.memberAlive.kind === 'bound') {
    const transcript = ledger.sameOriginExchanges(probe.origin)
    const replay = await replayCollectionGateOwner({
      runScope: ledger.dispatchOrderOf,
      port: deps.memberAlive,
      probe,
      tenant,
      exchanges,
      transcript: transcript.kind === 'complete' ? transcript.exchanges : [],
      witnesses,
      personas: deps.personas,
      actor: deps.personaInfoOf(probe.actorPersona),
      outranksProbe: persona => outranks(persona, probe.actorPersona, tenant),
    })
    deps.onCounter(
      `coding_prove.rbac.collection_gate_owner_replay.${collectionGateReplayLabel(replay)}`,
    )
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
  deps: Pick<
    RbacArmBrokerDeps,
    'personas' | 'personaInfoOf' | 'roleWitnesses' | 'memberAlive' | 'onCounter'
  >,
  probe: Pick<RecordedProveExchange, 'origin' | 'pathAndQuery' | 'actorPersona'>,
): Promise<void> {
  const { tenant } = deps.personaInfoOf(probe.actorPersona)
  if (tenant === null || deps.roleWitnesses.kind !== 'bound') return
  const { memberAlive, roleWitnesses } = deps
  try {
    const pair = await brokerPreProbeParentWitness({
      probe,
      ownerCredKeyOf: () =>
        replayOwnerOf(deps, probe.actorPersona, tenant, settlementPersonaOrder(deps).outranks),
      runScope: roleWitnesses.dispatchOrderOf,
      port: memberAlive,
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

/**
 * `(origin, member)` pairs already corroborated, keyed on the caller's run-scoped object (never a per-round send
 * closure): the scope lives exactly as long as its run, so the WeakMap disposes with it and no pair is ever
 * corroborated twice in one run, across rounds.
 */
const CORROBORATED = new WeakMap<object, Set<string>>()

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
 * At most one send per `(origin, member)` per run, on the held `EXCLUSIVE_PROVE` seam under its registered budget.
 * Only sends: the untouched kernel's `>= 2` operation-distinct soft-denial rule judges the refreshed ledger.
 */
export async function corroborateSingleSoftDenial(input: {
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly probe: Pick<RecordedProveExchange, 'origin' | 'method' | 'path' | 'actorPersona'>
  readonly tenant: string
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}): Promise<SoftDenialCorroboration> {
  const { port, probe, tenant } = input
  const member = norm(probe.actorPersona)
  const done = CORROBORATED.get(input.runScope) ?? new Set<string>()
  CORROBORATED.set(input.runScope, done)
  const pairKey = JSON.stringify([norm(probe.origin), member])
  if (done.has(pairKey)) return { kind: 'skipped', reason: 'already_corroborated' }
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
  done.add(pairKey)
  return sendWithinBudget(
    port.send,
    brokeredReadRequest({
      origin: probe.origin,
      pathAndQuery: route,
      framingHeaders: NO_FRAMING_HEADERS,
      credKey: probe.actorPersona,
      timeoutMs: port.budgetMs(),
    }),
  )
}
