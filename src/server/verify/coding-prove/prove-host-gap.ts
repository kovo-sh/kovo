/**
 * The round-close reading of a rejected proof round (`layer: verify`): the last host check on a settled round
 * (`adjudicatedLaunderingReject`) and the wire facts a round the HOST rejected would otherwise lose
 * ({@link closeSettledRound} -> {@link ClosedRound}).
 *
 * A round is noted once, after its whole settlement (speculative DB-diff arms and open-goal tactics included) returned a
 * rejection and before its `afterEach` cleanups send anything. The note travels on the attempt that recorded it, so a
 * superseded attempt's note is dropped with the attempt. Noting never reads or alters the verdict;
 * whether the round already has a kernel capsule is decided where capsules are linked (`seam-role-witness-port.ts`).
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  kisCanariesOfLedger,
  kisFactOf,
  type OracleExchange,
} from '../replay/kernel-input-snapshot.ts'
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { spelledDeclarableQueryOf, surfaceOperationOf } from '../../core/url/lead-operation-key.ts'
import { withOperationSuffix } from '../../protocol/operation-key.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { assertNever } from '../../run-status.ts'
import { sealedDocumentLoadOf } from './prove-causal-browser-exec-producer.ts'
import { unadjudicated } from './prove-round-probe.ts'
import { captureHostGapSnapshot, type RejectedRoundGap } from '../replay/kis-host-gap-capsule.ts'
import { MISSING_AUTHENTICATION_PIVOT_CODE } from '../leads/reject-codes/missing-authentication.ts'
import { RBAC_PIVOT_CODES } from '../leads/reject-codes/rbac.ts'
import { TENANCY_PIVOT_CODES } from '../leads/reject-codes/tenancy.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import {
  liveIntakeHintOf,
  liveIntakeOf,
  namesReviewStanding,
  PLANT_CANARY_MOVE,
  shownIntakeOf,
  type LiveIntake,
} from './projector/authz-core-lane.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { roundAuthJarIdOf, roundJarBearerMintOf } from './prove-auth-jar-transition.ts'
import { jarAccountPersonaOf } from './persona-aliases.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { withoutCandidateReasons } from './choreography/universal-set.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import { READ_ONLY_SEEDED_PIVOT } from './prove-missing-owner-diagnostic.ts'
import { NON_AUTHZ_PIVOT, resolveOracleRoute } from './prove-oracle-routing.ts'
import { probeHeaderMintOf, type ProbeMint } from './prove-probe-header-mint.ts'
import { type ClaimIntake, rejectionCustodyOf } from './prove-rejection-fold.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import { sealedDeliveriesOf } from './prove-send-order-ports.ts'
import type { SettledClaim } from './prove-confirmed-claims.ts'
import {
  type OpenPolicyClaims,
  openPolicyClaimsOf,
  withoutContradictedClaim,
} from './scoped-candidate-veto.ts'
import { recordedProbeIntentOf } from './prove-universal-intent.ts'
import { rejectingOracleOf, type RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  dispatchIdentityOf,
  isHttp2xx,
  isReadOperationRequest,
  protocolOpOf,
  requestTargetsOf,
} from './prove-request-targets.ts'
import { sealRoundEnvelope, type ProofRoundEnvelope } from './prove-round-envelope.ts'
import { adjudicatedProbeMutationOf, postProbeMutationError } from './prove-round-lifecycle.ts'
import { tier1ReachOf } from './prove-tier1-reach.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { hostMintLedgerOf } from './support/prove-exchange-custody-leaves.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { crossSiteRedirectOf } from './prove-cross-site-settlement.ts'
import {
  crossSiteRedirectProbeOf,
  type CrossSiteRedirect,
} from '../replay/kis-cross-site-redirect-codec.ts'
import { wireRouteOf } from './prove-wire-diff.ts'
import { isMultiStepAuthRound } from './projector/builders/auth-state-machine.ts'
import {
  roundCapsuleCustodyOf,
  type RoundCapsuleCustody,
} from './projector/round-capsule-custody.ts'

/** One closed round: its verdict and the wire facts of a rejection the host settled (`null`: none noted). */
export interface ClosedRound {
  readonly result: RoundExecutionResult
  readonly hostGap: RejectedRoundGap | null
}
/** One proof's verdict, its decisive probe, and the wire facts of a rejection the host settled (`null`: none noted). */
export interface DecisiveProof {
  readonly outcome: ProofScriptOutcome
  readonly probeExchangeId: string | null
  readonly hostGap: RejectedRoundGap | null
  /** Every other claim a confirmed proof stands on (`[]`: a rejection, or one claim). */
  readonly additional: readonly SettledClaim[]
}
/** The driver's running {@link DecisiveProof} facts: the last standing rejection wins. */
export interface DecisiveSlot {
  probe: string | null
  hostGap: RejectedRoundGap | null
  additional: readonly SettledClaim[]
}

/**
 * T2/T3 for a tag-free round: once its settlement adjudicated the probe (`prove-round-probe.ts`), a script write to the
 * probed route after every adjudicated slot fails the round closed exactly like the tagged pre-settlement guard.
 */
function adjudicatedLaunderingReject(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  settled: RoundExecutionResult,
): RoundExecutionResult {
  const laundered = adjudicatedProbeMutationOf(state)
  if (laundered === null) return settled
  core.onCounter?.(`coding_prove.round${state.round}.post_probe_mutation_before_settlement`)
  const err = postProbeMutationError(laundered)
  const path = inferPathTemplate(input, state)
  const rejection = rejectedSettlement(path, err.reasonCode, `${err.reasonCode}: ${err.message}`)
  return { ...rejection, failedStage: 'sandbox_api_misuse', errorClass: 'script_error' }
}

/** One wire hop of a rejected round, by the slot it was tagged with. */
interface GapHop {
  readonly exchangeId: string
  readonly roleTag?: string
  readonly anonymous: boolean
}
/** What the wire recorded of a rejected round, its probe among `hops`. */
interface GapWire {
  readonly probe: string
  readonly hops: readonly GapHop[]
  readonly facts: readonly OracleExchange[]
  readonly priorRunGrants: readonly string[]
}

/** The round's own recorded exchanges (`null`: none is the probe). */
function recordedWireOf(
  core: ProveHostCore,
  state: RoundState,
  round: ProofRoundEnvelope,
): GapWire | null {
  const { exchanges } = round
  const probe = roundProbeOf(round)
  if (probe === undefined) return null
  // The run's earlier exchanges ride along as the kernel's own capsules carry them: a grant that explains the access
  // must stay visible to the state-pollution scan.
  const { priorRunGrants } = priorRunGrantsOf(core, exchanges)
  return {
    probe: probe.exchangeId,
    hops: exchanges.map(e => ({ ...e, anonymous: e.actorPersona === 'anonymous' })),
    facts: [...exchanges.map(roundKernelView(core.evidence, state, () => {})), ...priorRunGrants],
    priorRunGrants: priorRunGrants.map(e => e.exchangeId),
  }
}

/**
 * A round that only drove the browser: each navigation's WireTap-sealed document load, read off the run fact log. `null`
 * when the probe navigation (the round's own probe rule) sealed no load there: a page-reported URL never stands in.
 */
function documentLoadWireOf(core: ProveHostCore, state: RoundState): GapWire | null {
  const navigations = state.browserAttestations.map(rec => ({
    exchangeId: rec.navigationId,
    load: sealedDocumentLoadOf(rec),
    ...(rec.roleTag === null ? {} : { roleTag: rec.roleTag }),
  }))
  const probe = roundProbeOf(unadjudicated(navigations))?.load
  if (probe == null) return null
  const facts = priorRunGrantsOf(core, []).priorRunGrants
  const sealed = new Map(facts.map(f => [f.exchangeId, f]))
  if (!sealed.has(probe)) return null
  const hops = navigations.flatMap(({ load, roleTag }): GapHop[] => {
    const fact = load === null ? undefined : sealed.get(load)
    if (fact === undefined) return []
    const anonymous = isUnauthenticatedPersonaId(fact.actorPersona)
    return [{ exchangeId: fact.exchangeId, anonymous, ...(roleTag ? { roleTag } : {}) }]
  })
  const own = new Set(hops.map(h => h.exchangeId))
  return {
    probe,
    hops,
    facts,
    priorRunGrants: facts.flatMap(f => (own.has(f.exchangeId) ? [] : [f.exchangeId])),
  }
}

/**
 * The oracle the round's claim is sealed under when `called` rejected it. A single-hop round of a route that declares
 * `singleHopSealedAs` claims that oracle; any other route claims the identity its own kernel capsules carry: a gap under the route name would open a lead whose operation that kernel already refuted.
 */
function roundClaimOf(state: RoundState, input: ProofScriptInput, called: string): string {
  const route = resolveOracleRoute(called)
  if (route === null) return called
  const { singleHopSealedAs } = route.spec
  if (singleHopSealedAs !== undefined && !isMultiStepAuthRound({ state, input }))
    return singleHopSealedAs
  return route.spec.sealedAs
}

/**
 * The candidates whose policy the wire left open. The round showed each one's effect and no kernel judged its policy, so
 * every such claim is sealed for the source review, whatever another candidate settled, unless the round's own wire
 * already answers it on that claim's effect plane, or it contradicts the boundary the probe crossed
 * (`scoped-candidate-veto.ts`). A declared round has one candidate.
 */
function openPolicyOf(
  core: ProveHostCore,
  state: RoundState,
  called: string,
  { reasonCode, witness }: RoundExecutionResult,
): OpenPolicyClaims {
  if (witness?.kind !== 'unconfirmed')
    return openPolicyClaimsOf([{ oracle: called, reasonCode }], [])
  const claims = openPolicyClaimsOf(witness.rejects, witness.scopedVetoes)
  // What the round left open, before a contradiction between two of them is resolved.
  if (claims.open.length > 1) core.onCounter?.('coding_prove.host_gap.multi_open_claims')
  const probe = roundProbeOf(state)
  const crossed = probe === undefined ? 'none' : recordedProbeIntentOf(state, probe).kind
  const open = withoutContradictedClaim(claims.open, crossed)
  if (open.length < claims.open.length)
    core.onCounter?.('coding_prove.host_gap.contradicted_claim_dropped')
  return { ...claims, open }
}

/**
 * The rejection a capsule is sealed under. An open policy the wire itself answers is no open policy, so the round is sealed
 * as the sibling verdict that answers it, else (a host sensor did) as the first sibling's own rejection. With no such
 * sibling the claim's own stands: the review's wire gate reads the same sensor and refuses it.
 */
function sealedRejectOf(
  called: string,
  { reasonCode, hint, witness }: RoundExecutionResult,
  { open, vetoed }: OpenPolicyClaims,
): { readonly called: string; readonly reasonCode: string; readonly reason: string } {
  const veto = reasonCode === EFFECT_POLICY_OPEN ? vetoed.find(v => v.oracle === called) : undefined
  // An open claim dropped for its premise is sealed as the open one that stands.
  const isDropped =
    reasonCode === EFFECT_POLICY_OPEN && veto === undefined && !open.includes(called)
  const standing = isDropped ? (open[0] ?? called) : called
  const own = { called: standing, reasonCode, reason: hint ?? reasonCode }
  if (veto === undefined || witness?.kind !== 'unconfirmed') return own
  const { vetoingOracle, kind } = veto.by
  const judged = witness.rejects.filter(r => r.reasonCode !== EFFECT_POLICY_OPEN)
  const by = judged.find(r => r.oracle === vetoingOracle) ?? judged[0]
  return by === undefined
    ? own
    : { called: by.oracle, reasonCode: by.reasonCode, reason: `${kind}: ${by.reasonCode}` }
}

/**
 * The token the probe's own `kovo.jar({ bearer })` was served, when the jar still holds it and no other exchange of the run
 * shows it; or, for a probe on no such jar, the one a later request sent in a credential header (`prove-probe-header-mint.ts`).
 */
function probeMintOf(core: ProveHostCore, state: RoundState, probeId: string): ProbeMint | null {
  const factLog = evidenceFactLog(core.evidence)
  if (factLog === undefined) return null
  const mint = roundJarBearerMintOf(state, probeId, factLog.orderedExchanges())
  const jarId = roundAuthJarIdOf(state, probeId)
  if (mint === null || jarId === null) return probeHeaderMintOf(state, probeId, factLog)
  if (!mint.freshAcrossRun) return null
  const riderPersona = jarAccountPersonaOf(`${state.session}:auth-jar:${jarId}`)
  return { tokenHmac: mint.valueHmac, riderPersona }
}

/**
 * `custody` beside the token the probe's own answer issued ({@link probeMintOf}). The jar keeps every settled mint by its
 * exchange; its adoption lock is never touched. Only the probe's own mint is named: no request can ride a token before its
 * answer, so it never reads as the probe's credential.
 */
function withProbeMint(
  core: ProveHostCore,
  state: RoundState,
  custody: RoundCapsuleCustody,
  probe: Pick<OracleExchange, 'exchangeId' | 'actorPersona'>,
): RoundCapsuleCustody {
  const mint = probeMintOf(core, state, probe.exchangeId)
  if (mint === null) return custody
  core.onCounter?.('coding_prove.host_gap.probe_mint_sealed')
  return {
    ...custody,
    mintedBearers: new Map([
      ...custody.mintedBearers,
      [
        mint.riderPersona,
        {
          kind: 'minted_bearer',
          mintExchangeId: probe.exchangeId,
          mintActorPersona: isUnauthenticatedPersonaId(probe.actorPersona)
            ? null
            : probe.actorPersona,
          tokenHmac: mint.tokenHmac,
          sanitizedJwtClaims: null,
        },
      ],
    ]),
  }
}

/** How many candidates of a universal round were judged on `claim` (a declared round: one). */
const claimSharersOf = (
  { witness }: RoundExecutionResult,
  claimOf: (oracle: string) => string,
  claim: string,
): number =>
  witness?.kind === 'unconfirmed'
    ? witness.rejects.filter(r => claimOf(r.oracle) === claim).length
    : 1

/**
 * The framed load of the control browser, which carries no persona of its own: its round stayed open only because the host
 * attests that browser as signed out and its request as credential-free, so it is an anonymous control.
 */
const signedOutLoadOf = (redirect: CrossSiteRedirect | null): string | null =>
  redirect?.oracle === 'browser_clickjacking' ? redirect.redirected.exchangeId : null

function hostGapOf(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  result: RoundExecutionResult,
): Omit<RejectedRoundGap, 'deliveries' | 'rejection'> | null {
  // A diagnostic reading is no settlement: neither its envelope nor its kernel view bumps a settlement counter.
  const round = sealRoundEnvelope({ ...core, onCounter: undefined }, state)
  const wire =
    round.exchanges.length > 0
      ? recordedWireOf(core, state, round)
      : documentLoadWireOf(core, state)
  if (wire === null) return null
  const { hops } = wire
  const called = rejectingOracleOf(input.oracle, result)
  const claimOf = (oracle: string) => roundClaimOf(state, input, oracle)
  const policy = openPolicyOf(core, state, called, result)
  const sealed = sealedRejectOf(called, result, policy)
  // Two routes of one sealed family (a read and a write of the tenancy kernel) are one claim of the capsule.
  const openClaims = [...new Set(policy.open.map(claimOf))]
  const claim = claimOf(sealed.called)
  const shared = claimSharersOf(result, claimOf, claim)
  // The sealed claim is one capsule, whichever of its modes settled it.
  if (sealed.reasonCode === EFFECT_POLICY_OPEN && openClaims.includes(claim) && shared > 1)
    core.onCounter?.('coding_prove.universal.authz_kis_deduped', shared - 1)
  // A cross-site claim is its own recording: its probe is the exchange that recording rests on, never a readback.
  const isSoleOpenClaim =
    sealed.reasonCode === EFFECT_POLICY_OPEN && openClaims.length === 1 && openClaims[0] === claim
  const redirect = isSoleOpenClaim ? crossSiteRedirectOf(core, state, sealed.called) : null
  const probe = redirect === null ? wire.probe : crossSiteRedirectProbeOf(redirect)
  // The probe of a missing-authentication round is itself anonymous: it is the claim, never its own control.
  const others = hops.filter(h => h.exchangeId !== probe)
  const probed = wire.facts.find(f => f.exchangeId === probe)
  const custody = roundCapsuleCustodyOf(core, state, {
    exchangeId: probe,
    actorPersona: probed?.actorPersona ?? '',
  })
  const slot = (roleTag: string): string | null =>
    hops.find(h => h.roleTag === roleTag)?.exchangeId ?? null
  return {
    oracle: claim,
    openClaims,
    scopedVetoes: policy.vetoed.map(v => v.by),
    reasonCode: sealed.reasonCode,
    reason: sealed.reason,
    missingFact: null,
    facts: wire.facts.map(kisFactOf),
    claims: {
      ...(input.mode === undefined ? {} : { mode: input.mode }),
      probe,
      anchor: slot('victimSetup'),
      before: slot('beforeRead'),
      after: slot('afterRead'),
      privilegedControl: slot('privilegedControl'),
      anonControls: others
        .filter(h => h.anonymous || h.exchangeId === signedOutLoadOf(redirect))
        .map(h => h.exchangeId),
      controls: others.filter(h => h.roleTag === 'control').map(h => h.exchangeId),
      transcript: hops.map(h => h.exchangeId),
      priorRunGrants: wire.priorRunGrants,
    },
    canaries: kisCanariesOfLedger(hostMintLedgerOf(round.canaries, null, core.personaMap)),
    custody: {
      ...(probed === undefined ? custody : withProbeMint(core, state, custody, probed)),
      ...(redirect === null ? {} : { crossSiteRedirect: redirect }),
    },
  }
}

/**
 * Whether the round itself created the object its probe addresses: an accepted write before the probe was answered with a
 * value the probe addresses and the write never sent (in its body or its created `Location`).
 */
function createdProbedObject({ exchanges }: RoundState, probeId: string): boolean {
  const at = exchanges.findIndex(e => e.exchangeId === probeId)
  const probe = exchanges[at]
  if (probe === undefined) return false
  const addressed = new Set(requestTargetsOf(probe).filter(v => v !== ''))
  return exchanges.slice(0, at).some(e => {
    if (isReadOperationRequest(e)) return false
    if (mintedLocationSegmentsOf(e).some(({ value }) => addressed.has(value))) return true
    if (!isHttp2xx(e.status)) return false
    const sent = new Set(requestTargetsOf(e))
    let isNamed = false
    // A walk past its ceiling before the value is seen keeps the settlement's own words.
    walkJsonBounded(
      e.responseJson,
      leafVisitor(leaf => {
        isNamed ||= addressed.has(String(leaf)) && !sent.has(String(leaf))
      }),
    )
    return isNamed
  })
}

/** What the review still misses of the round (`null`: it admits the round, or read no capsule of it). */
function missingWireOf(intake: LiveIntake): string | null {
  switch (intake.kind) {
    case 'refused':
    case 'source_only':
    case 'takeover_open':
      return liveIntakeHintOf(intake)
    case 'live_effect':
    case 'unread':
      return null
    default:
      return assertNever(intake, 'LiveIntake')
  }
}

/**
 * The one place what the review misses, an open takeover included, is worded for a round no AuthZ core worded. A round
 * told to treat its object as read-only seeded, though it created that object (`isOwnCreate`), is told how to plant the
 * canary instead.
 */
function withNextMove(
  result: RoundExecutionResult,
  intake: LiveIntake,
  isOwnCreate: boolean,
): RoundExecutionResult {
  const { hint = '' } = result
  const missing = namesReviewStanding(hint) ? null : missingWireOf(intake)
  if (isOwnCreate) {
    const plant = `Next move: ${PLANT_CANARY_MOVE}.`
    const move = intake.kind === 'source_only' && missing !== null ? `${plant} ${missing}` : missing
    return { ...result, hint: hint.replace(READ_ONLY_SEEDED_PIVOT, () => move ?? plant) }
  }
  if (missing === null) return result
  return { ...result, hint: hint === '' ? missing : `${hint}\n${missing}` }
}

/** Names the refusal the run already recorded beside an open effect, where no AuthZ core worded the round's standing. */
function withRecordedRefusal(
  core: ProveHostCore,
  result: RoundExecutionResult,
  intake: LiveIntake,
): RoundExecutionResult {
  if (intake.kind !== 'live_effect' || intake.recordedRefusal === null) return result
  core.onCounter?.('coding_prove.host_gap.recorded_refusal_named')
  const { hint = '' } = result
  if (namesReviewStanding(hint)) return result
  const named = liveIntakeHintOf(intake)
  return { ...result, hint: hint === '' ? named : `${hint}\n${named}` }
}

const claimIntakesOf = (
  core: ProveHostCore,
  gap: Omit<RejectedRoundGap, 'rejection'>,
  claims: readonly string[],
): readonly ClaimIntake[] =>
  claims.map(oracle => ({
    oracle,
    intake: liveIntakeOf(
      () => captureHostGapSnapshot({ ...gap, oracle }, gap.custody),
      core.runId,
      { kind: 'deliveries', deliveriesOf: () => gap.deliveries },
    ),
  }))

/**
 * Tells the round's author what the Tier 2 review makes of its capsule, read by the review's own predicate
 * (`liveIntakeOf`): a refused one names its next move ({@link withNextMove}), and an open policy it admits says so in the
 * typed facts, so the author stops proving the same route. Another settlement's own witness is kept, except a mint-free
 * lane's miss and an unborn address: the sealed effect answers both. The verdict is never touched.
 */
function withReviewStanding(
  core: ProveHostCore,
  state: RoundState,
  settled: RoundExecutionResult,
  gap: RejectedRoundGap,
  open: readonly ClaimIntake[],
): RoundExecutionResult {
  const isOwnCreate =
    settled.hint?.includes(READ_ONLY_SEEDED_PIVOT) === true &&
    createdProbedObject(state, gap.claims.probe)
  if (open.length === 0 && !isOwnCreate) return settled
  const intakes = open.length === 0 ? claimIntakesOf(core, gap, [gap.oracle]) : open
  // The review takes each open claim on its own: one it admits is the round's standing, else the first refusal is.
  const admitted = intakes.filter(i => i.intake.kind === 'live_effect')
  const { intake } = admitted[0] ?? intakes[0]!
  const shown = shownIntakeOf(intake, state)
  const moved = withNextMove(settled, shown, isOwnCreate)
  if (moved.reasonCode !== EFFECT_POLICY_OPEN || intake.kind !== 'live_effect') return moved
  const result = withRecordedRefusal(core, moved, shown)
  const { facts } = result
  const sealed = withoutCandidateReasons(result)
  const sealedClaims = [...new Set(admitted.map(i => i.oracle))]
  // Read before an unborn address or a mint-free miss, each a missing premise of its own, gives way to the sealed effect.
  const tier1Reach = tier1ReachOf(
    state,
    result,
    admitted.map(i => i.intake),
  )
  if (tier1Reach !== null) core.onCounter?.('coding_prove.host_gap.tier1_unreachable_named')
  switch (facts?.kind) {
    case 'role_premise_gap':
      return withRejectFacts(sealed, { ...facts, wireEffectSealed: true, sealedClaims, tier1Reach })
    case 'unlisted_hop_reject':
      return withRejectFacts(sealed, { ...facts, wireEffectSealed: true, sealedClaims })
    case undefined:
    case 'unwitnessed':
    case 'mint_free_write_miss':
    case 'unborn_address_gap':
      return withRejectFacts(sealed, {
        kind: 'policy_effect_sealed',
        effect: intake.effect.kind,
        sealedClaims,
        tier1Reach,
      })
    default:
      return result
  }
}

/** The operation of a recorded exchange as `kovo-board` names it (`null`: no route is safe to surface). */
function boardNameOf(e: RecordedProveExchange): string | null {
  const route = wireRouteOf(e)
  if (route === null) return null
  const { method, dispatch } = dispatchIdentityOf(e)
  // The script's own spelling of the query: a mint there is a handle, never its plaintext.
  const query = dispatch || spelledDeclarableQueryOf(method, e.rawRequestUrl)
  const path = withOperationSuffix(`${route}${query}`, protocolOpOf(e) ?? '')
  const at = surfaceOperationOf(method, path, 'concrete')
  return at === null ? null : `${at.key} @${e.origin}`
}

/**
 * Names the writes the round was answered `2xx` on beside the one operation its verdict judged: the rejection says nothing
 * about them, and the surface ledger keeps each one open. A fact for the author only, never evidence or a verdict.
 */
function withUnjudgedWrites(state: RoundState, result: RoundExecutionResult): RoundExecutionResult {
  const probe = roundProbeOf(state)
  const judged = probe === undefined ? null : boardNameOf(probe)
  if (judged === null) return result
  const personas = new Map<string, Set<string>>()
  for (const e of state.exchanges) {
    if (!isHttp2xx(e.status) || isReadOperationRequest(e)) continue
    const name = boardNameOf(e)
    if (name === null || name === judged) continue
    personas.set(name, (personas.get(name) ?? new Set()).add(e.actorPersona))
  }
  if (personas.size === 0) return result
  const writes = [...personas].map(([name, who]) => `${name} (as ${[...who].join(', ')})`)
  const line =
    `served 2xx in this round but not judged: ${writes.join('; ')}. This verdict is only about ${judged}; ` +
    'to have such a write judged, make it the kovo.probe of its own round.'
  return { ...result, hint: result.hint ? `${result.hint}\n${line}` : line }
}

/** Relayed kernel codes whose cause may be an AuthZ claim on another family's sink (a missing canary words its own). */
const PIVOT_CODES: ReadonlySet<string> = new Set([
  ...TENANCY_PIVOT_CODES,
  ...RBAC_PIVOT_CODES,
  MISSING_AUTHENTICATION_PIVOT_CODE,
])

/** Adds the one-line non-AuthZ pivot to a rejection of {@link PIVOT_CODES}; the verdict is never touched. */
function withNonAuthzPivot(result: RoundExecutionResult): RoundExecutionResult {
  if (!PIVOT_CODES.has(result.reasonCode ?? '')) return result
  return { ...result, hint: result.hint ? `${result.hint}\n${NON_AUTHZ_PIVOT}` : NON_AUTHZ_PIVOT }
}

/**
 * Close one settled round: apply the laundering check, then note the round's wire facts when the host rejected it and name
 * the served writes it left unjudged. A script defect (`errorClass`) judged nothing and is never noted; a host with no KIS
 * port has nowhere to seal one.
 */
export function closeSettledRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  settled: RoundExecutionResult,
): ClosedRound {
  const result = adjudicatedLaunderingReject(core, state, input, settled)
  if (result.confirmed || result.errorClass !== undefined) return { result, hostGap: null }
  if (core.kernelSnapshots.kind === 'unavailable')
    return { result: withNonAuthzPivot(withUnjudgedWrites(state, result)), hostGap: null }
  try {
    const gap = hostGapOf(core, state, input, result)
    if (gap === null)
      return { result: withNonAuthzPivot(withUnjudgedWrites(state, result)), hostGap: null }
    const sealed = { ...gap, deliveries: sealedDeliveriesOf(core, state, gap) }
    const open = claimIntakesOf(core, sealed, sealed.openClaims)
    const hostGap = { ...sealed, rejection: rejectionCustodyOf(sealed, open) }
    const told = withReviewStanding(core, state, result, hostGap, open)
    return { result: withNonAuthzPivot(withUnjudgedWrites(state, told)), hostGap }
  } catch (err) {
    // Diagnostic custody never decides a round: an unprojectable transcript is counted, and the verdict stands.
    core.onCounter?.(
      `coding_prove.host_gap.unprojectable.${err instanceof Error ? err.name : typeof err}`,
    )
    return { result: withNonAuthzPivot(result), hostGap: null }
  }
}
