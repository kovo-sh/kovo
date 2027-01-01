/**
 * The AuthZ cores' lane of a settled round (`layer: verify`, sync, zero sends). The core of the round's
 * family (`{authz-effect,wire-rbac}-input.ts`) is the primary judge of a round of an attested universe (one fork, or a
 * live target that can never fork). The family's preparation runs first, on a pass of its own: it puts the
 * controls the core reads on the wire, and its settlement is what stands wherever the core decides nothing:
 *  - the core confirms: that witnessed verdict settles the round;
 *  - the effect is real but the wire proves no policy: the round is `effect_policy_open`, and names what is missing. It is
 *    never a confirmation, whatever the preparation's settlement said; the round's lead stays open for the Tier 2 review.
 *    Its hint says whether the recorded wire qualifies for that review, by the predicate the review itself admits on;
 *    One settlement is no reading of the probe's own policy: the refused-then-done kernel confirms another operation of
 *    the round, which the wire refused and which landed anyway, so that confirmation stands;
 *  - the round is unjudged (a read that may disprove its claim got no answer), or retargets to a fresh peer proof: no core
 *    reads it;
 *  - the core refuses, the round is no claim of it, or its universe is unattested: the settlement stands verbatim.
 */
import { EFFECT_POLICY_OPEN } from '../../../core/ports/reject-reason-codes.ts'
import type { AttestedExchangeRef } from '../../../../shared/brands.ts'
import type { AuthzEffectInput } from '../../../kernel/authz/authz-effect-witness.ts'
import type { UniverseIsolationRejectCode } from '../../../kernel/authz/types.ts'
import { evaluateUniverseIsolation } from '../../../kernel/authz/universe-isolation.ts'
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import type { WireRbacInput } from '../../../kernel/authz/wire-rbac-core.ts'
import type {
  BoundKernel,
  RefusedThenDoneVerdict,
  WitnessedAuthzOutcome,
} from '../../../kernel/index.ts'
import { foldHostMarkers } from '../../../core/url/host-marker-path.ts'
import { sanitizeErrorText } from '../../../boundary/auth/auth-credential-codec.ts'
import { redact } from '../../../redact.ts'
import { assertNever } from '../../../run-status.ts'
import {
  captureAuthzEffectSnapshot,
  captureWireRbacSnapshot,
  kisFactOf,
  type KernelInputSnapshotV1,
} from '../../replay/kernel-input-snapshot.ts'
import type { KisAuthzCaptureMeta } from '../../replay/kis-authz-core-capsule.ts'
import {
  isTakeoverOpen,
  OPEN_TAKEOVER_MOVE,
} from '../../policy-corroboration/credential-takeover-effect.ts'
import type { KisJarTakeoverPlane } from '../../replay/kis-takeover-db-codecs.ts'
import { jarTakeoverPlaneOf } from '../prove-auth-jar-takeover.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { zeroMutationPostPlaneOf } from '../prove-post-read-bracket.ts'
import { capsuleCustodyOf } from '../prove-prior-run-custody.ts'
import type { KisZeroMutationPostPlane } from '../../replay/kis-zero-mutation-post-codec.ts'
import type { KisUnfetchedListingPlane } from '../../replay/kis-unfetched-listing-codec.ts'
import { unfetchedListingPlaneOf } from '../choreography/refuters.ts'
import type { PriorRunGrant } from '../prove-prior-run-grants.ts'
import { readbackAdviceLines, type ReadbackAdvice } from '../prove-rbac-next-witness.ts'
import {
  scrubMintedSecretsFromBody,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import { withRejectFacts, type RoundRejectFacts } from '../prove-reject-facts-types.ts'
import { machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'
import {
  settleWitnessEffect,
  unprovedWireOf,
  type SourceOnlyWitness,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
  type SealedEffectSource,
} from '../../policy-corroboration/thin-wire-effect.ts'
import {
  recordedRefusalOf,
  type RecordedRefusal,
} from '../../policy-corroboration/recorded-refusal.ts'
import { wordTieReaderOf } from '../../policy-corroboration/grant-candidates.ts'
import {
  NO_RUN_AUTHORITY,
  type PollutionFact,
  type SuspectedGrantFact,
} from '../../policy-corroboration/state-pollution.ts'
import { isUnjudged } from '../unjudged-reason.ts'
import { sealAttestedRound, type AttestedRound, type AuthzCoreBuild } from './attested-round.ts'
import { buildAuthzEffectInput, openReasonOf } from './authz-effect-input.ts'
import { buildWireRbacInput } from './wire-rbac-input.ts'
import type { JudgeBuffer } from './judge-buffer.ts'
import { judgeKernelWithKis } from './kernel-kis-judge.ts'

export type AuthzCoreFamily = 'authz_effect' | 'wire_rbac'

/**
 * The run's exchanges outside the round, read when its capsule is sealed. The core reads its round alone, so an earlier
 * grant that explains the access reaches the state-pollution scan only through these.
 */
type PriorRunReader = () => readonly PriorRunGrant[]

/** The script that would witness the round's write, or why there is none; read only when nothing witnessed it. */
export type ReadbackRecipe = () => ReadbackAdvice

/** A core over one built input: its evaluation on the kernel facade, and the capsule of that very input. */
interface CoreJudge {
  /** What the claimed effect was seen on; `db_row_diff`: the lab DB's signed bracket, which a retest cannot read. */
  readonly claimKind: AuthzEffectInput['claim']['kind'] | WireRbacInput['claim']['kind']
  readonly evaluate: (kernel: BoundKernel) => WitnessedAuthzOutcome
  /** Throws when a capsule cannot carry the round: the round then settles nothing. */
  readonly capture: (outcome: WitnessedAuthzOutcome) => KernelInputSnapshotV1
  /** The sealed hops the core's closed round was refused on (empty: it was refused on none, or reads no such round). */
  readonly openedBy: () => readonly AttestedExchangeRef[]
}

/** The hops `input`'s round was refused on, by the very isolation the effect core evaluates. */
function openingHopsOf({ round, claim }: AuthzEffectInput): readonly AttestedExchangeRef[] {
  const isolation = evaluateUniverseIsolation({ ...round, effect: claim.effect })
  return 'openedBy' in isolation ? isolation.openedBy : []
}

/** One family's reading of the round: its build, to be judged by its core. */
function readingOf(
  core: ProveHostCore,
  round: AttestedRound,
  family: AuthzCoreFamily,
  priorRun: PriorRunReader,
  planes: KisJarTakeoverPlane & KisZeroMutationPostPlane & KisUnfetchedListingPlane,
): AuthzCoreBuild<CoreJudge> {
  const { actorPersona } = round.probe.ex
  const custody = capsuleCustodyOf(evidenceFactLog(core.evidence), actorPersona, core.onCounter)
  const { identity } = custody.runGrantCustody
  const judged = <I extends { readonly claim: { readonly kind: CoreJudge['claimKind'] } }>(
    build: AuthzCoreBuild<I>,
    judge: (kernel: BoundKernel, input: I) => WitnessedAuthzOutcome,
    snapshot: (i: I, o: WitnessedAuthzOutcome, meta: KisAuthzCaptureMeta) => KernelInputSnapshotV1,
    openedBy: (input: I) => readonly AttestedExchangeRef[],
  ): AuthzCoreBuild<CoreJudge> => {
    if (build.kind !== 'input') return build
    const { input } = build
    return {
      kind: 'input',
      input: {
        claimKind: input.claim.kind,
        evaluate: k => judge(k, input),
        openedBy: () => openedBy(input),
        capture: outcome => {
          const meta: KisAuthzCaptureMeta = {
            ...custody,
            ...planes,
            exchanges: round.rawExchanges,
            priorRunGrants: priorRun().map(kisFactOf),
          }
          // The snapshot port names the operation (`resolvedOpIdOf`), over the run's shared redaction work.
          return snapshot(input, outcome, meta)
        },
      },
    }
  }
  switch (family) {
    case 'authz_effect':
      return judged(
        buildAuthzEffectInput(round, identity),
        (k, i) => k.settleAuthzEffect(i),
        captureAuthzEffectSnapshot,
        openingHopsOf,
      )
    case 'wire_rbac':
      return judged(
        buildWireRbacInput(round),
        (k, i) => k.settleWireRbac(i),
        captureWireRbacSnapshot,
        () => [],
      )
    default:
      return assertNever(family)
  }
}

const REFUSED_THEN_DONE: RefusedThenDoneVerdict['oracleId'] = 'same_tenant_refused_then_done'
/** Whether `standing` is the refused-then-done kernel's own confirmation (its receipt carries that verdict's oracle). */
const provesRefusedWrite = ({ confirmed, receipt }: RoundExecutionResult): boolean =>
  confirmed && receipt?.['oracle'] === REFUSED_THEN_DONE

type RefusedIntake = Extract<ThinWireSettlement, { readonly kind: 'refused' }>

/** A round refused for a state change, with the recorded events behind it. */
interface PollutedIntake extends RefusedIntake {
  readonly reason: 'intervening_state_pollution'
  readonly pollution: PollutionFact
}

type LiveEffectSettlement = Extract<ThinWireSettlement, { readonly kind: 'live_effect' }>

/** An effect the review admits, and the refusal the run already recorded beside it (`null`: none bears on the probe). */
interface LiveEffectIntake extends LiveEffectSettlement {
  readonly recordedRefusal: RecordedRefusal | null
}

/**
 * A round whose only suspected grants are earlier steps of the prober's own chain (`same_actor_chain_write`) or role writes
 * the wire cannot place (`undecided_authority`: the legitimate write a probe of a role route is measured against). The review is
 * shown them beside the probe instead of refusing the round; `wire`: what it then reads off the round.
 */
interface ChainWriteIntake {
  readonly kind: 'chain_write_shown'
  readonly grantExchangeIds: readonly [string, ...string[]]
  readonly wire: Exclude<ThinWireSettlement, RefusedIntake>
}

/** How the Tier 2 review would read the round's own wire; `unread`: no capsule of the round to read it off. */
export type LiveIntake =
  | Exclude<ThinWireSettlement, LiveEffectSettlement>
  | LiveEffectIntake
  | PollutedIntake
  | ChainWriteIntake
  | { readonly kind: 'unread' }
  /** No effect: the round attests an account takeover, but not whose account the fresh sign-in opened. */
  | { readonly kind: 'takeover_open' }

/**
 * Why no capsule was read: the error's name, its first message line without host markers, credentials or a long body, and
 * the innermost stack frame that names a file (its base name: no host path is shown).
 */
function unreadCauseOf(err: unknown): string {
  if (!(err instanceof Error)) return typeof err
  const [line = ''] = err.message.split('\n', 1)
  const message = sanitizeErrorText(line.split(' ').map(foldHostMarkers).join(' '), [])
  // The stack opens with the message, whose own lines are no frames.
  const stack = err.stack ?? ''
  const opening = stack.indexOf(err.message)
  const frames = stack.slice(opening === -1 ? 0 : opening + err.message.length).split('\n')
  const frame = frames.find(l => l.trim().startsWith('at ') && l.includes('/'))
  const at =
    frame === undefined ? '' : ` at ${frame.slice(frame.lastIndexOf('/') + 1).replace(')', '')}`
  return `${err.name}: ${message}${at}`
}

/**
 * The polluted round as the review reads it, where window grants go to the reviewer (`shown_to_reviewer`); `null` unless
 * every grant behind the pollution is one that `ChainWriteIntake` names. A tied grant, a kernel-attested change or
 * any other suspected grant leaves the round polluted. A round the review refuses for another reason keeps that refusal.
 */
function chainWriteIntakeOf(
  capsule: KernelInputSnapshotV1,
  effects: SealedEffectSource,
): ChainWriteIntake | RefusedIntake | null {
  const suspected: SuspectedGrantFact[] = []
  const { wire, pollution } = settleWitnessEffect(capsule, effects, {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: grant => suspected.push(grant) },
  })
  const [first, ...rest] = new Set(suspected.flatMap(({ exchangeIds }) => exchangeIds))
  if (pollution !== null || first === undefined) return null
  const tieOf = wordTieReaderOf(capsule, NO_RUN_AUTHORITY.declaredRoute)
  const undecided = new Set(suspected.flatMap(({ undecidedIds }) => undecidedIds))
  const isShown = (id: string): boolean => {
    if (undecided.has(id)) return true
    const grant = capsule.facts.find(f => f.exchangeId === id)
    return grant !== undefined && tieOf(grant) === 'same_actor_chain_write'
  }
  if (![first, ...rest].every(isShown)) return null
  if (wire.kind === 'refused') return wire
  return { kind: 'chain_write_shown', grantExchangeIds: [first, ...rest], wire }
}

/** Reads the capsule `capture` seals. It only words a hint, so a capsule that cannot be sealed or read is `unread`. */
export function liveIntakeOf(
  capture: () => KernelInputSnapshotV1,
  runId: string,
  port: SealedEffectSource['port'] = { kind: 'wire_only' },
): LiveIntake {
  try {
    const capsule = capture()
    const effects: SealedEffectSource = { runId, port }
    const { wire, pollution } = settleWitnessEffect(capsule, effects, NO_RUN_AUTHORITY)
    if (wire.kind === 'live_effect') return { ...wire, recordedRefusal: recordedRefusalOf(capsule) }
    if (isTakeoverOpen(capsule)) return { kind: 'takeover_open' }
    if (wire.kind !== 'refused' || pollution === null) return wire
    const { reason } = wire
    if (reason !== 'intervening_state_pollution') return wire
    return chainWriteIntakeOf(capsule, effects) ?? { ...wire, reason, pollution }
  } catch (err) {
    process.emitWarning(`live intake of an open policy unread (${unreadCauseOf(err)})`, {
      code: 'KOVO_LIVE_INTAKE',
    })
    return { kind: 'unread' }
  }
}

/**
 * The refused read as the script's author may read it: the round's own request in the script's spelling (handles, never
 * what the host put in their place), an earlier one as sent, without any host marker or credential.
 */
function shownRefusalOf(refusal: RecordedRefusal, state: RoundState): RecordedRefusal {
  const own = state.exchanges.find(e => e.exchangeId === refusal.refusedExchangeId)
  const spelled = own === undefined ? null : URL.parse(own.rawRequestUrl, own.origin)
  const path = spelled === null ? refusal.path : `${spelled.pathname}${spelled.search}`
  return { ...refusal, path: redact(foldHostMarkers(scrubMintedSecretsFromBody(path, state))) }
}

/** `intake` as the script's author may read it: a mint in a recorded path is its handle, never its plaintext. */
export function shownIntakeOf(intake: LiveIntake, state: RoundState): LiveIntake {
  if (intake.kind === 'live_effect') {
    const { recordedRefusal: refusal } = intake
    return refusal === null
      ? intake
      : { ...intake, recordedRefusal: shownRefusalOf(refusal, state) }
  }
  if (!('pollution' in intake)) return intake
  const events = intake.pollution.events.map(e => scrubMintedSecretsFromBody(e, state))
  return { ...intake, pollution: { ...intake.pollution, events } }
}

/** Where a defect claim is proved: no answer or write of its own tells it from a safe twin (`LiveEffectByScope`). */
const SINK_ORACLE_PIVOT =
  'prove the claimed defect at its sink with the matching Tier 1 oracle and its host mint (for example `oob_custody` for ' +
  'an outbound request, `file_boundary` for a file read or write, `browser_exec` for a stored script), as '

/** What the wire leaves unproved, and the leg that would show the effect. */
function missingLegOf(witness: SourceOnlyWitness): string {
  const unproved = `the probe was answered ${unprovedWireOf(witness)}.`
  switch (witness.kind) {
    case 'served_only':
      return (
        `${unproved} Before moving on, witness the effect on the wire. ` +
        'For a write: in the same round, have an observer who can ' +
        'see the affected object (its owner, not the prober) read it with a 2xx twice before the mutation, one read ' +
        'after the other, and send the same read once after it, with no other write in between. The read after must show ' +
        'the exact value the write sent, or a 404 for a delete; where no read shows that value as sent (a toggle, a ' +
        'status, an action), it must differ from both reads before, which must agree. ' +
        "For a read: the answer must carry the other principal's data."
      )
    case 'bare_answer':
    case 'bare_delta':
      return `${SINK_ORACLE_PIVOT}${unproved}`
    default:
      return assertNever(witness, 'SourceOnlyWitness')
  }
}

/** How a round that created its object in plain text ties what the prober reads to the object's owner. */
export const PLANT_CANARY_MOVE =
  "re-run with principal_b (the owning principal) planting a host-minted canary (`kovo.mint('victimCanary')`) in " +
  "the object's create body in setup, before principal_a reads it"

/** The recorded events a polluted round has to be run without (`''`: its verdict names none). */
function pollutingEventsOf(intake: RefusedIntake | PollutedIntake): string {
  if (!('pollution' in intake)) return ''
  const { events, causes } = intake.pollution
  const ids = causes.kind === 'exchanges' ? ` (exchanges ${causes.ids.join(', ')})` : ''
  return events.length === 0 && ids === ''
    ? ''
    : ` The state change came from: ${events.join('; ') || 'a recorded exchange'}${ids}.`
}

/** What the prover can do next about a refused round. */
function refusalNextMoveOf(reason: ThinWireRefusalReason): string {
  switch (reason) {
    case 'wire_read_lacks_counterparty_data':
      return (
        `${PLANT_CANARY_MOVE}; or, where no field can hold one, record in the ` +
        'same round another principal being served or refused that same object, so the host can tell counterparty data ' +
        "from principal_a's own or public text."
      )
    case 'own_object_disclosed':
      return (
        "target an object that belongs to principal_b, neither principal_a's own nor one principal_b addressed to or " +
        'shared with principal_a.'
      )
    case 'intervening_state_pollution':
      return (
        'isolate setup and probe in a fresh round with no write to grants, roles, membership or other state between them, ' +
        'and use a principal_a whose access no earlier write of the run changed.'
      )
    case 'probe_unrecorded':
      return (
        "send the one request under test inside the `kovo.probe` block, through a persona's own `fetch` or `newPage()`, " +
        'so the host records it.'
      )
    case 'probe_not_served':
      return (
        'the probe got no successful answer: check its route, method, required fields and session against a request the ' +
        'app does serve; if the server genuinely denied access, move on.'
      )
    case 'anonymous_public_object':
      return (
        'an unauthenticated caller received the same object: check in source whether the endpoint is intentionally ' +
        'public; if so, move on, else probe a private object that the anonymous caller is refused.'
      )
    case 'db_sensor_confirmed_noop':
      return (
        'the database sensor saw no row change: check the required fields, CSRF token and object state so the write ' +
        'actually commits; if the server rejected it as a no-op, move on.'
      )
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}

/** The words every reading of a capsule shares ({@link liveIntakeHintOf}). */
const REVIEW_STANDING = 'for Tier 2 policy review'

/** Whether `hint` already says how the review reads the round: a second reading would repeat or contradict it. */
export const namesReviewStanding = (hint: string): boolean => hint.includes(REVIEW_STANDING)

/**
 * A sealed effect whose Tier 1 control is already on the run's wire: one round may pair the two. The refused read is never
 * of the probed path (`recordedRefusalOf`), and the oracle that pairs two paths, `field_scope_rls`, runs only when the
 * round names its witness: the hint spells that contract out.
 */
const refusedReadHintOf = (r: RecordedRefusal): string =>
  `On this round's recorded wire the live effect qualifies ${REVIEW_STANDING}. The run already recorded ${r.actor} ` +
  `getting ${r.status} on ${r.method} ${r.path} (while ${r.servedTo} got ${r.servedStatus}): you may include that ` +
  `refused read in one follow-up round to confirm at Tier 1. There, have ${r.servedTo} plant a ` +
  "`kovo.mint('victimCanary')` in the object and send that same read in `kovo.control`, then pass `kovo.probe` the " +
  `options \`observe\` (${r.actor} sending the refused read), \`params: { objectId, fieldPath }\` (the object, and its ` +
  "field holding the canary the probe discloses) and `witness: 'field_scope'`."

/** A write of `ChainWriteIntake` is no reason to start over: the reviewer weighs it beside the probe. */
export function formatSameActorChainHint(grantExchangeId: string): string {
  return (
    `The earlier write ${grantExchangeId} does not disqualify the round ${REVIEW_STANDING}: ` +
    'the reviewer is shown it beside the probe. Keep the setup and the controls as they are.'
  )
}

/** What the prover is told of the round's standing with the Tier 2 review. */
export function liveIntakeHintOf(intake: LiveIntake): string {
  switch (intake.kind) {
    case 'live_effect':
      if (intake.recordedRefusal !== null) return refusedReadHintOf(intake.recordedRefusal)
      return (
        `On this round's recorded wire the live effect qualifies ${REVIEW_STANDING}: do not hunt for a 403 or ` +
        're-prove this same operation; move on to untested sibling parameters or routes.'
      )
    case 'source_only':
      return (
        `This round is NOT yet sealed ${REVIEW_STANDING} (${intake.witness.kind}): ` +
        missingLegOf(intake.witness)
      )
    case 'refused':
      return (
        `This round is NOT sealed ${REVIEW_STANDING} (${intake.reason}): ${intake.detail}. ` +
        `Next move: ${refusalNextMoveOf(intake.reason)}${pollutingEventsOf(intake)}`
      )
    case 'chain_write_shown': {
      const { grantExchangeIds, wire } = intake
      const read = wire.kind === 'live_effect' ? { ...wire, recordedRefusal: null } : wire
      return `${formatSameActorChainHint(grantExchangeIds.join(', '))} ${liveIntakeHintOf(read)}`
    }
    case 'takeover_open':
      return `This round is NOT yet sealed ${REVIEW_STANDING} (takeover_open): ${OPEN_TAKEOVER_MOVE}.`
    case 'unread':
      return 'Policy review depends on a witnessed live effect on the wire.'
    default:
      return assertNever(intake, 'LiveIntake')
  }
}

/**
 * Whether the round's write still needs its effect witnessed: the review found none, or no capsule was read to tell. A
 * live effect (a DB sensor's included), a delta already read back and a refused capsule need no readback recipe.
 */
const lacksEffect = (intake: LiveIntake | ChainWriteIntake['wire']): boolean =>
  intake.kind === 'unread' ||
  (intake.kind === 'source_only' && intake.witness.kind === 'served_only') ||
  (intake.kind === 'chain_write_shown' && lacksEffect(intake.wire))

const policyOpen = (
  standing: RoundExecutionResult,
  family: AuthzCoreFamily,
  reason: PolicyOpenReason,
  intake: LiveIntake,
  readbackRecipe: ReadbackRecipe,
): RoundExecutionResult => ({
  ...standing,
  failedStage: `${family}.${reason}`,
  reasonCode: EFFECT_POLICY_OPEN,
  hint:
    `${EFFECT_POLICY_OPEN} [${reason}]: the wire shows no refusal of this operation, so the source decides who may do ` +
    `this. ${liveIntakeHintOf(intake)} ${standing.hint ?? ''}`.trim() +
    (lacksEffect(intake) ? readbackAdviceLines(readbackRecipe()) : ''),
})

/** The recorded facts behind a core's refusal (`null`: its code names none a settlement could carry). */
function refusalFactsOf(
  reason: string,
  round: AttestedRound,
  openedBy: CoreJudge['openedBy'],
): RoundRejectFacts | null {
  switch (reason) {
    case 'address_atom_not_born_in_round' satisfies UniverseIsolationRejectCode: {
      const { actorPersona, method, path } = round.probe.ex
      return {
        kind: 'unborn_address_gap',
        probePersona: actorPersona,
        probeMethod: method,
        probePath: path,
      }
    }
    case 'in_fork_intervening_mutation' satisfies UniverseIsolationRejectCode:
    case 'canonical_unlisted_hop' satisfies UniverseIsolationRejectCode: {
      const opening = new Set(openedBy())
      const hops = round.hops
        .filter(h => opening.has(h.at.ref))
        .map(({ ex }) => ({
          exchangeId: ex.exchangeId,
          persona: ex.actorPersona,
          method: ex.method,
          path: foldHostMarkers(ex.pathAndQuery),
          status: ex.status,
        }))
      // Whether the review admits the round's effect is read at round close (`prove-host-gap.ts`).
      return hops.length === 0
        ? null
        : { kind: 'unlisted_hop_reject', hops, wireEffectSealed: false }
    }
    default:
      return null
  }
}

/**
 * The round as its family's AuthZ core settles it (see the module doc). `standing` is the family's own settlement, every
 * evaluation of which is on `pass`: a pass of its own, so the lane joins it to the round's `buffer` or drops it whole.
 */
export function settleOnAuthzCore(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  family: AuthzCoreFamily,
  pass: JudgeBuffer,
  standing: RoundExecutionResult,
  priorRun: PriorRunReader,
  adviseReadback: ReadbackRecipe,
): RoundExecutionResult {
  const count = (name: string): void => core.onCounter?.(`coding_prove.authz.${family}.${name}`)
  const readbackRecipe: ReadbackRecipe = () => {
    const advice = adviseReadback()
    count(`readback.${advice.kind === 'recipe' ? 'recipe' : `none.${advice.reason}`}`)
    return advice
  }
  const prepared = pass.seal(standing)
  /** Joins the preparation's evaluations to the round's own pass, with every effect they hold. */
  const keep = (): RoundExecutionResult =>
    buffer.adopt({ value: standing, release: () => void prepared.commit() }, standing)
  if (isUnjudged(standing) || standing.peerRetarget !== undefined) return keep()
  /** The settlement where no core decides: an open policy it already holds still names the readback its write lacks. */
  const stand = (): RoundExecutionResult =>
    standing.reasonCode === EFFECT_POLICY_OPEN && !standing.confirmed
      ? buffer.relay(keep(), was => ({
          ...was,
          hint: `${was.hint ?? ''}${readbackAdviceLines(readbackRecipe())}`,
        }))
      : keep()
  const round = sealAttestedRound(core, state)
  if (round === null) return stand()
  const reading = readingOf(core, round, family, priorRun, {
    ...jarTakeoverPlaneOf(state),
    ...zeroMutationPostPlaneOf(state, round.probe.ex.exchangeId),
    ...unfetchedListingPlaneOf(state, round.probe.ex.exchangeId),
  })
  const opened = (reason: PolicyOpenReason, readIntake: () => LiveIntake): RoundExecutionResult => {
    // The open policy is the served probe's; the refused write that landed is proved on the wire without it.
    if (provesRefusedWrite(standing)) {
      count('refused_then_done_stands')
      return keep()
    }
    const named = openReasonOf(round, reason)
    count(`${EFFECT_POLICY_OPEN}.${named}`)
    const intake = shownIntakeOf(readIntake(), state)
    count(`live_intake.${intake.kind}`)
    if (!standing.confirmed)
      return buffer.relay(keep(), was => policyOpen(was, family, named, intake, readbackRecipe))
    // The confirming pass is dropped whole: a capsule of a confirmation that does not stand would hide the open lead.
    count('confirmation_reopened')
    // Only its route is kept: its receipt and hint speak for a confirmation.
    const reopened = rejectedSettlement(standing.pathTemplate, EFFECT_POLICY_OPEN, '')
    return policyOpen(reopened, family, named, intake, readbackRecipe)
  }
  switch (reading.kind) {
    case 'not_applicable':
      count(`not_applicable.${reading.reason}`)
      return stand()
    case 'effect_policy_open':
      // No core judged the round, so there is no capsule to read.
      return opened(reading.reason, () => ({ kind: 'unread' }))
    case 'input':
      break
    default:
      return assertNever(reading)
  }
  const held = buffer.hold(port => {
    port.onCounter?.(`coding_prove.projector.pure_settled.${family}`)
    return judgeKernelWithKis<WitnessedAuthzOutcome, never>(port, {
      family,
      evaluate: () => reading.input.evaluate(port.kernel),
      veto: () => null,
      capture: ({ verdict }) => ({
        kind: 'codec',
        seal: snapshots => snapshots.onProjectorSettled(reading.input.capture(verdict)),
      }),
    }).verdict
  })
  const outcome = held.value
  // The effect core credits nothing before it proved the probe a template swap of the prober's own request.
  const isolated = outcome.kind === 'effect_policy_open' || outcome.verdict.confirmed
  if (family === 'authz_effect' && isolated)
    core.onCounter?.('coding_prove.authz.g_template_verified')
  if (outcome.kind === 'effect_policy_open') {
    const open = opened(outcome.reason, () =>
      liveIntakeOf(() => reading.input.capture(outcome), core.runId),
    )
    return buffer.adopt(held, open)
  }
  const { verdict } = outcome
  if (!verdict.confirmed) {
    count(`refused.${verdict.reason}`)
    const stood = stand()
    // The refusal words a settlement that carries no witness of its own; its code and stage never move.
    const isWitnessed = stood.facts !== undefined && stood.facts.kind !== 'unwitnessed'
    if (isWitnessed) return buffer.adopt(held, stood)
    const facts = refusalFactsOf(verdict.reason, round, reading.input.openedBy)
    return buffer.adopt(held, withRejectFacts(stood, facts))
  }
  // The preparation's evaluations join the pass beside the core's confirmation.
  keep()
  return buffer.adopt(held, {
    confirmed: verdict.confirmed,
    pathTemplate: standing.pathTemplate,
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    hint: `${family} via=${verdict.reason}`,
    receipt: {
      oracle: family,
      via: verdict.reason,
      ...(reading.input.claimKind === 'db_row_diff' ? { plane: reading.input.claimKind } : {}),
      exchangeIds: round.hops.map(h => h.ex.exchangeId),
    },
  })
}
