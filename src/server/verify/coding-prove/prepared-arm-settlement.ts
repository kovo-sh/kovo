/**
 * Settles one resolved arm (`layer: verify`) through its lifecycle: the host's preparation step (`preparations/<name>.ts`,
 * discovered into `GENERATED_ARM_PREPARATIONS`) puts every request the arm's kernel input still needs on the wire and
 * readies the arm's evidence, then its custody builder (`projector/builders/<name>.ts`) reads that evidence and one
 * finished transcript, sealed after the last of those sends (`prove-round-envelope.ts`), and can neither send nor wait.
 * A preparation may instead hand the round to the terminal arm ({@link settleTerminalArm}).
 *
 * Between the two, a round whose visitor request or made-up twin got no usable answer ends unjudged ({@link unobservedMadeUpTwinRejection}):
 * before the builder, which releases the preparation's held kernel verdicts to storage.
 */
import { hostAnonControlGateOf, type SettlementArm } from './choreography/arm-plan.ts'
import type {
  MadeUpTwinOutcome,
  UnusableTwinAnswer,
} from './choreography/round-choreography-state.ts'
import type { RoleOverlay } from './choreography/universal-set.ts'
import type {
  ArmEvidence,
  ArmLifecycle,
  ProjectorSettlementContext,
  RouteSettlementContext,
} from './oracle-module-contract.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_ARM_SETTLEMENTS,
} from './oracles/generated-oracle-settlements.ts'
import { assertNever } from '../../run-status.ts'
import { settleBesideJarTakeover } from './prove-auth-jar-takeover.ts'
import { prepareTerminalRound } from './preparations/terminal.ts'
import { settle as settleTerminal } from './projector/builders/terminal.ts'
import { publicServeBearingOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

type ClaimRoute = ReturnType<typeof resolveOracleRoute>

/** Whether a page open to any cookie would refute the claim. */
const publicServeRefutes = (oracle: string, route: ClaimRoute): boolean =>
  route === null
    ? publicServeBearingOf(oracle) === 'refutes'
    : route.spec.effectPlane === 'state' &&
      publicServeBearingOf(route.spec.sealedAs ?? route.canonical) === 'refutes'

/** The answer as the rejection hint spells it. */
function answerText(answer: UnusableTwinAnswer): string {
  switch (answer.kind) {
    case 'http_status':
      return `http_${answer.status}`
    case 'no_response':
      return answer.reason
    case 'token_in_doubt':
      return `http_${answer.status}`
    default:
      return assertNever(answer, 'UnusableTwinAnswer')
  }
}

/** The seam's code of a request Kovo's own broker refused, so the target never saw it. */
const BROKER_REFUSED = 'BROKER_DENIED'

/** Why the claim is unjudged, and what may change that. */
function unjudgedHint(probeExchangeId: string, answer: UnusableTwinAnswer): string {
  const got = answerText(answer)
  if (answer.kind === 'no_response' && answer.reason === `start_page_${BROKER_REFUSED}`)
    return (
      `Kovo's own broker refused the guest start-page check (${got}): the host could not open a page where a visitor without ` +
      `an account may get a cookie, and the target was never asked. The probed read ${probeExchangeId} may be open to any ` +
      `guest, so the claim is unjudged`
    )
  if (answer.kind === 'no_response' && answer.reason === BROKER_REFUSED)
    return (
      `Kovo's own broker refused to re-send the probed read ${probeExchangeId} as a visitor without an account (${got}), and ` +
      `the target was never asked: the page may be open to anybody, so the claim is unjudged`
    )
  if (answer.kind === 'token_in_doubt') {
    const pages = answer.missing.map(p => `${new URL(p.url).pathname} (${p.why.reasonCode})`)
    return (
      `the host re-sent the probed request ${probeExchangeId} as a visitor without an account and was refused (${got}), but ` +
      `a page it asks for a form token first gave no answer: ${pages.join(', ')}. The refusal may be of the token alone, so ` +
      `the request may be open to anybody: the claim is unjudged, prove it again once that page answers`
    )
  }
  return (
    `the host re-sent the probed request ${probeExchangeId} as a visitor without an account and got no usable answer ` +
    `(${got}), so the page may be open to anybody: the claim is unjudged, prove it again once the target answers`
  )
}

/**
 * What the round learned of each page that bears on the claim. A visitor's request bears on the claims the host sends one
 * for: a rate-limit claim of the same round never turns on it, and the `429` it got may be the very limit in question.
 */
function bearingTwinsOf({
  state,
  input,
}: ProjectorSettlementContext): readonly (readonly [string, MadeUpTwinOutcome])[] {
  const asksVisitor = hostAnonControlGateOf(input).kind === 'armed'
  return [...state.choreography.madeUpTwins].filter(
    ([, twin]) => asksVisitor || twin.asked !== 'visitor',
  )
}

/** Report, once per round, each page whose visitor request or made-up read decided whether the claim could be judged. */
function reportMadeUpTwins(
  { core, state, input }: ProjectorSettlementContext,
  twins: ReturnType<typeof bearingTwinsOf>,
): void {
  const { reportedTwins } = state.choreography
  const isBlocked = twins.some(([, t]) => t.kind === 'unobserved')
  for (const [probeExchangeId, twin] of twins) {
    // One unanswered page leaves the whole claim open, so an answered one beside it is not judged yet.
    if (isBlocked && twin.kind === 'settled') continue
    const key = `${input.oracle}\0${probeExchangeId}`
    if (reportedTwins.has(key)) continue
    reportedTwins.add(key)
    const outcome =
      twin.kind === 'settled'
        ? ({ kind: 'judged' } as const)
        : ({ kind: 'not_judged', answer: twin.answer } as const)
    core.onMadeUpTwin?.({ claim: input.oracle, page: twin.page, outcome })
  }
}

/**
 * The unjudged end of a claim a public page would refute, when the host asked for the page as a visitor, or with made-up
 * credentials, and got no usable answer: nobody knows whether the page is public. `null`: nothing is missing, so the arm settles.
 */
function unobservedMadeUpTwinRejection(
  ctx: ProjectorSettlementContext,
  route: ClaimRoute,
): RoundExecutionResult | null {
  const { state, input } = ctx
  if (!publicServeRefutes(input.oracle, route)) return null
  const twins = bearingTwinsOf(ctx)
  reportMadeUpTwins(ctx, twins)
  for (const [, twin] of twins) {
    if (twin.kind === 'settled') continue
    const hint = unjudgedHint(twin.probeExchangeId, twin.answer)
    return rejectedSettlement(inferPathTemplate(input, state), 'refuter_unsent', hint, input.oracle)
  }
  return null
}

/**
 * Prepare and settle a terminal round: an unrouted oracle's, or one its own arm does not judge. The sealed transcript is
 * judged under `roles` (a v8 candidate's kernel role slots; the round's own exchanges stay as recorded).
 */
export const settleTerminalArm = (
  ctx: ProjectorSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> => runTerminal(ctx, roles, null)

async function runTerminal(
  ctx: ProjectorSettlementContext,
  roles: RoleOverlay,
  route: ClaimRoute,
): Promise<RoundExecutionResult> {
  const prepared = await prepareTerminalRound(ctx)
  const unjudged = unobservedMadeUpTwinRejection(ctx, route)
  if (unjudged !== null) return unjudged
  const sealed = sealRoundEnvelope(ctx.core, ctx.state)
  const envelope = { ...sealed, exchanges: roles(sealed.exchanges) }
  return settleTerminal({ ...ctx, prepared, envelope })
}

/** One arm's preparation beside the builder that reads its evidence (the two generated indexes agree per arm, or tsc fails). */
const lifecycleOf = <A extends SettlementArm>(arm: A): ArmLifecycle<ArmEvidence[A]> => ({
  prepare: GENERATED_ARM_PREPARATIONS[arm],
  settle: GENERATED_ARM_SETTLEMENTS[arm],
})

async function runLifecycle<E>(
  { prepare, settle }: ArmLifecycle<E>,
  ctx: RouteSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> {
  const { core, state } = ctx
  const route = resolveOracleRoute(ctx.plan.route.canonical)
  const prepared = await prepare(ctx)
  if (prepared.kind === 'terminal')
    return runTerminal({ core, state, input: prepared.armed.input }, roles, route)
  const unjudged = unobservedMadeUpTwinRejection(ctx, route)
  if (unjudged !== null) return unjudged
  const sealed = sealRoundEnvelope(core, state)
  const envelope = { ...sealed, exchanges: roles(sealed.exchanges) }
  return settle({ ...ctx, prepared: prepared.evidence, envelope })
}

/**
 * Prepare a resolved plan's round on the wire, then settle it under `roles` through its arm's one settlement, beside the
 * account takeover its probe may show.
 */
export function settlePreparedArm(
  ctx: RouteSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> {
  return settleBesideJarTakeover(ctx, () =>
    runLifecycle(lifecycleOf(ctx.plan.route.settlement), ctx, roles),
  )
}
