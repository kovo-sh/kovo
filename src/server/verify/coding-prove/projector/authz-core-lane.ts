/**
 * The AuthZ cores' lane of a settled round (`layer: verify`, sync, zero sends). A round of an attested universe (one fork,
 * or a live target that can never fork) whose own settlement did not confirm is read once more by the core of its family
 * (`{authz-effect,wire-rbac}-input.ts`):
 *  - the core confirms: that witnessed verdict settles the round;
 *  - the effect is real but the wire proves no policy: the rejection says so (`effect_policy_open`), and names what is
 *    missing. It is never a confirmation; the round's lead stays open for the Tier 2 review;
 *  - the round is unjudged (a read that may disprove its claim got no answer): no core reads it, and it stays unjudged;
 *  - the core refuses, or the round is no claim of it: the round keeps its own result verbatim.
 */
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import {
  settleAuthzEffect,
  settleWireRbac,
  type WitnessedAuthzOutcome,
} from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { proberIdentityAttestationOf } from '../prove-prior-run-custody.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { machineCode } from '../prove-terminal-evidence.ts'
import { isUnjudged } from '../unjudged-reason.ts'
import { sealAttestedRound, type AttestedRound, type AuthzCoreBuild } from './attested-round.ts'
import { buildAuthzEffectInput, openReasonOf } from './authz-effect-input.ts'
import { buildWireRbacInput } from './wire-rbac-input.ts'
import type { JudgeBuffer } from './judge-buffer.ts'
import { judgeKernelWithKis } from './kernel-kis-judge.ts'

export type AuthzCoreFamily = 'authz_effect' | 'wire_rbac'

/** The reject code of a round whose effect is real and whose policy only the source can settle. */
export const EFFECT_POLICY_OPEN = 'effect_policy_open'

/** One family's reading of the round: its build, judged by its core. */
function readingOf(
  core: ProveHostCore,
  round: AttestedRound,
  family: AuthzCoreFamily,
): AuthzCoreBuild<() => WitnessedAuthzOutcome> {
  const { actorPersona } = round.probe.ex
  const identity = proberIdentityAttestationOf(evidenceFactLog(core.evidence), actorPersona)
  const judged = <I>(
    build: AuthzCoreBuild<I>,
    judge: (input: I) => WitnessedAuthzOutcome,
  ): AuthzCoreBuild<() => WitnessedAuthzOutcome> =>
    build.kind === 'input' ? { kind: 'input', input: () => judge(build.input) } : build
  switch (family) {
    case 'authz_effect':
      return judged(buildAuthzEffectInput(round, identity), settleAuthzEffect)
    case 'wire_rbac': {
      const own = identity.kind === 'attested' ? [...identity.identities] : []
      return judged(buildWireRbacInput(round, own), settleWireRbac)
    }
    default:
      return assertNever(family)
  }
}

const policyOpen = (
  standing: RoundExecutionResult,
  family: AuthzCoreFamily,
  reason: PolicyOpenReason,
): RoundExecutionResult => ({
  ...standing,
  failedStage: `${family}.${reason}`,
  reasonCode: EFFECT_POLICY_OPEN,
  hint: `${EFFECT_POLICY_OPEN} [${reason}]: the wire shows the effect but no refusal of this operation, so the source decides who may do this. ${standing.hint ?? ''}`.trim(),
})

/** `standing`, or what the family's AuthZ core makes of the same round (see the module doc). */
export function settleOnAuthzCore(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  family: AuthzCoreFamily,
  standing: RoundExecutionResult,
): RoundExecutionResult {
  if (standing.confirmed || isUnjudged(standing) || standing.peerRetarget !== undefined)
    return standing
  const round = sealAttestedRound(core, state)
  if (round === null) return standing
  const count = (name: string): void => core.onCounter?.(`coding_prove.authz.${family}.${name}`)
  const reading = readingOf(core, round, family)
  const opened = (reason: PolicyOpenReason): RoundExecutionResult => {
    const named = openReasonOf(round, reason)
    count(`${EFFECT_POLICY_OPEN}.${named}`)
    return buffer.relay(standing, was => policyOpen(was, family, named))
  }
  switch (reading.kind) {
    case 'not_applicable':
      count(`not_applicable.${reading.reason}`)
      return standing
    case 'effect_policy_open':
      return opened(reading.reason)
    case 'input':
      break
    default:
      return assertNever(reading)
  }
  const { ex } = round.probe
  const held = buffer.hold(port => {
    port.onCounter?.(`coding_prove.projector.pure_settled.${family}`)
    return judgeKernelWithKis<WitnessedAuthzOutcome, never>(port, {
      family,
      evaluate: reading.input,
      veto: () => null,
      capture: () => ({ kind: 'direct', probeIds: [ex.exchangeId] }),
    }).verdict
  })
  const outcome = held.value
  // The effect core credits nothing before it proved the probe a template swap of the prober's own request.
  const isolated = outcome.kind === 'effect_policy_open' || outcome.verdict.confirmed
  if (family === 'authz_effect' && isolated)
    core.onCounter?.('coding_prove.authz.g_template_verified')
  if (outcome.kind === 'effect_policy_open') {
    buffer.adopt(held, standing)
    return opened(outcome.reason)
  }
  const { verdict } = outcome
  if (!verdict.confirmed) {
    count(`refused.${verdict.reason}`)
    return buffer.adopt(held, standing)
  }
  return buffer.adopt(held, {
    confirmed: verdict.confirmed,
    pathTemplate: standing.pathTemplate,
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    hint: `${family} via=${verdict.reason}`,
    receipt: {
      oracle: family,
      via: verdict.reason,
      exchangeIds: round.hops.map(h => h.ex.exchangeId),
    },
  })
}
