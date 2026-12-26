/**
 * The AuthZ cores' lane of a settled round (`layer: verify`, sync, zero sends). The core of the round's
 * family (`{authz-effect,wire-rbac}-input.ts`) is the primary judge of a round of an attested universe (one fork, or a
 * live target that can never fork). The family's preparation runs first, on a pass of its own: it puts the
 * controls the core reads on the wire, and its settlement is what stands wherever the core decides nothing:
 *  - the core confirms: that witnessed verdict settles the round;
 *  - the effect is real but the wire proves no policy: the round is `effect_policy_open`, and names what is missing. It is
 *    never a confirmation, whatever the preparation's settlement said; the round's lead stays open for the Tier 2 review;
 *  - the projector found no refusal to build a core's input from, and the settlement is a confirmation the RBAC kernel
 *    rests on the prober's own refusals of this operation in another framing: no core ran, so that confirmation stands;
 *  - the round is unjudged (a read that may disprove its claim got no answer), or retargets to a fresh peer proof: no core
 *    reads it;
 *  - the core refuses, the round is no claim of it, or its universe is unattested: the settlement stands verbatim.
 */
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import type { BoundKernel, WitnessedAuthzOutcome } from '../../../kernel/index.ts'
import type { SameHandlerReadFramingPremise } from '../../../kernel/support/rbac-wire-read-premise.ts'
import { assertNever } from '../../../run-status.ts'
import {
  captureAuthzEffectSnapshot,
  captureWireRbacSnapshot,
  kisFactOf,
  type KernelInputSnapshotV1,
} from '../../replay/kernel-input-snapshot.ts'
import type { KisAuthzCaptureMeta } from '../../replay/kis-authz-core-capsule.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { proberIdentityAttestationOf } from '../prove-prior-run-custody.ts'
import type { PriorRunGrant } from '../prove-prior-run-grants.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'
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

/** The reject code of a round whose effect is real and whose policy only the source can settle. */
export const EFFECT_POLICY_OPEN = 'effect_policy_open'

/** A core over one built input: its evaluation on the kernel facade, and the capsule of that very input. */
interface CoreJudge {
  readonly evaluate: (kernel: BoundKernel) => WitnessedAuthzOutcome
  /** Throws when a capsule cannot carry the round: the round then settles nothing. */
  readonly capture: (outcome: WitnessedAuthzOutcome) => KernelInputSnapshotV1
}

/** One family's reading of the round: its build, to be judged by its core. */
function readingOf(
  core: ProveHostCore,
  round: AttestedRound,
  family: AuthzCoreFamily,
  priorRun: PriorRunReader,
): AuthzCoreBuild<CoreJudge> {
  const { actorPersona } = round.probe.ex
  const identity = proberIdentityAttestationOf(evidenceFactLog(core.evidence), actorPersona)
  const judged = <I>(
    build: AuthzCoreBuild<I>,
    judge: (kernel: BoundKernel, input: I) => WitnessedAuthzOutcome,
    snapshot: (i: I, o: WitnessedAuthzOutcome, meta: KisAuthzCaptureMeta) => KernelInputSnapshotV1,
  ): AuthzCoreBuild<CoreJudge> => {
    if (build.kind !== 'input') return build
    const { input } = build
    return {
      kind: 'input',
      input: {
        evaluate: k => judge(k, input),
        capture: outcome =>
          snapshot(input, outcome, {
            exchanges: round.rawExchanges,
            priorRunGrants: priorRun().map(kisFactOf),
          }),
      },
    }
  }
  switch (family) {
    case 'authz_effect':
      return judged(
        buildAuthzEffectInput(round, identity),
        (k, i) => k.settleAuthzEffect(i),
        captureAuthzEffectSnapshot,
      )
    case 'wire_rbac': {
      const own = identity.kind === 'attested' ? [...identity.identities] : []
      return judged(
        buildWireRbacInput(round, own),
        (k, i) => k.settleWireRbac(i),
        captureWireRbacSnapshot,
      )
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

const READ_FRAMING: SameHandlerReadFramingPremise['kind'] = 'same_handler_read_framing'

/**
 * Whether the RBAC kernel confirmed `standing` from the prober's refusals, on both sides of the probe, of the same
 * operation without the probe's added header or query pair. The `wire_rbac` projector pairs refusals by spelling alone, so
 * it reads such a round as never refused. A confirmation on any other premise holds no refusal of this operation.
 */
function restsOnFramingRefusal({ confirmed, receipt }: RoundExecutionResult): boolean {
  const evidence = receipt?.['evidence']
  if (!confirmed || typeof evidence !== 'object' || evidence === null) return false
  return 'premiseKind' in evidence && evidence.premiseKind === READ_FRAMING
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
): RoundExecutionResult {
  const prepared = pass.seal(standing)
  /** Joins the preparation's evaluations to the round's own pass, with every effect they hold. */
  const keep = (): RoundExecutionResult =>
    buffer.adopt({ value: standing, release: () => void prepared.commit() }, standing)
  if (isUnjudged(standing) || standing.peerRetarget !== undefined) return keep()
  const round = sealAttestedRound(core, state)
  if (round === null) return keep()
  const count = (name: string): void => core.onCounter?.(`coding_prove.authz.${family}.${name}`)
  const reading = readingOf(core, round, family, priorRun)
  const opened = (reason: PolicyOpenReason): RoundExecutionResult => {
    const named = openReasonOf(round, reason)
    count(`${EFFECT_POLICY_OPEN}.${named}`)
    if (!standing.confirmed) return buffer.relay(keep(), was => policyOpen(was, family, named))
    // The confirming pass is dropped whole: a capsule of a confirmation that does not stand would hide the open lead.
    count('confirmation_reopened')
    // Only its route is kept: its receipt and hint speak for a confirmation.
    const reopened = rejectedSettlement(standing.pathTemplate, EFFECT_POLICY_OPEN, '')
    return policyOpen(reopened, family, named)
  }
  switch (reading.kind) {
    case 'not_applicable':
      count(`not_applicable.${reading.reason}`)
      return keep()
    case 'effect_policy_open':
      if (!restsOnFramingRefusal(standing)) return opened(reading.reason)
      count('framing_refusal_kept')
      return keep()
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
    const open = opened(outcome.reason)
    return buffer.adopt(held, open)
  }
  const { verdict } = outcome
  const kept = keep()
  if (!verdict.confirmed) {
    count(`refused.${verdict.reason}`)
    return buffer.adopt(held, kept)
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
