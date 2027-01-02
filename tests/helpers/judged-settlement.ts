/**
 * One production settlement step judged and committed on its own, as an arm's preparation (`projector/judge-buffer.ts`)
 * and custody builder run it: the same sends and evaluations, then their effects on the caller's own KIS tap and counters.
 */
import type { HostUniverseStamp } from '../../src/server/kernel/support/shared-authz-bedrock.ts'
import {
  judgeDisclosure,
  sealDisclosure,
  type SensitiveDisclosureCausalSettlement,
} from '../../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import {
  openJudgeBuffer,
  type JudgeBuffer,
} from '../../src/server/verify/coding-prove/projector/judge-buffer.ts'
import type { JudgePort } from '../../src/server/verify/coding-prove/projector/kernel-kis-judge.ts'
import { settleCanarylessCausalRead as sealCanarylessRead } from '../../src/server/verify/coding-prove/prove-canaryless-read-settlement.ts'
import {
  type CanarylessWriteSettlement,
  settleCanarylessCausalWrite as sealCanarylessWrite,
} from '../../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import {
  bindSensitiveDisclosureSpec,
  type SensitiveDisclosureCausalSpec,
} from '../../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import { settleHandleSquat as sealHandleSquat } from '../../src/server/verify/coding-prove/prove-handle-squat-settlement.ts'
import type { ProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import {
  type ProveRbacSettlementDeps,
  type ProveRbacSettlementResult,
  settleProveIntraTenantRbac as sealProveIntraTenantRbac,
} from '../../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { sealRoundEnvelope } from '../../src/server/verify/coding-prove/prove-round-envelope.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { stubRoundEnvelope, type EnvelopeStubs } from './stub-round-envelope.ts'

/** The parameters of a sealing step after its leading {@link JudgeBuffer}. */
type AfterBuffer<F> = F extends (buffer: JudgeBuffer, ...rest: infer R) => unknown ? R : never

async function judged(
  port: JudgePort,
  seal: (buffer: JudgeBuffer) => Promise<RoundExecutionResult>,
): Promise<RoundExecutionResult> {
  const buffer = openJudgeBuffer(port)
  return buffer.seal(await seal(buffer)).commit()
}

async function judgedCanaryless(
  port: JudgePort,
  seal: (buffer: JudgeBuffer) => Promise<CanarylessWriteSettlement>,
): Promise<CanarylessWriteSettlement> {
  const buffer = openJudgeBuffer(port)
  const out = await seal(buffer)
  return out.kind === 'settled' ? { ...out, result: buffer.seal(out.result).commit() } : out
}

export const settleCanarylessCausalWrite = (...args: AfterBuffer<typeof sealCanarylessWrite>) =>
  judgedCanaryless(args[0], buffer => sealCanarylessWrite(buffer, ...args))

export const settleCanarylessCausalRead = (...args: AfterBuffer<typeof sealCanarylessRead>) =>
  judgedCanaryless(args[0], buffer => sealCanarylessRead(buffer, ...args))

export const settleHandleSquat = (
  port: JudgePort,
  ...args: AfterBuffer<typeof sealHandleSquat>
): Promise<RoundExecutionResult> => judged(port, buffer => sealHandleSquat(buffer, ...args))

/** The tenant-wide RBAC verdict before its peer-tenancy retarget (`settleTenantWideRbac` seals it with that relay). */
export async function settleProveIntraTenantRbac(
  ...[stubs, exchanges, ...rest]: RbacStubArgs
): Promise<ProveRbacSettlementResult> {
  const { hostOrder, wireAuthCustodyOf, armIdentityOf, kernelSnapshots, universe, ...ports } = stubs
  const planes = { hostOrder, wireAuthCustodyOf, armIdentityOf }
  const deps: ProveRbacSettlementDeps = {
    mountsOn: () => [],
    // No host sign-in registry behind the stubs: every label is its own persona.
    lineageOf: persona => persona,
    ...ports,
    sealEnvelope: () => ({
      ...stubRoundEnvelope(exchanges, planes),
      stateUniverses: new Map(universe ? exchanges.map(e => [e.exchangeId, universe]) : []),
    }),
  }
  const buffer = openJudgeBuffer({ ...deps, kernelSnapshots })
  const result = buffer.judge(await sealProveIntraTenantRbac(buffer, deps, exchanges, ...rest))
  buffer.commit()
  return result
}

type RbacStubs = Omit<ProveRbacSettlementDeps, 'sealEnvelope' | 'mountsOn' | 'lineageOf'> &
  Partial<Pick<ProveRbacSettlementDeps, 'mountsOn'>> &
  Pick<JudgePort, 'kernelSnapshots'> &
  EnvelopeStubs & {
    /** The state universe the run log attests every hop on (absent: unattested, so no deletion is ever credited). */
    readonly universe?: HostUniverseStamp['stateUniverse']
  }
type RbacStubArgs =
  AfterBuffer<typeof sealProveIntraTenantRbac> extends [unknown, infer E, ...infer Rest]
    ? [stubs: RbacStubs, exchanges: E, ...rest: Rest]
    : never

export async function settleSensitiveDisclosureCausal(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureCausalSettlement> {
  const bound = await bindSensitiveDisclosureSpec(core, state, spec)
  return judgeDisclosure(core, sealDisclosure(sealRoundEnvelope(core, state), bound))
}
