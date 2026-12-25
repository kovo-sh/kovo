/**
 * One production settlement step sealed and judged on its own, as an arm's preparation (`projector/sealed-settlement.ts`
 * `sealRound`) and custody builder (`judgeSealedRound`) run it: the same sends, then every sealed judgment live on the
 * caller's own kernel, KIS tap and counters.
 */
import {
  judgeDisclosure,
  sealDisclosure,
  type SensitiveDisclosureCausalSettlement,
} from '../../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import {
  type JudgePort,
  judgeSealedRound,
  newSettlementPlan,
  sealRound,
  type SettlementPlan,
} from '../../src/server/verify/coding-prove/projector/sealed-settlement.ts'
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
  kernelBodySourceOf,
  kernelWireCoreOf,
} from '../../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { ProofRoundEnvelope } from '../../src/server/verify/coding-prove/prove-round-envelope.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  type ProveRbacSettlementDeps,
  type ProveRbacSettlementResult,
  settleProveIntraTenantRbac as sealProveIntraTenantRbac,
} from '../../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { sealRoundEnvelope } from '../../src/server/verify/coding-prove/prove-round-envelope.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'

/** The parameters of a sealing step after its leading {@link SettlementPlan}. */
type AfterPlan<F> = F extends (plan: SettlementPlan, ...rest: infer R) => unknown ? R : never

async function judged(
  port: JudgePort,
  seal: (plan: SettlementPlan) => Promise<RoundExecutionResult>,
): Promise<RoundExecutionResult> {
  const plan = newSettlementPlan(port)
  return judgeSealedRound(port, sealRound(plan, await seal(plan)))
}

async function judgedCanaryless(
  port: JudgePort,
  seal: (plan: SettlementPlan) => Promise<CanarylessWriteSettlement>,
): Promise<CanarylessWriteSettlement> {
  const plan = newSettlementPlan(port)
  const out = await seal(plan)
  return out.kind === 'settled'
    ? { ...out, result: judgeSealedRound(port, sealRound(plan, out.result)) }
    : out
}

export const settleCanarylessCausalWrite = (...args: AfterPlan<typeof sealCanarylessWrite>) =>
  judgedCanaryless(args[0], plan => sealCanarylessWrite(plan, ...args))

export const settleCanarylessCausalRead = (...args: AfterPlan<typeof sealCanarylessRead>) =>
  judgedCanaryless(args[0], plan => sealCanarylessRead(plan, ...args))

export const settleHandleSquat = (
  port: JudgePort,
  ...args: AfterPlan<typeof sealHandleSquat>
): Promise<RoundExecutionResult> => judged(port, plan => sealHandleSquat(plan, ...args))

/** The tenant-wide RBAC verdict before its peer-tenancy retarget (`settleTenantWideRbac` seals it with that relay). */
export async function settleProveIntraTenantRbac(
  ...[stubs, exchanges, ...rest]: RbacStubArgs
): Promise<ProveRbacSettlementResult> {
  const deps = { ...stubs, sealEnvelope: () => stubEnvelopeOf(stubs, exchanges) }
  const judge = await sealProveIntraTenantRbac(newSettlementPlan(deps), deps, exchanges, ...rest)
  return judge(deps)
}

type RbacStubs = Omit<ProveRbacSettlementDeps, 'sealEnvelope'>
type RbacStubArgs =
  AfterPlan<typeof sealProveIntraTenantRbac> extends [unknown, infer E, ...infer Rest]
    ? [stubs: RbacStubs, exchanges: E, ...rest: Rest]
    : never

/** The envelope of a round with no `RoundState`: each hop's order, custody and arm identity are the test's own stubs. */
function stubEnvelopeOf(
  stubs: RbacStubs,
  exchanges: readonly RecordedProveExchange[],
): ProofRoundEnvelope {
  return {
    exchanges: [...exchanges],
    probeAdjudication: null,
    canaries: [],
    mintedCanaries: [],
    factExchanges: exchanges.map(ex => ({
      ...kernelWireCoreOf(ex, kernelBodySourceOf(undefined)),
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.actorPersona,
      attestedAuthHeaders: ex.wireRequest?.hostAddedHeaders ?? null,
      requestBody: ex.requestBody ?? null,
      ...stubs.hostOrder(ex.exchangeId),
      wireAuthCustody: stubs.wireAuthCustodyOf(ex.exchangeId),
      armIdentity: stubs.armIdentityOf(ex.exchangeId),
    })),
  }
}

export async function settleSensitiveDisclosureCausal(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureCausalSettlement> {
  const bound = await bindSensitiveDisclosureSpec(core, state, spec)
  return judgeDisclosure(core, sealDisclosure(sealRoundEnvelope(core, state), bound))
}
