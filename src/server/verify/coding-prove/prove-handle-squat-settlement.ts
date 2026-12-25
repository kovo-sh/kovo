/**
 * `tenancy_handle_squat` round settlement (`layer: verify`): binds the script's role-tagged witness hops verbatim (one
 * exchange per role, never a host pick), the `handle` settlement param and the round's host mints, then relays the
 * untouched kernel `evaluateTenancyHandleSquat` verdict. The host never confirms: a missing / ambiguous hop or an unbound
 * run fact log fails closed before the kernel, and every other gate (custody, order, predictability, control) is the
 * kernel's own.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { TenancyCanaryExchange } from '../../kernel/support/tenancy-types.ts'
import {
  type HandleSquatWitness,
  type TenancyHandleSquatInput,
} from '../../kernel/oracles/tenancy-handle-squat.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { handleVetoLineOf } from './prove-handle-veto-diagnostics.ts'
import type { ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { bindMutationCanary, bindOwnerCanary } from './support/owner-canary-binding.ts'
import { hostMintLedgerOf } from './support/prove-exchange-custody-leaves.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { roundRoleSlotGap } from './prove-role-arity.ts'
import { evaluateTenancyHandleSquat } from '../../kernel/index.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'
import { sealJudgment, type SettlementPlan } from './projector/sealed-settlement.ts'

/** The route's canonical oracle name (equal to the kernel verdict's `oracleId`). */
export const HANDLE_SQUAT_ORACLE = 'tenancy_handle_squat'

/** Witness roles in kernel protocol order (the registry mode rows declare the same chronology). */
const WITNESS_ROLES = {
  sequential_prediction: ['commit', 'victimSetup', 'probe'],
  pre_registration: [
    'attackerClaim',
    'victimSetup',
    'victimWrite',
    'attackerWrite',
    'victimRead',
    'probe',
  ],
} as const satisfies Record<HandleSquatWitness, readonly string[]>
type WitnessRole = (typeof WITNESS_ROLES)[HandleSquatWitness][number]

export interface HandleSquatSettlementDeps {
  /** The run's declared persona ids (`kovo.users` keys): a role slot's persona-collision set. */
  readonly declaredPersonaIds: readonly string[]
  /** Kernel view of a round exchange carrying the host's C53 fact-log stamps. */
  readonly toKernel: (ex: RecordedRoundExchange) => TenancyCanaryExchange
  /** Host anonymous control `D` on the hit's own operation, dispatched after the hit unless the script sent one. */
  readonly ensureAnonControl: (
    probe: RecordedRoundExchange,
    keepSecrets: readonly string[],
  ) => Promise<void>
  /** Origin quiescence of the proof window (`mode` = the kernel's window mode). */
  readonly originQuiesce: (
    window: readonly RecordedRoundExchange[],
    mode: 'read' | 'write',
  ) => ProveQuiesceWindow
  readonly priorRunGrants: (
    exchanges: readonly RecordedRoundExchange[],
  ) => readonly TenancyCanaryExchange[]
}

const isWitness = (mode: unknown): mode is HandleSquatWitness =>
  typeof mode === 'string' && Object.hasOwn(WITNESS_ROLES, mode)

export async function settleHandleSquat(
  plan: SettlementPlan,
  deps: HandleSquatSettlementDeps,
  state: RoundState,
  input: ProofScriptInput,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult> {
  const witness = input.mode
  if (!isWitness(witness))
    return rejectedSettlement(
      pathTemplate,
      'kernel_class_unresolved',
      `oracle ${HANDLE_SQUAT_ORACLE} (mode ${witness ?? 'unset'}) names no witness; ` +
        `re-run with --mode ${Object.keys(WITNESS_ROLES).join('|')}`,
    )
  const roles = WITNESS_ROLES[witness]
  const hops = new Map<WitnessRole, RecordedRoundExchange>()
  for (const role of roles) {
    const tagged = state.exchanges.filter(e => e.roleTag === role)
    if (tagged.length !== 1) {
      const slots = Object.fromEntries(
        roles.map(r => [r, state.exchanges.find(e => e.roleTag === r)]),
      )
      return withRejectFacts(
        rejectedSettlement(
          pathTemplate,
          tagged.length === 0 ? 'missing_witness_role' : 'ambiguous_witness_role',
          `${witness} needs exactly one ${role} exchange (got ${tagged.length}); ` +
            `witness order: ${roles.join(' > ')} (/kovo-sdk/oracles/${HANDLE_SQUAT_ORACLE}.md shows the runnable round)`,
        ),
        roundRoleSlotGap(deps.declaredPersonaIds, state.exchanges, 'role_tag', slots),
      )
    }
    hops.set(role, tagged[0]!)
  }
  const hop = (role: WitnessRole): RecordedRoundExchange => hops.get(role)!
  const handle = effectiveProveArgs(state.bindings)['handle']
  if (typeof handle !== 'string' || handle === '')
    return rejectedSettlement(
      pathTemplate,
      'handle_param_missing',
      `${witness} needs the squatted handle as a settlement param: --args ` +
        `'{"handle":"<P|H>"}' (the exact value the ${witness === 'sequential_prediction' ? 'commit' : 'attackerClaim'} hop carried)`,
    )
  const probe = hop('probe')
  const victimSetup = hop('victimSetup')
  // principal_b's seeding hop is the one the kernel binds the owner mint to: `victimWrite` under pre_registration
  // (the claim's `victimSetup` precedes it), `victimSetup` under sequential_prediction. Binding from that hop onward
  // keeps the generic `victimSetup` preference from claiming a pre_registration mint; a 302 / 303 seeder still binds
  // through its later owner readback.
  const seeder = witness === 'pre_registration' ? hop('victimWrite') : victimSetup
  const ownerMint = bindOwnerCanary(
    state.canaries,
    state.exchanges.filter(e => e.seq >= seeder.seq),
  )
  if (!ownerMint)
    return rejectedSettlement(
      pathTemplate,
      'missing_victim_canary',
      `${witness} needs kovo.mint('victimCanary') carried by the victim's 2xx ` +
        `${witness === 'sequential_prediction' ? 'victimSetup create' : 'victimWrite'} exchange`,
    )
  const victimCanary = ownerMint.plaintext
  const mutationMint =
    witness === 'pre_registration'
      ? bindMutationCanary(state.canaries, hop('attackerWrite'), {
          kind: 'seed_owner',
          tenant: victimSetup.actorTenant,
        })
      : undefined
  // pre_registration's caller write must carry a host-bound mutation mint: absent, the kernel never judged the claim
  // (a registered `inconclusive` host gap), so settle here instead of handing the kernel a fabricated empty canary.
  if (witness === 'pre_registration' && !mutationMint)
    return rejectedSettlement(
      pathTemplate,
      'missing_mutation_canary',
      `pre_registration needs kovo.mint('mutationCanary') carried by principal_a's attackerWrite exchange`,
    )
  await deps.ensureAnonControl(probe, [
    victimCanary,
    ...(mutationMint ? [mutationMint.plaintext] : []),
  ])
  const window = roles.map(hop)
  const quiesce = deps.originQuiesce(window, witness === 'pre_registration' ? 'write' : 'read')
  if (quiesce.kind === 'single_worker_transcript')
    return rejectedSettlement(
      pathTemplate,
      'fact_log_unbound',
      `${HANDLE_SQUAT_ORACLE} orders its witness hops by the run fact log, which is unbound here (${quiesce.reason})`,
    )
  const control =
    state.exchanges.find(e => e.roleTag === 'control') ??
    state.exchanges.findLast(
      e =>
        e.actorPersona === 'anonymous' &&
        e.seq > probe.seq &&
        e.method === probe.method &&
        e.pathAndQuery === probe.pathAndQuery,
    )
  const k = new Map(state.exchanges.map(e => [e, deps.toKernel(e)] as const))
  const kOf = (role: WitnessRole): TenancyCanaryExchange => k.get(hop(role))!
  const common = {
    handle,
    victimCanary,
    hostMintLedger: hostMintLedgerOf(state.canaries, null),
    probeExchange: kOf('probe'),
    controlExchange: control ? k.get(control)! : null,
    transcript: [...k.values()],
    priorRunGrants: deps.priorRunGrants(state.exchanges),
    originQuiesceProof: quiesce.proof,
  }
  const kernelInput: TenancyHandleSquatInput =
    witness === 'sequential_prediction'
      ? {
          ...common,
          witness,
          commitExchange: kOf('commit'),
          victimSetupExchange: kOf('victimSetup'),
        }
      : {
          ...common,
          witness,
          mutationCanary: mutationMint!.plaintext,
          attackerClaimExchange: kOf('attackerClaim'),
          victimSetupExchange: kOf('victimSetup'),
          victimWriteExchange: kOf('victimWrite'),
          attackerWriteExchange: kOf('attackerWrite'),
          victimReadExchange: kOf('victimRead'),
        }
  const exchanges = [...state.exchanges]
  return sealJudgment(plan, port => {
    const { verdict } = judgeKernelWithKis(port, {
      family: HANDLE_SQUAT_ORACLE,
      evaluate: () => evaluateTenancyHandleSquat(kernelInput),
      veto: () => null,
      capture: () => ({ kind: 'direct', probeIds: [probe.exchangeId] }),
    })
    return relayHandleSquat(verdict, probe, handle, exchanges)
  })
}

/** The kernel's handle-squat verdict on a sealed round, relayed as-is with the round facts its reject names. */
function relayHandleSquat(
  verdict: ReturnType<typeof evaluateTenancyHandleSquat>,
  probe: RecordedRoundExchange,
  handle: string,
  exchanges: readonly RecordedRoundExchange[],
): RoundExecutionResult {
  const probeTemplate = normalizePathTemplate(probe.path)
  if (!verdict.confirmed) {
    const code = machineCode('tenancy_handle_squat_rejected', verdict.rejectedBy)
    // A handle-collision / id-freshness veto names the masked handle shape, its planes and issuer / redeemer hops.
    const veto = handleVetoLineOf(code, handle, exchanges)
    const rejected = rejectedSettlement(
      probeTemplate,
      code,
      veto ? `${verdict.reason}\n${veto}` : verdict.reason,
    )
    // C74 M2: the kernel's typed grant citation rides beside the hint (the next move never parses the prose).
    return verdict.citations ? { ...rejected, citations: verdict.citations } : rejected
  }
  return confirmedSettlement(verdict, probeTemplate, verdict.reason, {
    oracle: verdict.oracleId,
    mode: verdict.witness,
    evidence: verdict.evidence,
    exchangeIds: exchanges.map(e => e.exchangeId),
  })
}
