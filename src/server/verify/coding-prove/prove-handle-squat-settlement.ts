/**
 * `tenancy_handle_squat` round settlement (`layer: verify`): binds the script's role-tagged witness hops verbatim (one
 * exchange per role, never a host pick), the `handle` settlement param (omitted: the sole value the claim hop carried)
 * and the round's host mints, then relays the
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
import { assertNever } from '../../run-status.ts'
import {
  deriveSingleLeafClaim,
  jsonDocumentLeaves,
  type SingleLeafClaim,
} from './prove-claim-derivation.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { handleVetoLineOf } from './prove-handle-veto-diagnostics.ts'
import type { ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { bindMutationCanary, bindOwnerCanary } from './support/owner-canary-binding.ts'
import {
  hostMintLedgerOf,
  type PersonaCustodyMap,
} from './support/prove-exchange-custody-leaves.ts'
import { probeBodyRootOf } from './prove-secondary-fk-settlement.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { roundRoleSlotGap } from './prove-role-arity.ts'
import { evaluateTenancyHandleSquat } from '../../kernel/index.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'
import type { JudgeBuffer } from './projector/judge-buffer.ts'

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
  /** The run's configured personas: their planted seeds join the kernel's mint ledger. */
  readonly personas: PersonaCustodyMap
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

/** The values a claim hop's request carried, or why its body was not read (then any value may stand there). */
type CarriedValues =
  | { readonly kind: 'read'; readonly values: readonly string[] }
  /** The body is longer than the host's decoder opens. */
  | { readonly kind: 'body_too_long' }
  /** No decoder of the host finds fields in the body. */
  | { readonly kind: 'body_without_fields' }

/**
 * Every distinct value a claim hop's request carried: raw path segments, query values and body leaves. A route's fixed
 * segments count too (nothing on the wire tells `/items` from a handle).
 */
function carriedValuesOf(ex: RecordedRoundExchange): CarriedValues {
  const body = probeBodyRootOf(ex)
  const sentBody = ex.wireRequestBody !== undefined || (ex.requestBody ?? '').trim() !== ''
  if (body.truncated) return { kind: 'body_too_long' }
  if (sentBody && body.root === undefined) return { kind: 'body_without_fields' }
  const [path = '', ...query] = ex.pathAndQuery.split('?')
  const leaves = [...jsonDocumentLeaves(body.root)].filter(l => typeof l.value !== 'boolean')
  const values = [
    ...path.split('/'),
    ...new URLSearchParams(query.join('?')).values(),
    ...leaves.map(l => String(l.value)),
  ]
  return { kind: 'read', values: [...new Set(values.filter(v => v !== ''))] }
}

/** The script's own `handle`, else the sole value the claim hop carried, or why that hop's body was not read. */
function handleClaimOf(
  explicit: unknown,
  ex: RecordedRoundExchange,
): SingleLeafClaim<unknown> | Exclude<CarriedValues, { readonly kind: 'read' }> {
  if (explicit !== undefined) return { kind: 'explicit', value: explicit }
  const carried = carriedValuesOf(ex)
  return carried.kind === 'read' ? deriveSingleLeafClaim(explicit, carried.values) : carried
}

/** What the claim hop's request adds to the ask for the handle. */
function carriedNoteOf(claim: ReturnType<typeof handleClaimOf>): string {
  switch (claim.kind) {
    case 'explicit':
    case 'derived':
    case 'missing':
      return ''
    case 'ambiguous':
      return `; it carried ${claim.count} values`
    case 'body_too_long':
      return '; the body of that request was too long to read'
    case 'body_without_fields':
      return '; the host has no field reader for the body of that request'
    default:
      return assertNever(claim, 'handle claim')
  }
}

export async function settleHandleSquat(
  buffer: JudgeBuffer,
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
      `oracle tenancy_handle_squat (mode ${witness ?? 'unset'}) names no witness; ` +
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
            `witness order: ${roles.join(' > ')} (/kovo-sdk/oracles/tenancy_handle_squat.md shows the runnable round)`,
        ),
        roundRoleSlotGap(deps.declaredPersonaIds, state.exchanges, 'role_tag', slots),
      )
    }
    hops.set(role, tagged[0]!)
  }
  const hop = (role: WitnessRole): RecordedRoundExchange => hops.get(role)!
  const claimRole = witness === 'sequential_prediction' ? 'commit' : 'attackerClaim'
  const claim = handleClaimOf(effectiveProveArgs(state.bindings)['handle'], hop(claimRole))
  const handle = claim.kind === 'explicit' || claim.kind === 'derived' ? claim.value : undefined
  if (typeof handle !== 'string' || handle === '')
    return rejectedSettlement(
      pathTemplate,
      'handle_param_missing',
      `${witness} needs the squatted handle as a settlement param: --args ` +
        `'{"handle":"<P|H>"}' (the exact value the ${claimRole} hop carried${carriedNoteOf(claim)})`,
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
      `tenancy_handle_squat orders its witness hops by the run fact log, which is unbound here (${quiesce.reason})`,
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
    hostMintLedger: hostMintLedgerOf(state.canaries, null, deps.personas),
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
  return buffer.settle(port => {
    const { verdict } = judgeKernelWithKis(port, {
      family: 'tenancy_handle_squat',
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
    decidingExchangeId: probe.exchangeId,
    exchangeIds: exchanges.map(e => e.exchangeId),
  })
}
