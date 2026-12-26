/**
 * Pure read-only replay of one Kernel-Input Snapshot: hydrate the captured input and re-evaluate it against the
 * unchanged confirmation kernel. Synchronous, deterministic, no I/O, and it never edits the snapshot it is given.
 *
 * ISOLATION INVARIANT: this module never imports `verify/diagnostics/**` (the counterfactual edit lattice), so a caller
 * can replay a capsule without reaching any snapshot mutator (static guard in `tests/kis-replay-eval-isolation.test.ts`).
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  createKernel,
  evaluateHeaderContract,
  settleAuthzEffect,
  settleWireRbac,
  type WitnessedAuthzOutcome,
} from '../../kernel/index.ts'
import type { KernelCitations } from '../../kernel/support/kernel-citations.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  hydrateAuthzEffectInput,
  hydrateCausalProofInput,
  hydrateFlowCanaryInput,
  hydrateHeaderContractInput,
  hydrateIntraTenantRbacInput,
  hydrateTenancyCanaryInput,
  hydrateWireRbacInput,
  kernelFamilyOf,
  type KernelInputSnapshotV1,
  type KisFact,
  type KisKernelResult,
} from './kernel-input-snapshot.ts'
import { authzOutcomeVerdictOf } from './kis-authz-core-capsule.ts'
import { authzCoreOf, type KisAuthzCoreCapsule } from './kis-authz-core-shape.ts'
import { kisPayloadOf } from './kis-capsule-arms.ts'
import { causalKisVerdictOf } from './kis-causal-capsule.ts'
import { evaluateScenarioSnapshot } from './kis-extended-capsules.ts'

const kernel = createKernel()

/** A recorded exchange sent without a principal. */
export const isAnonFact = (f: KisFact): boolean =>
  f.isAnonymous === true || isUnauthenticatedPersonaId(f.actorPersona)

/** Legacy RBAC capture omitted every fingerprint. Recover only broker attestations for the original exchanges. */
function restoreLegacyRbacCredentials(
  s: KernelInputSnapshotV1,
  brokerCredentialFor: (fact: KisFact) => string | null,
): KernelInputSnapshotV1 {
  if (s.facts.some(f => Object.hasOwn(f, 'credentialFingerprint'))) return s
  return {
    ...s,
    facts: s.facts.map(f => {
      if (isAnonFact(f)) return f
      const fingerprint = brokerCredentialFor(f)
      return fingerprint?.trim() ? { ...f, credentialFingerprint: fingerprint } : f
    }),
  }
}

/** A replayed verdict plus the kernel's typed reject citation (C78-W1C: obligation arms / intervening / grant ids). */
type KisReplayResult = KisKernelResult & { readonly citations?: KernelCitations }
const withCitations = (
  citations: KernelCitations | undefined,
  r: KisKernelResult,
): KisReplayResult => (citations ? { ...r, citations } : r)

/**
 * Re-evaluate a snapshot's kernel input; `null` only for a legacy exchange-fact oracle with no offline hydrator and for a
 * non-codec round (`NonCodecCustody`), which holds no kernel input.
 */
export function evaluateSnapshot(
  s: KernelInputSnapshotV1,
  brokerCredentialFor?: (fact: KisFact) => string | null,
): KisReplayResult | null {
  const payload = kisPayloadOf(s)
  switch (payload.kind) {
    case 'host_gap':
      return null
    // C95-S1E `causal_authz` replays the captured request through `kernel.evaluateCausalProof`, the live settlement's call.
    case 'causal': {
      const v = causalKisVerdictOf(
        kernel.evaluateCausalProof(hydrateCausalProofInput(payload.capsule)),
      )
      return { ...v, rejectedBy: v.reasonCode }
    }
    // C103-W0-D scenario capsules (`KisScenarioFamily`) replay the exact input.
    case 'scenario':
      return evaluateScenarioSnapshot(kernel, payload.capsule)
    // `header_contract` replays the re-sealed capsule through `evaluateHeaderContract`, the live settlement's evaluator.
    case 'header_contract': {
      const v = evaluateHeaderContract(hydrateHeaderContractInput(payload.capsule))
      return {
        confirmed: v.confirmed,
        reasonCode: v.rejectedBy,
        rejectedBy: v.rejectedBy,
        reason: v.reason,
      }
    }
    case 'exchange_facts':
      return evaluateExchangeFacts(s, brokerCredentialFor)
    default:
      return assertNever(payload, 'KisPayload')
  }
}

/** The unchanged core over the re-sealed round (`null`: the capsule's custody is forged or no longer seals). */
function settleAuthzCore(
  s: KernelInputSnapshotV1,
  family: KisAuthzCoreCapsule['family'],
): WitnessedAuthzOutcome | null {
  switch (family) {
    case 'authz_effect': {
      const input = hydrateAuthzEffectInput(s)
      return input && settleAuthzEffect(input)
    }
    case 'wire_rbac': {
      const input = hydrateWireRbacInput(s)
      return input && settleWireRbac(input)
    }
    default:
      return assertNever(family, 'KisAuthzCoreFamily')
  }
}

/** An AuthZ core capsule re-judged by its own core. A refused capsule rejects; no other oracle ever reads it. */
function evaluateAuthzCore(
  s: KernelInputSnapshotV1,
  family: KisAuthzCoreCapsule['family'],
): KisKernelResult {
  const outcome = settleAuthzCore(s, family)
  if (outcome !== null) return authzOutcomeVerdictOf(outcome)
  const refused = 'invalid_capsule'
  const reason = `the ${family} capsule does not re-seal into a kernel input`
  return { confirmed: false, reasonCode: refused, rejectedBy: refused, reason }
}

/** An exchange-fact capsule re-judged by its oracle's kernel family (`null`: a legacy oracle with no offline hydrator). */
function evaluateExchangeFacts(
  s: KernelInputSnapshotV1,
  brokerCredentialFor?: (fact: KisFact) => string | null,
): KisReplayResult | null {
  const core = authzCoreOf(s)
  if (core !== undefined) return evaluateAuthzCore(s, core.family)
  const family = kernelFamilyOf(s.oracle)
  if (family === 'flow_canary') {
    const v = kernel.evaluateFlowCanary(hydrateFlowCanaryInput(s))
    // C85-W1-K3A: a host-order reject carries its unmet `Before` leg's typed `obligation_arm` citation, like tenancy / RBAC.
    const r = {
      confirmed: v.confirmed,
      reasonCode: v.reasonCode,
      rejectedBy: v.rejectedBy,
      reason: v.reason,
      missingFact: v.missingFact,
    }
    return withCitations(v.obligation?.citations, r)
  }
  if (family === 'tenancy_canary') {
    const v = kernel.evaluateTenancyCanary(hydrateTenancyCanaryInput(s))
    return withCitations(v.citations, {
      confirmed: v.confirmed,
      reasonCode: v.rejectedBy,
      rejectedBy: v.rejectedBy,
      reason: v.reason,
    })
  }
  if (family === 'access_control') {
    const input = hydrateIntraTenantRbacInput(
      brokerCredentialFor ? restoreLegacyRbacCredentials(s, brokerCredentialFor) : s,
    )
    const v = kernel.evaluateIntraTenantRbac(input)
    return withCitations(v.citations, {
      confirmed: v.confirmed,
      reasonCode: v.rejectedBy,
      rejectedBy: v.rejectedBy,
      reason: v.reason,
    })
  }
  return null
}
