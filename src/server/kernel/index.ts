/**
 * Confirmation-kernel facade (Wave 4 W4-B1; locked decisions D1=A, D6=B).
 *
 * `createKernel()` returns a FROZEN facade binding the pure synchronous verdict core. Each instance owns
 * its terminal oracle registry: with no `extraTerminalOracles` it reuses the sealed process default
 * (verdict-identical to the legacy free functions); with extras it builds a NEW sealed registry so the
 * extension is isolated to that instance and never mutates `defaultTerminalOracleRegistry` or any other
 * kernel. Hydrators, receipt builders and host-fact-log signing stay inside R3-05 (D1=A).
 */
import type { HostFactLog } from '../host-fact-log.ts'
import { PublicnessReplayBudgetLedger } from '../proof-kernel/publicness.ts'
import {
  TerminalOracleRegistry,
  defaultTerminalOracleRegistry,
  type TerminalOracleExtensions,
  type TerminalOraclePointerRef,
  type TerminalOraclePolicyContext,
  type TerminalOracleResult,
} from '../terminal-oracle-registry.ts'
import type { AuthzFamily, CrossTenantDeltaRequest } from './causal/adapters/authz-causal-bridge.ts'
import {
  settleCausalProofRequest,
  type CausalProofFamily,
  type CausalProofRequest,
} from './causal/adapters/causal-request-sealer.ts'
import type { CausalAdapterFail } from './causal/adapters/non-authz-causal-adapter.ts'
import type { CausalProofResult } from './causal/evaluator.ts'
import { assessMissingAuthenticationDifferential as rawAssessMissingAuthenticationDifferential } from './causal/anon-create-entitlement.ts'
import { settleQueryDifferentialRound as rawSettleQueryDifferentialRound } from './causal/adapters/observational-quotient-adapter.ts'
import { settleAuthBypassLedger as rawSettleAuthBypassLedger } from './causal/adapters/auth-bypass-causal-adapter.ts'
import { settleAlgebraicEvalRound as rawSettleAlgebraicEvalRound } from './causal/adapters/algebraic-eval-adapter.ts'
import { evaluateAntiAbuseParity as rawEvaluateAntiAbuseParity } from './oracles/anti-abuse-parity.ts'
import { evaluateAppStatedLimits as rawEvaluateAppStatedLimits } from './oracles/app-stated-limits.ts'
import { evaluateAuthStateMachineOracle as rawEvaluateAuthStateMachineOracle } from './oracles/auth-state-machine.ts'
import { evaluateBrowserClickjacking as rawEvaluateBrowserClickjacking } from './oracles/browser-clickjacking.ts'
import { evaluateBrowserCsrf as rawEvaluateBrowserCsrf } from './oracles/browser-csrf.ts'
import { evaluateBrowserCswsh as rawEvaluateBrowserCswsh } from './oracles/browser-cswsh.ts'
import { evaluateBrowserSso as rawEvaluateBrowserSso } from './oracles/browser-sso.ts'
import {
  assessEgressExfil as rawAssessEgressExfil,
  assessSentinelEgress as rawAssessSentinelEgress,
} from './oracles/egress-exfil.ts'
import { evaluateFileBoundaryOracle as rawEvaluateFileBoundaryOracle } from './oracles/file-boundary.ts'
import { evaluateCrossAccountEnrollmentOracle as rawEvaluateCrossAccountEnrollmentOracle } from './oracles/cross-account-enrollment.ts'
import { evaluateHeaderContract as rawEvaluateHeaderContract } from './oracles/header-contract.ts'
import { evaluateProtocolStateOracle as rawEvaluateProtocolStateOracle } from './oracles/protocol-state.ts'
import { evaluateTenancyHandleSquat as rawEvaluateTenancyHandleSquat } from './oracles/tenancy-handle-squat.ts'
import { evaluateTimingDose as rawEvaluateTimingDose } from './oracles/timing-dose.ts'
import { classifyTerminalEffect } from './oracles/effect-typing.ts'
import { evaluateFieldScopeRls } from './oracles/field-scope-rls.ts'
import { evaluateFlowCanary as rawEvaluateFlowCanary } from './oracles/flow-canary.ts'
import { evaluateIdentityBindingOracle as rawEvaluateIdentityBindingOracle } from './oracles/identity-binding.ts'
import { evaluateResourceScopedRbac } from './oracles/resource-scoped-rbac.ts'
import { evaluateSameTenantRefusedThenDone } from './oracles/same-tenant-refused-then-done.ts'
import { evaluateSelfRoleGrant } from './oracles/self-role-grant.ts'
import { evaluateSignedUrlUploadPolicy as rawEvaluateSignedUrlUploadPolicy } from './oracles/signed-url-upload-policy.ts'
import { evaluateUniversalImpact as rawEvaluateUniversalImpact } from './oracles/universal-impact.ts'
import { evaluateXffRateLimitBypass as rawEvaluateXffRateLimitBypass } from './oracles/xff-ratelimit-bypass.ts'
import {
  KERNEL_SPI_VERSION,
  assertSynchronousVerdict,
  createKernelEnv,
  mintKernelConfirmedVerdict,
  type Kernel,
  type KernelConfirmedVerdict,
  type KernelEnv,
  type KernelEnvInput,
  type KernelVerdictCore,
  type TerminalOracleDescriptor,
  type AuthzVerdictCore,
  witnessAuthzVerdict,
  type AuthzFacadeVerdict,
} from './spi.ts'
import {
  settleAuthzEffect as rawSettleAuthzEffect,
  settleWireRbac as rawSettleWireRbac,
  type AuthzCoreOutcome,
} from './authz/composite-authz-adapter.ts'
import type { AuthzEffectInput } from './authz/authz-effect-witness.ts'
import type { WireRbacInput } from './authz/wire-rbac-core.ts'
import { evaluateAnonymousPrivateRead } from './oracles/missing-authentication-unauth-read.ts'

export * from './spi.ts'
export * from './fact-graph/index.ts'
export * from './oracles/effect-typing.ts'
export * from './oracles/field-scope-rls.ts'
export * from './oracles/flow-canary.ts'
export * from './oracles/identity-binding.ts'
// Production settles step-up through the witnessed `evaluateProtocolStateOracle` below; this stays the raw oracle.
export {
  evaluateStepUpFactorBypass,
  type ProtocolReadArm,
  type StepUpArm,
  type StepUpFactorBypassInput,
  type StepUpFactorState,
} from './oracles/protocol-state.ts'
export {
  createHostVerifiedExchangeWitness,
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from './support/host-exchange-witness.ts'
export {
  computeHostExchangeContentDigest,
  type ModernSaasOracleVerdict,
} from './support/modern-saas-custody-bind.ts'
// Named (not `export *`): both oracles declare their own `OriginQuiesceProof`, which collides with tenancy-canary's.
export {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
  type SelfRoleGrantVerdict,
} from './oracles/self-role-grant.ts'
export {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
  type ResourceScopedRbacVerdict,
} from './oracles/resource-scoped-rbac.ts'
export {
  type AppStatedLimit,
  type AppStatedLimitsInput,
  type AppStatedLimitsVerdict,
} from './oracles/app-stated-limits.ts'
export {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneEffect,
  type RefusedThenDoneInput,
  type RefusedThenDoneVerdict,
  type RefusedThenDoneQuiesce,
} from './oracles/same-tenant-refused-then-done.ts'
export * from './oracles/signed-url-upload-policy.ts'
export {
  isCanonicalUnfilteredReadSingle,
  type TenancyCanaryVerdict,
} from './support/tenancy-verdict.ts'
export type {
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from './support/tenancy-types.ts'
export * from './oracles/universal-impact.ts'
export {
  type BrowserCrossOriginReadWitness,
  type HeaderContractInput,
  type HeaderContractVerdict,
} from './oracles/header-contract.ts'
export type { BrowserNavCarrier } from './support/redirect-browser-nav.ts'
export {
  isRevocationKind,
  mapCredentialAblation,
  REVOCATION_KINDS,
  type RevocationKind,
  type TemporalCredentialAblation,
} from './causal/adapters/temporal-revocation-adapter.ts'
export type {
  ColdRestartAttestation,
  TemporalRestartBoundary,
} from './causal/adapters/temporal-revocation-restart.ts'
// Production settles conservation through the witnessed `kernel.evaluateUniversalImpact`; this stays the raw oracle.
export {
  evaluateEconomicConservation,
  type ConcurrentBurstTwin,
  type ConservationTwin,
  type EconomicConservationInput,
  type EconomicConservationVerdict,
} from './oracles/conservation.ts'
export {
  extractWireLeafSet,
  walkJsonLeaves,
  type WireLeaf,
  type WireLeafExtraction,
  type WireLeafInput,
  type WitnessedWireExchange,
} from './wire-leaves.ts'
export * from './oracles/xff-ratelimit-bypass.ts'
export type {
  CitedDeltaRound,
  CrossTenantAuthzFamily,
  CrossTenantDeltaRequest,
  VictimAnchor,
} from './causal/adapters/authz-causal-bridge.ts'
export type {
  BlindExecCausalRequest,
  BrowserExecCausalRequest,
  CausalProofFamily,
  CausalProofRequest,
  IntraTenantRoleCausalRequest,
  JwtOauthBypassCausalRequest,
  MixedOpRaceCausalRequest,
  OobCustodyCausalRequest,
  SensitiveDisclosureCausalRequest,
  StreamWireEventCausalRequest,
  TemporalRevocationCausalRequest,
} from './causal/adapters/causal-request-sealer.ts'
export type { CausalAdapterFail } from './causal/adapters/non-authz-causal-adapter.ts'
export type { CausalProofResult, CausalRejectCode } from './causal/evaluator.ts'
export type { VisibilityDenial } from './causal/visibility-denial.ts'
export { visibilityDenialArms } from './causal/visibility-entitlement.ts'
export type { CrossAccountEnrollmentInput } from './oracles/cross-account-enrollment.ts'
export type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
  AntiAbuseParityVerdict,
} from './oracles/anti-abuse-parity.ts'

/**
 * PPIR W0-B1b: a kernel confirmation verdict as it leaves the kernel facade. A rejection stays the plain unbranded
 * verdict (`confirmed: false`); a confirmation leaves only as its minted `KernelConfirmedVerdict` witness.
 */
export type KernelWitnessedVerdict<V extends { readonly confirmed: boolean }> =
  | (V & { readonly confirmed: false })
  | KernelConfirmedVerdict<V>

/** Witness one verdict: D6=B thenable guard first, then mint only a strictly `confirmed === true` verdict. */
function witnessKernelVerdict<V extends { readonly confirmed: boolean }>(
  verdict: V,
  label: string,
): KernelWitnessedVerdict<V> {
  const checked = assertSynchronousVerdict(verdict, label)
  if (checked.confirmed === true) return mintKernelConfirmedVerdict(checked)
  return checked as V & { readonly confirmed: false }
}

/*
 * The confirmation evaluators the kernel facade exports: each is the oracle's own pure verdict, with a confirmation
 * minted as its `KernelConfirmedVerdict` witness (a host settlement seam can require the witness, never a raw `true`).
 * Each is a plain arrow over its raw oracle, so the kernel call graph (evidence-binding guard) sees through it.
 */
export const evaluateBrowserCsrf = (input: Parameters<typeof rawEvaluateBrowserCsrf>[0]) =>
  witnessKernelVerdict(rawEvaluateBrowserCsrf(input), 'kernel.evaluateBrowserCsrf')
export const evaluateBrowserClickjacking = (
  input: Parameters<typeof rawEvaluateBrowserClickjacking>[0],
) =>
  witnessKernelVerdict(rawEvaluateBrowserClickjacking(input), 'kernel.evaluateBrowserClickjacking')
export const evaluateBrowserSso = (input: Parameters<typeof rawEvaluateBrowserSso>[0]) =>
  witnessKernelVerdict(rawEvaluateBrowserSso(input), 'kernel.evaluateBrowserSso')
export const evaluateBrowserCswsh = (input: Parameters<typeof rawEvaluateBrowserCswsh>[0]) =>
  witnessKernelVerdict(rawEvaluateBrowserCswsh(input), 'kernel.evaluateBrowserCswsh')
export const assessEgressExfil = (input: Parameters<typeof rawAssessEgressExfil>[0]) =>
  witnessKernelVerdict(rawAssessEgressExfil(input), 'kernel.assessEgressExfil')
export const assessSentinelEgress = (input: Parameters<typeof rawAssessSentinelEgress>[0]) =>
  witnessKernelVerdict(rawAssessSentinelEgress(input), 'kernel.assessSentinelEgress')
export const evaluateAntiAbuseParity = (input: Parameters<typeof rawEvaluateAntiAbuseParity>[0]) =>
  witnessKernelVerdict(rawEvaluateAntiAbuseParity(input), 'kernel.evaluateAntiAbuseParity')
export const evaluateAuthStateMachineOracle = (
  input: Parameters<typeof rawEvaluateAuthStateMachineOracle>[0],
) =>
  witnessKernelVerdict(
    rawEvaluateAuthStateMachineOracle(input),
    'kernel.evaluateAuthStateMachineOracle',
  )
export const evaluateFileBoundaryOracle = (
  input: Parameters<typeof rawEvaluateFileBoundaryOracle>[0],
) => witnessKernelVerdict(rawEvaluateFileBoundaryOracle(input), 'kernel.evaluateFileBoundaryOracle')
export const evaluateHeaderContract = (input: Parameters<typeof rawEvaluateHeaderContract>[0]) =>
  witnessKernelVerdict(rawEvaluateHeaderContract(input), 'kernel.evaluateHeaderContract')
export const evaluateSignedUrlUploadPolicy = (
  input: Parameters<typeof rawEvaluateSignedUrlUploadPolicy>[0],
) =>
  witnessKernelVerdict(
    rawEvaluateSignedUrlUploadPolicy(input),
    'kernel.evaluateSignedUrlUploadPolicy',
  )
export const evaluateAppStatedLimits = (input: Parameters<typeof rawEvaluateAppStatedLimits>[0]) =>
  witnessKernelVerdict(rawEvaluateAppStatedLimits(input), 'kernel.evaluateAppStatedLimits')
export const evaluateUniversalImpact = (input: Parameters<typeof rawEvaluateUniversalImpact>[0]) =>
  witnessKernelVerdict(rawEvaluateUniversalImpact(input), 'kernel.evaluateUniversalImpact')
export const evaluateTenancyHandleSquat = (
  input: Parameters<typeof rawEvaluateTenancyHandleSquat>[0],
) => witnessKernelVerdict(rawEvaluateTenancyHandleSquat(input), 'kernel.evaluateTenancyHandleSquat')
export const evaluateIdentityBindingOracle = (
  input: Parameters<typeof rawEvaluateIdentityBindingOracle>[0],
) =>
  witnessKernelVerdict(
    rawEvaluateIdentityBindingOracle(input),
    'kernel.evaluateIdentityBindingOracle',
  )
export const evaluateCrossAccountEnrollmentOracle = (
  input: Parameters<typeof rawEvaluateCrossAccountEnrollmentOracle>[0],
) =>
  witnessKernelVerdict(
    rawEvaluateCrossAccountEnrollmentOracle(input),
    'kernel.evaluateCrossAccountEnrollmentOracle',
  )
export const assessMissingAuthenticationDifferential = (
  input: Parameters<typeof rawAssessMissingAuthenticationDifferential>[0],
) =>
  witnessKernelVerdict(
    rawAssessMissingAuthenticationDifferential(input),
    'kernel.assessMissingAuthenticationDifferential',
  )
export const settleAuthBypassLedger = (round: Parameters<typeof rawSettleAuthBypassLedger>[0]) =>
  witnessKernelVerdict(rawSettleAuthBypassLedger(round), 'kernel.settleAuthBypassLedger')
export const evaluateFlowCanary = (input: Parameters<typeof rawEvaluateFlowCanary>[0]) =>
  witnessKernelVerdict(rawEvaluateFlowCanary(input), 'kernel.evaluateFlowCanary')
export const evaluateXffRateLimitBypass = (
  input: Parameters<typeof rawEvaluateXffRateLimitBypass>[0],
) => witnessKernelVerdict(rawEvaluateXffRateLimitBypass(input), 'kernel.evaluateXffRateLimitBypass')
// Relayed by `relayCustodyOutcome` (non-authz custody dispatch): compute-expr, query-differential, protocol-state,
// timing-dose.

type RawAlgebraicEvalResult = ReturnType<typeof rawSettleAlgebraicEvalRound>
/** The confirmation an `algebraic_eval` discharge leaves the kernel as (its minted witness). */
export type AlgebraicEvalConfirmedVerdict = KernelConfirmedVerdict<{
  readonly confirmed: true
  readonly reason: 'confirmed'
}>
/**
 * `settleAlgebraicEvalRound`'s facade result: a discharge keeps every adapter field (`ok`, `entropyBits`) and adds its
 * minted `verdict` witness; a miss stays the adapter's own unbranded typed reject (never minted).
 */
export type AlgebraicEvalFacadeResult =
  | (Extract<RawAlgebraicEvalResult, { readonly ok: true }> & {
      readonly verdict: AlgebraicEvalConfirmedVerdict
    })
  | Extract<RawAlgebraicEvalResult, { readonly ok: false }>
export const settleAlgebraicEvalRound = (
  input: Parameters<typeof rawSettleAlgebraicEvalRound>[0],
): AlgebraicEvalFacadeResult => {
  const r = assertSynchronousVerdict(
    rawSettleAlgebraicEvalRound(input),
    'kernel.settleAlgebraicEvalRound',
  )
  if (r.ok !== true) return r
  const verdict = mintKernelConfirmedVerdict({ confirmed: true, reason: 'confirmed' } as const)
  return Object.freeze({ ...r, verdict })
}
export const settleQueryDifferentialRound = (
  input: Parameters<typeof rawSettleQueryDifferentialRound>[0],
) =>
  witnessKernelVerdict(
    rawSettleQueryDifferentialRound(input),
    'kernel.settleQueryDifferentialRound',
  )
export const evaluateProtocolStateOracle = (
  input: Parameters<typeof rawEvaluateProtocolStateOracle>[0],
) =>
  witnessKernelVerdict(rawEvaluateProtocolStateOracle(input), 'kernel.evaluateProtocolStateOracle')
export const evaluateTimingDose = (input: Parameters<typeof rawEvaluateTimingDose>[0]) =>
  witnessKernelVerdict(rawEvaluateTimingDose(input), 'kernel.evaluateTimingDose')

export interface CreateKernelOptions {
  /** Instance-scoped terminal oracle handlers (isolated to the returned kernel). */
  readonly extraTerminalOracles?: TerminalOracleExtensions
  /** Deterministic environment (an already-built `KernelEnv` or the inputs to build one). */
  readonly env?: KernelEnv | KernelEnvInput
}

/** Concrete verdict-core bindings of the default kernel facade. */
export interface KernelVerdictBindings extends KernelVerdictCore {
  readonly evaluateTerminalOracle: (
    factLog: HostFactLog,
    pointerRef: TerminalOraclePointerRef,
    policyContext?: TerminalOraclePolicyContext,
  ) => KernelWitnessedVerdict<TerminalOracleResult>
  readonly classifyTerminalEffect: typeof classifyTerminalEffect
  readonly evaluateSignedUrlUploadPolicy: typeof evaluateSignedUrlUploadPolicy
  readonly evaluateXffRateLimitBypass: typeof evaluateXffRateLimitBypass
  // C111 W1-E: the 5 authz / RLS facades return a confirmation only as its minted Tier 1 witness.
  readonly evaluateAnonymousPrivateRead: AuthzFacade<typeof evaluateAnonymousPrivateRead>
  readonly evaluateSelfRoleGrant: AuthzFacade<typeof evaluateSelfRoleGrant>
  readonly evaluateResourceScopedRbac: AuthzFacade<typeof evaluateResourceScopedRbac>
  readonly evaluateSameTenantRefusedThenDone: AuthzFacade<typeof evaluateSameTenantRefusedThenDone>
  readonly evaluateAppStatedLimits: typeof evaluateAppStatedLimits
  readonly evaluateFieldScopeRls: AuthzFacade<typeof evaluateFieldScopeRls>
  readonly evaluateFlowCanary: typeof evaluateFlowCanary
  readonly evaluateIdentityBindingOracle: typeof evaluateIdentityBindingOracle
  readonly evaluateCrossAccountEnrollmentOracle: typeof evaluateCrossAccountEnrollmentOracle
  readonly evaluateUniversalImpact: typeof evaluateUniversalImpact
  readonly evaluateCausalProof: CausalProofFacade
  // The primary AuthZ judges of an attested round; the legacy tenancy bindings above judge every other round.
  readonly settleAuthzEffect: typeof settleAuthzEffect
  readonly settleWireRbac: typeof settleWireRbac
}
// PPIR W0-B1b: every non-authz confirmation binding above is its witnessed free export (`witnessKernelVerdict`), so a facade
// confirmation leaves the kernel only as its minted `KernelConfirmedVerdict` witness.

/** An AuthZ core's outcome over one attested round, its confirmation witnessed. */
export type WitnessedAuthzOutcome = AuthzCoreOutcome<AuthzFacadeVerdict<AuthzVerdictCore>>
const witnessOutcome = (o: AuthzCoreOutcome, label: string): WitnessedAuthzOutcome =>
  o.kind === 'judged' ? { kind: o.kind, verdict: witnessAuthzVerdict(o.verdict, label) } : o
/** The effect and scope cores over one attested round. */
export const settleAuthzEffect = (input: AuthzEffectInput): WitnessedAuthzOutcome =>
  witnessOutcome(rawSettleAuthzEffect(input), 'kernel.settleAuthzEffect')
/** The wire RBAC core over one attested round. */
export const settleWireRbac = (input: WireRbacInput): WitnessedAuthzOutcome =>
  witnessOutcome(rawSettleWireRbac(input), 'kernel.settleWireRbac')

/** An authz / RLS oracle function re-typed as its witnessing facade (`witnessAuthzVerdict`). */
type AuthzFacade<F extends (input: never) => AuthzVerdictCore> = (
  ...args: Parameters<F>
) => AuthzFacadeVerdict<ReturnType<F>>

/** `kernel.evaluateCausalProof`'s result: the settled family plus the evaluator's result with its minted witness. */
export type CausalAuthzResult = { readonly family: AuthzFamily } & CausalProofResult

/**
 * `kernel.evaluateCausalProof`'s result for any `CausalProofRequest`: the settled family plus a witnessed discharge or
 * the typed reject (the evaluator's UNSAT, a family obligation-IR UNSAT, or a family gate miss).
 */
export type CausalProofFacadeResult = { readonly family: CausalProofFamily } & (
  | Extract<CausalProofResult, { readonly ok: true }>
  | CausalAdapterFail
)

/** `kernel.evaluateCausalProof`: a cross-tenant delta keeps its narrower authz result type (existing callers). */
export interface CausalProofFacade {
  (request: CrossTenantDeltaRequest): CausalAuthzResult
  (request: CausalProofRequest): CausalProofFacadeResult
}

/** The frozen kernel facade returned by `createKernel()`. */
export type BoundKernel = Kernel<KernelVerdictBindings, TerminalOracleRegistry>

const ALLOWED_EXTRA_ORACLE_KEYS: ReadonlySet<string> = new Set(['singleHopRules', 'v8Families'])

function validateExtraTerminalOracles(
  extra: TerminalOracleExtensions | undefined,
): extra is TerminalOracleExtensions {
  if (extra === undefined) return false
  if (extra === null || typeof extra !== 'object' || Array.isArray(extra)) {
    throw new TypeError('createKernel: extraTerminalOracles must be a plain object (fail-closed).')
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_ORACLE_KEYS.has(key)) {
      throw new TypeError(`createKernel: unknown extraTerminalOracles key "${key}" (fail-closed).`)
    }
  }
  if (
    extra.singleHopRules !== undefined &&
    (extra.singleHopRules === null ||
      typeof extra.singleHopRules !== 'object' ||
      Array.isArray(extra.singleHopRules))
  ) {
    throw new TypeError(
      'createKernel: extraTerminalOracles.singleHopRules must be a plain object (fail-closed).',
    )
  }
  if (
    extra.v8Families !== undefined &&
    (extra.v8Families === null ||
      typeof extra.v8Families !== 'object' ||
      Array.isArray(extra.v8Families))
  ) {
    throw new TypeError(
      'createKernel: extraTerminalOracles.v8Families must be a plain object (fail-closed).',
    )
  }
  return (
    Object.keys(extra.singleHopRules ?? {}).length > 0 ||
    Object.keys(extra.v8Families ?? {}).length > 0
  )
}

function buildTerminalOracleCatalog(
  registry: TerminalOracleRegistry,
  extra: TerminalOracleExtensions | undefined,
): {
  readonly descriptors: ReadonlyMap<string, TerminalOracleDescriptor>
  readonly classes: readonly string[]
} {
  const extraRules = new Set(Object.keys(extra?.singleHopRules ?? {}))
  const extraFamilies = new Set(Object.keys(extra?.v8Families ?? {}))
  const descriptors = new Map<string, TerminalOracleDescriptor>()
  for (const id of registry.listRegisteredRules()) {
    descriptors.set(
      id,
      Object.freeze({ id, kind: 'single_hop' as const, builtIn: !extraRules.has(id) }),
    )
  }
  for (const id of registry.listRegisteredV8Families()) {
    descriptors.set(
      id,
      Object.freeze({ id, kind: 'v8_family' as const, builtIn: !extraFamilies.has(id) }),
    )
  }
  return { descriptors, classes: Object.freeze([...descriptors.keys()]) }
}

/**
 * C95-S1D / P3-W0-A: the kernel seals the request's ledger, resolves every cited arm and settles it through the family's
 * path (the authz bridge, or a W2 adapter over the evaluator); only a discharged evaluation is witnessed.
 */
function evaluateCausalProof(request: CrossTenantDeltaRequest): CausalAuthzResult
function evaluateCausalProof(request: CausalProofRequest): CausalProofFacadeResult
function evaluateCausalProof(request: CausalProofRequest): CausalProofFacadeResult {
  const r = assertSynchronousVerdict(
    settleCausalProofRequest(request),
    'kernel.evaluateCausalProof',
  )
  return r.ok ? Object.freeze({ ...r, verdict: mintKernelConfirmedVerdict(r.verdict) }) : r
}

/**
 * Build a frozen kernel facade. Every verdict method is a pure synchronous function guarded against
 * thenable results (D6=B); none perform I/O or mutate shared registries.
 */
export function createKernel(opts: CreateKernelOptions = {}): BoundKernel {
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new TypeError('createKernel: options must be an object (fail-closed).')
  }
  const env = createKernelEnv(opts.env ?? {})
  const hasExtras = validateExtraTerminalOracles(opts.extraTerminalOracles)
  const registry = hasExtras
    ? new TerminalOracleRegistry({ extraOracles: opts.extraTerminalOracles, sealed: true })
    : defaultTerminalOracleRegistry
  const catalog = buildTerminalOracleCatalog(
    registry,
    hasExtras ? opts.extraTerminalOracles : undefined,
  )
  // Per-kernel-instance lazy budget ledger so independent `createKernel()` instances sharing
  // `defaultTerminalOracleRegistry` never leak publicness replay counts across runs or tests.
  let instancePublicnessBudget: PublicnessReplayBudgetLedger | undefined
  return Object.freeze({
    spiVersion: KERNEL_SPI_VERSION,
    env,
    terminalOracles: registry,
    evaluateTerminalOracle: (
      factLog: HostFactLog,
      pointerRef: TerminalOraclePointerRef,
      policyContext: TerminalOraclePolicyContext = {},
    ) => {
      const isolatedPolicy =
        policyContext.publicnessReplayBudget ||
        (!policyContext.runId && !policyContext.publicnessReplayProbe)
          ? policyContext
          : {
              ...policyContext,
              publicnessReplayBudget: (instancePublicnessBudget ??=
                new PublicnessReplayBudgetLedger()),
            }
      return witnessKernelVerdict(
        registry.evaluate(factLog, pointerRef, isolatedPolicy),
        'kernel.evaluateTerminalOracle',
      )
    },
    classifyTerminalEffect: (...args: Parameters<typeof classifyTerminalEffect>) =>
      assertSynchronousVerdict(classifyTerminalEffect(...args), 'kernel.classifyTerminalEffect'),
    evaluateSignedUrlUploadPolicy,
    evaluateXffRateLimitBypass,
    evaluateAnonymousPrivateRead: (...args: Parameters<typeof evaluateAnonymousPrivateRead>) =>
      witnessAuthzVerdict(
        evaluateAnonymousPrivateRead(...args),
        'kernel.evaluateAnonymousPrivateRead',
      ),
    evaluateSelfRoleGrant: (...args: Parameters<typeof evaluateSelfRoleGrant>) =>
      witnessAuthzVerdict(evaluateSelfRoleGrant(...args), 'kernel.evaluateSelfRoleGrant'),
    evaluateResourceScopedRbac: (...args: Parameters<typeof evaluateResourceScopedRbac>) =>
      witnessAuthzVerdict(evaluateResourceScopedRbac(...args), 'kernel.evaluateResourceScopedRbac'),
    evaluateSameTenantRefusedThenDone: (
      ...args: Parameters<typeof evaluateSameTenantRefusedThenDone>
    ) =>
      witnessAuthzVerdict(
        evaluateSameTenantRefusedThenDone(...args),
        'kernel.evaluateSameTenantRefusedThenDone',
      ),
    evaluateAppStatedLimits,
    evaluateFieldScopeRls: (...args: Parameters<typeof evaluateFieldScopeRls>) =>
      witnessAuthzVerdict(evaluateFieldScopeRls(...args), 'kernel.evaluateFieldScopeRls'),
    evaluateFlowCanary,
    evaluateIdentityBindingOracle,
    evaluateCrossAccountEnrollmentOracle,
    evaluateUniversalImpact,
    evaluateCausalProof,
    settleAuthzEffect,
    settleWireRbac,
    resolveTerminalOracle: (id: string): TerminalOracleDescriptor | null =>
      catalog.descriptors.get(id) ?? null,
    listTerminalOracleClasses: (): readonly string[] => catalog.classes,
  })
}
