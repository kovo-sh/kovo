/**
 * Confirmation-kernel facade (Wave 4 W4-B1; locked decisions D1=A, D6=B).
 *
 * `createKernel()` returns a FROZEN facade binding the pure synchronous verdict core. Each instance owns
 * its terminal oracle registry: with no `extraTerminalOracles` it reuses the sealed process default
 * (verdict-identical to the legacy free functions); with extras it builds a NEW sealed registry so the
 * extension is isolated to that instance and never mutates `defaultTerminalOracleRegistry` or any other
 * kernel. Hydrators, receipt builders and host-fact-log signing stay inside R3-05 (D1=A).
 */
import {
  verifyCompositeReceipt,
  type CompositeVerifyOptions,
  type HostSignedTranscript,
} from '../composite-receipt.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { PublicnessReplayBudgetLedger } from '../proof-kernel/publicness.ts'
import type { KernelConfirmedVerdict } from '../../shared/brands.ts'
import { verifyReceipt, type ReceiptVerification } from '../proof-receipt.ts'
import {
  TerminalOracleRegistry,
  defaultTerminalOracleRegistry,
  type TerminalOracleExtensions,
  type TerminalOraclePointerRef,
  type TerminalOraclePolicyContext,
  type TerminalOracleResult,
} from '../terminal-oracle-registry.ts'
import { hasAuthorityInTenant } from '../v8-oracle-hydrate.ts'
import type { AuthzFamily, CrossTenantDeltaRequest } from './causal/adapters/authz-causal-bridge.ts'
import {
  settleCausalProofRequest,
  type CausalProofFamily,
  type CausalProofRequest,
} from './causal/adapters/causal-request-sealer.ts'
import type { CausalAdapterFail } from './causal/adapters/non-authz-causal-adapter.ts'
import type { CausalProofResult } from './causal/evaluator.ts'
import { evaluateAppStatedLimits } from './oracles/app-stated-limits.ts'
import { classifyTerminalEffect } from './oracles/effect-typing.ts'
import { evaluateFieldScopeRls } from './oracles/field-scope-rls.ts'
import { evaluateFlowCanary } from './oracles/flow-canary.ts'
import { evaluateIdentityBindingOracle } from './oracles/identity-binding.ts'
import { evaluateIntraTenantRbac } from './oracles/intra-tenant-rbac.ts'
import { evaluateResourceScopedRbac } from './oracles/resource-scoped-rbac.ts'
import { evaluateScaCorroboratedCve } from './oracles/sca-corroborated-cve.ts'
import { evaluateSameTenantRefusedThenDone } from './oracles/same-tenant-refused-then-done.ts'
import { evaluateSelfRoleGrant } from './oracles/self-role-grant.ts'
import { evaluateSignedUrlUploadPolicy } from './oracles/signed-url-upload-policy.ts'
import { evaluateTenancyCanary } from './oracles/tenancy-canary.ts'
import { evaluateUniversalImpact } from './oracles/universal-impact.ts'
import { evaluateXffRateLimitBypass } from './oracles/xff-ratelimit-bypass.ts'
import {
  KERNEL_SPI_VERSION,
  assertSynchronousVerdict,
  createKernelEnv,
  mintKernelConfirmedVerdict,
  type Kernel,
  type KernelEnv,
  type KernelEnvInput,
  type KernelVerdictCore,
  type TerminalOracleDescriptor,
  type AuthzVerdictCore,
  witnessAuthzVerdict,
  type AuthzFacadeVerdict,
  type CounterfactualPremiseTelemetry,
} from './spi.ts'

export * from './spi.ts'
export * from './fact-graph/index.ts'
export * from './oracles/effect-typing.ts'
export * from './oracles/field-scope-rls.ts'
export * from './oracles/flow-canary.ts'
export * from './oracles/identity-binding.ts'
export * from './oracles/intra-tenant-rbac.ts'
export {
  evaluateStepUpFactorBypass,
  type ProtocolReadArm,
  type StepUpArm,
  type StepUpFactorBypassInput,
  type StepUpFactorState,
} from './oracles/protocol-state.ts'
export * from './oracles/sca-corroborated-cve.ts'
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
  evaluateAppStatedLimits,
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
export * from './oracles/tenancy-canary.ts'
export * from './oracles/universal-impact.ts'
export {
  evaluateHeaderContract,
  type BrowserCrossOriginReadWitness,
  type HeaderContractInput,
  type HeaderContractVerdict,
} from './oracles/header-contract.ts'
export type { BrowserNavCarrier, BrowserNavWitness } from './support/redirect-browser-nav.ts'
export {
  evaluateTemporalRevocation,
  type RevocationKind,
  type TemporalRevocationInput,
  type TemporalRevocationVerdict,
} from './oracles/temporal-revocation.ts'
export {
  evaluateEconomicConservation,
  type ConcurrentBurstTwin,
  type ConservationTwin,
  type EconomicConservationInput,
  type EconomicConservationVerdict,
} from './oracles/conservation.ts'
export {
  extractWireLeafSet,
  extractWireLeaves,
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
export {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
  type AntiAbuseParityVerdict,
} from './oracles/anti-abuse-parity.ts'

export interface CreateKernelOptions {
  /** Instance-scoped terminal oracle handlers (isolated to the returned kernel). */
  readonly extraTerminalOracles?: TerminalOracleExtensions
  /** Deterministic environment (an already-built `KernelEnv` or the inputs to build one). */
  readonly env?: KernelEnv | KernelEnvInput
}

/** Concrete verdict-core bindings of the default kernel facade. */
export interface KernelVerdictBindings extends KernelVerdictCore {
  /** A confirmed verification is returned only as its frozen `KernelConfirmedVerdict` witness. */
  readonly verifyReceipt: (
    ...args: Parameters<typeof verifyReceipt>
  ) =>
    | (ReceiptVerification & { readonly confirmed: false })
    | KernelConfirmedVerdict<ReceiptVerification>
  readonly verifyCompositeReceipt: typeof verifyCompositeReceipt
  readonly evaluateTerminalOracle: (
    factLog: HostFactLog,
    pointerRef: TerminalOraclePointerRef,
    policyContext?: TerminalOraclePolicyContext,
  ) => TerminalOracleResult
  readonly classifyTerminalEffect: typeof classifyTerminalEffect
  readonly evaluateScaCorroboratedCve: typeof evaluateScaCorroboratedCve
  readonly evaluateSignedUrlUploadPolicy: typeof evaluateSignedUrlUploadPolicy
  readonly evaluateXffRateLimitBypass: typeof evaluateXffRateLimitBypass
  // C111 W1-E: the 6 authz / RLS facades return a confirmation only as its minted Tier 1 witness.
  readonly evaluateTenancyCanary: AuthzFacade<typeof evaluateTenancyCanary>
  readonly evaluateIntraTenantRbac: AuthzFacade<typeof evaluateIntraTenantRbac>
  readonly evaluateSelfRoleGrant: AuthzFacade<typeof evaluateSelfRoleGrant>
  readonly evaluateResourceScopedRbac: AuthzFacade<typeof evaluateResourceScopedRbac>
  readonly evaluateSameTenantRefusedThenDone: AuthzFacade<typeof evaluateSameTenantRefusedThenDone>
  readonly evaluateAppStatedLimits: typeof evaluateAppStatedLimits
  readonly evaluateFieldScopeRls: AuthzFacade<typeof evaluateFieldScopeRls>
  /** Non-minting counterfactual replay of an RBAC input under a substituted premise (telemetry, never a verdict). */
  readonly replayCounterfactualPremise: (
    input: Parameters<typeof evaluateIntraTenantRbac>[0],
  ) => CounterfactualPremiseTelemetry
  readonly evaluateFlowCanary: typeof evaluateFlowCanary
  readonly evaluateIdentityBindingOracle: typeof evaluateIdentityBindingOracle
  readonly evaluateUniversalImpact: typeof evaluateUniversalImpact
  readonly hasAuthorityInTenant: typeof hasAuthorityInTenant
  readonly evaluateCausalProof: CausalProofFacade
}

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
    // H2: a confirmed receipt leaves the facade only as its minted witness (the `FindingSink`/OOB persist input).
    verifyReceipt: (...args: Parameters<typeof verifyReceipt>) => {
      const res = assertSynchronousVerdict(verifyReceipt(...args), 'kernel.verifyReceipt')
      return res.confirmed ? mintKernelConfirmedVerdict(res) : { ...res, confirmed: false as const }
    },
    // R3-05: always pin this kernel's bound sealed registry; overriding `oracleEvaluator` fails closed.
    verifyCompositeReceipt: (
      rawReceipt: unknown,
      hostTranscript: HostSignedTranscript,
      options: CompositeVerifyOptions = {},
    ) => {
      if (options === null || typeof options !== 'object' || Array.isArray(options)) {
        throw new TypeError(
          'kernel.verifyCompositeReceipt: options must be an object (fail-closed).',
        )
      }
      if (options.oracleEvaluator !== undefined && options.oracleEvaluator !== registry) {
        throw new TypeError(
          'kernel.verifyCompositeReceipt: cannot override the kernel-bound terminal oracle registry (fail-closed; build a dedicated kernel via createKernel({ extraTerminalOracles }) instead).',
        )
      }
      return assertSynchronousVerdict(
        verifyCompositeReceipt(rawReceipt, hostTranscript, {
          ...options,
          oracleEvaluator: registry,
        }),
        'kernel.verifyCompositeReceipt',
      )
    },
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
      const res = assertSynchronousVerdict(
        registry.evaluate(factLog, pointerRef, isolatedPolicy),
        'kernel.evaluateTerminalOracle',
      )
      return res.confirmed ? mintKernelConfirmedVerdict(res) : res
    },
    classifyTerminalEffect: (...args: Parameters<typeof classifyTerminalEffect>) =>
      assertSynchronousVerdict(classifyTerminalEffect(...args), 'kernel.classifyTerminalEffect'),
    evaluateScaCorroboratedCve: (...args: Parameters<typeof evaluateScaCorroboratedCve>) =>
      assertSynchronousVerdict(
        evaluateScaCorroboratedCve(...args),
        'kernel.evaluateScaCorroboratedCve',
      ),
    evaluateSignedUrlUploadPolicy: (...args: Parameters<typeof evaluateSignedUrlUploadPolicy>) =>
      assertSynchronousVerdict(
        evaluateSignedUrlUploadPolicy(...args),
        'kernel.evaluateSignedUrlUploadPolicy',
      ),
    evaluateXffRateLimitBypass: (...args: Parameters<typeof evaluateXffRateLimitBypass>) =>
      assertSynchronousVerdict(
        evaluateXffRateLimitBypass(...args),
        'kernel.evaluateXffRateLimitBypass',
      ),
    evaluateTenancyCanary: (...args: Parameters<typeof evaluateTenancyCanary>) =>
      witnessAuthzVerdict(evaluateTenancyCanary(...args), 'kernel.evaluateTenancyCanary'),
    evaluateIntraTenantRbac: (...args: Parameters<typeof evaluateIntraTenantRbac>) =>
      witnessAuthzVerdict(evaluateIntraTenantRbac(...args), 'kernel.evaluateIntraTenantRbac'),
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
    evaluateAppStatedLimits: (...args: Parameters<typeof evaluateAppStatedLimits>) =>
      assertSynchronousVerdict(evaluateAppStatedLimits(...args), 'kernel.evaluateAppStatedLimits'),
    evaluateFieldScopeRls: (...args: Parameters<typeof evaluateFieldScopeRls>) =>
      witnessAuthzVerdict(evaluateFieldScopeRls(...args), 'kernel.evaluateFieldScopeRls'),
    // C111 W1-E: the same pure RBAC evaluation, reported as unbranded telemetry (never minted, never confirmed).
    replayCounterfactualPremise: (
      input: Parameters<typeof evaluateIntraTenantRbac>[0],
    ): CounterfactualPremiseTelemetry => {
      const v = assertSynchronousVerdict(
        evaluateIntraTenantRbac(input),
        'kernel.replayCounterfactualPremise',
      )
      return Object.freeze({
        kind: 'counterfactual_premise_replay' as const,
        wouldConfirm: v.confirmed === true,
        rejectedBy: v.confirmed ? null : v.rejectedBy,
      })
    },
    evaluateFlowCanary: (...args: Parameters<typeof evaluateFlowCanary>) =>
      assertSynchronousVerdict(evaluateFlowCanary(...args), 'kernel.evaluateFlowCanary'),
    evaluateIdentityBindingOracle: (...args: Parameters<typeof evaluateIdentityBindingOracle>) =>
      assertSynchronousVerdict(
        evaluateIdentityBindingOracle(...args),
        'kernel.evaluateIdentityBindingOracle',
      ),
    evaluateUniversalImpact: (...args: Parameters<typeof evaluateUniversalImpact>) =>
      assertSynchronousVerdict(evaluateUniversalImpact(...args), 'kernel.evaluateUniversalImpact'),
    hasAuthorityInTenant: (...args: Parameters<typeof hasAuthorityInTenant>) =>
      assertSynchronousVerdict(hasAuthorityInTenant(...args), 'kernel.hasAuthorityInTenant'),
    evaluateCausalProof,
    resolveTerminalOracle: (id: string): TerminalOracleDescriptor | null =>
      catalog.descriptors.get(id) ?? null,
    listTerminalOracleClasses: (): readonly string[] => catalog.classes,
  })
}
