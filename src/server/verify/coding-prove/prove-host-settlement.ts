/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the
 * untouched confirmation kernel (tenancy, intra-tenant RBAC, secondary FK, compute-expr, query-differential,
 * protocol-state, timing-dose, browser-exec, causal sensitive-disclosure, terminal / OOB fallback). The script's own
 * return value is never consulted. This file is the arm table only: each family's settlement lives in its sibling
 * module (`prove-tenancy-settlement.ts`, `prove-query-diff-settlement.ts`, `prove-terminal-settlement.ts`, ...), or in a
 * flat route settlement `oracles/<name>.settle.ts` that settles its arm ahead of the built-in handler here.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  rbacAutoMatrixAdoption,
  settleAuthzRound,
  settleWithAutoMatrix,
} from './prove-authz-settlement-dispatch.ts'
import { settleHostBrowserExecRound } from './prove-browser-exec-settlement.ts'
import { settleCrossSiteRound, settlesCrossSite } from './prove-cross-site-settlement.ts'
import { settleFieldScopeRls } from './prove-field-scope-settlement.ts'
import { replayExchange, settleComputeExpr } from './prove-compute-expr-settlement.ts'
import {
  settleAuthStateMachine,
  settleEgressExfil,
  settleHeaderContract,
  settleSignedUrlUploadPolicy,
} from './prove-nonauthz-extra-settlement.ts'
import { settleFileBoundary } from './prove-file-boundary-settlement.ts'
import { settleAuthenticationRoute } from './prove-anti-abuse-settlement.ts'
import { settleProtocolState } from './prove-protocol-state-settlement.ts'
import {
  settlesTemporalSameSurface,
  settleTemporalSameSurface,
} from './prove-temporal-revocation-settlement.ts'
import { settleTimingDose } from './prove-timing-dose-settlement.ts'
import { settleBlindExecSentinel } from './prove-blind-exec-settlement.ts'
import { withTenantPersonaHint } from './prove-rejection-diagnostics.ts'
import { settlementOracleName } from './prove-oracle-routing.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveOracleModule } from './oracle-module-dispatch.ts'
import { GENERATED_ROUTE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import { armRouteSettlements, type BuiltInSettlementArms } from './route-settlement-dispatch.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { settleSensitiveDisclosureRound } from './prove-sensitive-disclosure-route.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { settlementPhaseRemainingMs } from './prove-settlement-clock.ts'
import {
  autoMatrixRead,
  settleHandleSquatRound,
  settleTenancyArm,
} from './prove-tenancy-settlement.ts'
import { settleQueryDifferential } from './prove-query-diff-settlement.ts'
import { settleTerminalFallback } from './prove-terminal-settlement.ts'

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one arm per resolved
  // canonical route (the generated auto-armer registry; no canonical-name branch here).
  const terminal = (): Settled =>
    // The same-surface revocation mode settles through kernel `evaluateUniversalImpact`; `browser_csrf` through its
    // per-oracle handler (`evaluateBrowserCsrf` over the round's `kovo.crossSite` recording); every other is terminal.
    settlesTemporalSameSurface(input)
      ? settleTemporalSameSurface(core, state, input)
      : settlesCrossSite(input)
        ? settleCrossSiteRound(core, state, input)
        : settleTerminalFallback(core, state, input)
  const withTenantHint = (r: RoundExecutionResult) =>
    withTenantPersonaHint(r, state.exchanges, core.personaMap.values())
  // Built-in arms; an arm a flat `oracles/<name>.settle.ts` claims settles there first (`route-settlement-dispatch.ts`).
  const settlementArms: BuiltInSettlementArms<Settled> = {
    tenancy: p =>
      settleTenancyArm(core, state, input, usedPlaintexts, p.route.canonical, withTenantHint),
    tenancy_handle_squat: async () =>
      withTenantHint(await settleHandleSquatRound(core, state, input)),
    intra_tenant_rbac: async () => {
      const settled = await settleAuthzRound(core, state, input)
      const adoption = rbacAutoMatrixAdoption(state)
      const read = autoMatrixRead(core, input, usedPlaintexts)
      return settleWithAutoMatrix(core, state, settled, adoption, read)
    },
    compute_expr: () => settleComputeExpr(core, state, input, usedPlaintexts),
    query_differential: () => settleQueryDifferential(core, state, input, usedPlaintexts),
    file_boundary: () => settleFileBoundary(core, state, input),
    auth_state_machine: async () =>
      settleAuthStateMachine(core, state, input) ?? settleTerminalFallback(core, state, input),
    header_contract: () => settleHeaderContract(core, state, input),
    missing_authentication: p =>
      settleAuthenticationRoute(core, state, input, p.route.canonical, (src, swaps) =>
        replayExchange(core, state, src, swaps),
      ),
    signed_url_upload_policy: () => settleSignedUrlUploadPolicy(core, state, input),
    egress_exfil: () => settleEgressExfil(core, state, input),
    protocol_state: () => settleProtocolState(core, state, input),
    timing_dose: () =>
      settleTimingDose(
        state,
        input,
        (src, swaps) => replayExchange(core, state, src, swaps),
        settlementPhaseRemainingMs(effectiveRoundSignal(state.signal)),
      ),
    blind_exec_sentinel: () => settleBlindExecSentinel(core, state, input),
    field_scope_rls: () => settleFieldScopeRls(core, state, input),
    // The causal authorized-read disclosure route shares the field-level authz settlement kind (PGT-E5).
    sensitive_disclosure: () => settleSensitiveDisclosureRound(core, state, input),
    // Attested browser execution only: an `xss_*` oracle never falls through to a weaker single-hop settlement.
    browser_exec: () => settleHostBrowserExecRound(core, state, input),
    terminal,
    // An unrouted name a per-oracle module (`oracles/<id>/`, generated index) claims settles there; else terminal.
    unrouted: p => {
      const owned = resolveOracleModule(p.oracle, onCounter)
      return owned.kind === 'module' ? owned.settle(core, state, input) : terminal()
    },
  }
  const armed = armRouteSettlements(
    GENERATED_ROUTE_SETTLEMENTS,
    settlementArms,
    (settle, p) => settle({ core, state, input, usedPlaintexts, plan: p }),
    onCounter,
  )
  return dispatchArmedSettlement(plan, armed, onCounter)
}

/** One arm's settlement (some kernels settle synchronously). */
type Settled = RoundExecutionResult | Promise<RoundExecutionResult>
