/**
 * Host tenancy helpers the live seam binds at run/session construction (DEL-LEGACY-VERIFY Wave 0A).
 *
 * The live engine/orchestration callers (`live-adapters.ts`, `live-egress.ts`, `app-knowledge-index.ts`,
 * `session-static-surface.ts`) import these pure, host-derived helpers from here instead of the legacy
 * verify entry points (`inline/live-tenancy-verifier.ts`, `compiler/trace-to-kernel.ts`,
 * `compiler/oob-custody-trace-assembly.ts`, `engine/verify-reject-leads.ts`), so those modules carry no live
 * edge and can be retired without touching the seam. Nothing here evaluates the kernel: mint ledgers, own-scope
 * builders, role premises, fact logs and the rejection lead tap are host custody only.
 */
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import type { SeamTrace } from '../../../core/ports/run-graph.ts'
import { HostFactLog, type HostFactLogOptions } from '../../../host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../../kernel/index.ts'
import { TENANCY_MUT_CANARY_RE } from '../../inline/live-tenancy-baseline-helpers.ts'
import { buildPersonaDirectory, HOST_MARKER_RE } from '../../inline/live-tenancy-verifier-shared.ts'
import {
  createLeadRejectionTap,
  type LeadRejectionTap,
  type LeadRejectionTapDeps,
} from '../../leads/rejection-tap.ts'

export type { HostCanaryMintRecord, IntraTenantRolePremise }
export { registerBaselineIdsFromExchange } from '../../inline/live-tenancy-baseline-helpers.ts'
export { ownScopeOfRecorded } from '../../inline/live-tenancy-verifier-shared.ts'
export { buildHostRolePremisesFromPolicy } from '../../inline/role-premise-projection.ts'
export { liveExchangeWallClock } from './oob-custody-assembly.ts'

/**
 * Create an empty run/session `HostFactLog` (verify-layer factory so engine modules avoid direct kernel value imports).
 * The live run log binds the run's vault auth custody (`deriveVaultAuthCustodyFacts`); scratch logs bind none.
 */
export const createHostFactLog = (options: HostFactLogOptions = {}): HostFactLog =>
  new HostFactLog(options)

/** Extract host-minted high-entropy tenancy/RBAC canary records from grant personas. */
export function seedHostMintLedgerFromGrant(
  personas?: ReadonlyMap<string, ResolvedPersona>,
): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = []
  if (!personas) return out
  const seen = new Set<string>()
  for (const ident of buildPersonaDirectory(personas).values()) {
    if (!ident.tenant) continue
    for (const canary of ident.canaryMarkers) {
      if (!TENANCY_MUT_CANARY_RE.test(canary) && !HOST_MARKER_RE.test(canary)) continue
      const key = `${canary}|${ident.tenant}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        canary,
        ownerPersona: ident.handle,
        ownerTenant: ident.tenant,
        purpose: 'victim_seed',
      })
    }
  }
  return out
}

/** The run-session statics the lead tap reads (structural: the verify layer never imports engine session types). */
export interface SessionLeadTapSource {
  readonly reviewLeadEscrow: LeadRejectionTapDeps['escrow']
  readonly run: { readonly id: string }
  readonly graph: {
    readonly storage: NonNullable<LeadRejectionTapDeps['kisStore']>
    readonly trace: Pick<SeamTrace, 'count'>
  }
  readonly grant: { readonly personas?: ReadonlyMap<string, ResolvedPersona> | undefined }
  readonly policyLeads: NonNullable<LeadRejectionTapDeps['policyLeads']>
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly routes: readonly unknown[]
}

/** The live seam's ONE rejection tap over its brokered exchanges + session statics (C19-E1). */
export function createSessionLeadTap(
  session: SessionLeadTapSource,
  recordedExchanges: readonly RecordedRequestExchange[],
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
): LeadRejectionTap {
  const { graph } = session
  return createLeadRejectionTap({
    escrow: session.reviewLeadEscrow,
    runId: session.run.id,
    kisStore: graph.storage,
    recordedExchanges: () => recordedExchanges,
    ...(session.grant.personas ? { personas: session.grant.personas } : {}),
    policyLeads: session.policyLeads,
    hostRolePremises: session.hostRolePremises,
    runWorkload: session.routes.length,
    onTapped: () => graph.trace.count('seam.lead.tapped'),
    onKisUnbound: () => graph.trace.count('seam.lead.kis_unbound'),
    onTapFailed: errorName =>
      onEvent('v9.lead.tap_failed', 'Review lead tap failed.', { errorName }),
  })
}
