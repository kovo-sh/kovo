/**
 * C24 Pass 2: the `$0` Autorize -> swarm handoff. The engine reads the shared Autorize stage's
 * `AutorizeAnomalyDossier[]` + the run's Plane-1 `CapturedWireVault`:
 *
 *   - `autorizeAnomalyTags`: unconfirmed dossiers as `ctx.captured({ anomalyOnly: true })` tags;
 *   - `capturedTrpcProtocolFrames`: captured tRPC frames for the Turn-1 `trpcSuperjson` detection.
 *   - `unreachedAnomalyDossiers` / `autorizeDifferentialLeads` (C32 W1): EVERY unconfirmed Plane-1 anomaly survives a
 *     deadline-cut stage as a dossier (the confirmation stage never reached it) and as an `ExecutableLeadInput`.
 * Pure structural logic over host-recorded state (never a model claim, zero app vocabulary).
 */
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { CapturedAnomalyTag } from '../verify/rpc/explore-rpc-captured.ts'
import type { ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import { makeAutorizeDossier, type AutorizeAnomalyDossier } from './autorize-dossier.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from './autorize-diff.ts'
import type { ExecutableLeadInput } from './engine-types.ts'

/** Dossiers a hunter still has to settle (kernel-confirmed ones are already persisted findings). */
const unconfirmedAutorizeDossiers = (
  dossiers: readonly AutorizeAnomalyDossier[],
): AutorizeAnomalyDossier[] => dossiers.filter(d => d.status !== 'confirmed')

/** `ctx.captured({ anomalyOnly: true })` tags: the dossier's captured owner frame and its anomaly kind. */
export function autorizeAnomalyTags(
  dossiers: readonly AutorizeAnomalyDossier[],
): CapturedAnomalyTag[] {
  return unconfirmedAutorizeDossiers(dossiers).map(d => ({
    captureId: d.captureId,
    diffClass: d.kind,
  }))
}

/** Captured tRPC templates as protocol-detection frames (`detectTrpcSuperjson` input). */
export function capturedTrpcProtocolFrames(
  vault: Pick<CapturedWireVaultPort, 'listTemplates'>,
): ExploreProtocolFrame[] {
  return vault.listTemplates({ transport: 'trpc' }).map(f => ({
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    headers: f.requestHeaders,
    body: f.rawRequestBody,
    responseBody: f.rawResponseBody,
    transport: 'trpc',
  }))
}

/** Rejection code of a dossier the confirmation stage never reached (stage deadline / stop before its attempt). */
export const AUTORIZE_UNREACHED_REJECTION = 'pre_swarm_confirm_unreached'

const anomalyIdentity = (
  a: Pick<AutorizeAnomaly, 'kind' | 'captureId' | 'attackerPersona' | 'operationKey'>,
): string => `${a.kind}|${a.captureId}|${a.attackerPersona}|${a.operationKey}`

/**
 * Dossiers for every replay anomaly the confirmation stage settled NO dossier for (it stopped first): unconfirmed by
 * construction, carrying the anomaly's structured replay arms, so no host-replayed differential is ever dropped.
 */
export function unreachedAnomalyDossiers(
  anomalies: readonly AutorizeAnomaly[],
  settled: readonly AutorizeAnomalyDossier[],
): AutorizeAnomalyDossier[] {
  const seen = new Set(settled.map(anomalyIdentity))
  const out: AutorizeAnomalyDossier[] = []
  for (const a of anomalies) {
    const id = anomalyIdentity(a)
    if (seen.has(id)) continue
    seen.add(id)
    const { owner, variant, anon, ownCtx } = a.hostExchangeIds
    out.push(
      makeAutorizeDossier(a, {
        status: 'rejected',
        hostExchangeIds: [owner, variant, anon, ownCtx].filter((x): x is string => Boolean(x)),
        rejectedBy: AUTORIZE_UNREACHED_REJECTION,
        reason:
          'Host-replayed differential the pre-swarm confirmation stage did not reach before its deadline.',
        nextStepHint: `Replay ${a.captureId} via ctx.replay and settle with ONE verify_finding verdict.`,
      }),
    )
  }
  return out
}

/** Structural anomaly-kind -> lead vuln class (closed enum map, no vocabulary). */
const LEAD_VULN_CLASS: Readonly<Record<AutorizeAnomalyKind, string>> = {
  ANOMALY_CROSS_TENANT_READ: 'cross_tenant_data_access',
  ANOMALY_TENANT_HEADER_SWAP: 'cross_tenant_data_access',
  ANOMALY_CROSS_TENANT_WRITE: 'cross_tenant_write',
  ANOMALY_INTRA_TENANT_RBAC: 'bfla',
  ANOMALY_UNAUTHENTICATED_EXPOSURE: 'missing_authentication',
}

/** Differential leads (`MatrixSweepResult.leadsProduced`): one per unconfirmed dossier, `authz` oracle. */
export function autorizeDifferentialLeads(
  dossiers: readonly AutorizeAnomalyDossier[],
): ExecutableLeadInput[] {
  return unconfirmedAutorizeDossiers(dossiers).map(d => ({
    id: d.dossierId,
    operationKey: d.operationKey,
    origin: d.origin,
    method: d.method,
    pathTemplate: d.pathTemplate,
    vulnClass: LEAD_VULN_CLASS[d.kind],
    targetOracle: 'authz',
    requiredPersonas: [d.ownerPersona, d.attackerPersona],
    summary:
      `${d.kind} ${d.method} ${d.pathTemplate}: ${d.attackerPersona} vs owner ${d.ownerPersona} ` +
      `(missingForKernel=${d.rejectedBy ?? 'none'})`,
    source: 'autorize_pre_swarm',
  }))
}
