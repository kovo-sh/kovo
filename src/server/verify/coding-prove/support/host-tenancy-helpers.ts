/**
 * Host tenancy helpers the live seam binds at run/session construction (DEL-LEGACY-VERIFY Wave 0A).
 *
 * The live engine/orchestration callers (`live-adapters.ts`, `live-egress.ts`, `app-knowledge-index.ts`,
 * `session-static-surface.ts`) import these pure, host-derived helpers from here instead of the legacy
 * verify entry points (retired in DEL-LEGACY W1/W2A), so those modules carry no live edge. Nothing here evaluates the kernel: mint ledgers, own-scope
 * builders, role premises, fact logs and the rejection lead tap are host custody only.
 */
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import type { SeamTrace } from '../../../core/ports/run-graph.ts'
import { extractNextActionFlightData } from '../../../core/http/next-flight.ts'
import {
  HostFactLog,
  type HostExchangeFact,
  type HostFactLogOptions,
} from '../../../host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../../kernel/index.ts'
import { TENANCY_MUT_CANARY_RE } from '../../inline/live-tenancy-baseline-helpers.ts'
import { buildPersonaDirectory, HOST_MARKER_RE } from './host-persona-directory.ts'
import { parseJsonSafe } from '../../adjudicator/v11-claim-adjudicator.ts'
import {
  createLeadRejectionTap,
  type LeadRejectionTap,
  type LeadRejectionTapDeps,
} from '../../leads/rejection-tap.ts'

export type { HostCanaryMintRecord, IntraTenantRolePremise }
export { registerBaselineIdsFromExchange } from '../../inline/live-tenancy-baseline-helpers.ts'
export { ownScopeOfRecorded } from './host-persona-directory.ts'
export { buildHostRolePremisesFromPolicy } from '../../inline/role-premise-projection.ts'
export { liveExchangeWallClock } from './oob-custody-assembly.ts'

/**
 * Create an empty run/session `HostFactLog` (verify-layer factory so engine modules avoid direct kernel value imports).
 * The live run log binds the run's vault auth custody (`deriveVaultAuthCustodyFacts`); scratch logs bind none.
 */
export const createHostFactLog = (options: HostFactLogOptions = {}): HostFactLog =>
  new HostFactLog(options)

/** Fact origin, else the host-recorded origin of the same exchangeId (never a guessed/default origin; '' when neither exists). */
const hostOriginOf = (fact: HostExchangeFact, origins?: ReadonlyMap<string, string>): string =>
  fact.origin?.trim() || origins?.get(fact.exchangeId)?.trim() || ''

/** Convert immutable `HostFactLog` entries into `RecordedRequestExchange[]` (host-recorded actor attribution only). */
export function buildRecordedExchangesFromFactLog(
  factLog: HostFactLog,
  exchangeOrigins?: ReadonlyMap<string, string>,
): RecordedRequestExchange[] {
  const out: RecordedRequestExchange[] = []
  for (const fact of factLog.orderedExchanges()) {
    const caps =
      fact.consumedCapabilities ??
      (fact.consumedCapabilityId ? [fact.consumedCapabilityId] : undefined)
    const persona = fact.actor ?? undefined
    const reqJson = parseJsonSafe(fact.rawRequestBody)
    const respJson =
      parseJsonSafe(fact.rawResponseBody) ??
      extractNextActionFlightData(fact.responseHeaders, fact.rawResponseBody, fact.origin)
    const reqHeaders = { ...fact.requestHeaders }
    if (fact.method.toUpperCase() === 'GET' && fact.arm === 'control') {
      for (const k of Object.keys(reqHeaders)) {
        if (k.toLowerCase() === 'next-action') delete reqHeaders[k]
      }
    }
    out.push({
      exchangeId: fact.exchangeId,
      origin: hostOriginOf(fact, exchangeOrigins),
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      ...(persona ? { persona } : {}),
      // Unknown stays unknown (no response: the hop may have committed); the kernel fact graph reads `null` as unknown.
      status: fact.status,
      requestHeaders: reqHeaders,
      ...(fact.rawRequestBody !== null ? { requestBody: fact.rawRequestBody } : {}),
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: { ...fact.responseHeaders },
      ...(fact.rawResponseBody !== null ? { responseBody: fact.rawResponseBody } : {}),
      ...(respJson !== undefined ? { responseJson: respJson } : {}),
      timestampMs: fact.timestampMs ?? fact.startedAt ?? fact.seq,
      ...(caps && caps.length > 0 ? { consumedCapabilities: caps } : {}),
      ...(fact.injectedRequestDigests && fact.injectedRequestDigests.length > 0
        ? { injectedRequestDigests: fact.injectedRequestDigests }
        : {}),
    } as RecordedRequestExchange)
  }
  return out
}

/** Why a grant canary marker was not admitted as a host seed mint (telemetry only; never the marker bytes). */
export type DroppedSeedMarkerReason = 'seed_marker_not_host_minted'

/** One grant canary marker the host refused to seed (the owning persona handle + reason code; never the marker). */
export interface DroppedSeedMarker {
  readonly persona: string
  readonly reason: DroppedSeedMarkerReason
}

/** The grant's attested seed mints plus every marker the host refused (surfaced as run telemetry, never silent). */
export interface GrantSeedLedger {
  readonly mints: HostCanaryMintRecord[]
  readonly dropped: readonly DroppedSeedMarker[]
}

/**
 * Extract host-minted high-entropy tenancy/RBAC canary records from grant personas. A marker failing the host marker
 * grammar is never admitted (fail closed: no weaker entropy) and is reported in `dropped` so a malformed seed recipe
 * surfaces in run telemetry instead of silently costing every `victim_seed` settlement on its objects.
 */
export function seedHostMintLedgerFromGrant(
  personas?: ReadonlyMap<string, ResolvedPersona>,
): GrantSeedLedger {
  const mints: HostCanaryMintRecord[] = []
  const dropped: DroppedSeedMarker[] = []
  if (!personas) return { mints, dropped }
  const seen = new Set<string>()
  for (const ident of buildPersonaDirectory(personas).values()) {
    if (!ident.tenant) continue
    for (const canary of ident.canaryMarkers) {
      const key = `${canary}|${ident.tenant}`
      if (seen.has(key)) continue
      seen.add(key)
      if (!TENANCY_MUT_CANARY_RE.test(canary) && !HOST_MARKER_RE.test(canary)) {
        // The vault auto-appends a login persona's own email (`withLoginEmailCanary`): never a seed, never an alarm.
        if (ident.email !== '' && canary.toLowerCase() === ident.email) continue
        dropped.push({ persona: ident.handle, reason: 'seed_marker_not_host_minted' })
        continue
      }
      mints.push({
        canary,
        ownerPersona: ident.handle,
        ownerTenant: ident.tenant,
        purpose: 'victim_seed',
      })
    }
  }
  return { mints, dropped }
}

/**
 * `CodingProvePersonaInfo.seedMarkers` for one grant persona handle: its host-attested seed mints' markers. The ONE
 * source every prove-persona projection binds (live seam, Gate-6 retest, replay retest), so a finding confirmed through
 * the read-mode grant-seed victim binding re-settles identically when retested. Personas without a tenant get none.
 */
export function grantSeedMarkersOf(
  personas?: ReadonlyMap<string, ResolvedPersona>,
): (handle: string | undefined, tenant: string | null) => readonly string[] {
  const byHandle = new Map<string, string[]>()
  for (const m of seedHostMintLedgerFromGrant(personas).mints)
    byHandle.set(m.ownerPersona, [...(byHandle.get(m.ownerPersona) ?? []), m.canary])
  return (handle, tenant) => (tenant && handle ? (byHandle.get(handle) ?? []) : [])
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
