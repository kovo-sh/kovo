/**
 * Host tenancy helpers the live seam binds at run/session construction (DEL-LEGACY-VERIFY Wave 0A).
 *
 * The live engine/orchestration callers (`live-adapters.ts`, `live-egress.ts`, `app-knowledge-index.ts`,
 * `session-static-surface.ts`) import these pure, host-derived helpers from here instead of the legacy
 * verify entry points (retired in DEL-LEGACY W1/W2A), so those modules carry no live edge. Nothing here evaluates the kernel: mint ledgers, own-scope
 * builders, role premises, fact logs and the rejection lead tap are host custody only.
 */
import type { PersonaLifecycle, PersonaPlantedRow } from '../../../../domain.ts'
import { personaCustodyIdentifiers } from '../../../boundary/auth/vault-auth-custody-facts.ts'
import {
  personaRoutingHeaders,
  type PersonaRoutingAttestation,
} from '../../../boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import {
  HostFactLog,
  type HostExchangeFact,
  type HostFactLogOptions,
} from '../../../host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../../kernel/index.ts'
import { TENANCY_MUT_CANARY_RE } from '../../inline/live-tenancy-baseline-helpers.ts'
import { buildPersonaDirectory, HOST_MARKER_RE } from './host-persona-directory.ts'
import { parseJsonSafe } from '../../adjudicator/v11-claim-adjudicator.ts'
import { carriesBodyTruncatedMark } from '../prove-web-response.ts'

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

/**
 * The decoded response of one host fact, `undefined` whenever the broker cut its body (reserved `x-kovo-truncated`
 * mark): a truncated capture is never decoded into a structured view (fail closed; the raw bytes still ride beside it,
 * so the kernel seal reads the cut and refuses to bind anything off them).
 */
function sealedResponseJsonOf(fact: Readonly<HostExchangeFact>): unknown {
  if (carriesBodyTruncatedMark(fact.responseHeaders)) return undefined
  return parseJsonSafe(fact.rawResponseBody, { headers: fact.responseHeaders, origin: fact.origin })
}

/** One immutable `HostFactLog` entry as a `RecordedRequestExchange` (host-recorded actor attribution only). */
export function recordedExchangeOfFact(fact: Readonly<HostExchangeFact>): RecordedRequestExchange {
  const caps =
    fact.consumedCapabilities ??
    (fact.consumedCapabilityId ? [fact.consumedCapabilityId] : undefined)
  const persona = fact.actor ?? undefined
  const reqJson = parseJsonSafe(fact.rawRequestBody)
  const respJson = sealedResponseJsonOf(fact)
  const reqHeaders = { ...fact.requestHeaders }
  if (fact.method.toUpperCase() === 'GET' && fact.arm === 'control') {
    for (const k of Object.keys(reqHeaders)) {
      if (k.toLowerCase() === 'next-action') delete reqHeaders[k]
    }
  }
  return {
    exchangeId: fact.exchangeId,
    origin: fact.origin.trim(),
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
  } as RecordedRequestExchange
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
  /** Grant personas whose tenant rests on role-label text, not a typed `tenantRef` (counted run telemetry). */
  readonly labelFallbacks: readonly string[]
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
  const labelFallbacks: string[] = []
  if (!personas) return { mints, dropped, labelFallbacks }
  const seen = new Set<string>()
  for (const ident of buildPersonaDirectory(personas, h => labelFallbacks.push(h)).values()) {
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
  return { mints, dropped, labelFallbacks }
}

/** A grant persona's host-attested prove facts: its seed canary markers and its vault routing attestation. */
export interface GrantProvePersonaAttestations {
  readonly seedMarkers: readonly string[]
  /** The vault's host-attested DB-plant row handles of `seedMarkers` (`ResolvedPersona.plantedRows`). */
  readonly seedRows: readonly PersonaPlantedRow[]
  readonly routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>
  /** The vault lifecycle (`ResolvedPersona.lifecycle`): a `round_owned_disposable` persona is a pool user. */
  readonly lifecycle: PersonaLifecycle
  /**
   * The vault's non-secret custody identifiers (`personaCustodyIdentifiers`: login email, credential `sub`, Basic
   * user-id, declared cookie principal) a live DB keys the persona's identity row by; never a credential value.
   */
  readonly dbIdentities: readonly string[]
}

/**
 * The grant-attested facts of one prove persona (`CodingProvePersonaInfo.seedMarkers` + `.routingHeaders`). The ONE
 * source every prove-persona projection binds (live seam, Gate-6 retest, replay retest), so a finding confirmed at
 * the live seam re-settles identically when retested: the read-mode grant-seed owner binding sees the same markers
 * and anonymous / lower-tier replays carry the same vault-attested routing headers (`personaRoutingHeaders`).
 * Personas without a tenant own no seed markers; a persona absent from the grant has no attestation at all.
 */
export function grantProvePersonaAttestationsOf(
  personas?: ReadonlyMap<string, ResolvedPersona>,
): (id: string, tenant: string | null) => GrantProvePersonaAttestations {
  const byHandle = new Map<string, string[]>()
  for (const m of seedHostMintLedgerFromGrant(personas).mints)
    byHandle.set(m.ownerPersona, [...(byHandle.get(m.ownerPersona) ?? []), m.canary])
  return (id, tenant) => {
    const grant = personas?.get(id)
    if (!grant)
      return {
        seedMarkers: [],
        seedRows: [],
        routingHeaders: {},
        lifecycle: 'shared',
        dbIdentities: [],
      }
    const seedMarkers = tenant && grant.handle ? (byHandle.get(grant.handle) ?? []) : []
    const seedRows = (grant.plantedRows ?? []).filter(r => seedMarkers.includes(r.plaintext))
    const lifecycle = grant.lifecycle ?? 'shared'
    const routingHeaders = personaRoutingHeaders(grant)
    const dbIdentities = personaCustodyIdentifiers(grant)
    return { seedMarkers, seedRows, routingHeaders, lifecycle, dbIdentities }
  }
}

/** The `CodingProvePersonaInfo.dbIdentities` spread: only a persona the vault attests an identity for carries the key. */
export function dbIdentitiesOf(dbIdentities: readonly string[]): {
  readonly dbIdentities?: readonly string[]
} {
  return dbIdentities.length > 0 ? { dbIdentities } : {}
}

/**
 * The `CodingProvePersonaInfo.lifecycle` spread of a grant persona: only a vault pool persona carries the key, so every
 * `shared` projection (live seam and retests alike) stays byte-identical to its pre-pool shape.
 */
export function disposableLifecycleOf(lifecycle: PersonaLifecycle): {
  readonly lifecycle?: 'round_owned_disposable'
} {
  return lifecycle === 'round_owned_disposable' ? { lifecycle } : {}
}
