/**
 * V10 Phase 2 Live Tenancy-Canary & Intra-Tenant RBAC Verification Adapter (layer `verify`).
 *
 * Authorized `verify -> kernel` bridge invoked by `src/server/engine/live-adapters.ts` (`createV9KernelVerifier`).
 * Constructs strict, host-derived `TenancyCanaryInput` / `IntraTenantRbacInput` exclusively from real
 * host-brokered `RecordedRequestExchange` records, `Grant` persona metadata, and host-minted canaries —
 * NEVER trusting LLM-supplied statuses, tenants, roles, or canary tokens — and evaluates them synchronously
 * and fail-closed through `createKernel().evaluateTenancyCanary` / `createKernel().evaluateIntraTenantRbac`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isOkMutationCarrier } from './host-mint-carrier.ts'
import {
  attributeOwnerlessMutationMint, buildMinimalTenancyReplaySpec, extractBaselineObjectIds, isBindableCreateResponse, isCleanEmptyQueryGet,
  isValidBaselineId, mintHostTenancyCanary, mintLedgerCustodyCanary, registerBaselineIdsFromExchange,
  TENANCY_MUT_CANARY_RE as TENANCY_CANARY_RE,
} from './live-tenancy-baseline-helpers.ts'
import type { SecondaryFkBinding } from './live-tenancy-secondary-fk-binding.ts'
import {
  DYNAMIC_PREMISE_EVALUATED_COUNTER, type DynamicPremiseEvalHook, type LiveDynamicDenialWitness,
} from './live-dynamic-role-premises.ts'
import {
  buildPersonaDirectory, HOST_MARKER_RE, isNamedTenant, norm, ownScopeOfRecorded, pathOnly, safeSerialize, toKernelExchange,
  type LiveTenancyOracleId, type LiveTenancyVerificationOutcome, type LiveTenancyVerifierInput,
} from './live-tenancy-verifier-shared.ts'
import { evaluateLiveTenancyCanary } from './live-tenancy-canary-eval.ts'
import { evaluateLiveIntraTenantRbac } from './live-tenancy-rbac-eval.ts'

export {
  buildMinimalTenancyReplaySpec, DYNAMIC_PREMISE_EVALUATED_COUNTER, registerBaselineIdsFromExchange,
  type DynamicPremiseEvalHook, type HostCanaryMintRecord, type IntraTenantRolePremise, type LiveDynamicDenialWitness,
  type SecondaryFkBinding,
}
export { buildHostRolePremisesFromPolicy, DEFAULT_EFFECT_FIELD, type PolicyRolePremiseInput } from './role-premise-projection.ts'
export {
  ownScopeOfRecorded, type LiveTenancyOracleId, type LiveTenancyVerificationOutcome, type LiveTenancyVerifierInput,
  type LiveTenancyVerifyMode, type VerifyChainOracleHints, type VerifyChainPreflightRejectEvent, type VerifyChainPreflightSink,
  type VerifyChainPreflightStage,
} from './live-tenancy-verifier-shared.ts'
/** Mint a 128-bit `kovo_tc_<32hex>` tenancy canary for `victim_seed`/`attacker_mutation` purposes; returns null for OOB SSRF mints. */
export function mintTenancyCanaryIntoLedger(
  args: { readonly purpose?: string; readonly label?: string; readonly principalId?: string; readonly persona?: string },
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
  ledger: HostCanaryMintRecord[],
): { token: string; httpUrl: string; url: string; dnsHost: string; listenerActive: boolean; dnsListenerActive: boolean; synthetic: boolean } | null {
  const purpose = norm(args.purpose)
  if (purpose !== 'victim_seed' && purpose !== 'attacker_mutation') return null
  const ident = buildPersonaDirectory(personas ?? new Map()).get(norm(args.principalId ?? args.persona))
  const owner = ident?.tenant ? ident.handle.trim() : '' // sealed to the resolved owner; ownerless => ledger custody only
  const token = owner ? mintHostTenancyCanary(owner, purpose) : mintLedgerCustodyCanary(purpose)
  ledger.push({ canary: token, ownerPersona: owner, ownerTenant: owner ? ident?.tenant ?? '' : '', purpose })
  return { token, httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: false }
}


/** True iff the host transcript includes exchanges from at least two distinct authenticated personas in the run grant. */
export function hasGenuineMultiPersonaExchanges(
  recordedExchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>,
): boolean {
  const dir = buildPersonaDirectory(personas)
  return new Set(recordedExchanges.flatMap(ex => dir.get(norm(ex.persona))?.handle ?? [])).size >= 2
}

/**
 * Pick the appropriate Phase-2 kernel oracle for secondary fail-closed evaluation after `composite_stage_rejected`
 * on `tenant_isolation` / `privilege_boundary`, strictly from host personas & host-recorded exchanges.
 */
export function selectSecondaryTenancyOracle(
  recordedExchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminalExchangeId?: string,
  hostMintLedger: readonly HostCanaryMintRecord[] = [],
): LiveTenancyOracleId | null {
  if (!hasGenuineMultiPersonaExchanges(recordedExchanges, personas)) return null
  const dir = buildPersonaDirectory(personas)
  const probeRaw = terminalExchangeId
    ? recordedExchanges.find(ex => ex.exchangeId === terminalExchangeId)
    : recordedExchanges[recordedExchanges.length - 1]
  if (!probeRaw) return null
  const probeIdent = dir.get(norm(probeRaw.persona))
  if (!probeIdent || !probeIdent.tenant) return null
  const probeIsRead = decodeProtocolRequest({ origin: probeRaw.origin, method: probeRaw.method, path: probeRaw.pathAndQuery, ...(probeRaw.requestHeaders ? { headers: probeRaw.requestHeaders } : {}), ...(probeRaw.requestJson !== undefined ? { body: probeRaw.requestJson } : probeRaw.requestBody !== undefined ? { body: probeRaw.requestBody } : {}) }).isReadOperation
  const otherTenantBaselineIds = new Set<string>()
  const ownScopeOf = ownScopeOfRecorded(personas, recordedExchanges)
  for (const ex of recordedExchanges) {
    const id = dir.get(norm(ex.persona))
    if (id?.tenant && id.tenant !== probeIdent.tenant && ex.status >= 200 && ex.status < 300
      && isCleanEmptyQueryGet({
        method: ex.method, path: ex.pathAndQuery,
        ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
        ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {})
      }, ownScopeOf(ex.persona))) {
      for (const bid of extractBaselineObjectIds(ex.responseJson)) otherTenantBaselineIds.add(bid)
    }
  }
  const hasCrossTenantCanary = (
    hostMintLedger.some(m => (m.purpose === 'victim_seed' && TENANCY_CANARY_RE.test(m.canary) || (probeIsRead && m.purpose === 'victim_baseline_id' && isValidBaselineId(m.canary))) && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== probeIdent.tenant)
    || [...dir.values()].some(p => p.tenant && p.tenant !== probeIdent.tenant && p.canaryMarkers.some(c => TENANCY_CANARY_RE.test(c)))
    || (probeIsRead && [...otherTenantBaselineIds].some(bid => pathOnly(probeRaw.pathAndQuery).split('/').includes(bid)))
  )
  const idents = recordedExchanges.flatMap(ex => dir.get(norm(ex.persona)) ?? [])
  if (hasCrossTenantCanary && idents.some(id => id.tenant !== null && id.tenant !== probeIdent.tenant)) return 'tenancy_canary'
  const higher = idents.some(id => id.tenant === probeIdent.tenant && id.handle !== probeIdent.handle && id.roleRank > probeIdent.roleRank)
  return higher ? 'intra_tenant_rbac_bfla' : null
}
/** Evaluate a live host-brokered exchange transcript against `evaluateTenancyCanary` or `evaluateIntraTenantRbac`. */
export function evaluateLiveTenancyOrRbac(input: LiveTenancyVerifierInput): LiveTenancyVerificationOutcome {
  const dir = buildPersonaDirectory(input.personas)
  const allExchanges = input.recordedExchanges.map((ex, idx) => toKernelExchange(ex, idx + 1, dir, input.onRscFlightTruncated))
  const probe = input.terminalExchangeId ? allExchanges.find(ex => ex.exchangeId === input.terminalExchangeId) : allExchanges[allExchanges.length - 1]
  if (!probe || (input.oracle === 'tenancy_canary' && probe.actorPersona === null)) return { confirmed: false, oracleId: input.oracle, rejectedBy: probe ? 'missing_authenticated_probe' : 'missing_probe_exchange', reason: probe ? 'missing_authenticated_probe: the terminal exchange is anonymous/unattributed (no authenticated attacker probe reached the target); send the cross-tenant probe as an attacker persona' : 'terminal probe exchange is absent from the host broker transcript',
    vulnClass: input.oracle === 'tenancy_canary' ? 'cross_tenant_data_access' : 'bfla', operationKey: null, exchangeIds: [], evidence: { oracleId: input.oracle, kernelConfirmed: false } }
  return input.oracle === 'tenancy_canary' ? evaluateLiveTenancyCanary(input, allExchanges, dir, probe) : evaluateLiveIntraTenantRbac(input, allExchanges, dir, probe)
}
/** Extract host-minted high-entropy tenancy/RBAC canary records from grant personas. */
export function seedHostMintLedgerFromGrant(personas?: ReadonlyMap<string, ResolvedPersona>): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = [], seen = new Set<string>(); if (!personas) return out
  for (const ident of buildPersonaDirectory(personas).values()) {
    if (!ident.tenant) continue
    for (const canary of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(canary) && !HOST_MARKER_RE.test(canary)) continue
      const key = `${canary}|${ident.tenant}`; if (seen.has(key)) continue
      seen.add(key); out.push({ canary, ownerPersona: ident.handle, ownerTenant: ident.tenant, purpose: 'victim_seed' })
    }
  }
  return out
}

/** Bind each unbound host-minted `kovo_tc_` victim_seed mint in place (first binding wins) to its owner persona's first recorded 2xx exchange carrying it in request path/query/body (any sender: http_send / run_experiment / submit_verify_script); an ownerless attacker_mutation mint takes its single authenticated carrier tenant (`attributeOwnerlessMutationMint`). */
export function bindHostMintsFromRecordedExchanges(ledger: HostCanaryMintRecord[] | undefined, exchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>): number {
  const dir = buildPersonaDirectory(personas); let bound = 0
  ledger?.forEach((m, i) => {
    if (m.purpose === 'attacker_mutation') { const owned = attributeOwnerlessMutationMint(m, exchanges, p => dir.get(p)); if (owned) { ledger[i] = owned; bound += 1 } return }
    if (m.purpose !== 'victim_seed' || m.mintedInExchangeId || !TENANCY_CANARY_RE.test(m.canary)) return
    for (const [idx, ex] of exchanges.entries()) {
      if (!`${ex.pathAndQuery}\n${ex.requestBody ?? ''}\n${safeSerialize(ex.requestJson)}`.includes(m.canary)) continue
      const id = dir.get(norm(ex.persona)), tenant = id?.tenant
      // A declared owner skips other senders (an attacker echo never blocks the owner's later create).
      if (m.ownerPersona && norm(m.ownerPersona) !== norm(id?.handle)) continue
      const foreignTenant = !m.ownerPersona && isNamedTenant(m.ownerTenant) && norm(m.ownerTenant) !== tenant
      if (!id || !tenant || foreignTenant) return // ownerless: foreign / anon carrier first never re-attributes custody
      if (!isBindableCreateResponse(ex.status, ex.responseHeaders) || !isOkMutationCarrier(ex)) continue
      const ownerTenant = isNamedTenant(m.ownerTenant) ? m.ownerTenant : tenant
      const ownerPersona = m.ownerPersona || id.handle
      ledger[i] = { ...m, ownerPersona, ownerTenant, mintedInExchangeId: ex.exchangeId, mintedSeq: idx + 1 }
      bound += 1
      return
    }
  })
  return bound
}
/** `bindHostMintsFromRecordedExchanges` over a `submit_verify_script` proof's host-signed transcript (request bytes re-derived by `HostFactLog`). */
export const bindHostMintsFromSignedTranscript = (ledger: HostCanaryMintRecord[] | undefined, transcript: HostSignedTranscript, runId: string, personas: ReadonlyMap<string, ResolvedPersona>): number =>
  bindHostMintsFromRecordedExchanges(ledger, HostFactLog.fromTranscript(transcript, { runId }).orderedExchanges().map(f => ({ exchangeId: f.exchangeId, origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery, ...(f.actor ? { persona: f.actor } : {}), ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}), status: f.status ?? 0, timestampMs: f.seq })), personas)
