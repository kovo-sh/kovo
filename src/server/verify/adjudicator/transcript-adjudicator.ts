/**
 * Recall v11 Move 2 — Universal Host Transcript Adjudicator & Declarative Experiment Broker.
 *
 * "Transcript-as-Proof" across ALL 6 protocols (REST, GraphQL, tRPC, Next.js Server Actions,
 * JSON-RPC, WS/form) and ALL bug classes (Authz/Tenancy/RBAC/Anon, SSRF/OAST, Stored/DOM XSS,
 * Injection/File-Read/Redirect, Races/State).
 *
 * Reads the HMAC-signed `HostFactLog` (plus optional `CredentialProvenanceStore` for derived
 * API-key/signing-token contexts) and dispatches synchronously to the untouched pure confirmation
 * kernel (`createKernel()`), eliminating `claims_missing` and single-hop `composite_stage_rejected`
 * while preserving fail-closed 0-FP precision on every clean twin.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../../core/auth/credential-provenance.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { HostFactLog, resolveCanonicalArm, type HostExchangeFact } from '../../host-fact-log.ts'
import { createKernel, type BoundKernel } from '../../kernel/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import { resolveHypothesisClass } from '../../protocol/hypothesis-registry.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { TerminalOraclePolicyContext, TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import {
  evaluateLiveTenancyOrRbac, selectSecondaryTenancyOracle, type LiveTenancyOracleId,
} from '../inline/live-tenancy-verifier.ts'
import { browserExecCustodyRequest, custodyLabel, dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import {
  buildOpaqueRoleRbacClaim, choreographMissingControls, mergePathAndQuery, runChoreographedAdjudication,
  type ChoreographMissingControlsInput, type ChoreographMissingControlsResult, type ChoreographRequest,
  type ChoreographResponse, type ChoreographSendAsPersona,
} from '../inline/verify-auto-choreograph.ts'
import { experimentActorFacts, planForReplayPass, ReplayCreatedObjectBinder } from './experiment-replay-pass.ts'
import { tenantCustodyKeysForArms, withOptionalTenantCustody, type TenantCustodyLease } from '../inline/tenant-custody-lease.ts'
import { evaluateV11Claim, hostTenantMembershipsFromFactLog, liveKernelKisTaps, parseJsonSafe } from './v11-claim-adjudicator.ts'
import type { V11KisSink } from './v11-claim-adjudicator.ts'
import {
  classifyMissingFactSlot, describeMissingFactRecovery, SECONDARY_FK_HINT_RE,
} from './missing-fact-slot.ts'
import type {
  AdjudicateTranscriptInput, AdjudicatorBugClass, ExperimentArm, ExperimentBrokerTransport, ExperimentPlan, MissingFactSlot,
  TranscriptAdjudicationOutcome,
} from './transcript-adjudicator-types.ts'

export { choreographMissingControls, mergePathAndQuery }
export type {
  ChoreographMissingControlsInput, ChoreographMissingControlsResult, ChoreographRequest, ChoreographResponse, ChoreographSendAsPersona,
}
export type {
  V11AntiAbuseParityClaim, V11FieldScopeRlsClaim, V11FlowCanaryClaim, V11IdentityBindingClaim, V11IntraTenantRbacClaim, V11OracleClaim,
} from './v11-claim-adjudicator.ts'

export { classifyMissingFactSlot, describeMissingFactRecovery, SECONDARY_FK_HINT_RE }
export type {
  AdjudicateTranscriptInput, AdjudicatorBugClass, ExperimentArm, ExperimentArmRole, ExperimentBrokerTransport, ExperimentPlan,
  MissingFactSlot, TranscriptAdjudicationOutcome,
} from './transcript-adjudicator-types.ts'

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnonActor = (s: string | null | undefined): boolean => { const v = norm(s); return v === '' || v === 'anon' || v === 'anonymous' }

/** Optional provenance metadata carried alongside a `RecordedRequestExchange`. */
interface RecordedExchangeProvenanceMeta {
  readonly consumedCapabilities?: readonly string[]; readonly consumedCapabilityId?: string | null
  readonly derivedCredentialId?: string | null; readonly emittedCapabilities?: readonly string[]
  readonly injectedRequestDigests?: readonly string[]
}
/** Fact origin, else the host-recorded origin of the same exchangeId (never a guessed/default origin; '' when neither exists). */ const hostOriginOf = (f: Pick<HostExchangeFact, 'exchangeId' | 'origin'> | undefined, origins?: ReadonlyMap<string, string>): string => f?.origin?.trim() || (f && origins?.get(f.exchangeId)?.trim()) || ''
/** Convert immutable `HostFactLog` entries into `RecordedRequestExchange[]` enriched with derived credential lineage. */
export function buildRecordedExchangesFromFactLog(
  factLog: HostFactLog,
  provenance?: CredentialProvenanceStore | null, exchangeOrigins?: ReadonlyMap<string, string>,
): RecordedRequestExchange[] {
  const out: RecordedRequestExchange[] = []
  for (const fact of factLog.orderedExchanges()) {
    const caps = fact.consumedCapabilities ?? (fact.consumedCapabilityId ? [fact.consumedCapabilityId] : undefined)
    const resolved = provenance?.resolveFactActorProvenance({
      actorPersona: fact.actor, actorTenant: fact.actorTenant, actorRole: fact.actorRole,
      consumedCapabilities: caps, injectedRequestDigests: fact.injectedRequestDigests,
    })
    const persona = resolved?.effectivePersona ?? fact.actor ?? undefined
    const reqJson = parseJsonSafe(fact.rawRequestBody)
    const respJson = parseJsonSafe(fact.rawResponseBody) ?? extractNextActionFlightData(fact.responseHeaders, fact.rawResponseBody, fact.origin)
    const reqHeaders = { ...fact.requestHeaders }
    if (fact.method.toUpperCase() === 'GET' && fact.arm === 'control') {
      for (const k of Object.keys(reqHeaders)) {
        if (k.toLowerCase() === 'next-action') delete reqHeaders[k]
      }
    }
    out.push({
      exchangeId: fact.exchangeId, origin: hostOriginOf(fact, exchangeOrigins), method: fact.method, pathAndQuery: fact.pathAndQuery,
      ...(persona ? { persona } : {}), status: fact.status ?? 0, requestHeaders: reqHeaders,
      ...(fact.rawRequestBody !== null ? { requestBody: fact.rawRequestBody } : {}), ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: { ...fact.responseHeaders }, ...(fact.rawResponseBody !== null ? { responseBody: fact.rawResponseBody } : {}),
      ...(respJson !== undefined ? { responseJson: respJson } : {}), timestampMs: fact.timestampMs ?? fact.startedAt ?? fact.seq,
      ...(caps && caps.length > 0 ? { consumedCapabilities: caps } : {}),
      ...(fact.injectedRequestDigests && fact.injectedRequestDigests.length > 0 ? { injectedRequestDigests: fact.injectedRequestDigests } : {}),
    } as RecordedRequestExchange)
  }
  return out
}

/** Enrich existing `RecordedRequestExchange[]` with derived credential lineage (never mutates inputs). */
function enrichRecordedExchangesWithProvenance(
  exchanges: readonly RecordedRequestExchange[],
  provenance?: CredentialProvenanceStore | null,
  personas?: ReadonlyMap<string, ResolvedPersona>,
): { exchanges: RecordedRequestExchange[]; personas: Map<string, ResolvedPersona> } {
  const mergedPersonas = new Map<string, ResolvedPersona>(personas ?? [])
  if (!provenance || provenance.size === 0) return { exchanges: [...exchanges], personas: mergedPersonas }
  const enriched = exchanges.map(ex => {
    const meta = ex as RecordedExchangeProvenanceMeta
    const headerCaps = Object.values(ex.requestHeaders ?? {}).filter(v => typeof v === 'string' && v.startsWith('cap:'))
    const allCaps = [...new Set([...(meta.consumedCapabilities ?? []), ...(meta.consumedCapabilityId ? [meta.consumedCapabilityId] : []), ...headerCaps])]
    const resolved = provenance.resolveFactActorProvenance({
      actorPersona: ex.persona ?? null, consumedCapabilities: allCaps,
      derivedCredentialId: meta.derivedCredentialId ?? null, injectedRequestDigests: meta.injectedRequestDigests,
    })
    if (!resolved.effectivePersona) return ex
    if (!mergedPersonas.has(resolved.effectivePersona) && resolved.lineage) {
      mergedPersonas.set(resolved.effectivePersona, {
        handle: resolved.effectivePersona, authKind: 'bearer',
        ...(resolved.effectiveTenant ? { tenantRef: resolved.effectiveTenant } : {}),
        ...(resolved.effectiveRole ? { privilege: resolved.effectiveRole as ResolvedPersona['privilege'] } : {}),
      } as ResolvedPersona)
    }
    const preservedCaps = [...new Set([...allCaps, ...(meta.derivedCredentialId ? [meta.derivedCredentialId] : []), ...(resolved.derivedFromContextId ? [resolved.derivedFromContextId] : [])])]
    const nextPersona = ex.persona && !isAnonActor(ex.persona) ? ex.persona : resolved.effectivePersona
    return {
      ...ex, persona: nextPersona,
      ...(preservedCaps.length > 0 ? { consumedCapabilities: preservedCaps } : {}),
      ...(meta.derivedCredentialId ?? resolved.derivedFromContextId ? { derivedCredentialId: meta.derivedCredentialId ?? resolved.derivedFromContextId! } : {}),
    } as RecordedRequestExchange
  })
  return { exchanges: enriched, personas: mergedPersonas }
}

/** Build a `HostFactLog` from `RecordedRequestExchange[]` when caller did not already supply one. */
export function buildFactLogFromRecordedExchanges(
  exchanges: readonly RecordedRequestExchange[],
  personas?: ReadonlyMap<string, ResolvedPersona>,
  signingKey?: string,
): HostFactLog {
  const factLog = new HostFactLog(signingKey ? { signingKey } : {})
  for (let i = 0; i < exchanges.length; i += 1) {
    const ex = exchanges[i]!, meta = ex as RecordedExchangeProvenanceMeta
    const pRec = ex.persona ? personas?.get(ex.persona) : undefined
    const caps = [...new Set([...(meta.consumedCapabilities ?? []), ...(meta.consumedCapabilityId ? [meta.consumedCapabilityId] : []), ...(meta.derivedCredentialId ? [meta.derivedCredentialId] : [])].filter((c): c is string => typeof c === 'string' && c.length > 0))]
    factLog.recordExchange({
      seq: i + 1, exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, status: ex.status,
      requestHeaders: ex.requestHeaders ?? {}, rawRequestBody: ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : null),
      responseHeaders: ex.responseHeaders ?? {}, rawResponseBody: ex.responseBody ?? (ex.responseJson !== undefined ? JSON.stringify(ex.responseJson) : null),
      actor: ex.persona ?? null, ...(pRec?.tenantRef ? { actorTenant: pRec.tenantRef } : {}),
      ...(pRec?.privilege ? { actorRole: pRec.privilege as HostExchangeFact['actorRole'] } : {}),
      ...(caps.length > 0 ? { consumedCapabilities: caps, consumedCapabilityId: meta.consumedCapabilityId ?? meta.derivedCredentialId ?? caps[0]! } : {}),
      ...(meta.emittedCapabilities && meta.emittedCapabilities.length > 0 ? { emittedCapabilities: meta.emittedCapabilities } : {}),
      ...(meta.injectedRequestDigests && meta.injectedRequestDigests.length > 0 ? { injectedRequestDigests: meta.injectedRequestDigests } : {}),
      timestampMs: ex.timestampMs ?? (i + 1) * 10, startedAt: ex.timestampMs ?? (i + 1) * 10,
    })
  }
  return factLog
}

function receiptRowFromSingleHop(receipt: ProofReceipt, res: TerminalOracleResult): ReplayProofReceiptRow | undefined {
  if (!res.singleHop) return undefined
  const s = res.singleHop
  return {
    receipt: { vulnClass: receipt.vulnClass, target: receipt.target, exchangeIds: [...receipt.exchangeIds], oobEventIds: [...receipt.oobEventIds], browserTraceIds: [...receipt.browserTraceIds], claimedDelta: receipt.claimedDelta },
    verification: { confirmed: s.confirmed, vulnClass: s.vulnClass, rule: s.rule, reason: s.reason, observed: s.observed, expected: s.expected },
  }
}

function receiptRowFromRaceState(vulnClass: string, anchor: HostExchangeFact | undefined, origin: string, exchangeIds: readonly string[], res: TerminalOracleResult, raceActionCount: number): ReplayProofReceiptRow | undefined {
  if (!res.confirmed || !anchor) return undefined
  const observed = res.v8Decision?.subRule ? `${res.v8Decision.subRule}: ${res.reason}` : res.reason
  return {
    receipt: { vulnClass, target: { origin, method: anchor.method, pathAndQuery: anchor.pathAndQuery }, exchangeIds: [...exchangeIds], oobEventIds: [], browserTraceIds: [], claimedDelta: `Host-adjudicated ${vulnClass} conservation violation (${res.reason}) across ${raceActionCount} action exchange(s).` },
    verification: { confirmed: res.confirmed, vulnClass, rule: res.familyOrRule || 'economic_conservation', reason: res.reason, observed, expected: 'conserved balance/quantity invariant holds across concurrent or repeated state mutations' },
  }
}

function factCarriesToken(fact: HostExchangeFact, token: string): boolean {
  if (!token) return false
  if (fact.pathAndQuery.includes(token)) return true
  if (fact.rawRequestBody && fact.rawRequestBody.includes(token)) return true
  if (fact.carrierText && fact.carrierText.includes(token)) return true
  return Object.values(fact.requestHeaders).some(v => typeof v === 'string' && v.includes(token))
}

/** Single shared vuln-class-hint -> adjudicator bug-class classifier (`null` when the hint names no class). */
export function bugClassFromVulnClassHint(vulnClassHint: string | null | undefined): Exclude<AdjudicatorBugClass, 'auto'> | null {
  const hint = norm(vulnClassHint)
  if (!hint) return null
  if (SECONDARY_FK_HINT_RE.test(hint)) return 'authz_tenancy' // ahead of the `injection` substring rule (`foreign_key_injection` is a tenancy write)
  if (hint.includes('ssrf') || hint.includes('xxe') || hint.includes('oob') || hint.includes('oast')) return 'ssrf_oast'
  if (hint.includes('xss') || hint.includes('dom') || hint.includes('markup')) return 'xss_dom'
  if (hint.includes('redirect')) return 'open_redirect'
  if (hint.includes('race') || hint.includes('economic') || hint.includes('double_spend') || hint.includes('conservation')) return 'race_state'
  if (/sqli|ssti|cmdi|code_eval|template_expression|expression_eval|traversal|lfi|injection/.test(hint)) return 'injection_file_read'
  if (hint.includes('missing_auth') || hint.includes('unauth')) return 'authz_anon'
  // Authoritative authz alias table (taxonomy + Lead Market + oracle ids); no operation in hand here.
  const registered = resolveHypothesisClass(hint, { kind: 'familyOnly' })
  if (registered && !registered.umbrella) return registered.bugClass
  if (hint.includes('bfla') || hint.includes('rbac') || hint.includes('privilege')) return 'authz_rbac'
  if (hint.includes('tenant') || hint.includes('bola') || hint.includes('idor')) return 'authz_tenancy'
  return null
}

function inferClassFromTranscript(
  factLog: HostFactLog,
  exchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
  input: AdjudicateTranscriptInput,
): AdjudicatorBugClass {
  if (input.bugClass && input.bugClass !== 'auto') return input.bugClass
  if (input.oracleHint === 'tenancy_canary') return 'authz_tenancy'
  if (input.oracleHint === 'intra_tenant_rbac_bfla') return 'authz_rbac'
  const hinted = bugClassFromVulnClassHint(input.vulnClassHint)
  if (hinted) return hinted
  if (factLog.listOobEvents().some(e => e.delivered && Boolean(e.token))) return 'ssrf_oast'
  if (factLog.listBrowserTraces().some(t => (t.sinks ?? []).length > 0)) return 'xss_dom'
  const ordered = factLog.orderedExchanges()
  const termFact = (input.terminalExchangeId ? factLog.getExchange(input.terminalExchangeId) : undefined) ?? ordered[ordered.length - 1]
  if (termFact?.raceBatchId) return 'race_state'
  if (termFact && typeof termFact.status === 'number' && termFact.status >= 300 && termFact.status < 400 && termFact.hostRedirectCanary) {
    return 'open_redirect'
  }
  const sec = selectSecondaryTenancyOracle(exchanges, personas, input.terminalExchangeId, input.hostMintLedger)
  if (sec === 'tenancy_canary') return 'authz_tenancy'
  if (sec === 'intra_tenant_rbac_bfla') return 'authz_rbac'
  if (termFact && isAnonActor(termFact.actor)) return 'authz_anon'
  return 'authz_tenancy'
}

/**
 * Pure synchronous transcript adjudicator over `HostFactLog` + `createKernel()`.
 * Zero I/O, zero worker prose trust, zero SDK claim calls required (`0` `claims_missing`).
 */
export function adjudicateTranscript(input: AdjudicateTranscriptInput): TranscriptAdjudicationOutcome {
  const kernel = input.kernel ?? createKernel()
  const hydratedFactLog = input.factLog
    ?? (input.hostTranscript ? HostFactLog.fromTranscript(input.hostTranscript, { ...(input.runId ? { runId: input.runId } : {}), ...(input.policyContext?.signingKey ? { signingKey: input.policyContext.signingKey } : {}) }) : null)
  const baseExchanges = input.recordedExchanges && input.recordedExchanges.length > 0
    ? input.recordedExchanges
    : (hydratedFactLog ? buildRecordedExchangesFromFactLog(hydratedFactLog, input.credentialProvenance, input.exchangeOrigins) : [])
  const { exchanges, personas } = enrichRecordedExchangesWithProvenance(baseExchanges, input.credentialProvenance, input.personas)
  const factLog = hydratedFactLog ?? buildFactLogFromRecordedExchanges(exchanges, personas, input.policyContext?.signingKey)
  const ordered = factLog.orderedExchanges()
  const v11Ctx = { kernel, factLog, personas, hostTenantMemberships: hostTenantMembershipsFromFactLog(factLog), kisSink: input.kisSink,
    hostMintLedger: input.hostMintLedger, ...(input.scopedMintLedger ? { scopedMintLedger: input.scopedMintLedger } : {}),
    hostRolePremises: input.hostRolePremises, vulnClassHint: input.vulnClassHint }
  // Default terminal = the LAST host-recorded probe-arm exchange (unlabeled exchanges default to `probe`), so a
  // reproducer that closes with a trailing anon/denied control still adjudicates its real attacker probe.
  const termFact = (input.terminalExchangeId ? factLog.getExchange(input.terminalExchangeId) : undefined)
    ?? [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe')
    ?? ordered[ordered.length - 1]
  const terminalExchangeId = input.terminalExchangeId ?? termFact?.exchangeId, originOf = (f: HostExchangeFact | undefined): string => hostOriginOf(f, input.exchangeOrigins)
  const decodedTerm = termFact
    ? decodeProtocolRequest({ origin: termFact.origin, method: termFact.method, path: termFact.pathAndQuery, headers: termFact.requestHeaders, ...(termFact.rawRequestBody !== null ? { body: termFact.rawRequestBody } : {}) })
    : null
  const transport: ProtocolTransport | 'unknown' = decodedTerm?.transport ?? 'unknown'
  const operationKey = decodedTerm?.operationKey ?? null
  const policy: TerminalOraclePolicyContext = input.policyContext ?? {}

  // 0) Recall v11 explicit oracle claims (K2a / K3 / K4 / AntiAbuseParity) over the full host-signed fact log.
  if (input.v11Claim) {
    const v = evaluateV11Claim(input.v11Claim, v11Ctx)
    const missingFact = v.confirmed ? null : classifyMissingFactSlot(v.oracleId, v.rejectedBy, v.reason)
    return { ...v, transport: v.transport ?? transport, operationKey: v.operationKey ?? operationKey, missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}) }
  }

  const bugClass = inferClassFromTranscript(factLog, exchanges, personas, { ...input, ...(terminalExchangeId ? { terminalExchangeId } : {}) })

  // 1) Cross-tenant / Intra-tenant RBAC across ALL 6 protocols (REST, GraphQL, tRPC, Next-Action, JSON-RPC, WS/form)
  if (bugClass === 'authz_tenancy' || bugClass === 'authz_rbac') {
    const opaqueClaim = bugClass === 'authz_rbac' ? buildOpaqueRoleRbacClaim({ factLog, ordered, termFact, operationKey, personas, ownerExchangeId: input.ownerExchangeId, hostRolePremises: input.hostRolePremises }) : null
    if (opaqueClaim) {
      const v = evaluateV11Claim(opaqueClaim, v11Ctx)
      const missingFact = v.confirmed ? null : classifyMissingFactSlot(v.oracleId, v.rejectedBy, v.reason)
      return { ...v, transport: v.transport ?? transport, operationKey: v.operationKey ?? operationKey, missingFact, ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}) }
    }
    const targetOracle: LiveTenancyOracleId = bugClass === 'authz_tenancy' ? 'tenancy_canary' : 'intra_tenant_rbac_bfla'
    const out = evaluateLiveTenancyOrRbac({ ...(input.kisSink ? liveKernelKisTaps(() => input.kisSink, personas) : {}),
      oracle: targetOracle, ...(input.mode ? { mode: input.mode } : {}), recordedExchanges: exchanges, personas,
      ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(input.ownerExchangeId ? { ownerExchangeId: input.ownerExchangeId } : {}),
      ...(input.controlExchangeId ? { controlExchangeId: input.controlExchangeId } : {}),
      ...(input.onSecondaryFkScanTruncated ? { onRscFlightTruncated: input.onSecondaryFkScanTruncated } : {}),
      ...(input.hostMintLedger ? { hostMintLedger: input.hostMintLedger } : {}),
      ...(input.scopedMintLedger ? { scopedMintLedger: input.scopedMintLedger } : {}),
      ...(input.hostRolePremises ? { hostRolePremises: input.hostRolePremises } : {}),
      ...(input.liveDenialWitnesses ? { liveDenialWitnesses: input.liveDenialWitnesses } : {}),
      ...(input.onDynamicPremiseEvaluated ? { onDynamicPremiseEvaluated: input.onDynamicPremiseEvaluated } : {}),
    })
    const tenancyMode = typeof out.evidence.mode === 'string' ? out.evidence.mode : (input.mode ?? null)
    const isWriteOrDelete = tenancyMode === 'write' || tenancyMode === 'delete' || (!tenancyMode && decodedTerm !== null && !decodedTerm.isReadOperation)
    const slot = out.confirmed ? null : classifyMissingFactSlot(out.oracleId, out.rejectedBy, out.reason, { isWriteOrDelete, mode: tenancyMode }), isSecFk = tenancyMode === 'secondary_fk_write' || SECONDARY_FK_HINT_RE.test(norm(input.vulnClassHint))
    const missingFact: MissingFactSlot | null = !out.confirmed && isSecFk && (slot === null || slot === 'victim_seed' || slot === 'victim_anchor') ? 'secondary_fk_premise' : slot // secondary-FK writes never carry a victim_seed: name the FK-ownership + attacker_mutation premise
    return {
      confirmed: out.confirmed, adjudicatorPath: out.oracleId, oracleId: out.oracleId, vulnClass: out.vulnClass, transport,
      operationKey: out.operationKey ?? operationKey, reason: out.reason, rejectedBy: out.rejectedBy, missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
      exchangeIds: out.exchangeIds, oobEventIds: [], browserTraceIds: [], ...(out.receiptRow ? { receiptRow: out.receiptRow } : {}),
      evidence: { ...out.evidence, adjudicator: 'host_transcript_adjudicator' },
    }
  }

  // 2) SSRF / XXE / OAST — HMAC-signed HostOobCallbackFact + unique request-side carrier exchange
  if (bugClass === 'ssrf_oast') {
    const delivered = factLog.listOobEvents().filter(e => e.delivered && Boolean(e.token))
    if (delivered.length === 0) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'oob', vulnClass: input.vulnClassHint ?? 'ssrf',
        transport, operationKey, reason: 'No delivered host-signed OOB callback observed in HostFactLog.',
        rejectedBy: 'oast_callback', missingFact: 'oast_callback', recoveryHint: describeMissingFactRecovery('oast_callback'),
        exchangeIds: [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const ev = delivered[delivered.length - 1]!
    const carrier = ordered.find(f => factCarriesToken(f, ev.token!)) ?? termFact
    if (!carrier) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'oob', vulnClass: input.vulnClassHint ?? 'ssrf',
        transport, operationKey, reason: 'No request exchange carrying the delivered OOB token was recorded in HostFactLog.',
        rejectedBy: 'oast_callback', missingFact: 'oast_callback', recoveryHint: describeMissingFactRecovery('oast_callback'),
        exchangeIds: [], oobEventIds: [ev.id], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const receipt: ProofReceipt = {
      vulnClass: input.vulnClassHint?.trim() || 'ssrf',
      target: { origin: originOf(carrier), method: carrier.method, pathAndQuery: carrier.pathAndQuery },
      exchangeIds: [carrier.exchangeId],
      oobEventIds: [ev.id],
      browserTraceIds: [],
      claimedDelta: `Delivered host-signed OOB callback ${ev.id} correlated to request exchange ${carrier.exchangeId}.`,
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt }, policy)
    const row = receiptRowFromSingleHop(receipt, res)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass: receipt.vulnClass,
      transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : res.familyOrRule,
      missingFact: res.confirmed ? null : 'oast_callback',
      exchangeIds: receipt.exchangeIds, oobEventIds: receipt.oobEventIds, browserTraceIds: [],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', oobEventId: ev.id, carrierExchangeId: carrier.exchangeId },
    }
  }

  // 3) Stored / Reflected / DOM XSS — host-recorded BrowserTrace with executed sink/sentinel
  if (bugClass === 'xss_dom') {
    const traces = factLog.listBrowserTraces().filter(t => (t.sinks ?? []).length > 0)
    if (traces.length === 0) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'browser', vulnClass: input.vulnClassHint ?? 'xss_stored',
        transport, operationKey, reason: 'No host-recorded browser trace with executed DOM sink/sentinel observed.',
        rejectedBy: 'browser_execution_witness', missingFact: 'browser_execution_witness', recoveryHint: describeMissingFactRecovery('browser_execution_witness'),
        exchangeIds: termFact ? [termFact.exchangeId] : [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const trace = traces[traces.length - 1]!
    const origin = originOf(termFact) || trace.origin || 'http://127.0.0.1'
    const pathAndQuery = termFact?.pathAndQuery || '/'
    const rawHint = norm(input.vulnClassHint)
    const browserVulnClass = rawHint && (rawHint.startsWith('dom_') || rawHint.startsWith('browser_') || rawHint.startsWith('postmessage')) ? rawHint : 'dom_xss'
    const receipt: ProofReceipt = {
      vulnClass: browserVulnClass,
      target: { origin, method: termFact?.method ?? 'GET', pathAndQuery },
      exchangeIds: termFact ? [termFact.exchangeId] : [],
      oobEventIds: [],
      browserTraceIds: [trace.id],
      claimedDelta: `Host browser trace ${trace.id} recorded DOM sink execution (${(trace.sinks ?? []).slice(0, 3).join(', ')}).`,
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt }, policy)
    const row = receiptRowFromSingleHop(receipt, res)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass: receipt.vulnClass,
      transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : res.familyOrRule,
      missingFact: res.confirmed ? null : 'browser_execution_witness',
      exchangeIds: receipt.exchangeIds, oobEventIds: [], browserTraceIds: [trace.id],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', browserTraceId: trace.id, kernelCustody: custodyLabel(dispatchNonAuthzCustody(
        browserExecCustodyRequest({ runId: input.runId ?? '', vulnClass: rawHint, targetOrigin: origin, pathAndQuery, trace }))) },
    }
  }

  // 4) Races / State Conservation — raceBatchId + bracketing readbacks -> v8_family economic_conservation
  if (bugClass === 'race_state') {
    const raceSteps = ordered.filter(f => Boolean(f.raceBatchId))
    const actions = raceSteps.length > 0 ? raceSteps : (termFact ? [termFact] : [])
    const firstSeq = actions[0]?.seq ?? 0
    const lastSeq = actions[actions.length - 1]?.seq ?? firstSeq
    const baseline = [...ordered].reverse().find(f => f.seq < firstSeq && f.method === 'GET' && typeof f.status === 'number' && f.status >= 200 && f.status < 300)
    const finalRb = ordered.find(f => f.seq > lastSeq && f.method === 'GET' && typeof f.status === 'number' && f.status >= 200 && f.status < 300)
    const rawInput: Record<string, unknown> = {
      ...(baseline ? { baselineReadbackExchangeId: baseline.exchangeId } : {}),
      ...(finalRb ? { finalReadbackExchangeId: finalRb.exchangeId } : {}),
      actionExchangeIds: actions.map(a => a.exchangeId),
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'v8_family', family: 'economic_conservation', rawInput }, policy)
    const missingFact = res.confirmed ? null : 'economic_conservation_readback'
    const vulnClass = input.vulnClassHint?.trim() || 'economic_conservation'
    const exchangeIds = [...new Set([baseline?.exchangeId, ...actions.map(a => a.exchangeId), finalRb?.exchangeId].filter((x): x is string => Boolean(x)))]
    const anchor = actions[actions.length - 1] ?? finalRb ?? baseline ?? termFact
    const row = receiptRowFromRaceState(vulnClass, anchor, originOf(anchor) || originOf(finalRb) || originOf(baseline) || originOf(termFact), exchangeIds, res, actions.length)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'v8_family_kernel', oracleId: 'economic_conservation',
      vulnClass, transport, operationKey,
      reason: res.reason, rejectedBy: res.confirmed ? null : 'economic_conservation', missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
      exchangeIds, oobEventIds: [], browserTraceIds: [],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', raceActionCount: actions.length },
    }
  }

  // 5) Open Redirect (3xx), Authz-Anon / Denial-Differential, & Injection / File-Read -> single_hop kernel ProofReceipt
  if (!termFact) {
    return {
      confirmed: false, adjudicatorPath: 'none', oracleId: 'none', vulnClass: input.vulnClassHint ?? 'broken_access_control',
      transport, operationKey, reason: 'No host exchanges recorded in HostFactLog.',
      rejectedBy: 'no_recorded_exchanges', missingFact: null,
      exchangeIds: [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
    }
  }
  const explicitCtrl = input.controlExchangeId ? factLog.getExchange(input.controlExchangeId) : undefined
  const inferredCtrl = explicitCtrl
    ?? ordered.find(f => f.exchangeId !== termFact.exchangeId && f.arm === 'control' && norm(f.origin) === norm(termFact.origin))
    ?? ordered.find(f => f.exchangeId !== termFact.exchangeId && norm(f.origin) === norm(termFact.origin) && f.method === termFact.method)
  const citedIds = inferredCtrl ? [inferredCtrl.exchangeId, termFact.exchangeId] : [termFact.exchangeId]
  const armOverrides = new Map<string, ImpactStep['arm']>([[termFact.exchangeId, 'probe']])
  if (inferredCtrl) armOverrides.set(inferredCtrl.exchangeId, 'control')

  const vulnClass = input.vulnClassHint?.trim()
    || (bugClass === 'open_redirect' ? 'open_redirect' : bugClass === 'authz_anon' ? 'missing_authentication' : 'sqli')
  const receipt: ProofReceipt = {
    vulnClass,
    target: { origin: originOf(termFact), method: termFact.method, pathAndQuery: termFact.pathAndQuery },
    exchangeIds: citedIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `Host-adjudicated ${vulnClass} differential on ${termFact.method} ${termFact.pathAndQuery} (status ${termFact.status ?? 'null'}).`,
    ...(bugClass === 'authz_anon' ? { expectControlDenied: true } : {}),
  }
  const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt, armOverrides }, policy)
  const row = receiptRowFromSingleHop(receipt, res)
  const missingFact = res.confirmed ? null : classifyMissingFactSlot(res.familyOrRule, res.singleHop?.failureCode ?? res.familyOrRule, res.reason)
  return {
    confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass,
    transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : (res.singleHop?.failureCode ?? res.familyOrRule),
    missingFact, ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
    exchangeIds: citedIds, oobEventIds: [], browserTraceIds: [],
    ...(row ? { receiptRow: row } : {}),
    evidence: { adjudicator: 'host_transcript_adjudicator', status: termFact.status ?? 0 },
  }
}

export interface AdjudicateWithChoreographyInput extends AdjudicateTranscriptInput {
  readonly sendAsPersona?: ChoreographSendAsPersona; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]
  readonly maxChoreographExchanges?: number; readonly custodyLease?: TenantCustodyLease; readonly signal?: AbortSignal // C20 run custody
}

/** Adjudicate a host transcript and auto-choreograph missing differential controls once on typed rejects. */
export async function adjudicateTranscriptWithChoreography(input: AdjudicateWithChoreographyInput): Promise<TranscriptAdjudicationOutcome> {
  const hydratedFactLog = input.factLog
    ?? (input.hostTranscript
      ? HostFactLog.fromTranscript(input.hostTranscript, { ...(input.runId ? { runId: input.runId } : {}), ...(input.policyContext?.signingKey ? { signingKey: input.policyContext.signingKey } : {}) })
      : null)
  const baseExchanges = input.recordedExchanges && input.recordedExchanges.length > 0
    ? input.recordedExchanges
    : (hydratedFactLog ? buildRecordedExchangesFromFactLog(hydratedFactLog, input.credentialProvenance, input.exchangeOrigins) : [])
  const { exchanges, personas } = enrichRecordedExchangesWithProvenance(baseExchanges, input.credentialProvenance, input.personas)
  const factLog = hydratedFactLog ?? buildFactLogFromRecordedExchanges(exchanges, personas, input.policyContext?.signingKey)
  const custodyArms = [factLog.orderedExchanges().map(ex => ({ origin: ex.origin, principalId: ex.actor })), // C20 (sends only)
    input.privilegedWitnessCandidates, input.baselineCollectionCandidates, input.victimSeedCandidates]
  return withOptionalTenantCustody(input.sendAsPersona ? input.custodyLease : null,
    () => tenantCustodyKeysForArms(custodyArms, personas, input.credentialProvenance), () => runChoreographedAdjudication({
    baseInput: { ...input, factLog, recordedExchanges: undefined, personas }, factLog, personas, adjudicate: adjudicateTranscript,
    sendAsPersona: input.sendAsPersona, privilegedWitnessCandidates: input.privilegedWitnessCandidates,
    baselineCollectionCandidates: input.baselineCollectionCandidates, victimSeedCandidates: input.victimSeedCandidates,
    maxChoreographExchanges: input.maxChoreographExchanges,
  }), input.signal)
}

/**
 * Execute a declarative `ExperimentPlan` through the brokered transport (shared by `--no-llm` and
 * agentic), replay cleanly `2×` on first-pass confirmation, and return the kernel-adjudicated verdict.
 */
export async function executeExperimentPlan(params: {
  readonly plan: ExperimentPlan; readonly transport: ExperimentBrokerTransport; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly credentialProvenance?: CredentialProvenanceStore | null; readonly policyContext?: TerminalOraclePolicyContext
  readonly kernel?: BoundKernel; readonly autoChoreograph?: boolean; readonly kisSink?: V11KisSink
  readonly privilegedWitnessCandidates?: readonly ExperimentArm[]; readonly baselineCollectionCandidates?: readonly ExperimentArm[]
  readonly victimSeedCandidates?: readonly ExperimentArm[]; readonly custodyLease?: TenantCustodyLease; readonly signal?: AbortSignal
}): Promise<TranscriptAdjudicationOutcome> {
  const { transport, personas } = params
  const replayCount = Math.max(1, Math.min(3, Math.floor(params.plan.replayCount ?? 2)))
  const enableChoreo = params.autoChoreograph ?? params.plan.autoChoreograph ?? true
  // Each pass mints + proves its OWN fresh canary on its OWN created object in its OWN fresh fact log (never a pass-1 anchor).
  const createdObjects = new ReplayCreatedObjectBinder()
  const runPass = async (passIndex: number): Promise<TranscriptAdjudicationOutcome> => {
    const plan = planForReplayPass({
      ...params.plan, ...(params.privilegedWitnessCandidates ? { privilegedWitnessCandidates: params.privilegedWitnessCandidates } : {}),
      ...(params.baselineCollectionCandidates ? { baselineCollectionCandidates: params.baselineCollectionCandidates } : {}),
      ...(params.victimSeedCandidates ? { victimSeedCandidates: params.victimSeedCandidates } : {}),
    }, passIndex, personas).plan
    const witnessCandidates = plan.privilegedWitnessCandidates, baselineCandidates = plan.baselineCollectionCandidates, victimSeedCandidates = plan.victimSeedCandidates
    const factLog = new HostFactLog(params.policyContext?.signingKey ? { signingKey: params.policyContext.signingKey } : {})
    let terminalExchangeId: string | undefined, ownerExchangeId: string | undefined, controlExchangeId: string | undefined, seedExchangeId: string | undefined
    const binder = createdObjects.forPass(passIndex, (plan.hostMintLedger ?? []).map(m => m.canary))
    for (const plannedArm of plan.arms) {
      const arm = binder.shape(plannedArm)
      const resolvedProv = arm.derivedCredentialId ? params.credentialProvenance?.resolveLineage(arm.derivedCredentialId) : null
      const effectivePersona = arm.principalId ?? resolvedProv?.rootPersona ?? null
      const actorFacts = experimentActorFacts(isAnonActor(effectivePersona) ? null : effectivePersona, personas)
      const factArm: ImpactStep['arm'] = arm.role === 'anon_control' || arm.role === 'denied_control' || arm.role === 'privileged_control' || arm.role === 'before_readback' || arm.role === 'after_readback'
        ? 'control' : arm.role === 'victim_setup' ? 'setup' : 'probe'
      const pathAndQuery = mergePathAndQuery(arm.path, arm.query)

      if (arm.role === 'race_burst' && transport.sendRace) {
        const batchId = `race_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        for (const r of await transport.sendRace(arm)) {
          factLog.recordExchange({
            exchangeId: r.exchangeId, origin: arm.origin, method: arm.method, pathAndQuery, status: r.status,
            requestHeaders: arm.headers ?? {}, rawRequestBody: arm.body ?? null, responseHeaders: r.headers ?? {},
            rawResponseBody: r.body ?? (r.json !== undefined ? JSON.stringify(r.json) : null),
            ...actorFacts, arm: 'probe', raceBatchId: batchId,
          })
          terminalExchangeId = r.exchangeId
        }
        continue
      }

      const res = await transport.sendHttp(arm), rawResponseBody = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : null)
      binder.observe(arm, rawResponseBody)
      factLog.recordExchange({
        exchangeId: res.exchangeId, origin: arm.origin, method: arm.method, pathAndQuery, status: res.status,
        requestHeaders: arm.headers ?? {}, rawRequestBody: arm.body ?? null, responseHeaders: res.headers ?? {}, rawResponseBody,
        ...actorFacts, arm: factArm,
        ...(arm.derivedCredentialId ? { consumedCapabilities: [arm.derivedCredentialId] } : {}),
      })
      if (arm.role === 'probe' || arm.role === 'oast_inject') terminalExchangeId = res.exchangeId
      if (arm.role === 'victim_setup' || arm.role === 'privileged_control') { ownerExchangeId = res.exchangeId; if (arm.role === 'victim_setup') seedExchangeId ??= res.exchangeId }
      if (arm.role === 'anon_control' || arm.role === 'denied_control') controlExchangeId = res.exchangeId
    }

    const adjudicateInput: AdjudicateTranscriptInput = {
      bugClass: plan.bugClass, ...(plan.mode ? { mode: plan.mode } : {}), ...(plan.vulnClassHint ? { vulnClassHint: plan.vulnClassHint } : {}),
      factLog, personas, ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(ownerExchangeId ? { ownerExchangeId } : {}),
      ...(controlExchangeId ? { controlExchangeId } : {}), ...(plan.hostMintLedger ? { hostMintLedger: plan.hostMintLedger } : {}),
      ...(plan.hostRolePremises ? { hostRolePremises: plan.hostRolePremises } : {}), credentialProvenance: params.credentialProvenance ?? null,
      ...(params.policyContext ? { policyContext: params.policyContext } : {}), ...(params.kernel ? { kernel: params.kernel } : {}), ...(params.kisSink ? { kisSink: params.kisSink } : {}), ...(plan.flowCanary ? { v11Claim: { oracle: 'flow_canary', canary: plan.flowCanary, seedExchangeId: seedExchangeId ?? '', probeExchangeId: terminalExchangeId ?? '', anonControlExchangeId: controlExchangeId ?? '' } } : {}),
    }
    if (!enableChoreo) return adjudicateTranscript(adjudicateInput)
    return adjudicateTranscriptWithChoreography({
      ...adjudicateInput,
      sendAsPersona: (persona, req) => transport.sendHttp({
        role: req.role, origin: req.origin, method: req.method, path: req.path, ...(req.query ? { query: req.query } : {}),
        ...(req.headers ? { headers: req.headers } : {}), ...(req.body !== undefined ? { body: req.body } : {}), principalId: persona,
      }),
      ...(witnessCandidates ? { privilegedWitnessCandidates: witnessCandidates } : {}),
      ...(baselineCandidates ? { baselineCollectionCandidates: baselineCandidates } : {}),
      ...(victimSeedCandidates ? { victimSeedCandidates } : {}),
    })
  }

  const ep = params.plan, custodyArms = [ep.arms, ep.privilegedWitnessCandidates, ep.baselineCollectionCandidates, ep.victimSeedCandidates,
    params.privilegedWitnessCandidates, params.baselineCollectionCandidates, params.victimSeedCandidates] // C20: every pass actor's tenant
  const runOnce = (pass: number) => withOptionalTenantCustody(params.custodyLease,
    () => tenantCustodyKeysForArms(custodyArms, personas, params.credentialProvenance), () => runPass(pass), params.signal)
  // The receipt stays anchored on pass 1 (the plan's own run-ledger mint); later passes only add independent replays.
  const first = await runOnce(0)
  if (!first.confirmed) return { ...first, replayVerifiedCount: 0 }
  for (let pass = 2; pass <= replayCount; pass += 1) {
    const replayOutcome = await runOnce(pass - 1)
    if (!replayOutcome.confirmed) {
      return { ...replayOutcome, confirmed: false, reason: `Clean replay pass ${pass}/${replayCount} did not reproduce (${replayOutcome.reason}).`, replayVerifiedCount: pass - 1 }
    }
  }
  return { ...first, replayVerifiedCount: replayCount }
}
