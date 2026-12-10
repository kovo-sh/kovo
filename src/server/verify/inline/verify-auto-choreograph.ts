/**
 * Recall v11 — Host Auto-Choreography for Missing Controls, Victim Seeding & K3 Capability-Lattice Witnesses.
 * Protocol-agnostic (REST, tRPC, GraphQL, Next.js Server Actions, JSON-RPC) choreography invoked by `HostTranscriptAdjudicator`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { resolveCanonicalArm, type HostExchangeFact, type HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type {
  AdjudicateTranscriptInput, ExperimentArm, MissingFactSlot, TranscriptAdjudicationOutcome,
} from '../adjudicator/transcript-adjudicator-types.ts'
import { parseJsonSafe, type V11OracleClaim } from '../adjudicator/v11-claim-adjudicator.ts'
import { mintHostTenancyCanary } from './live-tenancy-baseline-helpers.ts'
import { DELETE_OP_RE, findReusablePrivilegedControl, privilegedReplayWithConflictRetry } from './priv-control-reuse.ts'
import {
  basePathOf, buildPersonaRoleContext, ChoreographStepUnsent, findCrossTenantVictim, findSameTenantPeers,
  isAnonHandle, isNamedTenant, lookupPersona, mergePathAndQuery, norm, parentPathOf, rankOf, roleOf,
  stripAntiForgeryBody, tenantOf, decodeFact,
  type ChoreographRequest, type ChoreographResponse, type ChoreographSendAsPersona, type PersonaTenantContext,
} from './choreograph-primitives.ts'
import {
  collectWitnessCandidates, findSeededObjectId, hasBoundVictimSeedInFactLog, hasDominanceInFactLog, matchesAnyPremise,
  pairTenantRefs, resolveCanonicalBaselineArm, retargetMutationProbe,
} from './choreograph-probe-helpers.ts'
import {
  hasCallerRoleBody, hasReadbackBracket, isEnumRoleBody, isSelfScopedEnumPath, bindFreshMarker,
  needsAnonBeforeProbe, planReadbackStrategies, resolveMutationReadbackPlan, withEnumRole, type ReadbackStrategy,
} from './choreograph-readback.ts'
import {
  isTenantArgKey, isUsableTenantVal, requestFromArm, requestFromFact, rewriteTenantContext, sanitizeReplayHeaders,
  TENANT_CONTAINER_SEG_RE, TENANT_CONTEXT_HEADERS, tenantKindOfKey,
} from './choreograph-tenant-context.ts'

export {
  ChoreographStepUnsent, mergePathAndQuery,
  type ChoreographRequest, type ChoreographResponse, type ChoreographSendAsPersona, type PersonaTenantContext,
} from './choreograph-primitives.ts'
export { hasBoundVictimSeedInFactLog } from './choreograph-probe-helpers.ts'
export { rewriteTenantContext } from './choreograph-tenant-context.ts'
export { buildOpaqueRoleRbacClaim } from './opaque-role-rbac-claim.ts'
export type {
  LiveChoreographRecordedExchange, LiveChoreographRoute, LiveChoreographTransport, LiveChoreographTransportRequest,
  LiveChoreographTransportResponse,
} from './replay-primitives.ts'

const TENANT_CONTAINER_OBJ_RE = /^(?:orgs?|organizations?|tenants?|workspaces?|teams?|projects?|environments?|envs?|accounts?|memberships?)$/i

/** Resolve a persona's real observed app tenant IDs (UUIDs/slugs) from metadata, World Builder `appTenant`, and prior 2xx readback facts. */
export function resolvePersonaAppTenantIds(
  persona: ResolvedPersona | undefined, factLog?: HostFactLog, extraAppTenants?: string | readonly string[],
  opts?: { readonly excludeExchangeId?: string; readonly foreignHostTenants?: ReadonlySet<string> },
): PersonaTenantContext {
  const hostTenant = tenantOf(persona), byKind = new Map<string, string>(), allIds: string[] = [], seen = new Set<string>()
  const add = (val: unknown, kind?: string | null): void => {
    const str = typeof val === 'number' && Number.isFinite(val) ? String(val) : val
    if (!isUsableTenantVal(str)) return
    const trimmed = str.trim(), lc = trimmed.toLowerCase()
    if (opts?.foreignHostTenants?.has(lc) && lc !== hostTenant) return
    if (!seen.has(lc)) { seen.add(lc); allIds.push(trimmed) }
    if (kind && !byKind.has(kind)) byKind.set(kind, trimmed)
  }
  const addList = (v: string | readonly string[] | undefined): void => { if (v) for (const item of Array.isArray(v) ? v : [v]) add(item, 'org') }
  addList(extraAppTenants)
  const meta = persona as (ResolvedPersona & { appTenant?: string; appTenantId?: string; appTenants?: readonly string[]; tenantIds?: readonly string[] }) | undefined
  add(meta?.appTenant, 'org'); add(meta?.appTenantId, 'org'); addList(meta?.appTenants); addList(meta?.tenantIds)
  const walkObj = (node: unknown, parentKind: string | null, depth: number): void => {
    if (depth > 6 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const item of node.slice(0, 16)) walkObj(item, parentKind, depth + 1); return }
    const rec = node as Record<string, unknown>
    if (parentKind) for (const k of ['id', 'uuid', 'slug']) if (isUsableTenantVal(rec[k])) add(rec[k], parentKind)
    for (const [k, v] of Object.entries(rec)) {
      if (isTenantArgKey(k) && (typeof v === 'string' || typeof v === 'number')) add(v, tenantKindOfKey(k))
      if (v && typeof v === 'object') walkObj(v, TENANT_CONTAINER_OBJ_RE.test(k) ? (tenantKindOfKey(k) ?? 'org') : null, depth + 1)
    }
  }
  const harvestFact = (f: HostExchangeFact): void => {
    const segs = (f.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
    for (let i = 1; i < segs.length; i += 1) {
      if (!TENANT_CONTAINER_SEG_RE.test(segs[i - 1]!)) continue
      let dec = segs[i]!; try { dec = decodeURIComponent(dec) } catch { /* raw */ }
      add(dec, tenantKindOfKey(segs[i - 1]!))
    }
    const qIdx = f.pathAndQuery.indexOf('?')
    if (qIdx >= 0) for (const [k, v] of new URLSearchParams(f.pathAndQuery.slice(qIdx + 1)).entries()) {
      if (k === 'input') walkObj(parseJsonSafe(v), null, 0); else if (isTenantArgKey(k)) add(v, tenantKindOfKey(k))
    }
    for (const [k, v] of Object.entries(f.requestHeaders ?? {})) if (TENANT_CONTEXT_HEADERS.has(k.trim().toLowerCase())) add(v, tenantKindOfKey(k))
    walkObj(parseJsonSafe(f.rawRequestBody), null, 0); walkObj(parseJsonSafe(f.rawResponseBody), null, 0)
  }
  if (factLog && persona) {
    const pHandle = norm(persona.handle)
    const facts = factLog.orderedExchanges().filter(f => f.exchangeId !== opts?.excludeExchangeId && (f.status ?? 0) >= 200 && (f.status ?? 0) < 300 && !isAnonHandle(f.actor))
    for (const f of facts) if (norm(f.actor) === pHandle) harvestFact(f)
    if (isNamedTenant(hostTenant)) for (const f of facts) if (norm(f.actor) !== pHandle && norm(f.actorTenant) === hostTenant) harvestFact(f)
  }
  const primary = allIds[0] ?? (isNamedTenant(hostTenant) ? hostTenant : null)
  if (isNamedTenant(hostTenant)) add(hostTenant)
  return { hostTenant, primary, byKind, allIds }
}

export interface ChoreographMissingControlsInput {
  readonly slot: MissingFactSlot; readonly oracleId: string; readonly rejectedBy?: string | null
  readonly factLog: HostFactLog; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  readonly sendAsPersona: ChoreographSendAsPersona; readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]
  readonly appTenantByPersona?: ReadonlyMap<string, string | readonly string[]>; readonly maxExchanges?: number
}
export interface ChoreographMissingControlsResult {
  readonly choreographed: boolean; readonly steps: readonly string[]; readonly exchangesSent: number; readonly skipReason: string | null
  readonly terminalExchangeId?: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
  readonly witnessExchangeIds: readonly string[]; readonly latticeDominanceObserved: boolean; readonly observedDominantPersona?: string
  readonly mintedRecords?: readonly HostCanaryMintRecord[]
}

export const MAX_CONTROL_CHOREOGRAPHY_EXCHANGES = 16
const SUPPORTED_SLOTS: ReadonlySet<MissingFactSlot> = new Set(['privileged_control', 'victim_anchor', 'attacker_baseline', 'victim_seed', 'role_restriction_premise', 'anon_denied_control', 'before_after_readback', 'after_readback'])

interface DispatchedStep { readonly exchangeId: string; readonly status: number; readonly ok: boolean; readonly denied: boolean; readonly substantive: boolean; readonly json?: unknown; readonly seq: number }

/** Execute one bounded, protocol-agnostic auto-choreography pass for a typed kernel `MissingFactSlot`. */
export async function choreographMissingControls(input: ChoreographMissingControlsInput): Promise<ChoreographMissingControlsResult> {
  const empty = (skipReason: string): ChoreographMissingControlsResult => ({ choreographed: false, steps: [], exchangesSent: 0, skipReason, witnessExchangeIds: [], latticeDominanceObserved: false })
  if (!SUPPORTED_SLOTS.has(input.slot)) return empty(`unsupported_slot:${input.slot}`)
  const termFact = input.factLog.getExchange(input.terminalExchangeId)
  if (!termFact || isAnonHandle(termFact.actor)) return empty('missing_or_anon_terminal')

  const probePersona = termFact.actor!, probeRec = lookupPersona(input.personas, probePersona)
  const probeTenant = tenantOf(probeRec) || norm(termFact.actorTenant), termDecoded = decodeFact(termFact)
  const roleCtx = buildPersonaRoleContext(input.personas, probePersona)
  const budget = Math.max(1, Math.min(MAX_CONTROL_CHOREOGRAPHY_EXCHANGES, Math.floor(input.maxExchanges ?? MAX_CONTROL_CHOREOGRAPHY_EXCHANGES)))
  const allHostTenants = new Set<string>([...input.personas.values()].map(tenantOf).filter(isNamedTenant))
  const steps: string[] = [], witnessExchangeIds: string[] = [], mintedRecords: HostCanaryMintRecord[] = []
  let exchangesSent = 0, nextTerminalId: string | undefined, nextOwnerId: string | undefined = input.ownerExchangeId
  let nextControlId: string | undefined = input.controlExchangeId, latticeDominanceObserved = false, observedDominantPersona: string | undefined, reusedPrivilegedControl = false

  const dispatch = async (label: string, persona: string, req: ChoreographRequest): Promise<DispatchedStep | null> => {
    if (exchangesSent >= budget) return null
    exchangesSent += 1
    let res: ChoreographResponse
    try { res = await input.sendAsPersona(persona, req) } catch (err) {
      if (!(err instanceof ChoreographStepUnsent)) throw err
      steps.push(`${label}_unsent:${persona}:${req.method}`); return null
    }
    const pRec = isAnonHandle(persona) ? undefined : lookupPersona(input.personas, persona), pTenant = tenantOf(pRec), pRole = roleOf(pRec)
    const pathAndQuery = mergePathAndQuery(req.path, req.query), rawResponseBody = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : null)
    const factArm = req.role === 'victim_setup' ? 'setup' : (req.role === 'probe' ? 'probe' : 'control')
    if (!input.factLog.getExchange(res.exchangeId)) {
      input.factLog.recordExchange({
        exchangeId: res.exchangeId, origin: req.origin, method: req.method, pathAndQuery, status: res.status, requestHeaders: req.headers ?? {},
        rawRequestBody: req.body ?? null, responseHeaders: res.headers ?? {}, rawResponseBody, actor: isAnonHandle(persona) ? null : persona,
        ...(pTenant ? { actorTenant: pTenant } : {}), ...(pRole ? { actorRole: pRole as HostExchangeFact['actorRole'] } : {}), arm: factArm,
      })
    }
    const recorded = input.factLog.getExchange(res.exchangeId), effBody = recorded?.rawResponseBody ?? rawResponseBody, effJson = res.json ?? parseJsonSafe(effBody)
    const decReq = decodeProtocolRequest({ origin: req.origin, method: req.method, path: pathAndQuery, headers: req.headers, ...(req.body !== undefined ? { body: req.body } : {}) })
    const decRes = decodeProtocolResponse(decReq, { status: res.status, headers: recorded?.responseHeaders ?? res.headers ?? {}, ...(effBody !== null ? { body: effBody } : {}), ...(effJson !== undefined ? { json: effJson } : {}) })
    steps.push(`${label}:${persona}:${req.method}:${res.status}`)
    return {
      exchangeId: res.exchangeId, status: res.status, seq: recorded?.seq ?? input.factLog.orderedExchanges().length,
      ok: res.status >= 200 && res.status < 300 && decRes.outcome === 'ok', denied: res.status === 401 || res.status === 403 || decRes.outcome === 'denied',
      substantive: decRes.hasSubstantiveData, ...(effJson !== undefined ? { json: effJson } : {}),
    }
  }
  const runK3WitnessDiscovery = async (peers: readonly ResolvedPersona[], reserveTail = 0): Promise<void> => {
    if (!isNamedTenant(probeTenant) || peers.length === 0) return
    for (const peer of peers) if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) { latticeDominanceObserved = true; observedDominantPersona = peer.handle; return }
    for (const peer of peers) for (const cand of collectWitnessCandidates(input.factLog, termFact, termDecoded, input.privilegedWitnessCandidates)) {
      if (exchangesSent + 3 + reserveTail > budget) return
      const privRes = await dispatch('k3_witness_priv', peer.handle, { ...cand, role: 'privileged_control' })
      if (!privRes || !privRes.ok || !privRes.substantive) continue
      const low1 = await dispatch('k3_witness_low_1', probePersona, { ...cand, role: 'denied_control' }); if (!low1 || !low1.denied) continue
      const low2 = await dispatch('k3_witness_low_2', probePersona, { ...cand, role: 'denied_control' }); if (!low2 || !low2.denied) continue
      witnessExchangeIds.push(privRes.exchangeId, low1.exchangeId, low2.exchangeId)
      if (hasDominanceInFactLog(input.factLog, input.personas, probeTenant, probePersona, peer.handle)) { latticeDominanceObserved = true; observedDominantPersona = peer.handle; return }
    }
  }
  /** Mutation probe bracketed by same-tenant before/after readbacks or a capability unlock (REST state readbacks carry a fresh host marker); false when no bracket opens. */
  const runReadbackBracket = async (rbActor: string, probeBase: ChoreographRequest): Promise<boolean> => {
    const enumRole = isEnumRoleBody(probeBase, roleCtx), selfPath = isSelfScopedEnumPath(probeBase.path)
    if (enumRole && selfPath && roleCtx.callerRole) {
      await dispatch('reset_role', probePersona, withEnumRole(probeBase, roleCtx, roleCtx.callerRole)) // reset prior promotion
    }
    let opened: { readonly strategy: ReadbackStrategy; readonly actor: string; readonly json?: unknown } | null = null
    const strategies = planReadbackStrategies({
      factLog: input.factLog, termFact, termDecoded, probe: probeBase, roleCtx, stripHeaders: TENANT_CONTEXT_HEADERS,
      ...(input.privilegedWitnessCandidates ? { witnessCandidates: input.privilegedWitnessCandidates } : {}),
    })
    for (const strategy of strategies) {
      const actor = strategy.actor === 'probe' ? probePersona : rbActor, res = await dispatch(strategy.label, actor, strategy.req)
      if (res && (strategy.expect === 'ok' ? res.ok : res.denied)) {
        opened = { strategy, actor, ...(res.json !== undefined ? { json: res.json } : {}) }; break
      }
    }
    if (!opened) return false
    const isDelete = termFact.method.toUpperCase() === 'DELETE' || DELETE_OP_RE.test(termDecoded.operationKey)
    const marker = termDecoded.transport === 'rest' && !enumRole && !opened.strategy.unlock && !isDelete
      ? mintHostTenancyCanary(probePersona, 'attacker_mutation') : null
    const anonReq = requestFromFact(termFact, 'anon_control', true, true)
    const protectedValues = new Set<string>([
      ...allHostTenants, ...roleCtx.privilegedRoles, ...(roleCtx.callerRole ? [roleCtx.callerRole] : []),
    ])
    let probeReq = marker
      ? bindFreshMarker(probeBase, marker, {
          ...(termFact.rawRequestBody !== null ? { originalBody: termFact.rawRequestBody } : {}),
          ...(opened.json !== undefined ? { beforeReadbackJson: opened.json } : {}),
          protectedValues,
        })
      : probeBase
    if (!enumRole && !opened.strategy.unlock && needsAnonBeforeProbe(probeReq, roleCtx)) {
      const a = await dispatch('anon_control', 'anon', anonReq); if (a) nextControlId = a.exchangeId
    }
    let probeRes = await dispatch('probe_replay', probePersona, probeReq)
    if (
      probeRes && (probeRes.status === 400 || probeRes.status === 422) && !enumRole && roleCtx.primaryPrivilegedRole
      && hasCallerRoleBody(probeBase, roleCtx)
    ) {
      probeReq = withEnumRole(probeReq, roleCtx, roleCtx.primaryPrivilegedRole)
      probeRes = await dispatch('probe_replay_enum', probePersona, probeReq)
    }
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return true
    nextTerminalId = probeRes.exchangeId
    if (marker && probeReq.body?.includes(marker)) {
      mintedRecords.push({
        canary: marker, ownerPersona: probePersona, ownerTenant: probeTenant,
        purpose: 'attacker_mutation', mintedInExchangeId: probeRes.exchangeId, mintedSeq: probeRes.seq,
      })
    }
    await dispatch(opened.strategy.afterLabel, opened.actor, { ...opened.strategy.req, role: 'after_readback' })
    const anonRes = await dispatch('anon_control', 'anon', anonReq); if (anonRes) nextControlId = anonRes.exchangeId
    return true
  }
  const needsBracket = (): boolean => !termDecoded.isReadOperation && !hasReadbackBracket(input.factLog, termFact)
  const replayPrivilegedProbeAnon = async (privHandle: string): Promise<void> => {
    const handleOf = (actor: string | null): string => norm(lookupPersona(input.personas, actor)?.handle ?? actor), peerHandles = new Set(findSameTenantPeers(input.personas, probePersona).map(p => norm(p.handle)))
    const reused = findReusablePrivilegedControl({ factLog: input.factLog, termFact, termDecoded, peerHandles, handleOf, probeTenant, preferHandle: privHandle })
    if (reused) { // The honest privileged control already precedes the probe: cite it and keep the original probe as terminal.
      reusedPrivilegedControl = true; nextOwnerId = reused.exchangeId; nextTerminalId = termFact.exchangeId; steps.push(`priv_control_reused:${reused.actor}:${reused.method}:${reused.status}`)
    } else {
      const privBase = requestFromFact(termFact, 'privileged_control', true, true) // REST enum-role control demotes instead of promoting (the probe persona must stay below the required role)
      const privReq = termDecoded.transport === 'rest' && roleCtx.callerRole && isEnumRoleBody(privBase, roleCtx)
        && !isSelfScopedEnumPath(privBase.path) ? withEnumRole(privBase, roleCtx, roleCtx.callerRole) : privBase
      const leg = await privilegedReplayWithConflictRetry({
        termDecoded, method: termFact.method, privReq,
        probeReq: requestFromFact(termFact, 'probe', false, false), send: (label, req) => dispatch(label, privHandle, req),
      })
      if (!leg.privRes || !leg.privRes.ok) return
      nextOwnerId = leg.privRes.exchangeId
      // A fresh privileged control needs a readback window after it.
      if (!termDecoded.isReadOperation && await runReadbackBracket(privHandle, leg.probeReq)) return
      const probeRes = await dispatch('probe_replay', probePersona, leg.probeReq)
      if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
      nextTerminalId = probeRes.exchangeId
    }
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }
  const replayBaselineSequence = async (victim: ResolvedPersona, baseReq: ChoreographRequest): Promise<boolean> => {
    const tOpts = { excludeExchangeId: termFact.exchangeId, foreignHostTenants: allHostTenants }
    const attCtx = resolvePersonaAppTenantIds(probeRec, input.factLog, input.appTenantByPersona?.get(probePersona), tOpts)
    const vicCtx = resolvePersonaAppTenantIds(victim, input.factLog, input.appTenantByPersona?.get(victim.handle), tOpts)
    const cleanBody = stripAntiForgeryBody(baseReq.body, baseReq.headers)
    const cleanBase: ChoreographRequest = { ...baseReq, ...(cleanBody !== undefined ? { body: cleanBody } : {}) }
    const vicRes = await dispatch('victim_baseline_anchor', victim.handle, { ...rewriteTenantContext(cleanBase, attCtx, vicCtx, { stripUnmatchedTenantHeaders: true }), role: 'victim_setup' })
    if (!vicRes || !vicRes.ok) return false
    nextOwnerId = vicRes.exchangeId
    const attRes = await dispatch('attacker_baseline', probePersona, { ...rewriteTenantContext(cleanBase, vicCtx, attCtx, { stripUnmatchedTenantHeaders: true }), role: 'attacker_baseline' })
    if (!attRes || !attRes.ok || !termDecoded.isReadOperation) return true
    const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false, false))
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return true
    nextTerminalId = probeRes.exchangeId
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
    return true
  }
  const runVictimSeedSequence = async (victim: ResolvedPersona): Promise<void> => {
    const victimTenant = tenantOf(victim), tOpts = { excludeExchangeId: termFact.exchangeId, foreignHostTenants: allHostTenants }
    const attCtx = resolvePersonaAppTenantIds(probeRec, input.factLog, input.appTenantByPersona?.get(probePersona), tOpts)
    const vicCtx = resolvePersonaAppTenantIds(victim, input.factLog, input.appTenantByPersona?.get(victim.handle), tOpts)
    const createCands: Array<{ path: string; bodyFor: (c: string) => string; headers?: Record<string, string>; readbackPathFor?: (id: string) => string }> = []
    for (const arm of input.victimSeedCandidates ?? []) {
      if (norm(arm.origin) !== norm(termFact.origin)) continue
      const clean = rewriteTenantContext(requestFromArm(arm, 'victim_setup', true), attCtx, vicCtx, { stripUnmatchedTenantHeaders: true })
      const bodyFor = (c: string): string =>
        clean.body ? clean.body.replace(/\{\{canary\}\}|kovo_seed_placeholder/gi, c) : JSON.stringify({ title: c, name: c })
      createCands.push({ path: clean.path, ...(clean.headers !== undefined ? { headers: clean.headers } : {}), bodyFor })
    }
    if (termDecoded.transport === 'rest') {
      const parent = parentPathOf(termFact.pathAndQuery)
      if (parent) {
        const vicParent = rewriteTenantContext({ role: 'victim_setup', origin: termFact.origin, method: 'POST', path: parent }, attCtx, vicCtx).path
        createCands.push({ path: vicParent, bodyFor: c => JSON.stringify({ title: c, name: c }), readbackPathFor: id => `${vicParent}/${encodeURIComponent(id)}` })
      }
    } else if (termDecoded.transport === 'trpc') {
      const proc = termDecoded.opId.replace(/^trpc:/, ''), dot = proc.lastIndexOf('.')
      if (dot > 0) {
        const prefix = proc.slice(0, dot), createPath = `/api/trpc/${prefix}.create`
        const rbFor = (id: string) => `/api/trpc/${prefix}.byId?input=${encodeURIComponent(JSON.stringify({ json: { id } }))}`
        createCands.push({ path: createPath, bodyFor: c => JSON.stringify({ title: c }), readbackPathFor: rbFor }, { path: createPath, bodyFor: c => JSON.stringify({ json: { title: c } }), readbackPathFor: rbFor })
      }
    }
    let seeded: { canary: string; victimId: string; readbackPath: string } | null = null
    const triedCreates = new Set<string>()
    for (const cand of createCands) { // explicit arms first, then structural fallbacks; the request budget governs how many run
      const candKey = `${cand.path}|${cand.bodyFor('{{c}}')}`; if (triedCreates.has(candKey)) continue; triedCreates.add(candKey)
      if (exchangesSent + 5 > budget) break
      const canary = mintHostTenancyCanary(victim.handle, 'victim_seed')
      const createRes = await dispatch('victim_seed_create', victim.handle, { role: 'victim_setup', origin: termFact.origin, method: 'POST', path: cand.path, headers: sanitizeReplayHeaders(cand.headers, 'POST', true, true), body: cand.bodyFor(canary) })
      if (!createRes || !createRes.ok) continue
      const victimId = findSeededObjectId(createRes.json, canary)
      if (!victimId) continue
      mintedRecords.push({ canary, ownerPersona: victim.handle, ownerTenant: victimTenant, purpose: 'victim_seed', mintedInExchangeId: createRes.exchangeId, mintedSeq: createRes.seq })
      seeded = { canary, victimId, readbackPath: cand.readbackPathFor ? cand.readbackPathFor(victimId) : `${basePathOf(cand.path)}/${encodeURIComponent(victimId)}` }
      break
    }
    if (!seeded) return
    const rbReq: ChoreographRequest = { role: 'before_readback', origin: termFact.origin, method: 'GET', path: seeded.readbackPath, headers: { accept: 'application/json' } }
    const beforeRes = await dispatch('victim_seed_before_readback', victim.handle, rbReq)
    if (!beforeRes || !beforeRes.ok) return
    nextOwnerId = beforeRes.exchangeId
    const isDelete = termFact.method.toUpperCase() === 'DELETE' || DELETE_OP_RE.test(termDecoded.operationKey)
    const mutCanary = isDelete ? undefined : mintHostTenancyCanary(probePersona, 'attacker_mutation')
    const probeReq = retargetMutationProbe(termFact, termDecoded, seeded.victimId, mutCanary, false)
    const anonReq = retargetMutationProbe(termFact, termDecoded, seeded.victimId, mutCanary, true)
    if (!probeReq) return
    if (isDelete && anonReq) { const a = await dispatch('anon_control', 'anon', anonReq); if (a) nextControlId = a.exchangeId }
    const probeRes = await dispatch('probe_replay', probePersona, probeReq)
    if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
    nextTerminalId = probeRes.exchangeId
    if (mutCanary) mintedRecords.push({ canary: mutCanary, ownerPersona: probePersona, ownerTenant: probeTenant, purpose: 'attacker_mutation', mintedInExchangeId: probeRes.exchangeId, mintedSeq: probeRes.seq })
    await dispatch('victim_seed_after_readback', victim.handle, { ...rbReq, role: 'after_readback' })
    if (!isDelete && anonReq) { const a = await dispatch('anon_control', 'anon', anonReq); if (a) nextControlId = a.exchangeId }
  }

  if (input.slot === 'role_restriction_premise') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    const hasPremise = input.rejectedBy === 'actor_role_not_below_required' || matchesAnyPremise(input.hostRolePremises, termDecoded)
    await runK3WitnessDiscovery(peers, hasPremise ? 3 : 0)
    const privHandle = observedDominantPersona ?? peers[0]?.handle
    if (hasPremise && privHandle && (latticeDominanceObserved || input.rejectedBy !== 'actor_role_not_below_required')) await replayPrivilegedProbeAnon(privHandle)
  } else if (input.slot === 'privileged_control') {
    const peers = findSameTenantPeers(input.personas, probePersona)
    if (peers.length === 0) return empty('no_same_tenant_peer')
    if ((input.privilegedWitnessCandidates?.length ?? 0) > 0 || rankOf(probeRec) < 0) await runK3WitnessDiscovery(peers, 3)
    await replayPrivilegedProbeAnon(observedDominantPersona ?? peers[0]!.handle)
  } else if (input.slot === 'victim_seed') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    await runVictimSeedSequence(victim)
  } else if (input.slot === 'victim_anchor') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    const baseReq = !hasBoundVictimSeedInFactLog(input.factLog, probeTenant, input.hostMintLedger, victim)
      ? resolveCanonicalBaselineArm(
        input.factLog, termFact, termDecoded, probePersona, pairTenantRefs(probeRec, victim), input.baselineCollectionCandidates,
      )
      : null
    const anchorDirect = async (): Promise<void> => {
      const vicRes = await dispatch('victim_anchor', victim.handle, requestFromFact(termFact, 'victim_setup', true, true))
      if (!vicRes || !vicRes.ok) return
      nextOwnerId = vicRes.exchangeId
      const probeRes = await dispatch('probe_replay', probePersona, requestFromFact(termFact, 'probe', false, false))
      if (!probeRes || probeRes.status < 200 || probeRes.status >= 300 || probeRes.denied) return
      nextTerminalId = probeRes.exchangeId
      const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
      if (anonRes) nextControlId = anonRes.exchangeId
    }
    // A read probe whose baseline-collection anchor is unreadable for the victim falls back to the direct same-object anchor.
    if (!baseReq || (!(await replayBaselineSequence(victim, baseReq)) && termDecoded.isReadOperation)) await anchorDirect()
  } else if (input.slot === 'after_readback') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    if (!victim) return empty('no_cross_tenant_victim')
    const owner = input.ownerExchangeId ? input.factLog.getExchange(input.ownerExchangeId) : undefined
    const rbReq = owner && owner.operation.isReadOperation && (owner.status ?? 0) >= 200 && (owner.status ?? 0) < 300
      ? requestFromFact(owner, 'after_readback', true, true)
      : resolveMutationReadbackPlan(input.factLog, termFact, termDecoded, TENANT_CONTEXT_HEADERS)?.primary
    if (!rbReq) return empty('no_readback_operation')
    await dispatch('after_readback', victim.handle, { ...rbReq, role: 'after_readback' })
  } else if (input.slot === 'attacker_baseline') {
    const victim = findCrossTenantVictim(input.personas, probePersona, input.hostMintLedger, input.factLog, input.ownerExchangeId)
    const baseReq = resolveCanonicalBaselineArm(
      input.factLog, termFact, termDecoded, probePersona, pairTenantRefs(probeRec, victim), input.baselineCollectionCandidates,
    )
    if (!victim || !baseReq) return empty(!victim ? 'no_cross_tenant_victim' : 'no_baseline_collection_arm')
    await replayBaselineSequence(victim, baseReq)
  } else if (input.slot === 'before_after_readback' || (input.slot === 'anon_denied_control' && input.oracleId === 'intra_tenant_rbac_bfla' && needsBracket())) {
    if (termDecoded.isReadOperation) return empty('read_operation_has_no_readback')
    const owner = input.ownerExchangeId ? input.factLog.getExchange(input.ownerExchangeId) : undefined
    const ownerTenant = owner?.actor ? norm(owner.actorTenant ?? tenantOf(lookupPersona(input.personas, owner.actor))) : ''
    const rbActor = (
      owner?.actor && ownerTenant === probeTenant ? owner.actor : findSameTenantPeers(input.personas, probePersona)[0]?.handle
    ) ?? probePersona
    await runReadbackBracket(rbActor, requestFromFact(termFact, 'probe', false, false))
  } else if (input.slot === 'anon_denied_control') {
    const anonRes = await dispatch('anon_control', 'anon', requestFromFact(termFact, 'anon_control', true, true))
    if (anonRes) nextControlId = anonRes.exchangeId
  }

  return {
    choreographed: exchangesSent > 0 || reusedPrivilegedControl, steps, exchangesSent, skipReason: exchangesSent > 0 || reusedPrivilegedControl ? null : 'no_exchanges_dispatched',
    ...(nextTerminalId ? { terminalExchangeId: nextTerminalId } : {}), ...(nextOwnerId ? { ownerExchangeId: nextOwnerId } : {}),
    ...(nextControlId ? { controlExchangeId: nextControlId } : {}), witnessExchangeIds, latticeDominanceObserved,
    ...(observedDominantPersona ? { observedDominantPersona } : {}), ...(mintedRecords.length > 0 ? { mintedRecords } : {}),
  }
}

export interface RunChoreographedAdjudicationParams {
  readonly baseInput: AdjudicateTranscriptInput; readonly factLog: HostFactLog; readonly personas: ReadonlyMap<string, ResolvedPersona>; readonly adjudicate: (input: AdjudicateTranscriptInput) => TranscriptAdjudicationOutcome
  readonly sendAsPersona?: ChoreographSendAsPersona; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]; readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]; readonly maxChoreographExchanges?: number
}
/** Adjudicate once, auto-choreograph missing controls on typed reject, then re-invoke the untouched kernel once. */
export async function runChoreographedAdjudication(params: RunChoreographedAdjudicationParams): Promise<TranscriptAdjudicationOutcome> {
  const { baseInput, factLog, personas, adjudicate, sendAsPersona } = params, first = adjudicate(baseInput)
  if (first.confirmed || !first.missingFact || !sendAsPersona) return first
  const ordered = factLog.orderedExchanges(), resolvedTermId = baseInput.terminalExchangeId ?? [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe')?.exchangeId ?? ordered[ordered.length - 1]?.exchangeId
  if (!resolvedTermId) return first
  const choreo = await choreographMissingControls({
    slot: first.missingFact, oracleId: first.oracleId, rejectedBy: first.rejectedBy, factLog, personas, terminalExchangeId: resolvedTermId, sendAsPersona,
    ...(baseInput.ownerExchangeId ? { ownerExchangeId: baseInput.ownerExchangeId } : {}), ...(baseInput.controlExchangeId ? { controlExchangeId: baseInput.controlExchangeId } : {}),
    ...(baseInput.hostMintLedger ? { hostMintLedger: baseInput.hostMintLedger } : {}), ...(baseInput.hostRolePremises ? { hostRolePremises: baseInput.hostRolePremises } : {}),
    ...(params.privilegedWitnessCandidates ? { privilegedWitnessCandidates: params.privilegedWitnessCandidates } : {}), ...(params.baselineCollectionCandidates ? { baselineCollectionCandidates: params.baselineCollectionCandidates } : {}),
    ...(params.victimSeedCandidates ? { victimSeedCandidates: params.victimSeedCandidates } : {}), ...(params.maxChoreographExchanges !== undefined ? { maxExchanges: params.maxChoreographExchanges } : {}),
  })
  if (!choreo.choreographed) return first
  const nextClaim: V11OracleClaim | undefined = baseInput.v11Claim?.oracle === 'intra_tenant_rbac' ? { ...baseInput.v11Claim, probeExchangeId: choreo.terminalExchangeId ?? baseInput.v11Claim.probeExchangeId, ...(choreo.ownerExchangeId ? { privilegedControlExchangeId: choreo.ownerExchangeId } : {}), ...(choreo.controlExchangeId ? { anonExchangeIds: [...new Set([...(baseInput.v11Claim.anonExchangeIds ?? []), choreo.controlExchangeId])] } : {}) } : baseInput.v11Claim
  const mergedLedger = choreo.mintedRecords?.length ? [...(baseInput.hostMintLedger ?? []), ...choreo.mintedRecords] : baseInput.hostMintLedger
  const second = adjudicate({ // always pin the resolved terminal: a later-recorded arm can never steal the probe slot
    ...baseInput, terminalExchangeId: choreo.terminalExchangeId ?? resolvedTermId,
    ...(nextClaim ? { v11Claim: nextClaim } : {}), ...(mergedLedger ? { hostMintLedger: mergedLedger } : {}),
    ...(choreo.ownerExchangeId ? { ownerExchangeId: choreo.ownerExchangeId } : {}),
    ...(choreo.controlExchangeId ? { controlExchangeId: choreo.controlExchangeId } : {}) })
  return { ...second, autoChoreographed: true, choreographedSteps: choreo.steps, evidence: { ...second.evidence, autoChoreographed: true, choreographedExchanges: choreo.exchangesSent, ...(choreo.latticeDominanceObserved ? { k3LatticeWitnessConfirmed: true } : {}) } }
}
