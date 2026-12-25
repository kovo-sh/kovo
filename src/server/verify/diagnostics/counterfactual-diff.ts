/**
 * C3-P1 Offline Counterfactual Kernel Diffing (diagnostic-only; `scripts/kovo-why.ts`).
 *
 * Given rejected Kernel-Input Snapshots, applies a typed lattice of single- and pair-edit counterfactual transforms
 * to the CAPTURED INPUT and re-evaluates each variant against the UNCHANGED confirmation kernel (`createKernel()`
 * facade, imported read-only). An edit set "unlocks" a snapshot when the kernel confirms the edited input; pair
 * unlocks are counted only when neither member unlocks alone (minimal explanations). Every unlock also yields
 * rejecting negative-control pin candidates (the variant with one edit dropped must stay `confirmed: false`), which feed the
 * R3-05 FP corpus.
 *
 * STRICT ISOLATION INVARIANT: this module answers "what host capability would have converted this attempt?". It never
 * produces a verdict, finding, or receipt, and must never be imported by `src/server/kernel/**`,
 * `src/server/verify/replay/**`, `src/server/orchestration/**`, or any production emitter (static guard in
 * `tests/v11-kis-counterfactual-kovo-why.test.ts`). Pure, synchronous, `$0`, no I/O.
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { CREDENTIAL_HEADERS, isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import { createKernel, evaluateHeaderContract, type IntraTenantRolePremise } from '../../kernel/index.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { rankRole } from '../../core/auth/persona-rank.ts'
import type { KernelCitations } from '../../kernel/support/kernel-citations.ts'
import {
  hydrateCausalProofInput, hydrateFlowCanaryInput, hydrateHeaderContractInput, hydrateIntraTenantRbacInput,
  hydrateTenancyCanaryInput, kernelFamilyOf,
  type KernelInputSnapshotV1, type KisCanary, type KisClaims, type KisFact, type KisKernelResult,
} from '../replay/kernel-input-snapshot.ts'
import { citedIdsOf } from '../coding-prove/prove-rejection-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { kisPayloadOf } from '../replay/kis-capsule-arms.ts'
import { causalKisVerdictOf } from '../replay/kis-causal-capsule.ts'
import { evaluateScenarioSnapshot } from '../replay/kis-extended-capsules.ts'

export const COUNTERFACTUAL_EDITS = [
  'backfillTenantRef', 'stripEnvelopeHeaders', 'freshPass2Canary', 'bindHostRolePremise', 'supplyPrivilegedControl',
  'stripCitedGrants', // last: an earlier edit may uncover a grant veto
] as const
export type CounterfactualEdit = typeof COUNTERFACTUAL_EDITS[number]

export interface CounterfactualNegativeControlPin {
  readonly editSet: readonly CounterfactualEdit[]
  readonly droppedEdit: CounterfactualEdit
  readonly expectedConfirmed: false
}
export interface CounterfactualUnlockSummary {
  readonly editSet: readonly CounterfactualEdit[]
  readonly unlockedCount: number
  readonly totalRejected: number
  readonly sampleOpIds: readonly string[]
  readonly byOriginalReason: Readonly<Record<string, number>>
  readonly candidateBypassPins: readonly CounterfactualNegativeControlPin[]
}
export interface CounterfactualStats {
  readonly totalRejected: number
  /** Rejected snapshots no single/pair edit converts (genuine rejections or capabilities outside the lattice). */
  readonly unexplained: number
  /** Oracles with no offline hydrator (counted, never guessed). */
  readonly unsupported: number
  /** Unchanged replay disagrees with the recorded reason (kernel drifted since capture). */
  readonly replayDrift: number
  /** Unchanged replay now CONFIRMS (kernel drifted since capture; excluded from unlock analysis). */
  readonly nowConfirmed: number
  readonly kernelEvaluations: number
  readonly elapsedMs: number
  /** Rejected snapshots past `maxSnapshots` left unanalyzed (truncation telemetry; `0` when unbounded). */
  readonly skippedOverBudget: number
}

/** Per-analysis (one run or one `kovo-why` invocation) options. */
export interface CounterfactualOptions {
  /** Bound on rejected snapshots analyzed (kernel-eval budget); the remainder is counted as `skippedOverBudget`. */
  readonly maxSnapshots?: number
}
export interface KisRejectTuple {
  readonly oracle: string
  readonly opId: string
  readonly failedStage: string
  readonly reasonCode: string
  readonly count: number
}

/** Legacy (no-KIS) remediation hints: reason code -> lattice edit most likely to convert it. Heuristic, never kernel-verified. */
export const REASON_REMEDIATION_HINTS: Readonly<Record<string, CounterfactualEdit>> = Object.freeze({
  tenant_missing: 'backfillTenantRef', invalid_tenant_attribution: 'backfillTenantRef', invalid_actor_attribution: 'backfillTenantRef',
  unauth_probe_not_credential_free: 'backfillTenantRef', // DJ-K1 split of invalid_tenant_attribution (credentialed 'anon' probe)
  missing_target_tenant_binding: 'backfillTenantRef', seed_principal_mismatch: 'backfillTenantRef',
  canary_tenant_unbound: 'backfillTenantRef', order_violation: 'freshPass2Canary', // tenancy_handle_squat
  anon_target_mismatch: 'stripEnvelopeHeaders',
  victim_setup_exchange_id_mismatch: 'freshPass2Canary', victim_mint_unbound: 'freshPass2Canary', victim_mint_exchange_missing: 'freshPass2Canary',
  missing_victim_setup_exchange: 'freshPass2Canary', seq_order: 'freshPass2Canary', seed_lacks_canary: 'freshPass2Canary',
  missing_role_restriction_premise: 'bindHostRolePremise', unverified_role_restriction_premise: 'bindHostRolePremise',
  premise_operation_mismatch: 'bindHostRolePremise', cross_tenant_denial_not_role_premise: 'bindHostRolePremise',
  missing_privileged_control: 'supplyPrivilegedControl', invalid_privileged_control: 'supplyPrivilegedControl',
  privileged_control_not_before_readback: 'supplyPrivilegedControl',
  intervening_share_or_grant: 'stripCitedGrants',
})

// ------------------------------------------------------------------------------------------------
// Kernel evaluation (unchanged kernel, read-only)
// ------------------------------------------------------------------------------------------------

const kernel = createKernel()

/** Legacy RBAC capture omitted every fingerprint. Recover only broker attestations for the original exchanges. */
function restoreLegacyRbacCredentials(
  s: KernelInputSnapshotV1,
  brokerCredentialFor: (fact: KisFact) => string | null,
): KernelInputSnapshotV1 {
  if (s.facts.some(f => Object.hasOwn(f, 'credentialFingerprint'))) return s
  return {
    ...s,
    facts: s.facts.map(f => {
      if (isAnonFact(f)) return f
      const fingerprint = brokerCredentialFor(f)
      return fingerprint?.trim() ? { ...f, credentialFingerprint: fingerprint } : f
    }),
  }
}

/** A replayed verdict plus the kernel's typed reject citation (C78-W1C: obligation arms / intervening / grant ids). */
type KisReplayResult = KisKernelResult & { readonly citations?: KernelCitations }
const withCitations = (citations: KernelCitations | undefined, r: KisKernelResult): KisReplayResult =>
  citations ? { ...r, citations } : r

/**
 * Re-evaluate a snapshot's kernel input; `null` only for a legacy exchange-fact oracle with no offline hydrator and for a
 * non-codec round (`NonCodecCustody`), which holds no kernel input.
 */
export function evaluateSnapshot(
  s: KernelInputSnapshotV1,
  brokerCredentialFor?: (fact: KisFact) => string | null,
): KisReplayResult | null {
  const payload = kisPayloadOf(s)
  switch (payload.kind) {
    case 'host_gap':
      return null
    // C95-S1E `causal_authz` replays the captured request through `kernel.evaluateCausalProof`, the live settlement's call.
    case 'causal': {
      const v = causalKisVerdictOf(kernel.evaluateCausalProof(hydrateCausalProofInput(payload.capsule)))
      return { ...v, rejectedBy: v.reasonCode }
    }
    // C103-W0-D scenario capsules (`KisScenarioFamily`) replay the exact input.
    case 'scenario':
      return evaluateScenarioSnapshot(kernel, payload.capsule)
    // `header_contract` replays the re-sealed capsule through `evaluateHeaderContract`, the live settlement's evaluator.
    case 'header_contract': {
      const v = evaluateHeaderContract(hydrateHeaderContractInput(payload.capsule))
      return { confirmed: v.confirmed, reasonCode: v.rejectedBy, rejectedBy: v.rejectedBy, reason: v.reason }
    }
    case 'exchange_facts':
      return evaluateExchangeFacts(s, brokerCredentialFor)
    default:
      return assertNever(payload, 'KisPayload')
  }
}

/** An exchange-fact capsule re-judged by its oracle's kernel family (`null`: a legacy oracle with no offline hydrator). */
function evaluateExchangeFacts(
  s: KernelInputSnapshotV1,
  brokerCredentialFor?: (fact: KisFact) => string | null,
): KisReplayResult | null {
  const family = kernelFamilyOf(s.oracle)
  if (family === 'flow_canary') {
    const v = kernel.evaluateFlowCanary(hydrateFlowCanaryInput(s))
    // C85-W1-K3A: a host-order reject carries its unmet `Before` leg's typed `obligation_arm` citation, like tenancy / RBAC.
    const r = { confirmed: v.confirmed, reasonCode: v.reasonCode, rejectedBy: v.rejectedBy, reason: v.reason, missingFact: v.missingFact }
    return withCitations(v.obligation?.citations, r)
  }
  if (family === 'tenancy_canary') {
    const v = kernel.evaluateTenancyCanary(hydrateTenancyCanaryInput(s))
    return withCitations(v.citations, { confirmed: v.confirmed, reasonCode: v.rejectedBy, rejectedBy: v.rejectedBy, reason: v.reason })
  }
  if (family === 'access_control') {
    const input = hydrateIntraTenantRbacInput(
      brokerCredentialFor ? restoreLegacyRbacCredentials(s, brokerCredentialFor) : s,
    )
    const v = kernel.evaluateIntraTenantRbac(input)
    return withCitations(v.citations, { confirmed: v.confirmed, reasonCode: v.rejectedBy, rejectedBy: v.rejectedBy, reason: v.reason })
  }
  return null
}

/**
 * `true` iff `evaluateSnapshot` would dispatch `s` to its intra-tenant RBAC arm (no capsule arm matches first).
 * Edited counterfactual variants on that arm replay through the non-minting `kernel.replayCounterfactualPremise`.
 */
const isRbacReplaySnapshot = (s: KernelInputSnapshotV1): boolean =>
  kisPayloadOf(s).kind === 'exchange_facts' && kernelFamilyOf(s.oracle) === 'access_control'

/** Would the kernel confirm an edited variant? A counterfactual is telemetry, never a witnessed kernel confirmation. */
function variantWouldConfirm(v: KernelInputSnapshotV1): boolean {
  if (isRbacReplaySnapshot(v)) return kernel.replayCounterfactualPremise(hydrateIntraTenantRbacInput(v)).wouldConfirm
  return evaluateSnapshot(v)?.confirmed === true
}

// ------------------------------------------------------------------------------------------------
// Edit lattice (each edit: snapshot -> edited snapshot, or `null` when inapplicable / no-op)
// ------------------------------------------------------------------------------------------------

/** Canonical header planes: the credential plane plus request-shaping headers that never carry a principal. */
const isEnvelopeHeader = (name: string): boolean => {
  const lower = name.trim().toLowerCase()
  return CREDENTIAL_HEADERS.has(lower) || isNonCredentialShapingHeader(lower)
}

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const is2xx = (status: number): boolean => status >= 200 && status <= 299
const isAnonFact = (f: KisFact): boolean => f.isAnonymous === true || isUnauthenticatedPersonaId(f.actorPersona)
const bodyText = (v: unknown): string => (typeof v === 'string' ? v : v === undefined ? '' : JSON.stringify(v))
const requestCarries = (f: KisFact, c: string): boolean => f.path.includes(c) || bodyText(f.requestBody).includes(c)
const responseCarries = (f: KisFact, c: string): boolean => (f.responseBody ?? '').includes(c) || bodyText(f.responseJson).includes(c)
const latestFirst = (a: KisFact, b: KisFact): number => (b.seq ?? -1) - (a.seq ?? -1)
const withClaims = (s: KernelInputSnapshotV1, claims: Partial<KisClaims>): KernelInputSnapshotV1 => ({ ...s, claims: { ...s.claims, ...claims } })
const factOf = (s: KernelInputSnapshotV1, id: string | null | undefined): KisFact | undefined =>
  (id ? s.facts.find(f => f.exchangeId === id) : undefined)

function tenantMap(s: KernelInputSnapshotV1): Map<string, string> {
  const out = new Map<string, string>()
  for (const p of s.personas) if (p.tenantRef && norm(p.tenantRef)) out.set(norm(p.handle), p.tenantRef)
  for (const f of s.facts) if (f.actorPersona && f.actorTenant && !out.has(norm(f.actorPersona))) out.set(norm(f.actorPersona), f.actorTenant)
  for (const c of s.canaries) if (c.ownerTenant && !out.has(norm(c.ownerPersona))) out.set(norm(c.ownerPersona), c.ownerTenant)
  return out
}
/** Attested tenant only (persona `tenantRef`, host fact / mint attribution); a handle's spelling never names a tenant. */
function inferTenant(map: Map<string, string>, persona: string | null): string | null {
  if (persona === null || isUnauthenticatedPersonaId(persona)) return null
  return map.get(norm(persona)) ?? null
}

/** Populate missing fact/mint tenant attribution (and an absent RBAC target-tenant binding) from the attested tenant map. */
function backfillTenantRef(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const map = tenantMap(s)
  let changed = false
  const facts = s.facts.map(f => {
    if (f.actorTenant || isAnonFact(f)) return f
    const t = inferTenant(map, f.actorPersona)
    if (!t) return f
    changed = true
    return { ...f, actorTenant: t }
  })
  const canaries = s.canaries.map((c): KisCanary => {
    if (c.ownerTenant) return c
    const t = inferTenant(map, c.ownerPersona)
    if (!t) return c
    changed = true
    return { ...c, ownerTenant: t }
  })
  const personas = s.personas.map(p => {
    if (p.tenantRef) return p
    const t = inferTenant(map, p.handle)
    if (!t) return p
    changed = true
    return { ...p, tenantRef: t }
  })
  let claims = s.claims
  if (kernelFamilyOf(s.oracle) === 'access_control' && !claims.targetTenant) {
    const probe = facts.find(f => f.exchangeId === claims.probe)
    if (probe?.actorTenant) { claims = { ...claims, targetTenant: probe.actorTenant }; changed = true }
  }
  return changed ? { ...s, facts, canaries, personas, claims } : null
}

/** Drop the credential plane and request-shaping envelope (`core/http/credential-headers.ts`) before matching. */
function stripEnvelopeHeaders(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  let changed = false
  const facts = s.facts.map(f => {
    if (!f.requestHeaders) return f
    const kept = Object.entries(f.requestHeaders).filter(([k]) => !isEnvelopeHeader(k))
    if (kept.length === Object.keys(f.requestHeaders).length) return f
    changed = true
    return { ...f, requestHeaders: Object.fromEntries(kept) }
  })
  return changed ? { ...s, facts } : null
}

/** Rebind the owner canary mint/anchor to the latest pass-2 owner exchange that actually carries it (pre-probe). */
function freshPass2Canary(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const c = s.claims.victimCanary, family = kernelFamilyOf(s.oracle), probe = factOf(s, s.claims.probe)
  if (!c || !probe || probe.seq === null || (family !== 'flow_canary' && family !== 'tenancy_canary')) return null
  const mintIdx = s.canaries.findIndex(m => m.value === c && (family === 'flow_canary' || m.purpose === 'victim_seed' || m.purpose === 'victim_baseline_id'))
  if (mintIdx < 0) return null
  const mint = s.canaries[mintIdx]!, readLike = s.claims.mode === undefined || s.claims.mode === 'read'
  const victim = (f: KisFact) => !isAnonFact(f) && (norm(f.actorPersona) === norm(mint.ownerPersona))
  const carries = (f: KisFact) => requestCarries(f, c) || (family === 'tenancy_canary' && readLike && responseCarries(f, c))
  const seed = s.facts.filter(f => f.exchangeId !== probe.exchangeId && victim(f) && f.seq !== null && f.seq < probe.seq! && is2xx(f.status)
    && carries(f)).sort(latestFirst)[0]
  if (!seed) return null
  const nextSeq = mint.mintedSeq === null || mint.mintedSeq >= seed.seq! ? Math.max(0, seed.seq! - 1) : mint.mintedSeq
  const mintedIn = family === 'flow_canary' ? mint.mintedInExchangeId : seed.exchangeId
  const nextMint: KisCanary = { ...mint, mintedInExchangeId: mintedIn, mintedSeq: family === 'flow_canary' ? nextSeq : seed.seq }
  const anchorShouldMove = family === 'flow_canary' || readLike
  const claims: Partial<KisClaims> = anchorShouldMove ? { anchor: seed.exchangeId } : {}
  const transcript = s.claims.transcript
  if (!anchorShouldMove && transcript !== null && seed.exchangeId !== s.claims.anchor && !transcript.includes(seed.exchangeId)) {
    Object.assign(claims, { transcript: [...transcript, seed.exchangeId] })
  }
  const sameMint = nextMint.mintedInExchangeId === mint.mintedInExchangeId && nextMint.mintedSeq === mint.mintedSeq
  if (sameMint && (claims.anchor === undefined || claims.anchor === s.claims.anchor) && claims.transcript === undefined) return null
  const canaries = s.canaries.map((m, i) => (i === mintIdx ? nextMint : m))
  return withClaims({ ...s, canaries }, claims)
}

/** Probe operation key exactly as the kernel derives it (`buildOracleFactGraph`). */
function kernelOperationKey(s: KernelInputSnapshotV1): string | null {
  const probe = hydrateIntraTenantRbacInput(s).probeExchange
  return buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))?.operationKey ?? null
}

/**
 * Re-attest the role-defining premise the attempt RECORDED (e.g. unverified, or bound to another operation) on the
 * probe's own operation. `null` (inapplicable) when none was recorded: field / path words never imply an effect.
 */
function bindHostRolePremise(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const probe = factOf(s, s.claims.probe), prior = s.policyPremise
  if (kernelFamilyOf(s.oracle) !== 'access_control' || !probe || isReplaySafeReadMethod(probe.method)) return null
  if (prior?.kind !== 'role_defining_mutation' || !prior.requiredRole || !prior.changedField.trim()) return null
  const operationKey = kernelOperationKey(s)
  if (!operationKey || (prior.hostVerified === true && prior.operationKey === operationKey)) return null
  const policyPremise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation', hostVerified: attestHostVerifiedPremise('role_defining_mutation'), operationKey,
    requiredRole: prior.requiredRole, effectKind: prior.effectKind, changedField: prior.changedField,
  }
  return { ...s, policyPremise }
}

/** Pair an existing pre-probe, same-target, higher-role same-tenant 2xx exchange as the privileged control. */
function supplyPrivilegedControl(s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null {
  const probe = factOf(s, s.claims.probe)
  if (kernelFamilyOf(s.oracle) !== 'access_control' || !probe || probe.seq === null) return null
  const current = factOf(s, s.claims.privilegedControl)
  const before = factOf(s, s.claims.capabilityUnlockBefore) ?? factOf(s, s.claims.before)
  const ceiling = Math.min(probe.seq, before?.seq ?? Number.POSITIVE_INFINITY)
  const required = s.policyPremise?.requiredRole, actorRank = rankRole(probe.actorRole)
  const pick = s.facts.filter(f => f.exchangeId !== probe.exchangeId && f.exchangeId !== current?.exchangeId && !isAnonFact(f)
    && norm(f.actorTenant) === norm(probe.actorTenant) && norm(f.actorPersona) !== norm(probe.actorPersona)
    && (required ? norm(f.actorRole) === norm(required) || rankRole(f.actorRole) >= rankRole(required)
      : rankRole(f.actorRole) > actorRank)
    && f.method.toUpperCase() === probe.method.toUpperCase() && f.path === probe.path && is2xx(f.status)
    && f.seq !== null && f.seq < ceiling).sort(latestFirst)[0]
  return pick ? withClaims(s, { privilegedControl: pick.exchangeId }) : null
}

/** Does any string leaf of `v` equal `id`? */
const namesId = (v: unknown, id: string): boolean =>
  v === id || (typeof v === 'object' && v !== null && Object.values(v).some(x => namesId(x, id)))

/** Every place a snapshot cites an exchange as proof: all claims but the two background lists, the premise, the mints. */
function isLoadBearing(s: KernelInputSnapshotV1, id: string): boolean {
  const { transcript: _transcript, priorRunGrants: _priorRunGrants, ...proof } = s.claims
  return namesId(proof, id) || namesId(s.policyPremise, id) || s.canaries.some(c => c.mintedInExchangeId === id)
}

/** The unchanged kernel's grant citation on `s`; empty when it would confirm or rejects for any other reason. */
function citedGrantsOf(s: KernelInputSnapshotV1, onEvaluation: () => void): readonly string[] {
  if (isRbacReplaySnapshot(s)) {
    // An edited RBAC input that would confirm must never reach the minting facade.
    onEvaluation()
    if (variantWouldConfirm(s)) return []
  }
  onEvaluation()
  const r = evaluateSnapshot(s)
  return r === null || r.confirmed ? [] : citedIdsOf(r.citations, 'grant')
}

/**
 * Peel a chain of grant vetoes: drop the exchange(s) the kernel cites as `grant`, re-evaluate, repeat until it cites no
 * grant. Only the kernel's typed citation selects an exchange. A cited grant that is unrecorded or load-bearing in the
 * proof makes the whole edit inapplicable. Each hop removes at least one fact, so the loop ends.
 */
function stripCitedGrants(s: KernelInputSnapshotV1, onEvaluation: () => void): KernelInputSnapshotV1 | null {
  const family = kernelFamilyOf(s.oracle)
  if (kisPayloadOf(s).kind !== 'exchange_facts' || (family !== 'tenancy_canary' && family !== 'access_control')) return null
  let cur = s
  for (let cited = citedGrantsOf(cur, onEvaluation); cited.length > 0; cited = citedGrantsOf(cur, onEvaluation)) {
    if (cited.some(id => factOf(cur, id) === undefined || isLoadBearing(cur, id))) return null
    const kept = (id: string): boolean => !cited.includes(id)
    const { transcript, priorRunGrants } = cur.claims
    cur = withClaims({ ...cur, facts: cur.facts.filter(f => kept(f.exchangeId)) }, {
      transcript: transcript === null ? null : transcript.filter(kept),
      ...(priorRunGrants === undefined ? {} : { priorRunGrants: priorRunGrants.filter(kept) }),
    })
  }
  return cur === s ? null : cur
}

type EditFn = (s: KernelInputSnapshotV1, onEvaluation: () => void) => KernelInputSnapshotV1 | null
const EDIT_FNS: Readonly<Record<CounterfactualEdit, EditFn>> = {
  stripCitedGrants, backfillTenantRef, stripEnvelopeHeaders, freshPass2Canary, supplyPrivilegedControl,
  bindHostRolePremise,
}

/**
 * Apply edits in canonical lattice order; `null` when ANY edit is inapplicable (the set is then not a real variant).
 * `onEvaluation` fires once per kernel evaluation an edit itself spends (`stripCitedGrants`).
 */
export function applyCounterfactualEdits(
  s: KernelInputSnapshotV1, edits: readonly CounterfactualEdit[], onEvaluation: () => void = () => {},
): KernelInputSnapshotV1 | null {
  let cur: KernelInputSnapshotV1 | null = s
  for (const e of COUNTERFACTUAL_EDITS) {
    if (!edits.includes(e) || cur === null) continue
    cur = EDIT_FNS[e](cur, onEvaluation)
  }
  return cur
}

// ------------------------------------------------------------------------------------------------
// Solver
// ------------------------------------------------------------------------------------------------

const SAMPLE_OP_IDS = 5
const PAIRS: ReadonlyArray<readonly [CounterfactualEdit, CounterfactualEdit]> = COUNTERFACTUAL_EDITS.flatMap((a, i) =>
  COUNTERFACTUAL_EDITS.slice(i + 1).map(b => [a, b] as const))

/** Total, consistent string order (`-1 | 0 | 1`), so equal keys never swap and sorts are deterministic. */
const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

interface Bucket {
  editSet: CounterfactualEdit[]
  unlocked: number
  ops: Set<string>
  reasons: Map<string, number>
  pins: Map<string, CounterfactualNegativeControlPin>
}

/**
 * Ranked minimal unlock explanations for the rejected snapshots (unlockedCount desc, smaller edit sets first).
 * `onStats` receives the run accounting (unexplained / unsupported / replay drift / kernel evaluations / elapsed).
 */
export function analyzeCounterfactuals(
  snapshots: readonly KernelInputSnapshotV1[], onStats?: (stats: CounterfactualStats) => void,
  opts: CounterfactualOptions = {},
): CounterfactualUnlockSummary[] {
  const maxSnapshots = opts.maxSnapshots ?? Number.POSITIVE_INFINITY
  if (!(maxSnapshots >= 0)) throw new RangeError('analyzeCounterfactuals: maxSnapshots must be >= 0')
  const t0 = performance.now()
  const buckets = new Map<string, Bucket>()
  let totalRejected = 0, skippedOverBudget = 0, unexplained = 0, unsupported = 0, replayDrift = 0, nowConfirmed = 0, evals = 0
  const onEvaluation = (): void => { evals++ }
  const evalOnce = (v: KernelInputSnapshotV1): KisKernelResult | null => { evals++; return evaluateSnapshot(v) }
  const variantOnce = (v: KernelInputSnapshotV1): boolean => { evals++; return variantWouldConfirm(v) }
  const record = (editSet: CounterfactualEdit[], s: KernelInputSnapshotV1, pins: CounterfactualNegativeControlPin[]) => {
    const key = editSet.join('+')
    const b = buckets.get(key) ?? { editSet, unlocked: 0, ops: new Set<string>(), reasons: new Map<string, number>(), pins: new Map() }
    buckets.set(key, b)
    b.unlocked++
    // Every opId is kept; the deterministic sample is the first `SAMPLE_OP_IDS` in sorted order (input-order free).
    if (s.opId) b.ops.add(s.opId)
    const reason = s.reasonCode ?? 'unknown'
    b.reasons.set(reason, (b.reasons.get(reason) ?? 0) + 1)
    for (const p of pins) b.pins.set(`${p.editSet.join('+')}-${p.droppedEdit}`, p)
  }
  for (const s of snapshots) {
    if (s.outcome !== 'rejected') continue
    totalRejected++
    if (totalRejected > maxSnapshots) { skippedOverBudget++; continue }
    const base = evalOnce(s)
    if (base === null) { unsupported++; continue }
    if (base.confirmed) { nowConfirmed++; continue }
    if (base.reasonCode !== s.reasonCode) replayDrift++
    const singles = new Map<CounterfactualEdit, boolean>()
    for (const e of COUNTERFACTUAL_EDITS) {
      const v = applyCounterfactualEdits(s, [e], onEvaluation)
      const ok = v !== null && variantOnce(v)
      singles.set(e, ok)
      if (ok) record([e], s, [{ editSet: [e], droppedEdit: e, expectedConfirmed: false }])
    }
    let explained = [...singles.values()].some(Boolean)
    for (const [a, b] of PAIRS) {
      if (singles.get(a) || singles.get(b)) continue
      const v = applyCounterfactualEdits(s, [a, b], onEvaluation)
      if (v === null || !variantOnce(v)) continue
      explained = true
      // Minimality already proves each single-edit variant rejects (both singles were evaluated above).
      record([a, b], s, [{ editSet: [a, b], droppedEdit: a, expectedConfirmed: false }, { editSet: [a, b], droppedEdit: b, expectedConfirmed: false }])
    }
    if (!explained) unexplained++
  }
  const summaries = [...buckets.values()].map((b): CounterfactualUnlockSummary => ({
    editSet: b.editSet, unlockedCount: b.unlocked, totalRejected, sampleOpIds: [...b.ops].sort(cmpStr).slice(0, SAMPLE_OP_IDS),
    byOriginalReason: Object.fromEntries([...b.reasons].sort(([x], [y]) => cmpStr(x, y))),
    candidateBypassPins: [...b.pins.values()],
  })).sort((x, y) => y.unlockedCount - x.unlockedCount || x.editSet.length - y.editSet.length
    || cmpStr(x.editSet.join('+'), y.editSet.join('+')))
  onStats?.({
    totalRejected, unexplained, unsupported, replayDrift, nowConfirmed, kernelEvaluations: evals, skippedOverBudget,
    elapsedMs: Math.round((performance.now() - t0) * 100) / 100,
  })
  return summaries
}

/** Secret-free `{ oracle, opId, failedStage, reasonCode, count }` histogram of rejected snapshots (count desc). */
export function rejectTuplesFromSnapshots(snapshots: readonly KernelInputSnapshotV1[]): KisRejectTuple[] {
  const counts = new Map<string, KisRejectTuple>()
  for (const s of snapshots) {
    if (s.outcome !== 'rejected') continue
    const t = { oracle: s.oracle, opId: s.opId ?? 'unknown', failedStage: s.failedStage ?? 'unknown', reasonCode: s.reasonCode ?? 'unknown' }
    const key = `${t.oracle}|${t.opId}|${t.failedStage}|${t.reasonCode}`
    counts.set(key, { ...t, count: (counts.get(key)?.count ?? 0) + 1 })
  }
  return [...counts.values()].sort((a, b) => b.count - a.count || cmpStr(a.reasonCode, b.reasonCode)
    || cmpStr(a.oracle, b.oracle) || cmpStr(a.opId, b.opId) || cmpStr(a.failedStage, b.failedStage))
}
