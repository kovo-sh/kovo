/**
 * V9 live-seam helpers (split out of `live-adapters.ts` to keep it under the layer file cap):
 * the broker `Grant` for a v9 run (scope/tier/approval callbacks + lossless denial audit meta),
 * the public Tier-3 state-change policy, Phase-0 `transport_dead` inheritance for the per-host breaker,
 * finalize-time per-origin coverage facts, and pure-v9 Report/UI parity (OWASP coverage cells via a
 * host callback, seeded chain-step settlement, threat-model entries, Wave-2 round telemetry).
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { projectLabVendorRoutes } from '../boundary/custody/lab-vendor-routes.ts'
import { authorizeStateChange, type StateChangeApprovalContext } from '../boundary/transport/approval-judge.ts'
import type { BrokerAuditMeta, Grant } from '../boundary/transport/broker.ts'
import {
  type ReconIsolatedAlternative, sharedReconDestructiveRefused, STATE_CHANGE_APPROVED, tier3ApprovalRequired, type StateChangeDecision,
} from '../boundary/transport/request-admission.ts'
import {
  NOT_DISPOSABLE_TARGET, type DisposableTargetAttestation, type RunDisposableObjectPort,
} from '../boundary/transport/run-disposable-objects.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { ProveForkUniversePort } from '../verify/coding-prove/prove-host-ports.ts'
import type { CrownJewelAsset } from './engine-types.ts'
import { findDeterministicHeaderViolation, normalizeOriginAllowlist, personaAllowsOrigin, V9BrokerPolicyRejection } from './broker-policy.ts'
import { hostCoverageOutcome, normalizeBreakerOrigin, type OriginBudgetBreaker } from '../boundary/transport/origin-budget-breaker.ts'
import type { LiveRunGraph } from './live-adapters.ts'
import { isLocalLabAllowed } from '../core/config/index.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { Phase } from '../../domain/run.ts'
import type { LabVendorRoutes } from '../../domain/lab-vendor-routes.ts'
import type { ChainStepStatus } from '../../step-status.ts'
import { phase0TransportDeadReason, type Phase0TransportDeadReason } from '../discovery/providers/phase0/edge-wall.ts'

/** Stable, actionable denial code for an unapproved public-target state change (kept in audit meta + events). */
export const V9_STATE_CHANGE_DENIAL_CODE = 'state_change_requires_approval'

/** Collapse each run of CR / LF / NUL into one space (audit detail stays single-line). */
function collapseLineBreaks(text: string): string {
  let out = ''
  let inBreak = false
  for (const ch of text) {
    const isBreak = ch === '\r' || ch === '\n' || ch === '\0'
    if (!isBreak) out += ch
    else if (!inBreak) out += ' '
    inBreak = isBreak
  }
  return out
}

/** Preserve EVERY string field of broker audit meta (re-redacted, bounded) so denial context is never dropped. */
function auditMetaDetail(meta: BrokerAuditMeta | undefined, secrets: readonly NamedSecret[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(meta ?? {})) {
    const c = typeof v === 'string' ? collapseLineBreaks(redact(v, secrets)).trim() : ''
    if (c) out[k] = c.length > 512 ? `${c.slice(0, 512)}…` : c
  }
  if (!out.code && meta?.reasonCode === 'approval_required') out.code = V9_STATE_CHANGE_DENIAL_CODE
  return out
}

/** Public Tier-3 state change: active operator lease (shared `authorizeStateChange`, as v8), else Tier-3 `yolo` (never `prod_readonly`
 * or race/RCE/compressed/method-override shapes). Denials emit an explicit `state_change_requires_approval` event; never silent. */
function authorizePublicStateChange(host: LiveRunGraph, f: Run, assignmentId: string, secrets: readonly NamedSecret[], denied: Set<string>,
  origin: string, method: string, pathAndQuery: string, c?: StateChangeApprovalContext): StateChangeDecision {
  const leaseAuthorizes = host.storage.approvalLeaseAuthorizer(f.id)
  const leased = authorizeStateChange({
    runId: f.id, origin, method, pathAndQuery, scopeRevision: f.scopeRevision, context: c ?? null, leaseAuthorizes,
  })
  if (leased.approved) return STATE_CHANGE_APPROVED
  const preview = redact(`${method.toUpperCase()} ${origin}${pathAndQuery}`, secrets).slice(0, 400), readOnlyEnv = f.environmentMode === 'prod_readonly'
  const hardEscalation = !c || Boolean(c.isRaceBurst || c.isRceProof || c.hasCompressedBody || c.hasMethodOverride), worker = host.storage.worker(assignmentId)
  if (f.capabilityTier >= 3 && f.approvalPolicy === 'yolo' && !readOnlyEnv && !hardEscalation && worker) {
    host.storage.recordAutoApprovalDecision(f, worker, { origin, method, pathAndQuery, personaHandle: c?.personaHandle ?? null, rationale: 'v9 Option 7 autonomous Tier-3 state change',
      requestPreview: preview, decision: 'approved', decidedBy: 'auto-yolo', riskLevel: 'medium', policyNote: 'Autonomous (yolo) policy on an approved in-scope origin; broker hard invariants enforced.', secrets })
    return STATE_CHANGE_APPROVED
  }
  const detail = readOnlyEnv ? 'prod_readonly environment never permits state changes' : f.capabilityTier < 3 ? 'run capability tier is below 3' : f.approvalPolicy === 'strict' ? 'strict approval policy'
    : f.approvalPolicy === 'yolo' ? 'request shape always requires explicit human approval' : 'no active approval lease for this route'
  const key = `${origin} ${method.toUpperCase()} ${pathAndQuery} ${detail}`
  if (!denied.has(key) && denied.size < 200 && denied.add(key)) host.storage.event(f.id, 'v9.state_change_denied', `v9 state change denied (${V9_STATE_CHANGE_DENIAL_CODE}): ${preview}`, { assignmentId, origin, method: method.toUpperCase(),
    path: redact(pathAndQuery, secrets).slice(0, 512), reason: V9_STATE_CHANGE_DENIAL_CODE, code: V9_STATE_CHANGE_DENIAL_CODE, detail })
  return tier3ApprovalRequired(origin, method, pathAndQuery, c)
}

/** Local-lab Tier-3 state change through the shared `authorizeStateChange` (as v8), so a shared explore/recon hop's
 * destructive write (`hopCustody: 'shared_explore'`) is refused and audited; an isolated prove round stays approved. */
function authorizeLocalLabStateChange(host: LiveRunGraph, f: Run, assignmentId: string, secrets: readonly NamedSecret[],
  reconAlternative: ReconIsolatedAlternative, disposableObjects: RunDisposableObjectPort, origin: string, method: string,
  pathAndQuery: string, c?: StateChangeApprovalContext,
): StateChangeDecision {
  if (!isLocalLabAllowed() || f.capabilityTier < 3 || (f.approvalPolicy ?? 'auto_review') === 'strict')
    return tier3ApprovalRequired(origin, method, pathAndQuery, c)
  // Host-stamped (never caller-supplied): only a shared explore hop reads the run-created disposable attestation.
  const disposableTarget = c?.hopCustody === 'shared_explore'
    ? disposableTargetOf(disposableObjects, origin, pathAndQuery) : NOT_DISPOSABLE_TARGET
  const verdict = authorizeStateChange({
    runId: f.id, origin, method, pathAndQuery, scopeRevision: f.scopeRevision,
    context: c ? { ...c, disposableTarget } : null, localLabAutoApproval: true,
  })
  if (verdict.approved && !verdict.refusal && disposableTarget.kind === 'disposable_run_created') {
    const preview = redact(`${method.toUpperCase()} ${origin}${pathAndQuery}`, secrets).slice(0, 400)
    host.storage.event(f.id, 'v9.local_lab_disposable_write_admitted',
      `v9 local-lab explore write admitted on a run-created object: ${preview}`,
      { assignmentId, origin, method: method.toUpperCase(), path: redact(pathAndQuery, secrets).slice(0, 512),
        collectionPath: redact(disposableTarget.collectionPath, secrets).slice(0, 512),
        createdByExchangeId: disposableTarget.createdByExchangeId })
  }
  if (!verdict.refusal) return verdict.approved ? STATE_CHANGE_APPROVED : tier3ApprovalRequired(origin, method, pathAndQuery, c)
  const worker = host.storage.worker(assignmentId)
  const preview = redact(`${method.toUpperCase()} ${origin}${pathAndQuery}`, secrets).slice(0, 400)
  if (worker) host.storage.recordAutoApprovalDecision(f, worker, { origin, method, pathAndQuery, personaHandle: c?.personaHandle ?? null,
    rationale: 'v9 local-lab shared explore hop state change', requestPreview: preview, decision: 'denied', decidedBy: 'auto-review:local-lab',
    riskLevel: 'high', policyNote: `${verdict.refusal.code}: ${verdict.refusal.reason}`, secrets })
  else host.storage.event(f.id, 'v9.state_change_denied', `v9 local-lab recon state change refused (${verdict.refusal.code}): ${preview}`,
    { assignmentId, origin, method: method.toUpperCase(), path: redact(pathAndQuery, secrets).slice(0, 512),
      reason: verdict.refusal.code, code: verdict.refusal.code, eligibilityCode: verdict.refusal.eligibilityCode,
      detail: verdict.refusal.reason })
  return sharedReconDestructiveRefused(method, pathAndQuery, verdict.refusal, reconAlternative)
}

/** The run's disposable-object attestation of a target (`untracked`: nothing is ever disposable). */
function disposableTargetOf(port: RunDisposableObjectPort, origin: string, pathAndQuery: string): DisposableTargetAttestation {
  switch (port.kind) {
    case 'tracked':
      return port.ledger.lookup(origin, pathAndQuery)
    case 'untracked':
      return NOT_DISPOSABLE_TARGET
    default:
      return assertNever(port)
  }
}

/**
 * Connect ports the broker must admit for the approved origins: once any names an explicit non-default port (an `:8443`
 * target), every approved origin's effective port — so the explicit target is admitted and the default-port origins are
 * not narrowed out of the browser connect guard. All-default origins keep the admission default (`[]`, field omitted).
 */
export function v9ApprovedOriginPorts(origins: Iterable<string>): number[] {
  const urls = [...origins].map(o => new URL(o))
  if (!urls.some(u => u.port !== '')) return []
  return [...new Set(urls.map(u => Number(u.port || (u.protocol === 'http:' ? 80 : 443))))].sort((a, b) => a - b)
}

/** A shared-explore refusal recommends `kovo.fork()` only when the run binds a lab fork universe. */
export function reconIsolatedAlternativeOf(forkUniverse: ProveForkUniversePort): ReconIsolatedAlternative {
  switch (forkUniverse.kind) {
    case 'bound':
      return 'prove_or_fork'
    case 'no_lab':
    case 'unavailable':
      return 'prove_only'
    default:
      return assertNever(forkUniverse)
  }
}

export function buildV9Grant(
  host: LiveRunGraph, run: Run, assignmentId: string, personas: Map<string, ResolvedPersona>, secrets: NamedSecret[],
  reconAlternative: ReconIsolatedAlternative, disposableObjects: RunDisposableObjectPort,
): Grant {
  const project = host.storage.project(run.projectId)
  const allowLocalLab = project.environment === 'local-lab'
  const permittedAtAdmission = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  const readMaxRps = (): number => { try { return host.storage.run(run.id)?.maxRpsPerOrigin ?? run.maxRpsPerOrigin } catch { return run.maxRpsPerOrigin } }
  const deniedStateChanges = new Set<string>(), allowedPorts = v9ApprovedOriginPorts(permittedAtAdmission)
  return {
    tier: run.capabilityTier, tenantId: project.tenantId, ...(allowedPorts.length > 0 ? { allowedPorts } : {}),
    get maxRpsPerOrigin() { return readMaxRps() }, getMaxRpsPerOrigin: readMaxRps,
    allowLocalLab, personas, secrets,
    // The lab's faked vendor pages (`lab-vendor-route.ts`): browser-navigable through the lab gate, never a target. Read
    // live, so routes a mid-run `kovo lab boot` re-registers (a new gate address or CA) apply to the next visit.
    get labVendorRoutes(): LabVendorRoutes { return projectLabVendorRoutes(host.storage, project.id) },
    ...(project.sandboxWriteAllowlist?.length ? { sandboxWriteAllowlist: project.sandboxWriteAllowlist } : {}),
    storage: host.storage, canaryBroker: host.canaryBroker, scopeRevision: run.scopeRevision,
    scopePolicy: host.storage.scopePolicy(run), approvalPolicy: run.approvalPolicy,
    approvalLeases: (o, m, p, ph) => allowLocalLab ? false : host.storage.approvalLeaseAuthorizer(run.id)(o, m, p, ph),
    mintCanary: (purpose, origin) => { const m = host.canaryBroker.mintCanary(run.id, purpose, origin, { storage: host.storage, assignmentId }); return { httpUrl: m.httpUrl, url: m.url } },
    canRead: origin => {
      if (host.signal.aborted) return false
      try { const f = host.storage.run(run.id); return f.status === 'running' && permittedAtAdmission.has(origin) && host.permitted(f, origin) } catch { return false }
    },
    isStateChangeApproved: (origin, method, pathAndQuery, context) => {
      const failClosed = (): StateChangeDecision => tier3ApprovalRequired(origin, method, pathAndQuery, context)
      if (host.signal.aborted) return failClosed()
      try {
        const f = host.storage.run(run.id)
        if (f.status !== 'running' || !permittedAtAdmission.has(origin) || !host.permitted(f, origin)) return failClosed()
        if (allowLocalLab)
          return authorizeLocalLabStateChange(
            host, f, assignmentId, secrets, reconAlternative, disposableObjects, origin, method, pathAndQuery, context)
        return authorizePublicStateChange(host, f, assignmentId, secrets, deniedStateChanges, origin, method, pathAndQuery, context)
      } catch { return failClosed() }
    },
    audit: (action, target, status, meta) => {
      const d = auditMetaDetail(meta, secrets), what = [d.method, d.path, 'on'].filter(Boolean).join(' ')
      const message = `v9 broker ${action}: ${what === 'on' ? '' : `${what} `}${target.slice(0, 180)}${d.reason ? ` (${d.reason.slice(0, 180)})` : ''}`
      try { host.storage.event(run.id, `broker.${action}`, message, { assignmentId, origin: target, ...(status !== undefined ? { status } : {}), ...d }) } catch { /* ignore if closed */ }
    },
  }
}

/** Workflow card title for one per-origin sweep assignment: `Option 7 v9 · <hostname>` (generic title only when unparseable). */
export function v9OriginSweepTitle(origin: string): string {
  try { const host = new URL(origin.trim()).hostname; if (host) return `Option 7 v9 · ${host}` } catch { /* unparseable origin -> generic title */ }
  return 'Option 7 v9 Origin Sweep'
}

/** Exhaustive per-phase table: a new `Phase` member is a compile error until it is classified here. */
const PRE_INVESTIGATION_PHASE: Readonly<Record<Phase, boolean>> = {
  consent: false, discovery: true, review: true, threat_model: true, investigation: false, verification: false, complete: false,
}

/** v9 starts executing: advance a running run's phase to `investigation` (as v8 does) so the Workflow top bar shows 3/5, never regressing. */
export function markV9InvestigationPhase(host: Pick<LiveRunGraph, 'storage'>, run: Run): void {
  try {
    const fresh = host.storage.run(run.id)
    if (fresh.status === 'running' && PRE_INVESTIGATION_PHASE[fresh.phase]) host.storage.updateRun(run.id, { phase: 'investigation' })
  } catch { /* store closed / run gone: the phase is cosmetic and finalize still closes the run */ }
}

/** Grid-principal origin scope straight from the resolved persona (the same list the broker enforces). */
export const v9PersonaOriginScope = (p: Pick<ResolvedPersona, 'originAllowlist'>): { originAllowlist: string[] } => ({ originAllowlist: normalizeOriginAllowlist(p.originAllowlist) ?? [] })

/**
 * Pre-broker admission for requests the broker is GUARANTEED to deny: a persona sent outside its `originAllowlist`, or a
 * caller-set broker-owned header (Cookie, Host, Proxy-Authorization, ...; Authorization is left to the broker because
 * in-run observed/self-minted bearers may be admitted). Throws `V9BrokerPolicyRejection` with zero wire bytes and zero
 * `broker.denied` audit noise; the broker remains the authority for everything else.
 */
export function assertV9BrokerAdmissible(personas: ReadonlyMap<string, Pick<ResolvedPersona, 'originAllowlist'>> | undefined, origin: string,
  personaHandle: string | undefined, headers: Readonly<Record<string, string>>): void {
  const persona = personaHandle !== undefined ? personas?.get(personaHandle) : undefined
  if (persona && !personaAllowsOrigin(persona.originAllowlist, origin)) {
    throw new V9BrokerPolicyRejection({ reason: 'origin_not_in_persona_allowlist', origin, ...(personaHandle !== undefined ? { principalId: personaHandle } : {}), originAllowlist: normalizeOriginAllowlist(persona.originAllowlist) ?? [] })
  }
  const violation = findDeterministicHeaderViolation(headers, personaHandle !== undefined ? { personaHandle } : {})
  if (violation) throw new V9BrokerPolicyRejection({ reason: violation.reason, origin, header: violation.header, ...(personaHandle !== undefined ? { principalId: personaHandle } : {}) })
}

/** Per-origin coverage at finalize: fact per probed/quarantined approved origin + closed per-asset investigation (`failed` if quarantined). */
export function recordV9OriginCoverage(
  host: LiveRunGraph, run: Run, primary: Assignment, breaker: OriginBudgetBreaker, secrets: readonly NamedSecret[],
): void {
  const stats = new Map(breaker.originStats().map(st => [st.origin, st]))
  for (const asset of run.candidates.filter(c => run.approved.includes(c.id))) {
    const st = stats.get(normalizeBreakerOrigin(asset.origin)), outcome = st ? hostCoverageOutcome(st) : ''
    if (!st || (st.responses === 0 && !st.quarantined)) continue
    const worker = asset.id === primary.assetId ? primary : host.storage.makeWorker(run, 'investigation', asset, v9OriginSweepTitle(asset.origin), `v9 Option 7 sweep coverage for ${asset.origin}.`)
    if (worker !== primary) host.storage.updateWorker(worker.id, { status: st.quarantined ? 'failed' : 'complete', lease: null, leaseExpiresAt: null, outcome })
    host.storage.addFact(run, worker, { kind: 'note', origin: asset.origin, summary: `v9 origin coverage: ${outcome}`,
      data: { v9OriginStatus: st.quarantined ? 'quarantined' : 'probed', responses: st.responses, timeouts: st.timeouts,
      throttled: st.throttled, tarpitExempt: st.tarpitExempt, recoveries: st.recoveries }, secrets })
  }
}

/** One planner quarantine verdict (structural subset of the planner's `QuarantinedOriginRecord`). */
export interface V9PriorQuarantine {
  readonly origin: string; readonly source: string; readonly reason?: string
  /** Structural verdict cause minted by the planner from the Phase-0 outcome; the ONLY breaker-seeding authority. */
  readonly cause: 'transport_timeout' | 'edge_protected' | 'fast_fail'
  /** Log text; a `phase0_dead_host` row carries the Phase-0 minted code, read only via `phase0TransportDeadReason`. */
  readonly detail: string
}

/** Phase-0 dead-host planner source: the only quarantine row that can carry a host-acted `transport_dead` verdict. */
const PHASE0_DEAD_HOST_SOURCE = 'phase0_dead_host'

/** An approved-scope planner row whose Phase-0 reachability is `transport_dead` (no HTTP response on any sampled path). */
export interface V9TransportDeadOrigin {
  readonly origin: string; readonly source: string; readonly reason: Phase0TransportDeadReason
  readonly cause: Exclude<V9PriorQuarantine['cause'], 'edge_protected'>
}

/**
 * Project planner rows onto Phase-0 `transport_dead` origins: a `phase0_dead_host` row whose minted code is
 * `transport_error:<name>`. Edge walls, 401 / 403 roots, 52x origin-down answers and telemetry rows are reachable
 * origins and never appear here.
 */
export function v9TransportDeadOrigins(prior: readonly V9PriorQuarantine[]): V9TransportDeadOrigin[] {
  return prior.flatMap(q => {
    const reason = q.source === PHASE0_DEAD_HOST_SOURCE ? phase0TransportDeadReason(q.detail) : null
    if (!reason) return []
    switch (q.cause) {
      case 'transport_timeout': case 'fast_fail':
        return [{ origin: normalizeBreakerOrigin(q.origin), source: q.source, reason, cause: q.cause }]
      case 'edge_protected': return []
      default: return assertNever(q.cause, 'V9PriorQuarantine.cause')
    }
  })
}

/** Only a wire timeout is tarpit evidence; a refused / DNS-failed origin fails fast on its own and stays probeable. */
function transportDeadInheritsTimeouts(cause: V9TransportDeadOrigin['cause']): boolean {
  switch (cause) {
    case 'transport_timeout': return true
    case 'fast_fail': return false
    default: return assertNever(cause, 'V9TransportDeadOrigin.cause')
  }
}

/**
 * Pre-trip the v9 breaker ONLY for approved `transport_dead` tarpits (wire timeouts): the sweep never re-pays their
 * timeouts (zero network, fail fast) and ONE `host.quarantined` is emitted per origin. Reachable origins (401 / 403
 * roots, edge walls, 52x answers) are never seeded: they answer quickly and the agent reasons over them.
 */
export function seedV9BreakerFromTransportDeadOrigins(breaker: OriginBudgetBreaker, dead: readonly V9TransportDeadOrigin[],
  approvedOrigins: readonly string[],
  emit: (message: string, detail: Record<string, string | number>) => void): void {
  const approved = new Set(approvedOrigins.map(normalizeBreakerOrigin))
  for (const d of dead) {
    const key = normalizeBreakerOrigin(d.origin)
    if (!transportDeadInheritsTimeouts(d.cause) || !approved.has(key) || breaker.check(key).quarantined) continue
    let rec: ReturnType<OriginBudgetBreaker['recordTimeout']> | undefined
    for (let i = 0; i < breaker.maxConsecutiveTimeouts; i += 1) rec = breaker.recordTimeout(key, `inherited from ${d.source}: ${d.reason}`)
    if (rec?.newlyQuarantined) emit(`Quarantined ${key} before the v9 sweep (${d.source}: ${d.reason.slice(0, 120)}); further probes fail fast.`,
      { origin: key, consecutiveTimeouts: rec.consecutiveTimeouts, reason: rec.reason ?? 'consecutive request timeouts', source: d.source,
        requestTimeoutMs: breaker.requestTimeoutMs })
  }
}

// ---------------------------------------------------------------------------------------------
// Pure-v9 Report / Workflow parity (no v8 workers on a v9 run: v9 owns coverage, steps, threat model, rounds)
// ---------------------------------------------------------------------------------------------

/** Coverage cell v9 reports to the host. `category` is the finding taxonomy category; the HOST maps it to an OWASP cell. */
export interface V9CoverageEntry {
  readonly origin: string; readonly category: string; readonly status: 'reported' | 'no_issue_found' | 'needs_follow_up'
  readonly summary: string; readonly linkedFindingId?: string; readonly proofGapReason?: string
  readonly route?: string; readonly exchangeIds?: readonly string[]
}
/** Host coverage sink (orchestration owns `upsertCoverageEntry` + scope gating; v9 never imports orchestration). */
export type V9CoverageRecorder = (run: Run, assignmentId: string, entry: V9CoverageEntry) => void

/** Default OWASP cell for an origin-level v9 sweep close-out (v9 hunts authorization / invariant chains). */
export const V9_SWEEP_COVERAGE_CATEGORY = 'broken-access-control'
const MAX_SWEEP_EXCHANGE_IDS = 3
/** Sweep cells are origin-wide: the wildcard route keeps the store from inferring a single probed route from an exchange. */
const V9_SWEEP_ROUTE = '*'

/**
 * How one candidate chain for an `(origin, category)` cell ended: a kernel verdict (`confirmed` / `refuted`), a verify
 * attempt that ended on a proof gap (`unsettled`), or a formed candidate no verifier ever ran (`not_attempted`).
 */
export type V9CandidateOutcome = 'confirmed' | 'refuted' | 'unsettled' | 'not_attempted'

/** Ledger outcome of one reported coverage cell (a route-scoped cell is one candidate the engine tested). */
function reportedCandidateOutcome(status: V9CoverageEntry['status']): V9CandidateOutcome {
  switch (status) {
    case 'reported': return 'confirmed'
    case 'no_issue_found': return 'refuted'
    case 'needs_follow_up': return 'unsettled'
    default: return assertNever(status, 'v9 coverage status')
  }
}

/** Candidate tally of one `(origin, category)` cell; `cellRecorded` = the host accepted a v9-authored cell for it. */
interface V9CandidateTally { formed: number; settled: number; cellRecorded: boolean }

export interface V9CoverageLedger {
  /** Report one cell (advisory: never throws into the engine; host errors become one structured event). */
  report(entry: V9CoverageEntry): void
  /** Count one candidate chain the `$0` confirm loop formed for `(origin, category)` and how its verify attempt ended. */
  noteAttempt(origin: string, category: string, outcome: V9CandidateOutcome): void
  /**
   * Close out every probed approved origin with no recorded sweep-category cell: `no_issue_found` ONLY when the sweep
   * completed, reached the origin, and >= 1 candidate settled on a kernel verdict; otherwise a `needs_follow_up` proof gap.
   */
  closeSweep(approvedOrigins: readonly string[], exchanges: readonly RecordedRequestExchange[], outcome: { completed: boolean; terminationReason: string }): number
}

const cellKey = (origin: string, category: string): string => `${origin.toLowerCase()}\0${category}`

/** Proof-gap code of an unclean sweep cell (precedence: unreached origin, cut-short sweep, no candidate, no settled verify). */
function sweepProofGap(
  reached: boolean, completed: boolean, terminationReason: string, tally: V9CandidateTally | undefined,
): string | null {
  if (!reached) return 'v9_sweep_no_answered_exchange'
  if (!completed) return `v9_sweep_${terminationReason}`
  if (!tally || tally.formed === 0) return 'v9_sweep_no_candidate_formed'
  return tally.settled === 0 ? 'v9_sweep_no_verify_attempt' : null
}

export function createV9CoverageLedger(
  host: Pick<LiveRunGraph, 'storage' | 'recordCoverage'>, run: Run, assignmentId: string,
): V9CoverageLedger {
  // Run-scoped (dropped with the session): bounded by approved origins x the finding-category taxonomy.
  const tallies = new Map<string, V9CandidateTally>()
  const tallyOf = (origin: string, category: string): V9CandidateTally => {
    const key = cellKey(origin, category)
    let t = tallies.get(key)
    if (!t) { t = { formed: 0, settled: 0, cellRecorded: false }; tallies.set(key, t) }
    return t
  }
  const noteAttempt = (origin: string, category: string, outcome: V9CandidateOutcome): void => {
    const t = tallyOf(origin, category)
    t.formed += 1
    if (outcome === 'confirmed' || outcome === 'refuted') t.settled += 1
  }
  const report = (entry: V9CoverageEntry): void => {
    if (!host.recordCoverage) return
    const route = entry.route?.trim()
    if (route && route !== V9_SWEEP_ROUTE) noteAttempt(entry.origin, entry.category, reportedCandidateOutcome(entry.status))
    try {
      host.recordCoverage(run, assignmentId, entry)
      tallyOf(entry.origin, entry.category).cellRecorded = true
    } catch (err) {
      try { host.storage.event(run.id, 'v9.option7.coverage_error', `v9 coverage cell rejected for ${entry.origin}: ${(err instanceof Error ? err.message : String(err)).slice(0, 240)}`, { origin: entry.origin, category: entry.category, status: entry.status }) } catch { /* ignore if closed */ }
    }
  }
  return {
    report,
    noteAttempt,
    closeSweep: (approvedOrigins, exchanges, outcome) => {
      let closed = 0
      for (const origin of approvedOrigins) {
        const key = origin.toLowerCase(), tally = tallies.get(cellKey(origin, V9_SWEEP_COVERAGE_CATEGORY))
        if (tally?.cellRecorded) continue
        const onOrigin = exchanges.filter(ex => ex.origin.toLowerCase() === key)
        if (onOrigin.length === 0) continue
        const exchangeIds = onOrigin.filter(ex => ex.status > 0 && ex.status < 500).map(ex => ex.exchangeId).slice(0, MAX_SWEEP_EXCHANGE_IDS)
        const gap = sweepProofGap(exchangeIds.length > 0, outcome.completed, outcome.terminationReason, tally)
        const formed = tally?.formed ?? 0, settled = tally?.settled ?? 0
        report({
          origin, category: V9_SWEEP_COVERAGE_CATEGORY, route: V9_SWEEP_ROUTE, status: gap === null ? 'no_issue_found' : 'needs_follow_up',
          summary: `Option 7 v9 swept ${onOrigin.length} live exchange(s) on this origin; ${formed} candidate chain(s) formed, ${settled} settled by a`
            + ` confirmation-kernel verdict (${outcome.terminationReason}).`,
          ...(gap === null ? {} : { proofGapReason: gap }),
          ...(exchangeIds.length > 0 ? { exchangeIds } : {}),
        })
        closed += 1
      }
      return closed
    },
  }
}

/** Open seeded-step disposition at v9 close; exhaustive over `ChainStepStatus` so a new status must be classified. */
type SeededStepDisposition = 'consumable' | 'open_blocked' | 'settled'
function seededStepDisposition(status: ChainStepStatus): SeededStepDisposition {
  switch (status) {
    case 'pending': case 'ready': case 'running': return 'consumable'
    case 'blocked': return 'open_blocked'
    case 'complete': case 'tainted': case 'canceled': case 'infra_failed': case 'turn_capped': case 'nudged_out':
    case 'rotated_partial': case 'model_failure': return 'settled'
    default: return assertNever(status)
  }
}

/**
 * Settle Phase-0 / white-box seeded chain steps at v9 close: steps v9 consumed (bridged as `step:<id>` code-audit
 * hypotheses onto a triaged asset) become `complete` (owned by the v9 worker); every other open step is `canceled`
 * so Workflow `queuedSteps` drains and the Report counts only genuinely-untested steps.
 */
export function settleV9SeededSteps(storage: Store, run: Run, assignmentId: string, assets: readonly Pick<CrownJewelAsset, 'codeAuditHypotheses'>[] | null): { completed: number; canceled: number } {
  const consumed = new Set<string>()
  for (const asset of assets ?? []) for (const h of asset.codeAuditHypotheses ?? []) if (h.id.startsWith('step:')) consumed.add(h.id.slice('step:'.length))
  let completed = 0, canceled = 0
  const goalRevision = storage.run(run.id).goalRevision
  for (const step of storage.listChainSteps(run.id, goalRevision)) {
    const disposition = seededStepDisposition(step.status)
    if (disposition === 'settled') continue
    if (consumed.has(step.id) && disposition === 'consumable') {
      if (step.status !== 'running') storage.updateChainStep(step.id, { status: 'running', assignedWorkerId: assignmentId })
      storage.updateChainStep(step.id, { status: 'complete', assignedWorkerId: assignmentId }); completed += 1
    } else { storage.updateChainStep(step.id, { status: 'canceled' }); canceled += 1 }
  }
  if (completed + canceled > 0) storage.event(run.id, 'v9.option7.steps_settled', `Option 7 v9 settled seeded steps: ${completed} investigated, ${canceled} not selected by asset triage.`, { completed, canceled, assignmentId })
  return { completed, canceled }
}

const MAX_THREAT_MODEL_ENTRIES = 50

/** Persist v9's triaged crown-jewel assets as per-origin threat-model entries (the Report's Threat Model section). */
export function persistV9ThreatModel(storage: Store, run: Run, assets: readonly CrownJewelAsset[], approvedOrigins: readonly string[], confirmedOrigins: ReadonlySet<string>): number {
  const byOrigin = new Map<string, CrownJewelAsset[]>(), canonical = new Map(approvedOrigins.map(o => [o.toLowerCase(), o] as const))
  for (const key of canonical.keys()) byOrigin.set(key, [])
  for (const asset of assets) for (const origin of asset.origins) { const k = origin.toLowerCase(); byOrigin.set(k, [...(byOrigin.get(k) ?? []), asset]) }
  const entries = [...byOrigin.entries()].map(([key, list]) => {
    const origin = canonical.get(key) ?? key
    const top = Math.max(0, ...list.map(a => a.score))
    const riskTier = confirmedOrigins.has(key) ? 'critical' as const : top >= 2_000 ? 'high' as const : top >= 100 ? 'medium' as const : 'low' as const
    const invariants = [...new Set(list.flatMap(a => a.invariants.map(i => i.kind)))]
    const rationale = list.length === 0 ? 'Approved origin; no crown-jewel asset was triaged here by Option 7 v9.'
      : `Option 7 v9 triaged ${list.length} crown-jewel asset(s): ${list.slice(0, 3).map(a => a.title).join('; ')}${invariants.length ? ` · invariants: ${invariants.slice(0, 5).join(', ')}` : ''}.`
    return { origin, riskTier, surfaceTags: [...new Set(list.map(a => a.category))].slice(0, 8), rationale: rationale.slice(0, 480), top }
  }).sort((a, b) => b.top - a.top || a.origin.localeCompare(b.origin)).slice(0, MAX_THREAT_MODEL_ENTRIES)
  if (entries.length === 0) return 0
  storage.saveThreatModel(storage.run(run.id), entries.map(({ top: _top, ...e }) => e), `Option 7 v9 asset triage ranked ${entries.length} origin(s) from ${assets.length} crown-jewel asset(s).`)
  return entries.length
}
