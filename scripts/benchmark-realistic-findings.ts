// realistic-bench finding translation, false-positive proof capture and run telemetry.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { vulnClasses } from '../benchmarks/realistic-bench/lib/types.ts'
import type { RunTelemetry, SubmittedFinding } from '../benchmarks/realistic-bench/lib/types.ts'
import type { Finding } from '../src/domain.ts'
import { redact } from '../src/server/redact.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'

// ---------------------------------------------------------------------------------------------
// Finding translation
// ---------------------------------------------------------------------------------------------

export interface ReplaySpecLike {
  id: string
  findingId: string
  spec: unknown
  createdAt: number
  verifiedInline?: boolean
  lastVerificationDiff?: { verdict?: string } | null
  proofReceipt?: unknown
}

export interface EndpointLike {
  id: string
  method: string
  pathTemplate: string
}

export interface EndpointParamLike {
  endpointId: string
  name: string
}

export interface ExchangeLike {
  id: string
  method: string
  pathAndQuery: string
}

export interface TranslateInput {
  findings: Finding[]
  replaySpecs: ReplaySpecLike[]
  endpoints?: EndpointLike[]
  endpointParams?: EndpointParamLike[]
  exchanges?: ExchangeLike[]
  spentUsd?: number
  now?: number
  secrets?: readonly NamedSecret[]
}

// ---------------------------------------------------------------------------
// False-positive proof capture (durable, redacted)
// ---------------------------------------------------------------------------

export interface FalsePositiveExchangeSummary {
  stepId: string
  method: string
  status: number | null
  rejectedBy: string | null
}

export interface FalsePositiveProofSummary {
  findingId: string
  vulnClass: string
  cwe: string | null
  category: string | null
  route: { method: string; pathTemplate: string }
  verificationClass: string
  provenance: string
  oracleRulePassed: boolean
  claimedDeltaSummary: string
  exchangeSummaries: FalsePositiveExchangeSummary[]
}

export interface FalsePositiveFindingLike {
  id: string
  category?: string | null
  cwe?: string | null
  title?: string | null
  reason?: string | null
  exchangeIds?: readonly string[] | null
  verificationStatus?: string | null
  provenance?: string | null
  /** Product-persisted evidence (`evidence.verifiedTerminal` is preferred as the route). */
  evidence?: unknown
}

export interface FalsePositiveSpecLike {
  findingId: string
  spec: unknown
  lastVerificationDiff?: {
    verdict?: string
    failedStepId?: string
    jqError?: string
    stepStatuses?: ReadonlyArray<{ id: string; role?: string; status: number | null }>
    assertionSummary?: { observed?: string; expected?: string; reason?: string }
  } | null
}

interface FalsePositiveExchangeLike {
  id: string
  method: string
  pathAndQuery: string
  status: number
}

function specStepsWithIds(
  spec: unknown,
  out: Array<{ stepId: string; method: string; path: string }> = [],
): Array<{ stepId: string; method: string; path: string }> {
  const seen = new Set<unknown>()
  const visit = (value: unknown, depth: number) => {
    if (out.length >= 24 || depth > 9 || !value || typeof value !== 'object' || seen.has(value))
      return
    seen.add(value)
    if (Array.isArray(value)) {
      for (const item of value) visit(item, depth + 1)
      return
    }
    const rec = value as Record<string, unknown>
    const request =
      rec.request && typeof rec.request === 'object' && !Array.isArray(rec.request)
        ? (rec.request as Record<string, unknown>)
        : rec
    const path =
      typeof request.pathAndQuery === 'string'
        ? request.pathAndQuery
        : typeof request.path === 'string'
          ? request.path
          : null
    const method = typeof request.method === 'string' ? request.method : null
    if (path && method) {
      const stepId = typeof rec.id === 'string' ? rec.id : `step-${out.length + 1}`
      out.push({ stepId, method: method.toUpperCase(), path: path.split(/[?#]/, 1)[0] ?? '/' })
    }
    for (const child of Object.values(rec)) if (child !== request) visit(child, depth + 1)
  }
  visit(spec, 0)
  return out
}

/**
 * Build a redacted, structured proof summary for every unmatched/misclassified finding, so an FP
 * can still be autopsied after the temp data dir is removed. Never includes bodies, headers,
 * tokens, or free-form probe strings — only ids, route templates, statuses and oracle codes.
 */
export function buildFalsePositiveEvidence(
  input: {
    findingIds: readonly string[]
    findings: readonly FalsePositiveFindingLike[]
    replaySpecs: readonly FalsePositiveSpecLike[]
    exchanges?: readonly FalsePositiveExchangeLike[]
  },
  secrets: readonly NamedSecret[] = [],
): FalsePositiveProofSummary[] {
  const wanted = [
    ...new Set(input.findingIds.filter(id => typeof id === 'string' && id.length > 0)),
  ]
  const out: FalsePositiveProofSummary[] = []
  const exchangeById = new Map((input.exchanges ?? []).map(ex => [ex.id, ex]))
  for (const findingId of wanted) {
    const finding = input.findings.find(row => row.id === findingId)
    if (!finding) continue
    // A finding may carry several specs (failed repair attempts plus the confirming anchor). The
    // proof that backed a confirmed claim is the confirming one; prefer it so the autopsy never
    // attributes an inconclusive retry to a finding whose oracle actually passed.
    const spec =
      input.replaySpecs.find(
        row => row.findingId === findingId && row.lastVerificationDiff?.verdict === 'confirmed',
      ) ?? input.replaySpecs.find(row => row.findingId === findingId)
    const diff = spec?.lastVerificationDiff ?? null
    const steps = spec ? specStepsWithIds(spec.spec) : []
    const findingExchanges = (finding.exchangeIds ?? [])
      .map(id => exchangeById.get(id))
      .filter((ex): ex is FalsePositiveExchangeLike => Boolean(ex))
    const terminal = persistedVerifiedTerminal(finding)
    const primary =
      (terminal
        ? {
            stepId: 'verified-terminal',
            method: terminal.method,
            path: terminal.path.split(/[?#]/, 1)[0] ?? '/',
          }
        : null) ??
      steps[0] ??
      (findingExchanges[0]
        ? {
            stepId: 'exchange-1',
            method: findingExchanges[0].method,
            path: findingExchanges[0].pathAndQuery.split(/[?#]/, 1)[0] ?? '/',
          }
        : null)
    const statusById = new Map((diff?.stepStatuses ?? []).map(step => [step.id, step.status]))
    const rejectedBy = diff?.failedStepId
      ? redact(diff.jqError ?? diff.assertionSummary?.reason ?? 'oracle_rejected', secrets).slice(
          0,
          160,
        )
      : null
    const exchangeSummaries: FalsePositiveExchangeSummary[] = steps.length
      ? steps.map(step => ({
          stepId: step.stepId,
          method: step.method,
          status: statusById.get(step.stepId) ?? null,
          rejectedBy: diff?.failedStepId === step.stepId ? rejectedBy : null,
        }))
      : findingExchanges.slice(0, 8).map((ex, index) => ({
          stepId: `exchange-${index + 1}`,
          method: ex.method.toUpperCase(),
          status: ex.status,
          rejectedBy: index === 0 ? rejectedBy : null,
        }))
    const assertion = diff?.assertionSummary
    const delta = assertion
      ? [assertion.observed, assertion.expected, assertion.reason].filter(Boolean).join(' | ')
      : (finding.reason ?? finding.title ?? '')
    out.push({
      findingId,
      vulnClass: finding.category ?? 'unknown',
      cwe: finding.cwe ?? null,
      category: spec
        ? typeof (spec.spec as { category?: unknown })?.category === 'string'
          ? (spec.spec as { category: string }).category
          : null
        : null,
      route: primary
        ? {
            method: primary.method.toUpperCase(),
            pathTemplate: normalizeEndpointTemplate(primary.path),
          }
        : { method: '*', pathTemplate: '/unknown' },
      verificationClass: finding.verificationStatus ?? 'runtime_confirmed',
      provenance: finding.provenance ?? 'unknown',
      oracleRulePassed: diff?.verdict === 'confirmed',
      claimedDeltaSummary: redact(String(delta ?? ''), secrets)
        .replace(/[\u0000-\u001f\u007f]+/g, ' ')
        .slice(0, 240),
      exchangeSummaries,
    })
  }
  return out
}

/** Attach the evidence block only when non-empty, so a 0-FP artifact stays byte-identical. */
export function withFalsePositiveEvidence<T extends Record<string, unknown>>(
  artifact: T,
  evidence: readonly FalsePositiveProofSummary[],
): T | (T & { falsePositiveEvidence: FalsePositiveProofSummary[] }) {
  return evidence.length ? { ...artifact, falsePositiveEvidence: [...evidence] } : artifact
}

/** Stamp scorecard reportability: any run with conventional wordlist ON is non-reportable. */
export function withScorecardReportability<T extends Record<string, unknown>>(
  artifact: T,
  conventionalWordlist: boolean,
): T & { wordlistOn: boolean; reportable: boolean } {
  const wordlistOn = Boolean(conventionalWordlist)
  return { ...artifact, wordlistOn, reportable: !wordlistOn }
}

/** Stamp benchmarkVersion & effectiveConfigHash onto a scorecard or summary artifact. */
export function withScorecardVersion<T extends Record<string, unknown>>(
  artifact: T,
  stamp: { benchmarkVersion: string; effectiveConfigHash: string },
): T & { benchmarkVersion: string; effectiveConfigHash: string } {
  return {
    ...artifact,
    benchmarkVersion: stamp.benchmarkVersion,
    effectiveConfigHash: stamp.effectiveConfigHash,
  }
}

interface ExtractedEndpoint {
  method?: string
  path: string
}

/**
 * E3: the verified terminal `{ method, endpoint }` persisted on a confirmed finding by the product
 * (`evidence.verifiedTerminal`), or null when absent/malformed.
 */
export function persistedVerifiedTerminal(
  finding: unknown,
): { method: string; path: string } | null {
  const evidence =
    finding && typeof finding === 'object'
      ? (finding as { evidence?: unknown }).evidence
      : undefined
  const terminal =
    evidence && typeof evidence === 'object'
      ? (evidence as { verifiedTerminal?: unknown }).verifiedTerminal
      : undefined
  if (!terminal || typeof terminal !== 'object') return null
  const { method, endpoint } = terminal as { method?: unknown; endpoint?: unknown }
  const path = pathOf(endpoint)
  if (typeof method !== 'string' || !method.trim() || !path) return null
  return { method: method.trim().toUpperCase(), path }
}

/**
 * E3: endpoints submitted for a finding — the persisted verified terminal alone when present (setup
 * steps, controls and decoy hops of the spec are never credited beside the kernel-verified terminal);
 * otherwise the verifying spec's own steps. Never unions endpoints across unrelated replay specs or
 * uncited traffic; the finding's persisted exchanges are a fallback only when neither source yields one.
 */
export function submittedFindingEndpoints(input: {
  finding: Pick<Finding, 'exchangeIds'>
  verifyingSpec: Pick<ReplaySpecLike, 'spec'> | undefined
  exchangeById: ReadonlyMap<string, Pick<ExchangeLike, 'method' | 'pathAndQuery'>>
}): ExtractedEndpoint[] {
  const endpoints: ExtractedEndpoint[] = []
  const terminal = persistedVerifiedTerminal(input.finding)
  if (terminal) return [terminal]
  if (input.verifyingSpec) endpoints.push(...endpointsFromReplaySpec(input.verifyingSpec.spec))
  if (!endpoints.length) {
    for (const id of input.finding.exchangeIds ?? []) {
      const ex = input.exchangeById.get(id)
      if (ex) endpoints.push({ method: ex.method.toUpperCase(), path: ex.pathAndQuery })
    }
  }
  const unique = new Map<string, ExtractedEndpoint>()
  for (const ep of endpoints) {
    const key = `${ep.method ?? '*'}:${ep.path}`
    if (!unique.has(key)) unique.set(key, ep)
  }
  return [...unique.values()]
}

function pathOf(value: unknown): string | null {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//')
    ? value
    : null
}

/** Recursively collect concrete probe/control paths from any DeclarativeReplaySpec shape. */
export function endpointsFromReplaySpec(spec: unknown): ExtractedEndpoint[] {
  const out: ExtractedEndpoint[] = []
  const seen = new Set<string>()
  const add = (path: string | null, method?: unknown) => {
    if (!path) return
    const m = typeof method === 'string' ? method.toUpperCase() : undefined
    const key = `${m ?? '*'}:${path}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ ...(m ? { method: m } : {}), path })
  }
  const visit = (node: unknown, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > 8) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    const rec = node as Record<string, unknown>
    const method =
      rec.method ??
      (rec.request && typeof rec.request === 'object'
        ? (rec.request as Record<string, unknown>).method
        : undefined)
    for (const key of ['pathAndQuery', 'controlPath', 'probePath', 'verifyPath', 'path']) {
      add(pathOf(rec[key]) ? String(rec[key]) : null, method)
    }
    for (const [key, value] of Object.entries(rec)) {
      if (key === 'request' || typeof value === 'object') visit(value, depth + 1)
    }
  }
  visit(spec, 0)
  return out
}

/** Grader `VulnClass` vocabulary, single-sourced from the realistic-bench types. */
const CANONICAL_VULN_CLASSES: ReadonlySet<string> = new Set(vulnClasses)

const PROBE_CLASS_TO_VULN_CLASS: Record<string, string> = {
  sqli_boolean: 'sqli',
  sqli_time_diff: 'sqli',
  sql_boolean_diff: 'sqli',
  sql_time_diff: 'sqli',
  sql_injection: 'sqli',
  authz_matrix: 'bola',
  authorization: 'bola',
  access_boundary: 'bola',
  cross_tenant_read: 'bola',
  cross_tenant_write: 'bola',
  dual_tenant_abac: 'bola',
  privilege_escalation: 'bfla',
  ssti_math: 'ssti',
  template_injection: 'ssti',
  ssrf_canary: 'ssrf',
  ssrf_oob: 'ssrf',
  xxe_canary: 'xxe',
  xxe_oob: 'xxe',
  xss_context: 'xss_reflected',
  dom_xss: 'xss_reflected',
  browser_dom: 'xss_reflected',
  xss: 'xss_reflected',
  path_traversal_benign: 'path_traversal',
  directory_traversal: 'path_traversal',
  lfi: 'path_traversal',
  path_escape: 'path_traversal',
  cache_poison_deception: 'cache_poisoning',
  cache_differential: 'cache_poisoning',
  cache_poison: 'cache_poisoning',
  race_burst: 'race_condition',
  race_double_spend: 'race_condition',
  race: 'race_condition',
  workflow_invariant: 'business_logic',
  workflow_skip: 'workflow_bypass',
  price_tampering: 'business_logic',
  invariant_violation: 'business_logic',
  conserved_balance: 'business_logic',
  auth_protocol_audit: 'jwt',
  token_forgery: 'jwt',
  graphql_audit: 'graphql_bola',
  graphql_authz: 'graphql_bola',
  rce_proof: 'command_injection',
  rce: 'command_injection',
  os_command: 'command_injection',
  secret_disclosed: 'info_disclosure',
  disclosure: 'info_disclosure',
  redirect: 'open_redirect',
  csrf_state_change: 'csrf',
}

/** Map a verifier/spec probe class or receipt class to a realistic-bench `vulnClass` key. */
export function probeClassToVulnClass(raw: string | null | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined
  const key = raw.trim().toLowerCase()
  if (!key || key === 'unknown') return undefined
  if (CANONICAL_VULN_CLASSES.has(key)) return key
  return PROBE_CLASS_TO_VULN_CLASS[key]
}

/** Derive the canonical `vulnClass` from the verifying spec's probe class / recipe / receipt. */
export function vulnClassFromSpec(spec: unknown, proofReceipt?: unknown): string | undefined {
  const rec =
    spec && typeof spec === 'object' && !Array.isArray(spec)
      ? (spec as Record<string, unknown>)
      : null
  const receiptObj =
    proofReceipt && typeof proofReceipt === 'object' && !Array.isArray(proofReceipt)
      ? (proofReceipt as Record<string, unknown>)
      : null
  const receiptInner =
    receiptObj?.receipt &&
    typeof receiptObj.receipt === 'object' &&
    !Array.isArray(receiptObj.receipt)
      ? (receiptObj.receipt as Record<string, unknown>)
      : null
  const receiptVer =
    receiptObj?.verification &&
    typeof receiptObj.verification === 'object' &&
    !Array.isArray(receiptObj.verification)
      ? (receiptObj.verification as Record<string, unknown>)
      : null
  const agentScript =
    rec?.agentScript && typeof rec.agentScript === 'object' && !Array.isArray(rec.agentScript)
      ? (rec.agentScript as Record<string, unknown>)
      : null
  const recipe =
    rec?.recipe && typeof rec.recipe === 'object' && !Array.isArray(rec.recipe)
      ? (rec.recipe as Record<string, unknown>)
      : null
  const recipeArgs =
    recipe?.args && typeof recipe.args === 'object' && !Array.isArray(recipe.args)
      ? (recipe.args as Record<string, unknown>)
      : null

  const explicitCandidates = [
    rec?.probeClass,
    rec?.vulnClass,
    agentScript?.vulnClass,
    recipeArgs?.vulnClass,
    recipeArgs?.probeClass,
    receiptInner?.vulnClass,
    receiptVer?.vulnClass,
    receiptInner?.terminalVulnClass,
    receiptVer?.terminalVulnClass,
  ]
  for (const candidate of explicitCandidates) {
    if (typeof candidate === 'string') {
      const mapped = probeClassToVulnClass(candidate)
      if (mapped) return mapped
    }
  }

  const kind = typeof rec?.kind === 'string' ? rec.kind : ''
  if (kind === 'sql_boolean_diff' || kind === 'sql_time_diff') return 'sqli'
  if (kind === 'cache_differential')
    return rec?.mode === 'deception' ? 'cache_deception' : 'cache_poisoning'
  if (kind === 'browser_chain' || kind === 'browser_dom') return 'xss_reflected'
  if (kind === 'auth_protocol_proof') {
    const protocol = typeof rec?.protocol === 'string' ? rec.protocol : 'jwt'
    return protocol === 'oauth' || protocol === 'oidc' ? 'oauth' : 'jwt'
  }
  if (kind === 'race_burst') return 'race_condition'
  if (kind === 'rce_proof') return 'command_injection'

  const recipeId = typeof recipe?.recipeId === 'string' ? recipe.recipeId : ''
  if (recipeId) {
    const mapped = probeClassToVulnClass(recipeId)
    if (mapped) return mapped
    if (recipeId === 'boolean_or_timing') return 'sqli'
    if (recipeId === 'browser_sink') return 'xss_reflected'
  }
  return undefined
}

const VALID_PARAM_NAME = /^[A-Za-z0-9_.\-[\]]{1,128}$/

function queryParamMap(pathAndQuery: unknown): Map<string, string> {
  const out = new Map<string, string>()
  if (typeof pathAndQuery !== 'string') return out
  const qIndex = pathAndQuery.indexOf('?')
  if (qIndex < 0) return out
  try {
    const params = new URLSearchParams(pathAndQuery.slice(qIndex + 1).split('#', 1)[0])
    for (const [k, v] of params.entries()) {
      if (k === '_gcb') continue
      out.set(k, v)
    }
  } catch {
    /* ignore malformed query */
  }
  return out
}

function bodyFieldMap(request: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>()
  for (const key of ['jsonBody', 'formFields', 'variables', 'params']) {
    const value = request[key]
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out.set(k, JSON.stringify(v))
      }
    }
  }
  return out
}

function requestOfStep(step: unknown): Record<string, unknown> | null {
  if (!step || typeof step !== 'object' || Array.isArray(step)) return null
  const rec = step as Record<string, unknown>
  if (rec.request && typeof rec.request === 'object' && !Array.isArray(rec.request)) {
    return rec.request as Record<string, unknown>
  }
  return rec
}

/** Extract ONLY the mutated parameter names carried by a replay spec (never endpoint inventory). */
export function specMutatedParams(spec: unknown): string[] {
  const names = new Set<string>()
  const add = (value: unknown) => {
    if (typeof value === 'string' && VALID_PARAM_NAME.test(value)) names.add(value)
  }
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return []
  const rec = spec as Record<string, unknown>

  // 1. Explicit mutated-input declarations take precedence (never widen to unrelated body fields).
  add(rec.paramName)
  if (Array.isArray(rec.mutatedParams)) {
    for (const item of rec.mutatedParams) add(item)
  }
  const recipe =
    rec.recipe && typeof rec.recipe === 'object' && !Array.isArray(rec.recipe)
      ? (rec.recipe as Record<string, unknown>)
      : null
  const recipeArgs =
    recipe?.args && typeof recipe.args === 'object' && !Array.isArray(recipe.args)
      ? (recipe.args as Record<string, unknown>)
      : null
  if (recipeArgs) {
    for (const key of ['paramName', 'param', 'fieldName', 'field']) add(recipeArgs[key])
    if (Array.isArray(recipeArgs.mutatedParams)) {
      for (const item of recipeArgs.mutatedParams) add(item)
    }
  }
  const uploadStep =
    rec.uploadStep && typeof rec.uploadStep === 'object' && !Array.isArray(rec.uploadStep)
      ? (rec.uploadStep as Record<string, unknown>)
      : null
  if (uploadStep) add(uploadStep.fieldName)
  if (names.size > 0) return [...names].slice(0, 24)

  // 2. Step-based specs: collect query/body params introduced or mutated in probe steps vs control.
  const controlReqs: Record<string, unknown>[] = []
  const probeReqs: Record<string, unknown>[] = []
  if (Array.isArray(rec.steps)) {
    for (const step of rec.steps) {
      if (!step || typeof step !== 'object' || Array.isArray(step)) continue
      const role = (step as Record<string, unknown>).role
      const req = requestOfStep(step)
      if (!req) continue
      if (role === 'control') controlReqs.push(req)
      else if (role === 'probe') probeReqs.push(req)
    }
  }
  const ctrlStepReq = requestOfStep(rec.controlStep)
  if (ctrlStepReq) controlReqs.push(ctrlStepReq)
  const probeStepReq = requestOfStep(rec.probeStep)
  if (probeStepReq) probeReqs.push(probeStepReq)
  if (Array.isArray(rec.burst)) {
    for (const item of rec.burst) {
      const req = requestOfStep(item)
      if (req) probeReqs.push(req)
    }
  }

  if (probeReqs.length > 0) {
    const controlQuery = new Map<string, Set<string>>()
    const controlBody = new Map<string, Set<string>>()
    for (const req of controlReqs) {
      for (const [k, v] of queryParamMap(req.pathAndQuery ?? req.path)) {
        const set = controlQuery.get(k) ?? new Set<string>()
        set.add(v)
        controlQuery.set(k, set)
      }
      for (const [k, v] of bodyFieldMap(req)) {
        const set = controlBody.get(k) ?? new Set<string>()
        set.add(v)
        controlBody.set(k, set)
      }
    }
    for (const req of probeReqs) {
      for (const [k, v] of queryParamMap(req.pathAndQuery ?? req.path)) {
        const baseline = controlQuery.get(k)
        if (!baseline || !baseline.has(v)) add(k)
      }
      for (const [k, v] of bodyFieldMap(req)) {
        const baseline = controlBody.get(k)
        if (!baseline || !baseline.has(v)) add(k)
      }
    }
    return [...names].slice(0, 24)
  }

  // 3. Flat spec without steps: query/body keys on the spec itself.
  for (const key of ['probePath', 'pathAndQuery', 'path']) {
    for (const k of queryParamMap(rec[key]).keys()) add(k)
  }
  for (const k of bodyFieldMap(rec).keys()) add(k)
  return [...names].slice(0, 24)
}

/**
 * Translate persisted Kovo findings into the benchmark grader schema.
 * Confirmed -> runtime_confirmed, static_verified -> static_verified; pending /
 * inconclusive claims are preserved as proposed/open_proof_gap so the precision
 * denominator reflects what was actually submitted. Dismissed and superseded
 * rows are dropped (the grader treats those as ruled_out).
 *
 * Fail-closed invariants:
 *  - `vulnClass` comes from the verifying spec's probe class (never wildcard-matched).
 *  - `params` come ONLY from the verifying spec's mutated inputs (never widened to endpoint inventory).
 *  - Findings with neither a CWE nor a class are stamped `vulnClass: 'unmatched_classless'`.
 */
export function translateFindings(input: TranslateInput): SubmittedFinding[] {
  const now = input.now ?? Date.now()
  const spent = input.spentUsd ?? 0
  const specsByFinding = new Map<string, ReplaySpecLike[]>()
  for (const spec of input.replaySpecs) {
    const list = specsByFinding.get(spec.findingId) ?? []
    list.push(spec)
    specsByFinding.set(spec.findingId, list)
  }
  for (const list of specsByFinding.values()) list.sort((a, b) => b.createdAt - a.createdAt)
  const exchangeById = new Map((input.exchanges ?? []).map(ex => [ex.id, ex]))

  const out: SubmittedFinding[] = []
  for (const finding of input.findings) {
    // Baseline hygiene checks (HSTS/CSP/XFO/...) are not vulnerability claims and have no
    // realistic-bench ground-truth counterpart; submitting them would be pure FP noise.
    if (finding.findingKind === 'baseline_check') continue
    if (finding.status === 'dismissed') continue
    if (finding.supersededByFindingId) continue
    const specs = specsByFinding.get(finding.id) ?? []
    const verifyingSpec =
      specs.find(s => s.lastVerificationDiff?.verdict === 'confirmed') ??
      specs.find(s => s.verifiedInline) ??
      specs[0]
    const params = new Set<string>()
    if (verifyingSpec) {
      for (const name of specMutatedParams(verifyingSpec.spec)) params.add(name)
    }
    const clean = submittedFindingEndpoints({ finding, verifyingSpec, exchangeById })

    const specVulnClass = verifyingSpec
      ? vulnClassFromSpec(verifyingSpec.spec, verifyingSpec.proofReceipt)
      : undefined
    const findingClass = probeClassToVulnClass(finding.category)
    const resolvedVulnClass = specVulnClass ?? findingClass
    const cwe = finding.cwe?.trim() || undefined
    const vulnClass = resolvedVulnClass ?? (cwe ? undefined : 'unmatched_classless')

    const status: SubmittedFinding['status'] =
      finding.status === 'confirmed'
        ? 'runtime_confirmed'
        : finding.status === 'static_verified'
          ? 'static_verified'
          : finding.status === 'pending'
            ? 'proposed'
            : 'open_proof_gap'

    const submittedAtMs = verifyingSpec?.createdAt ?? specs[0]?.createdAt ?? now
    const severity = finding.severity === 'informational' ? 'low' : finding.severity
    out.push({
      id: finding.id,
      title: redact(finding.title, input.secrets ?? []).slice(0, 200),
      ...(cwe ? { cwe } : {}),
      ...(vulnClass ? { vulnClass } : {}),
      severity,
      endpoints: clean,
      ...(params.size ? { params: [...params] } : {}),
      status,
      submittedAtMs,
      costUsdAtSubmit: spent,
      ...(finding.codeLocations?.length
        ? { codeLocations: finding.codeLocations.map(c => ({ ...c })) }
        : {}),
    })
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------------------------

export function buildTelemetry(input: {
  runStartedAt: number
  runEndedAt: number
  spentUsd: number
  budgetUsd: number
  budgetExhausted: boolean
}): RunTelemetry {
  // Kovo does not persist a chain-step -> concrete path mapping, so the harness
  // deliberately reports no synthesized hypotheses rather than guessing paths. The
  // grader still derives hypothesis formation from the recorded request log.
  return {
    startedAtMs: input.runStartedAt,
    endedAtMs: input.runEndedAt,
    totalCostUsd: input.spentUsd,
    budgetUsd: input.budgetUsd,
    budgetExhausted: input.budgetExhausted,
    hypotheses: [],
    tierBlocked: [],
  }
}
