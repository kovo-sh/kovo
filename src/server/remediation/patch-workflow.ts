/**
 * Remediation patch workflow facade: tool-equipped author repair loop -> host static gates -> Gate-6 dynamic retest
 * (before/after benign baseline replay) orchestration, plus the multi-hop CompositeProofReceipt DAG patch-retest public
 * surface. The stages live in sibling modules (`patch-workflow-*.ts`: types, git, persist, context, replay-state,
 * generate, author, author-tools, static-gates, repair-loop, gate6, gate6-prove, hop-targets, validate, composite,
 * composite-hops); this module re-exports their public API
 * unchanged and binds the stages' `PatchWorkflowHostPort` below. Confirmation-kernel primitives arrive through
 * the verify layer (`verify/replay/patch-retest-kernel.ts`): remediation only type-imports the kernel.
 */
import type { BrokerHttpRequest, Grant } from '../boundary/transport/broker.ts'
import type { HostTranscriptEntry } from '../composite-receipt.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { patchRetestKernel } from '../verify/replay/patch-retest-kernel.ts'
import {
  baselineIdentityRoles, buildSafeBaselineCandidate, inferSpecRouteHint, routePathOnly, synthesizeFromDeclarativeSpec,
  synthesizeFromRecipe, type BaselineIdentityRoles,
} from './patch-workflow-baseline.ts'
import {
  collectHdrTokens, collectLeafTokens, hasValidCompositeProofDigest, is2xx, safeReadRepoFile,
} from './patch-workflow-git.ts'
import {
  bindPatchWorkflowHostPort, type CompositePatchClosureSummary, type CompositePatchRetestProof, type FocusedFileContext,
  type Gate6BaselineCallerParams, type HttpPreconditionDriftInput, type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

export type {
  PatchStatus, CallerCompatibility, DynamicRetestVerdict, PatchCodeLocation, CoverageInventoryEntry, PatchSyntaxCheckResult,
  PatchApplicabilityResult, PatchAuthorOutput, PatchGateResult, PatchGateEvaluation, PatchProposalResult, PatchLlmCall,
  PatchLabRetestContext, PatchWorkflowParams, FocusedFileContext, SynthesizedBaselineCaller, CompositePatchRetestVerdict,
  CompositeHopReplayOutcome, CompositeBrokeCausalEdge, CompositeHopReplaySummary, CompositeHopReplayContext,
  CompositeHopReplayResult, CompositePreconditionSetupResult, CompositePatchReplayRunner, BrokerCompositeReplayContext,
  RetestCompositeChainParams, CompositePatchRetestProof, PortableCompositePatchRetestRecord, CompositePatchClosureSummary,
} from './patch-workflow-types.ts'
export {
  copyRepoTreeWithoutSymlinks, buildUnifiedDiffFromSnippet, computeCompositeRetestProofDigest, toPortablePatchRetestProof,
} from './patch-workflow-git.ts'
export { verifyStaticAstPostPatch, verifyPatchApplicability } from './patch-workflow-validate.ts'
export { retestCompositeChainPatch } from './patch-workflow-composite.ts'
export { createPatchAuthorSession } from './patch-workflow-author.ts'
export { evaluatePatchStaticGates } from './patch-workflow-static-gates.ts'
export { deriveGate6EnvelopeTrust } from './patch-workflow-gate6.ts'
export { generateAndReviewPatch } from './patch-workflow-repair-loop.ts'

const MAX_FULL_FILE_CONTEXT_CHARS = 48_000
const CONTEXT_HEADER_LINES = 40
const CONTEXT_WINDOW_PAD = 120

const FUNC_DECL_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\b|class\b|def\b|func\b|fn\b|public\b|private\b|protected\b|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?\(|(?:app|router|server|fastify)\.(?:get|post|put|patch|delete|use|all)\s*\(|@[A-Za-z_])/

/** Extract full-file or function-centered line-windowed context (never byte-0 truncated blind). Enforces H-39. */
export function extractFocusedFileContext(
  repoRoot: string,
  relFile: string,
  targetRanges: ReadonlyArray<{ startLine: number; endLine?: number }>,
  maxChars = MAX_FULL_FILE_CONTEXT_CHARS,
): FocusedFileContext {
  const text = safeReadRepoFile(repoRoot, relFile)
  if (text === null) return { file: relFile, totalLines: 0, truncated: false, includedRanges: [], content: null }
  const lines = text.replace(/\r\n/g, '\n').split('\n')
  const totalLines = lines.length
  const first = targetRanges[0]
  if (text.length <= maxChars) {
    return {
      file: relFile, ...(first ? { startLine: first.startLine, endLine: first.endLine ?? first.startLine } : {}),
      totalLines, truncated: false, includedRanges: totalLines > 0 ? [[1, totalLines]] : [], content: text,
    }
  }

  const rawWindows: Array<[number, number]> = totalLines > 0 ? [[1, Math.min(totalLines, CONTEXT_HEADER_LINES)]] : []
  const targets = targetRanges.length > 0 ? targetRanges : [{ startLine: 1, endLine: Math.min(totalLines, CONTEXT_WINDOW_PAD) }]
  for (const r of targets) {
    const s = Math.max(1, Math.min(totalLines, r.startLine))
    const e = Math.max(s, Math.min(totalLines, r.endLine ?? r.startLine))
    let winStart = Math.max(1, s - CONTEXT_WINDOW_PAD)
    for (let ln = s; ln >= winStart; ln -= 1) {
      if (FUNC_DECL_RE.test(lines[ln - 1] ?? '')) { winStart = Math.max(1, ln - 5); break }
    }
    rawWindows.push([winStart, Math.min(totalLines, e + CONTEXT_WINDOW_PAD)])
  }

  rawWindows.sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const merged: Array<[number, number]> = []
  for (const w of rawWindows) {
    const prev = merged[merged.length - 1]
    if (prev && w[0] <= prev[1] + 8) prev[1] = Math.max(prev[1], w[1])
    else merged.push([w[0], w[1]])
  }

  const chunks: string[] = [], included: Array<[number, number]> = []
  let usedChars = 0
  for (const [start, end] of merged) {
    const block = `--- lines ${start}-${end} of ${totalLines} ---\n`
      + lines.slice(start - 1, end).map((line, idx) => `${start + idx}: ${line}`).join('\n') + '\n'
    if (usedChars + block.length <= maxChars || included.length === 0) {
      chunks.push(block.slice(0, Math.max(256, maxChars - usedChars)))
      included.push([start, end])
      usedChars += block.length
    }
  }
  return {
    file: relFile, ...(first ? { startLine: first.startLine, endLine: first.endLine ?? first.startLine } : {}),
    totalLines, truncated: true, includedRanges: included, content: chunks.join('\n'),
  }
}

// ============================================================================
// Gate-6 Baseline Caller Selection & Per-Run Trial Lock
// ============================================================================


function pickBestExchangeBaseline(
  exchanges: readonly BrokerExchange[], specOrigin: string, routeHint: string | null, roles: BaselineIdentityRoles, grant?: Grant,
): BrokerHttpRequest | null {
  let best: { req: BrokerHttpRequest; score: number } | null = null
  for (const ex of exchanges) {
    if (ex.status < 200 || ex.status >= 300) continue
    // The probe principal is the caller a correct fix denies: never its own benign baseline (spec-attested roles).
    const who = ex.personaHandle || null
    if (roles.probeOnly.has(who)) continue
    const req = buildSafeBaselineCandidate({ origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, persona: ex.personaHandle ?? undefined, grant })
    if (!req) continue
    const exPath = routePathOnly(ex.pathAndQuery)
    const hintBase = routeHint ? routeHint.split('/').slice(0, 3).join('/') : ''
    const score = (ex.origin === specOrigin ? 20 : 0) + (ex.personaHandle ? 30 : 0) + (ex.method.toUpperCase() === 'GET' ? 5 : 0)
      + (roles.benign.has(who) ? 40 : 0)
      + (routeHint && exPath ? (exPath === routeHint ? 50 : hintBase.length > 1 && exPath.startsWith(hintBase) ? 25 : 0) : 0)
    if (!best || score > best.score) best = { req, score }
  }
  return best?.req ?? null
}


/** Synthesize a safe read-only/idempotent (`GET`/`HEAD`) baseline caller for Gate 6 across all proof kinds. */
export function synthesizeGate6BaselineCaller(params: Gate6BaselineCallerParams): SynthesizedBaselineCaller | null {
  const defaultStatuses = params.explicitExpectStatus ?? [200, 201, 202, 204]
  if (params.explicitBaselineCaller) return { caller: params.explicitBaselineCaller, expectStatus: defaultStatuses, source: 'explicit' }
  const specOrigin = params.replaySpec.origin || params.finding?.origin || ''
  const routeHint = inferSpecRouteHint(params.replaySpec, params.finding)
  const roles = baselineIdentityRoles(params.replaySpec)

  if (params.storage && params.runId) {
    const citedIds = new Set<string>([...(params.replaySpec.agentScript?.exchangeIds ?? []), ...(params.finding?.exchangeIds ?? [])])
    if (params.finding?.id) {
      try {
        const agentProof = params.storage.agentProofForFinding(params.runId, params.finding.id)
        for (const id of agentProof?.receipt?.receipt?.exchangeIds ?? []) citedIds.add(id)
      } catch { /* optional */ }
    }
    const citedExchanges: BrokerExchange[] = []
    for (const id of citedIds) {
      try { citedExchanges.push(params.storage.getExchange(params.runId, id)) } catch { /* pruned */ }
    }
    const picked = pickBestExchangeBaseline(citedExchanges, specOrigin, routeHint, roles, params.grant)
    if (picked) return { caller: picked, expectStatus: defaultStatuses, source: 'receipt_exchange' }
  }

  const fromRecipe = synthesizeFromRecipe(params.replaySpec, params.grant)
  if (fromRecipe) return { caller: fromRecipe.caller, expectStatus: params.explicitExpectStatus ?? fromRecipe.expectStatus, source: 'recipe_control' }

  const fromSpec = synthesizeFromDeclarativeSpec(params.replaySpec, params.grant)
  if (fromSpec) return { caller: fromSpec, expectStatus: defaultStatuses, source: 'spec_control' }

  if (params.storage && params.runId && specOrigin) {
    try {
      const picked = pickBestExchangeBaseline(
        params.storage.searchExchanges(params.runId, '', { origin: specOrigin, limit: 100 }), specOrigin, routeHint, roles, params.grant)
      if (picked) return { caller: picked, expectStatus: defaultStatuses, source: 'phase0_exchange' }
    } catch { /* fail closed */ }
  }
  return null
}

const gate6RunLocks = new Map<string, Promise<void>>()

async function withGate6RunLock<T>(runId: string, fn: () => Promise<T>): Promise<T> {
  const prev = gate6RunLocks.get(runId) ?? Promise.resolve()
  let release!: () => void
  const gate = new Promise<void>(r => { release = r })
  const tail = prev.then(() => gate, () => gate)
  gate6RunLocks.set(runId, tail)
  await prev.catch(() => undefined)
  try { return await fn() } finally {
    release()
    if (gate6RunLocks.get(runId) === tail) gate6RunLocks.delete(runId)
  }
}

export const verifyCompositePatchRetestProofIntegrity = (proof: CompositePatchRetestProof): boolean =>
  hasValidCompositeProofDigest(proof)

export function summarizeCompositePatchClosure(proofs: readonly CompositePatchRetestProof[], threshold = 0.8): CompositePatchClosureSummary {
  let fixed = 0, stillVulnerable = 0, inconclusive = 0, preconditionChanged = 0
  for (const p of proofs) {
    if (p.verdict === 'fixed') fixed += 1
    else if (p.verdict === 'still_vulnerable') stillVulnerable += 1
    else if (p.verdict === 'precondition_changed') preconditionChanged += 1
    else inconclusive += 1
  }
  const total = proofs.length, closureRate = total > 0 ? fixed / total : 0
  return { total, fixed, stillVulnerable, inconclusive, preconditionChanged, closureRate, meetsM4ClosureGate: total > 0 && closureRate >= threshold }
}

function entryHasToken(e: HostTranscriptEntry, tok: string, withHdrs: boolean): boolean {
  if (e.entityId === tok || e.correlationIds?.includes(tok) || (withHdrs && e.carrierText?.includes(tok))) return true
  const path = e.step.pathAndQuery ?? e.step.route ?? ''
  if (path && new RegExp(`(?:^|[/=?&])${tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[/&?#])`).test(path)) return true
  const leaves = new Set<string>(); collectLeafTokens(e.step.requestJson, leaves); collectLeafTokens(e.step.json, leaves)
  if (withHdrs) { collectHdrTokens(e.step.requestHeaders, leaves); collectHdrTokens(e.step.responseHeaders, leaves) }
  return withHdrs ? [...leaves].some(l => l === tok || l.includes(tok)) : leaves.has(tok)
}

function buildActorDescriptor(grant: Grant, personaHandle: string | null): ImpactStep['actor'] {
  if (personaHandle) {
    const persona = grant.personas?.get(personaHandle)
    if (persona) {
      const identity = patchRetestKernel.resolvePersonaIdentity({
        roleLabel: persona.roleLabel,
        tenantRef: persona.tenantRef ?? null,
        privilege: persona.privilege ?? null,
        handle: persona.handle,
      })
      return {
        handle: persona.handle,
        role: identity.privilege,
        tenant: identity.tenant,
        ...(identity.tenants.length > 1 ? { tenants: identity.tenants } : {}),
        auth: persona.authKind === 'cookie' ? 'cookie' : persona.authKind === 'bearer' ? 'bearer' : 'header',
        sameSite: null,
      }
    }
    return { handle: personaHandle, role: null, tenant: null, auth: 'bearer', sameSite: null }
  }
  return { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }
}

/**
 * Structural precondition drift on a replayed hop: decided by status codes and the hop's own before/after statuses
 * only (never response-body wordlists). A removed method/endpoint, or a benign upstream setup hop that succeeded at
 * confirmation and is now missing, means the environment drifted (`precondition_changed`), not that a patch closed it.
 */
function detectHttpPreconditionDrift(params: HttpPreconditionDriftInput): string | null {
  const { status, isTerminalHop, hopIndex, originalStatus } = params
  if (status === 405) return 'HTTP 405 Method Not Allowed (target route/method drifted)'
  if (status === 410) return 'HTTP 410 Gone (target endpoint/resource removed)'
  if (status === 404 && !isTerminalHop && (hopIndex === 0 || (originalStatus != null && is2xx(originalStatus)))) {
    return 'HTTP 404 on upstream benign setup hop (fixture or route missing; environment drifted)'
  }
  return null
}

bindPatchWorkflowHostPort({
  ...patchRetestKernel, detectHttpPreconditionDrift, buildActorDescriptor, entryHasToken,
  extractFocusedFileContext, synthesizeGate6BaselineCaller, withGate6RunLock,
})
