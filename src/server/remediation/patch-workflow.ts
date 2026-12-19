/**
 * Remediation patch workflow facade: tool-equipped author repair loop -> host static gates -> Gate-6 dynamic retest
 * (before/after benign baseline replay) orchestration, plus the multi-hop CompositeProofReceipt DAG patch-retest public
 * surface. The stages live in sibling modules (`patch-workflow-*.ts`: types, git, persist, context, replay-state,
 * generate, author, author-tools, static-gates, repair-loop, gate6, gate6-prove, hop-targets, validate, composite,
 * composite-hops); this module re-exports their public API
 * unchanged and binds the stages' `PatchWorkflowHostPort` below. Confirmation-kernel primitives arrive through
 * the verify layer (`verify/replay/patch-retest-kernel.ts`): remediation only type-imports the kernel.
 */
import type { Grant } from '../boundary/transport/broker.ts'
import type { HostTranscriptEntry } from '../composite-receipt.ts'
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import { withLabExclusiveLease } from '../runtime/lab/lab-exclusive-lease.ts'
import { patchRetestKernel } from '../verify/replay/patch-retest-kernel.ts'
import { patchText } from './patch-text.ts'
import {
  buildSafeBaselineCandidate, controlArmOnly, synthesizeFromDeclarativeSpec, synthesizeFromRecipe,
} from './patch-workflow-baseline.ts'
import {
  collectHdrTokens, collectLeafTokens, hasValidCompositeProofDigest, is2xx, safeReadRepoFile,
} from './patch-workflow-git.ts'
import {
  admitRawRepoRelPath, bindPatchWorkflowHostPort, type CompositePatchRetestProof, type FocusedFileContext,
  type Gate6BaselineCallerParams, type HttpPreconditionDriftInput, type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

export type {
  PatchStatus, CallerCompatibility, DynamicRetestVerdict, PatchCodeLocation, CoverageInventoryEntry, PatchSyntaxCheckResult,
  PatchApplicabilityResult, PatchAuthorOutput, PatchGateResult, PatchGateEvaluation, PatchProposalResult, PatchLlmCall,
  PatchLabRetestContext, PatchWorkflowParams, FocusedFileContext, SynthesizedBaselineCaller, CompositePatchRetestVerdict,
  CompositeHopReplayOutcome, CompositeBrokeCausalEdge, CompositeHopReplaySummary, CompositeHopReplayContext,
  CompositeHopReplayResult, CompositePreconditionSetupResult, CompositePatchReplayRunner, BrokerCompositeReplayContext,
  RetestCompositeChainParams, CompositePatchRetestProof, PortableCompositePatchRetestRecord,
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
/** Lines of surrounding context returned on each side of a requested range. */
const CONTEXT_WINDOW_PAD = 120

/**
 * Bounded line-range reader: the whole file when it fits `maxChars`, otherwise the requested ranges (each padded by
 * `CONTEXT_WINDOW_PAD` lines, overlaps unioned) rendered as numbered lines until the char budget is spent. Output is cut
 * only at line boundaries, so `includedRanges` lists exactly the lines returned; the author reads further ranges with
 * its `read` tool. Enforces H-39 (never byte-0 truncated blind).
 */
export function extractFocusedFileContext(
  repoRoot: string,
  relFile: string,
  targetRanges: ReadonlyArray<{ startLine: number; endLine?: number }>,
  maxChars = MAX_FULL_FILE_CONTEXT_CHARS,
): FocusedFileContext {
  // Raw author/finding input: a refused path (e.g. a diff-side `a/` prefix) reads as absent, never re-spelled.
  const admission = admitRawRepoRelPath(relFile)
  const text = admission.kind === 'admitted' ? safeReadRepoFile(repoRoot, admission.path) : null
  if (text === null) return { file: relFile, totalLines: 0, truncated: false, includedRanges: [], content: null }
  const { lines, endsWithLf } = patchText(text)
  // Editor rows: a terminal LF (or an empty file) leaves one final empty row, still addressable (it reads as '').
  const totalLines = lines.length + (endsWithLf || lines.length === 0 ? 1 : 0)
  const first = targetRanges[0]
  const focus = first ? { startLine: first.startLine, endLine: first.endLine ?? first.startLine } : {}
  if (text.length <= maxChars) {
    return {
      file: relFile, ...focus, totalLines, truncated: false,
      includedRanges: totalLines > 0 ? [[1, totalLines]] : [], content: text,
    }
  }

  const windows = (targetRanges.length > 0 ? targetRanges : [{ startLine: 1, endLine: totalLines }])
    .map((r): [number, number] => {
      const s = Math.max(1, Math.min(totalLines, r.startLine))
      const e = Math.max(s, Math.min(totalLines, r.endLine ?? r.startLine))
      return [Math.max(1, s - CONTEXT_WINDOW_PAD), Math.min(totalLines, e + CONTEXT_WINDOW_PAD)]
    })
    .sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const merged: Array<[number, number]> = []
  for (const [s, e] of windows) {
    const prev = merged[merged.length - 1]
    if (prev && s <= prev[1] + 1) prev[1] = Math.max(prev[1], e)
    else merged.push([s, e])
  }

  const out: string[] = [], included: Array<[number, number]> = []
  let usedChars = 0
  for (const [start, end] of merged) {
    // The header is costed at its widest (`start-end`); the emitted `start-last` is never longer.
    let cost = `--- lines ${start}-${end} of ${totalLines} ---`.length + 1
    const rows: string[] = []
    for (let ln = start; ln <= end; ln += 1) {
      const row = `${ln}: ${lines[ln - 1] ?? ''}`
      if (usedChars + cost + row.length + 1 > maxChars) break
      rows.push(row)
      cost += row.length + 1
    }
    if (rows.length === 0) break
    const last = start + rows.length - 1
    out.push(`--- lines ${start}-${last} of ${totalLines} ---`, ...rows)
    usedChars += cost
    included.push([start, last])
    if (last < end) break
  }
  return { file: relFile, ...focus, totalLines, truncated: true, includedRanges: included, content: out.join('\n') }
}

// ============================================================================
// Gate-6 Baseline Caller Selection & Per-Run Trial Lock
// ============================================================================

/**
 * Gate-6 benign baseline caller: the explicit caller authored with the finding (the replay spec's control request),
 * else the spec's recipe / declarative control step. Every candidate passes the same `buildSafeBaselineCandidate`
 * envelope (GET/HEAD only, grant read scope, CRLF / credential-header strip) and `controlArmOnly` custody (never a
 * probe arm or `authMutation` step); no candidate ⇒ `null` (fail closed).
 */
export function synthesizeGate6BaselineCaller(params: Gate6BaselineCallerParams): SynthesizedBaselineCaller | null {
  const defaultStatuses = params.explicitExpectStatus ?? [200, 201, 202, 204]
  const explicit = params.explicitBaselineCaller
  const fromExplicit = explicit
    ? controlArmOnly(params.replaySpec, buildSafeBaselineCandidate({
      origin: explicit.origin, method: explicit.method, pathAndQuery: explicit.pathAndQuery,
      persona: explicit.persona, headers: explicit.headers, grant: params.grant,
    }))
    : null
  if (fromExplicit) return { caller: fromExplicit, expectStatus: defaultStatuses, source: 'explicit' }

  const fromRecipe = synthesizeFromRecipe(params.replaySpec, params.grant)
  if (fromRecipe) return { caller: fromRecipe.caller, expectStatus: params.explicitExpectStatus ?? fromRecipe.expectStatus, source: 'recipe_control' }

  const fromSpec = synthesizeFromDeclarativeSpec(params.replaySpec, params.grant)
  return fromSpec ? { caller: fromSpec, expectStatus: defaultStatuses, source: 'spec_control' } : null
}

/** Gate-6 trials hold the per-run lab exclusivity lease from patch apply through rollback completion. */
const withGate6RunLock = <T>(runId: string, fn: () => Promise<T>): Promise<T> =>
  withLabExclusiveLease(runId, 'patch_trial', fn)

export const verifyCompositePatchRetestProofIntegrity = (proof: CompositePatchRetestProof): boolean =>
  hasValidCompositeProofDigest(proof)

/** `tok` occurs in `text` led by start/`/`/`=`/`?`/`&` and trailed by end/`/`/`&`/`?`/`#` (raw transcript wire form). */
function hasDelimitedToken(text: string, tok: string): boolean {
  for (let i = text.indexOf(tok); i !== -1; i = text.indexOf(tok, i + 1)) {
    const end = i + tok.length
    if ((i === 0 || '/=?&'.includes(text[i - 1]!)) && (end === text.length || '/&?#'.includes(text[end]!))) return true
    if (i === text.length) return false
  }
  return false
}

/**
 * Transcript path-token match: the raw delimited wire form (the historical contract, kept intact so no prior match
 * narrows) plus the WHATWG URL parse — percent-decoded path segments, their `=`-halves and joins, and decoded
 * search-param keys/values — so `/items/ent%2D42` binds the entity id `ent-42`.
 */
function pathHasToken(path: string, tok: string): boolean {
  if (hasDelimitedToken(path, tok)) return true
  if (!tok) return false
  const url = URL.parse(path, 'http://transcript.invalid')
  if (!url) return false
  const segments = url.pathname.split('/').map(decodeURIComponentSafe)
  if (hasDelimitedToken(segments.join('/'), tok) || segments.some(s => s.split('=').includes(tok))) return true
  for (const [key, value] of url.searchParams) if (key === tok || value === tok) return true
  return false
}

function entryHasToken(e: HostTranscriptEntry, tok: string, withHdrs: boolean): boolean {
  if (e.entityId === tok || e.correlationIds?.includes(tok) || (withHdrs && e.carrierText?.includes(tok))) return true
  const path = e.step.pathAndQuery ?? e.step.route ?? ''
  if (path && pathHasToken(path, tok)) return true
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
