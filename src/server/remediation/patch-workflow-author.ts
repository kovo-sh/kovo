/**
 * Tool-equipped Patch Author (`RETIRE-PATCH-REVIEWER: a`). There is no separate reviewer stage: the author reasons with
 * universal tools (`read`, `rg`, `exec` = `kovo.repoExec`) and is repaired from REAL host gate failures (Gate-1
 * applicability / syntax / repo tests, Gate-6 retest + before/after baseline replay) that `propose(feedback)` feeds back.
 *
 * Memory is verbatim: every author turn, tool result, and gate feedback is appended after the fixed initial prompt (the
 * prompt prefix never changes). The session ends on a give-up, an immediately repeated reply or a repeated diff (structural
 * no-progress), the abort signal, or the registered wall-clock ceiling (`PATCH_AUTHOR_BUDGETS`); LLM spend is bounded by
 * the run budget.
 */
import { PATCH_AUTHOR_BUDGETS } from '../core/budgets/run-safety-budgets-patch-author.ts'
import { extractJsonBlock, makeFreshProviderCall } from './patch-workflow-generate.ts'
import {
  authorToolRequestSchema,
  readRepoFileLines,
  runAuthorTool,
  type AuthorToolContext,
} from './patch-workflow-author-tools.ts'
import {
  buildUnifiedDiffFromSnippet,
  safeReadRepoFile,
  validateRepoPath,
  type RepoReadFailure,
} from './patch-workflow-git.ts'
import {
  admitRawRepoRelPath,
  authorOutputSchema,
  type CoverageInventoryEntry,
  type PatchAuthorOutput,
  type PatchCodeLocation,
  type PatchLlmCall,
  type PatchWorkflowParams,
  type RepoRelPath,
} from './patch-workflow-types.ts'
import { verifyPatchApplicability } from './patch-workflow-validate.ts'

export const PATCH_AUTHOR_WALL_CLOCK_EXHAUSTED_COUNTER =
  'remediation.patch_author.wall_clock_exhausted'

/** One author drafting the patch for a finding, repairable from host gate feedback. */
export interface PatchAuthorSession {
  /** False for an operator-supplied `candidatePatch` (nobody to repair it). */
  readonly repairable: boolean
  /** Why the session stopped producing patches (`null` while it can still propose). */
  readonly endReason: string | null
  /** Next authored patch (first call: initial draft; later calls: a repair given `feedback`), or `null` once ended. */
  propose(feedback?: string): Promise<PatchAuthorOutput | null>
}

const AUTHOR_SYSTEM_PROMPT = [
  'You are Kovo’s Patch Author. Produce a minimal, repository-native security patch that closes the confirmed vulnerability WITHOUT breaking legitimate callers.',
  'Each reply is STRICT JSON, exactly ONE of:',
  '- a tool request: {"tool":"read","file","startLine?","endLine?"} | {"tool":"rg","pattern","glob?"} | {"tool":"exec","command"}',
  '  (`exec` runs one shell command offline at the repo root on a throwaway copy with your latest proposed diff applied).',
  '- a patch: { coverageInventory, fixBefore, fixAfter, diff, codeLocations, rationale, testCommand? }',
  '- {"giveUp": "<why no safe patch exists>"}',
  'Patch rules: coverageInventory lists the primary sink and every sibling route/handler/writer sharing the broken invariant;',
  '`fixBefore` is verbatim from the cited file; `diff` is a valid unified diff (`--- a/<file>`, `+++ b/<file>`, `@@ ... @@`);',
  '`testCommand` runs the repository’s own build/tests for the patched code. Never add secrets or block legitimate callers.',
  'The host then checks the patch for real (applicability, syntax, your testCommand, and — when a lab exists — a dynamic exploit',
  'retest plus a before/after benign baseline caller replay) and returns any failure to you verbatim for repair.',
].join('\n')

type AuthorReply =
  | { kind: 'tool'; request: ReturnType<typeof authorToolRequestSchema.parse> }
  | { kind: 'give_up'; reason: string }
  | { kind: 'patch'; patch: ReturnType<typeof authorOutputSchema.parse> }

function parseAuthorReply(raw: string): AuthorReply {
  const json = extractJsonBlock(raw)
  if (json && typeof json === 'object' && 'tool' in json) {
    return { kind: 'tool', request: authorToolRequestSchema.parse(json) }
  }
  if (json && typeof json === 'object' && 'giveUp' in json) {
    return { kind: 'give_up', reason: String((json as { giveUp: unknown }).giveUp) }
  }
  return { kind: 'patch', patch: authorOutputSchema.parse(json) }
}

function initialUserPrompt(params: PatchWorkflowParams, repoRoot: string): string {
  const locsByFile = new Map<RepoRelPath, Array<{ startLine: number; endLine: number }>>()
  const refusedFiles: Array<{ file: string; reason: string }> = []
  for (const loc of params.finding.codeLocations ?? []) {
    const admission = admitRawRepoRelPath(loc.file)
    if (admission.kind === 'refused') {
      refusedFiles.push({ file: admission.raw, reason: admission.reason })
      continue
    }
    const cited = locsByFile.get(admission.path) ?? []
    cited.push({ startLine: loc.startLine, endLine: loc.endLine })
    locsByFile.set(admission.path, cited)
  }
  // The whole cited file; one past the registered inline ceiling is cited by its exact lines instead (never a blind head).
  const files = [...locsByFile].flatMap(([file, citedLines]): object[] => {
    const withoutText = (error: RepoReadFailure): object => ({
      file,
      citedLines,
      content: null,
      ...(error === 'unreadable' ? { error } : {}),
    })
    const whole = readRepoFileLines({ repoRoot }, file)
    if (!whole.ok) return [withoutText(whole.error)]
    if (!whole.value.truncated) return [{ ...whole.value, citedLines }]
    const ctx = { repoRoot, ...(params.onCounter ? { onCounter: params.onCounter } : {}) }
    return citedLines.map(range => {
      const cited = readRepoFileLines(ctx, file, range)
      return cited.ok ? cited.value : withoutText(cited.error)
    })
  })
  const { finding } = params
  return JSON.stringify(
    {
      repo: params.repo,
      finding: {
        id: finding.id,
        title: finding.title,
        cwe: finding.cwe,
        category: finding.category,
        severity: finding.severity,
        origin: finding.origin,
        reason: finding.reason,
        impact: finding.impact,
        remediation: finding.remediation,
      },
      files,
      ...(refusedFiles.length > 0 ? { refusedFiles } : {}),
    },
    null,
    2,
  )
}

/** Fill a missing diff from `fixBefore`/`fixAfter` and run the host applicability / syntax / repo-test check. */
async function finalizeAuthoredPatch(
  params: PatchWorkflowParams,
  repoRoot: string,
  draft: {
    codeLocations: PatchCodeLocation[]
    coverageInventory: CoverageInventoryEntry[]
    fixBefore: string
    fixAfter: string
    diff: string
    rationale: string
    testCommand?: string
  },
): Promise<PatchAuthorOutput> {
  let { diff } = draft
  const primary = draft.codeLocations[0]
  // A refused primary path synthesizes nothing; `verifyPatchApplicability` returns the refusal to the author.
  const primaryAdmission = primary ? admitRawRepoRelPath(primary.file) : null
  if (!diff && primary && primaryAdmission?.kind === 'admitted' && draft.fixBefore) {
    const content = safeReadRepoFile(repoRoot, primaryAdmission.path)
    // An absent or non-regular cited file synthesizes nothing either: `verifyPatchApplicability` names it.
    if (!content.ok && content.error === 'unreadable')
      throw new Error(`Referenced file ${primaryAdmission.path} could not be read.`)
    if (content.ok) {
      diff = buildUnifiedDiffFromSnippet(
        primaryAdmission.path,
        content.value,
        draft.fixBefore,
        draft.fixAfter,
      ).diff
    }
  }
  const check = await verifyPatchApplicability({
    repoRoot,
    repo: params.repo,
    diff,
    fixBefore: draft.fixBefore,
    fixAfter: draft.fixAfter,
    codeLocations: draft.codeLocations,
    ...(params.backend !== undefined ? { backend: params.backend } : {}),
    ...(params.signal !== undefined ? { signal: params.signal } : {}),
    ...(draft.testCommand ? { testCommand: draft.testCommand } : {}),
    registryPolicy: params.registryPolicy,
    ...(params.onCounter ? { onCounter: params.onCounter } : {}),
  })
  return {
    repo: params.repo,
    coverageInventory: draft.coverageInventory,
    fixBefore: draft.fixBefore,
    fixAfter: draft.fixAfter,
    diff,
    codeLocations: draft.codeLocations,
    rationale: draft.rationale,
    ...(draft.testCommand ? { testCommand: draft.testCommand } : {}),
    syntaxCheck: check.syntaxCheck,
    applicability: check,
  }
}

function candidateSession(params: PatchWorkflowParams, repoRoot: string): PatchAuthorSession {
  const candidate = params.candidatePatch!
  let used = false
  const session = {
    repairable: false,
    endReason: null as string | null,
    async propose(): Promise<PatchAuthorOutput | null> {
      if (used) {
        session.endReason = 'operator candidate patch is not repairable'
        return null
      }
      used = true
      const codeLocations = (
        candidate.codeLocations?.length
          ? candidate.codeLocations
          : (params.finding.codeLocations ?? [])
      ).map(loc => ({ ...loc, repo: loc.repo || params.repo }))
      return finalizeAuthoredPatch(params, repoRoot, {
        codeLocations,
        coverageInventory: candidate.coverageInventory?.length
          ? candidate.coverageInventory
          : codeLocations.map(loc => ({
              file: loc.file,
              line: loc.startLine,
              symbol: loc.label || 'primary_handler',
              role: 'primary_sink' as const,
              coveredByPatch: true,
              notes: 'Primary vulnerable code location.',
            })),
        fixBefore: candidate.fixBefore ?? '',
        fixAfter: candidate.fixAfter ?? '',
        diff: candidate.diff ?? '',
        rationale: candidate.rationale || `Minimal patch for ${params.finding.title}.`,
        ...(candidate.testCommand ? { testCommand: candidate.testCommand } : {}),
      })
    },
  }
  return session
}

/** Structured host feedback for an author step that threw (never erased; the author repairs from it). */
function authorHostError(
  code: 'tool_failed' | 'patch_unbuildable',
  step: string,
  err: unknown,
): string {
  const error = err instanceof Error ? err.message : String(err)
  return `HOST ERROR:\n${JSON.stringify({ code, step, error })}`
}

function llmSession(
  params: PatchWorkflowParams,
  repoRoot: string,
  call: PatchLlmCall,
): PatchAuthorSession {
  const prefix = initialUserPrompt(params, repoRoot)
  const transcript: string[] = []
  const seenDiffs = new Set<string>()
  const deadline = Date.now() + PATCH_AUTHOR_BUDGETS.loopWallClockMs
  let latestDiff = ''
  let lastRaw: string | null = null
  const toolCtx: AuthorToolContext = {
    repoRoot,
    currentDiff: () => latestDiff,
    image: params.backend?.workerImage ?? '',
    registryPolicy: params.registryPolicy,
    ...(params.signal ? { signal: params.signal } : {}),
    ...(params.onCounter ? { onCounter: params.onCounter } : {}),
  }
  const session = {
    repairable: true,
    endReason: null as string | null,
    async propose(feedback?: string): Promise<PatchAuthorOutput | null> {
      if (session.endReason !== null) return null
      if (feedback) transcript.push(`HOST GATE FEEDBACK (repair the patch):\n${feedback}`)
      const end = (reason: string): null => {
        session.endReason = reason
        return null
      }
      for (;;) {
        params.signal?.throwIfAborted()
        if (Date.now() > deadline) {
          params.onCounter?.(PATCH_AUTHOR_WALL_CLOCK_EXHAUSTED_COUNTER)
          return end('patch author wall-clock ceiling exhausted')
        }
        const raw = await call({
          systemPrompt: AUTHOR_SYSTEM_PROMPT,
          userPrompt: [prefix, ...transcript].join('\n\n'),
        })
        transcript.push(`AUTHOR:\n${raw}`)
        if (raw === lastRaw) return end('author repeated its previous reply (no progress)')
        lastRaw = raw
        let reply: AuthorReply
        try {
          reply = parseAuthorReply(raw)
        } catch (err) {
          transcript.push(
            `HOST: reply rejected (${err instanceof Error ? err.message : String(err)}).`,
          )
          continue
        }
        if (reply.kind === 'give_up') return end(`author gave up: ${reply.reason}`)
        if (reply.kind === 'tool') {
          try {
            transcript.push(`TOOL RESULT:\n${await runAuthorTool(toolCtx, reply.request)}`)
          } catch (err) {
            params.signal?.throwIfAborted()
            transcript.push(authorHostError('tool_failed', reply.request.tool, err))
          }
          continue
        }
        const p = reply.patch
        let authored: PatchAuthorOutput
        try {
          authored = await finalizeAuthoredPatch(params, repoRoot, {
            codeLocations: p.codeLocations.map(l => ({ ...l, repo: l.repo || params.repo })),
            coverageInventory: p.coverageInventory,
            fixBefore: p.fixBefore,
            fixAfter: p.fixAfter,
            diff: p.diff ?? '',
            rationale: p.rationale,
            ...(p.testCommand ? { testCommand: p.testCommand } : {}),
          })
        } catch (err) {
          // e.g. `fixBefore snippet not found verbatim`: the draft never reached the host gates, so the author repairs
          // it in-session and the caller's earlier evaluated attempt stays intact.
          params.signal?.throwIfAborted()
          transcript.push(authorHostError('patch_unbuildable', 'patch', err))
          continue
        }
        if (seenDiffs.has(authored.diff))
          return end('author re-proposed an already-tested diff (no progress)')
        seenDiffs.add(authored.diff)
        latestDiff = authored.diff
        return authored
      }
    },
  }
  return session
}

export function createPatchAuthorSession(params: PatchWorkflowParams): PatchAuthorSession {
  const repoRoot = validateRepoPath(params.reposDir, params.repo)
  if (
    params.candidatePatch?.diff ||
    (params.candidatePatch?.fixBefore && params.candidatePatch.fixAfter !== undefined)
  ) {
    return candidateSession(params, repoRoot)
  }
  const call =
    params.authorLlmCall ??
    (params.modelProfiles?.length
      ? makeFreshProviderCall(params.modelProfiles, 'patch-author', {
          runId: params.runId,
          ...(params.signal !== undefined ? { signal: params.signal } : {}),
          ...(params.secrets !== undefined ? { secrets: params.secrets } : {}),
          spend: params.spend,
        })
      : undefined)
  if (!call) {
    throw new Error(
      'Patch author requires either candidatePatch, authorLlmCall, or configured modelProfiles.',
    )
  }
  return llmSession(params, repoRoot, call)
}
