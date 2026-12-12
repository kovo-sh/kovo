/**
 * Host-owned R3-05 review commit (`TURN-KILLER-SYSTEMIC-BC: a`): the independent kernel reviewer owns the JUDGMENT,
 * the host owns the trailer bookkeeping. A reviewer session may run on a pool node (POST-JOB-PLACEMENT), which hands
 * back ONLY the session's commits (bundle pull-back) and its stdout (the remote stdout frame): any uncommitted file
 * dies with the remote worktree. So the protocol uses only those two channels on BOTH placements:
 *   - the reviewer COMMITS its rejecting FP corpus pin + pin signature (and any regenerated manifest) itself, each
 *     commit carrying its `Author-model:` trailer;
 *   - its final message carries ONE structured verdict line (`reviewVerdictFromStdout`):
 *     `KERNEL_REVIEW_VERDICT {"verdict":"pass"|"reject","bypassCaseId":string,"summary":string,"counterexample"?:string}`.
 * On `pass`, `commitReviewVerdict` deterministically:
 *   1. skips the commit when the range checker (`check-kernel-review.ts --base <base>`) already passes (a reviewer
 *      that committed its own valid `Reviewed-by:` trailer stays untouched);
 *   2. fails closed on ANY uncommitted path in the branch worktree (a pool-node session would have lost it, so the
 *      dispatcher host never accepts what a remote placement could not deliver: mode parity);
 *   3. validates the committed `tests/parity/corpus/<id>.json` (`id`, `"side": "fp"`, `expected.confirmed === false`)
 *      and `tests/parity/pin-signatures/<id>.json` (`{ id, signature }`);
 *   4. adds one trailer-only commit `Reviewed-by: <model> <id>` / `Author-model: <model>` / the branch's `Fixes:`;
 *   5. re-runs the range checker, which must exit 0.
 * A `reject` verdict is returned to the caller's existing bounded auto-revise / reject flow and never commits.
 */
import type { SpawnSyncOptions } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isRejectingFpCase } from './kernel-post-review.ts'

/** The verdict line marker in the reviewer's final message (single-line JSON follows it). */
export const REVIEW_VERDICT_MARKER = 'KERNEL_REVIEW_VERDICT'
export const CORPUS_DIR_REL = 'tests/parity/corpus'
export const PIN_SIGNATURES_DIR_REL = 'tests/parity/pin-signatures'
/** Case ids name files under the corpus dirs: one path segment, no traversal. */
const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

export type ReviewVerdict =
  | { readonly verdict: 'pass'; readonly bypassCaseId: string; readonly summary: string }
  | {
      readonly verdict: 'reject'
      readonly bypassCaseId: string
      readonly summary: string
      readonly counterexample: string | null
    }

export type SessionVerdict =
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly detail: string }
  | { readonly kind: 'verdict'; readonly verdict: ReviewVerdict }

export type ReviewCommitOutcome =
  | { readonly kind: 'already-reviewed' }
  | { readonly kind: 'committed'; readonly sha: string }
  | { readonly kind: 'failed'; readonly detail: string }

type SpawnResult = {
  status: number | null
  stdout?: string | Buffer | null
  stderr?: string | Buffer | null
}
export type SpawnFn = (cmd: string, args: readonly string[], opts: SpawnSyncOptions) => SpawnResult

export interface ReviewCommitInput {
  readonly worktree: string
  readonly verdict: Extract<ReviewVerdict, { verdict: 'pass' }>
  readonly reviewerModel: string
  /** The branch's `Fixes:` trailer values, carried verbatim (fix provenance). */
  readonly fixesTrailers: readonly string[]
  /** argv of the range gate (`[node, 'scripts/check-kernel-review.ts', '--base', base]`), run in `worktree`. */
  readonly baseGate: readonly string[]
  readonly spawnSync: SpawnFn
  readonly env: NodeJS.ProcessEnv
}

const text = (v: string | Buffer | null | undefined) => (v == null ? '' : String(v))
const tail = (r: SpawnResult) =>
  `${text(r.stdout)}\n${text(r.stderr)}`.trim().split('\n').slice(-8).join(' | ').slice(0, 600)

/** Strict verdict schema: unknown verdicts, missing ids / summaries, or a path-like id are invalid. */
export function parseReviewVerdict(raw: string): ReviewVerdict | string {
  let doc: unknown
  try {
    doc = JSON.parse(raw)
  } catch (err) {
    return `unparseable JSON (${(err as Error).message})`
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return 'not a JSON object'
  const { verdict, bypassCaseId, summary, counterexample } = doc as Record<string, unknown>
  if (verdict !== 'pass' && verdict !== 'reject') return `verdict must be "pass" | "reject"`
  if (typeof summary !== 'string' || !summary.trim()) return 'summary must be a non-empty string'
  if (counterexample !== undefined && typeof counterexample !== 'string')
    return 'counterexample must be a string when present'
  if (typeof bypassCaseId !== 'string' || !CASE_ID_RE.test(bypassCaseId))
    return 'bypassCaseId must be a corpus case id ([A-Za-z0-9][A-Za-z0-9._-]*)'
  if (verdict === 'pass') return { verdict, bypassCaseId, summary }
  return { verdict, bypassCaseId, summary, counterexample: counterexample ?? null }
}

/**
 * The verdict line of a session's stdout (identical for a local run and a pool-node run's decoded stdout frame):
 * the LAST line whose trimmed start is `REVIEW_VERDICT_MARKER` + whitespace; `absent` when none, `invalid` (fail
 * closed) when its JSON or fields are malformed.
 */
export function reviewVerdictFromStdout(stdout: unknown): SessionVerdict {
  const lines = (stdout == null ? '' : String(stdout)).split('\n').map(l => l.trim())
  const at = REVIEW_VERDICT_MARKER.length
  const line = lines.findLast(l => l.startsWith(REVIEW_VERDICT_MARKER) && /\s/.test(l.charAt(at)))
  if (line === undefined) return { kind: 'absent' }
  const parsed = parseReviewVerdict(line.slice(at).trim())
  return typeof parsed === 'string'
    ? { kind: 'invalid', detail: `${REVIEW_VERDICT_MARKER} line: ${parsed}` }
    : { kind: 'verdict', verdict: parsed }
}

/** The structured rejection text the caller's auto-revise flow forwards (marker line first). */
export function reviewVerdictRejectionText(
  marker: string,
  v: Extract<ReviewVerdict, { verdict: 'reject' }>,
): string {
  const lines = [marker, `summary: ${v.summary.trim()}`, `bypass case: ${v.bypassCaseId}`]
  if (v.counterexample?.trim()) lines.push(`counterexample: ${v.counterexample.trim()}`)
  return lines.join('\n')
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return undefined // missing / unreadable / malformed: the caller fails closed on `undefined`
  }
}

/** null when the corpus pin + pin signature for `id` are valid in the worktree, else the failure. */
export function bypassCasePinProblem(worktree: string, id: string): string | null {
  const corpusRel = `${CORPUS_DIR_REL}/${id}.json`
  const corpus = readJson(join(worktree, corpusRel)) as { id?: unknown } | undefined
  if (corpus === undefined) return `missing or unparseable corpus pin ${corpusRel}`
  if (corpus?.id !== id) return `${corpusRel}: "id" must be "${id}"`
  if (!isRejectingFpCase(corpus))
    return `${corpusRel}: must be a rejecting case ("side": "fp", "expected": { "confirmed": false })`
  const sigRel = `${PIN_SIGNATURES_DIR_REL}/${id}.json`
  const sig = readJson(join(worktree, sigRel)) as { id?: unknown; signature?: unknown } | undefined
  if (sig === undefined) return `missing or unparseable pin signature ${sigRel}`
  if (sig?.id !== id || typeof sig.signature !== 'string' || !sig.signature.trim())
    return `${sigRel}: must be { "id": "${id}", "signature": "<non-empty>" }`
  return null
}

/** Dirty + untracked paths (`git status -z`); null when git fails. */
function dirtyPaths(c: ReviewCommitInput): string[] | null {
  const r = git(c, ['status', '--porcelain=v1', '-z', '--untracked-files=all'])
  if (r.status !== 0) return null
  const out: string[] = []
  const recs = text(r.stdout).split('\0')
  for (let i = 0; i < recs.length; i++) {
    const rec = recs[i]!
    if (rec.length < 4) continue
    out.push(rec.slice(3))
    if (rec[0] === 'R' || rec[0] === 'C') out.push(recs[++i] ?? '') // rename/copy source path follows
  }
  return [...new Set(out.filter(Boolean))].sort()
}

function git(c: ReviewCommitInput, args: readonly string[]): SpawnResult {
  return c.spawnSync('git', ['-C', c.worktree, ...args], {
    env: c.env,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
}

function runInWorktree(c: ReviewCommitInput, argv: readonly string[]): SpawnResult {
  return c.spawnSync(argv[0]!, argv.slice(1), {
    cwd: c.worktree,
    env: c.env,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
}

/** The host commit message: one trailer paragraph (a blank line would hide trailers from `%(trailers)`). */
export function buildReviewCommitMessage(c: {
  verdict: { bypassCaseId: string; summary: string }
  reviewerModel: string
  fixesTrailers: readonly string[]
}): string {
  const id = c.verdict.bypassCaseId
  const summary = c.verdict.summary.replace(/\s+/g, ' ').trim()
  return [
    `review: independent kernel review pin ${id}`,
    '',
    `Reviewer verdict: pass. ${summary}`,
    '',
    `Reviewed-by: ${c.reviewerModel} ${id}`,
    `Author-model: ${c.reviewerModel}`,
    ...c.fixesTrailers.map(v => `Fixes: ${v}`),
    '',
  ].join('\n')
}

/** Validate a `pass` verdict + the committed pin, then add the exact `Reviewed-by:` trailer commit (see header). */
export function commitReviewVerdict(c: ReviewCommitInput): ReviewCommitOutcome {
  const failed = (detail: string): ReviewCommitOutcome => ({ kind: 'failed', detail })
  if (runInWorktree(c, c.baseGate).status === 0) return { kind: 'already-reviewed' }
  const dirty = dirtyPaths(c)
  if (!dirty) return failed('git status failed in the branch worktree')
  if (dirty.length)
    return failed(
      `uncommitted path(s) ${dirty.join(',')}: commit the pin yourself (a pool-node session returns only commits)`,
    )
  const id = c.verdict.bypassCaseId
  const pinProblem = bypassCasePinProblem(c.worktree, id)
  if (pinProblem) return failed(pinProblem)
  const commit = git(c, ['commit', '-q', '--allow-empty', '-m', buildReviewCommitMessage(c)])
  if (commit.status !== 0) return failed(`git commit exit=${commit.status}: ${tail(commit)}`)
  const sha = text(git(c, ['rev-parse', 'HEAD']).stdout).trim()
  const gate = runInWorktree(c, c.baseGate)
  if (gate.status !== 0)
    return failed(
      `${c.baseGate.slice(1).join(' ')} exit=${gate.status} after host commit: ${tail(gate)}`,
    )
  return { kind: 'committed', sha }
}
