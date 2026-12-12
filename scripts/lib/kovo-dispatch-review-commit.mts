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
 *   1. skips the commit when the range checker (`check-kernel-review.ts --base <base>`) already passes AND no
 *      branch-local `Post-review: pending <id>` in `<base>..HEAD` is still open (a reviewer that committed its own
 *      valid `Reviewed-by:` trailer stays untouched);
 *   2. fails closed on ANY uncommitted path in the branch worktree (a pool-node session would have lost it, so the
 *      dispatcher host never accepts what a remote placement could not deliver: mode parity);
 *   3. validates the committed `tests/parity/corpus/<id>.json` (`id`, `"side": "fp"`, `expected.confirmed === false`)
 *      and `tests/parity/pin-signatures/<id>.json` (`{ id, signature }`);
 *   4. adds one trailer-only commit `Reviewed-by: <model> <id>` / `Author-model: <model>` / the branch's `Fixes:` /
 *      one `Closes-post-review: <id>` per branch-local open post-review (`branchLocalOpenPostReviews`: ONLY IDs
 *      registered inside `<base>..HEAD`, never a pre-existing open ID on the base). When the range checker already
 *      passed (the reviewer's own `Reviewed-by:` omitted the closure), a reviewer commit carrying the verdict's
 *      exact `Reviewed-by:` must be a strict descendant of every open pending commit, else it fails closed;
 *   5. re-runs the range checker, which must exit 0, and re-reads the range: no branch-local ID may stay open.
 * A `reject` verdict is returned to the caller's existing bounded auto-revise / reject flow and never commits.
 */
import type { SpawnSyncOptions } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import {
  isRejectingFpCase,
  parseClosesPostReviewTrailers,
  parsePostReviewPendingTrailers,
} from './kernel-post-review.ts'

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
  | {
      readonly kind: 'committed'
      readonly sha: string
      /** Branch-local `Post-review: pending` IDs this commit closes (`Closes-post-review:`). */
      readonly closedPostReviews: readonly string[]
    }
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
  /**
   * argv of the range gate (`[node, 'scripts/check-kernel-review.ts', '--base', base]`), run in `worktree`; its
   * `--base <ref>` is also the range `branchLocalOpenPostReviews` scans (one base, no second field to drift).
   */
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

/** The git seam of the branch worktree (also the reviewer-prompt caller's input). */
export type WorktreeGit = Pick<ReviewCommitInput, 'worktree' | 'spawnSync' | 'env'>

function git(c: WorktreeGit, args: readonly string[]): SpawnResult {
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

/** A branch-local `Post-review: pending <id>` obligation and the commit that registered it. */
export type BranchPostReview = { readonly id: string; readonly pendingSha: string }

/** `a` is a strict ancestor of `b`; a string when git cannot answer (callers fail closed). */
function isStrictAncestor(c: WorktreeGit, a: string, b: string): boolean | string {
  if (a === b) return false
  const r = git(c, ['merge-base', '--is-ancestor', a, b])
  if (r.status === 0 || r.status === 1) return r.status === 0
  return `git merge-base --is-ancestor ${a.slice(0, 12)} ${b.slice(0, 12)} exit=${r.status}: ${tail(r)}`
}

/** Per-commit `<key>:` trailer values of `<range>` (log order), or the failure string. */
function rangeTrailers(c: WorktreeGit, range: string, key: string) {
  const r = git(c, ['log', ...COMMIT_BODY_LOG_ARGS, range])
  if (r.status !== 0) return `git log ${range} exit=${r.status}: ${tail(r)}`
  return parseCommitTrailerLog(text(r.stdout), key) ?? `cannot parse the commit log of ${range}`
}

/** Re-renders trailer values as one trailer paragraph for the shared `kernel-post-review.ts` parsers. */
const asTrailers = (key: string, values: readonly string[]) =>
  values.map(v => `${key}: ${v}`).join('\n')

/**
 * `Post-review: pending <id>` obligations registered INSIDE `<baseRef>..HEAD` with no closing commit in that range
 * (a commit carrying `Closes-post-review: <id>` + a `Reviewed-by:` that is not a strict ancestor of the pending
 * commit, mirroring `check-kernel-review.ts --fail-on-pending`). Open IDs at `baseRef` are out of range by
 * construction and never returned. A string when git cannot answer (fail closed).
 */
export function branchLocalOpenPostReviews(
  c: WorktreeGit,
  baseRef: string,
): BranchPostReview[] | string {
  const range = `${baseRef}..HEAD`
  const pending = rangeTrailers(c, range, 'Post-review')
  if (typeof pending === 'string') return pending
  const closes = rangeTrailers(c, range, 'Closes-post-review')
  if (typeof closes === 'string') return closes
  const reviewed = rangeTrailers(c, range, 'Reviewed-by')
  if (typeof reviewed === 'string') return reviewed
  const reviewedShas = new Set(reviewed.filter(r => r.values.length > 0).map(r => r.sha))
  const closers = closes
    .filter(k => reviewedShas.has(k.sha))
    .map(k => ({
      sha: k.sha,
      ids: parseClosesPostReviewTrailers(asTrailers('Closes-post-review', k.values)).ids,
    }))
  const open: BranchPostReview[] = []
  for (const p of pending) {
    for (const id of parsePostReviewPendingTrailers(asTrailers('Post-review', p.values)).pending) {
      let closed = false
      for (const k of closers.filter(k => k.ids.includes(id))) {
        const before = isStrictAncestor(c, k.sha, p.sha)
        if (typeof before === 'string') return before
        if (!before) closed = true
      }
      if (!closed) open.push({ id, pendingSha: p.sha })
    }
  }
  return open
}

/**
 * The reviewer prompt section naming every branch-local open post-review ('' when none): the reviewer reviews
 * those commits inside the full range and closes exactly those IDs on `pass`.
 */
export function postReviewClosePromptSection(
  open: readonly BranchPostReview[],
  baseRef: string,
): string {
  if (open.length === 0) return ''
  const ids = [...new Set(open.map(p => p.id))]
  return [
    '## Branch-local open post-reviews (close them on `pass`)',
    `Commit(s) in \`${baseRef}..HEAD\` register \`Post-review: pending <id>\` obligations; the`,
    '`check-kernel-review.ts --fail-on-pending` gate fails the job until each one closes:',
    ...open.map(
      p =>
        `  - \`${p.id}\` (pending commit \`${p.pendingSha.slice(0, 12)}\`): review it in the range.`,
    ),
    'On `pass`, your `Reviewed-by:` commit (or the host commit) carries, in the SAME trailer paragraph:',
    ...ids.map(id => `   \`Closes-post-review: ${id}\``),
    `Close ONLY these IDs: obligations already open at \`${baseRef}\` are not part of this review.`,
    '',
  ].join('\n')
}

/**
 * When the range gate already passed: the reviewer commits carrying the verdict's exact `Reviewed-by:` must
 * include one that strictly descends from every open pending commit (null), else the failure. No such commit
 * (e.g. an optimistic `Post-review:`-only pass) leaves the normal host commit of the validated verdict.
 */
function reviewerTrailerCoverageProblem(
  c: ReviewCommitInput,
  baseRef: string,
  open: readonly BranchPostReview[],
): string | null {
  const reviewed = rangeTrailers(c, `${baseRef}..HEAD`, 'Reviewed-by')
  if (typeof reviewed === 'string') return reviewed
  const exact = `${c.reviewerModel} ${c.verdict.bypassCaseId}`
  const own = reviewed.filter(r => r.values.some(v => v.replace(/\s+/g, ' ') === exact))
  if (own.length === 0) return null
  for (const r of own) {
    let covers = true
    for (const p of open) {
      const after = isStrictAncestor(c, p.pendingSha, r.sha)
      if (typeof after === 'string') return after
      covers &&= after
    }
    if (covers) return null
  }
  const shas = own.map(r => r.sha.slice(0, 12)).join(',')
  return `reviewer commit(s) ${shas} with "Reviewed-by: ${exact}" do not strictly descend from every open pending commit`
}

/** The host commit message: one trailer paragraph (a blank line would hide trailers from `%(trailers)`). */
export function buildReviewCommitMessage(c: {
  verdict: { bypassCaseId: string; summary: string }
  reviewerModel: string
  fixesTrailers: readonly string[]
  closesPostReviews: readonly string[]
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
    ...c.closesPostReviews.map(id => `Closes-post-review: ${id}`),
    '',
  ].join('\n')
}

/** Validate a `pass` verdict + the committed pin, then add the exact `Reviewed-by:` trailer commit (see header). */
export function commitReviewVerdict(c: ReviewCommitInput): ReviewCommitOutcome {
  const failed = (detail: string): ReviewCommitOutcome => ({ kind: 'failed', detail })
  const gatePassed = runInWorktree(c, c.baseGate).status === 0
  const baseAt = c.baseGate.indexOf('--base')
  const baseRef = baseAt >= 0 ? c.baseGate[baseAt + 1] : undefined
  if (!baseRef) return failed(`range gate argv carries no --base <ref>: ${c.baseGate.join(' ')}`)
  const open = branchLocalOpenPostReviews(c, baseRef)
  if (typeof open === 'string') return failed(`branch-local post-review scan: ${open}`)
  if (gatePassed && open.length === 0) return { kind: 'already-reviewed' }
  const dirty = dirtyPaths(c)
  if (!dirty) return failed('git status failed in the branch worktree')
  if (dirty.length)
    return failed(
      `uncommitted path(s) ${dirty.join(',')}: commit the pin yourself (a pool-node session returns only commits)`,
    )
  const id = c.verdict.bypassCaseId
  const pinProblem = bypassCasePinProblem(c.worktree, id)
  if (pinProblem) return failed(pinProblem)
  if (gatePassed) {
    const coverage = reviewerTrailerCoverageProblem(c, baseRef, open)
    if (coverage) return failed(coverage)
  }
  const closesPostReviews = [...new Set(open.map(p => p.id))]
  const message = buildReviewCommitMessage({ ...c, closesPostReviews })
  const commit = git(c, ['commit', '-q', '--allow-empty', '-m', message])
  if (commit.status !== 0) return failed(`git commit exit=${commit.status}: ${tail(commit)}`)
  const sha = text(git(c, ['rev-parse', 'HEAD']).stdout).trim()
  const gate = runInWorktree(c, c.baseGate)
  if (gate.status !== 0)
    return failed(
      `${c.baseGate.slice(1).join(' ')} exit=${gate.status} after host commit: ${tail(gate)}`,
    )
  const still = branchLocalOpenPostReviews(c, baseRef)
  if (typeof still === 'string' || still.length)
    return failed(
      `branch-local post-review(s) still open after host commit: ${JSON.stringify(still)}`,
    )
  return { kind: 'committed', sha, closedPostReviews: closesPostReviews }
}
