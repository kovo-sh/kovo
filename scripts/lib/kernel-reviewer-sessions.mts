/**
 * Host-custody ledger of passed independent R3-05 reviewer sessions (`<state>/kernel-reviewer-sessions.jsonl`).
 *
 * One record `{ branch, from, to }` per reviewer pass the HOST ran (kovo-dispatch-kernel-review-pass.mts `runReviewPass`):
 * `from` is the branch head the host read before spawning the reviewer (the implement head, or the auto-revise head),
 * `to` the head after the host's `Reviewed-by:` trailer commit and the kernel gates passed. The landing gate's
 * reviewer/worker split (kovo-dispatch-dag-lease.mjs `reviewerOnlyFiles`) anchors on these ranges ONLY: a commit's own
 * `Author-model:` / `Reviewed-by:` trailers never make it a reviewer commit, so a worker that writes the sanctioned
 * `Author-model: <reviewer model>` trailer (Opus reviewing Opus is allowed) stays a worker.
 *
 * Fail closed: an unreadable ledger is reported (`kind: 'unreadable'`) and the gate admits nothing; a malformed line
 * grants nothing. Retention: past MAX_RETAINED_KERNEL_REVIEWER_SESSIONS lines a record append rewrites the ledger to
 * the newest records and logs `KERNEL_REVIEWER_SESSIONS_PRUNED` (a dropped session only re-applies the strict rule).
 * Hermetic: under `node --test` without an explicit `KOVO_STATE_DIR` nothing is read or written.
 *
 * Delta re-review (KERNEL-REFACTOR-SPEED: c): a `{ branch, from, to }` record is a `pass=full` session (the reviewer
 * audited the whole `merge-base..to` kernel lane: full, coverage follow-up and fresh re-review passes alike); a
 * `pass=delta` record adds `priorFullReviewHead`, `range = prior..to`, its audited delta `files` and `escalated: false`.
 * A delta is admitted only on a verified chain: `deltaReviewEligibility` (dispatcher) picks the newest recorded
 * `pass=full` session of the branch whose `to` is an ancestor of HEAD, with <= MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES
 * kernel-lane lines in `prior..HEAD`; `deltaSessionChainProblems` (check-kernel-review.ts `--delta-session`) re-verifies
 * a proposed delta record before the host appends it. A delta never anchors another delta (the next retry measures
 * the cumulative `prior..HEAD`); every gap fails closed to `pass=full`.
 *
 * Stale reviews (KERNEL-REVIEW-FIRST a): a review also goes stale when main behaviourally edits a kernel file the branch
 * imports (kernel-review-staleness.mts), even with the branch unchanged. Those files join the delta, and the delta record's
 * `main` names the main commit it read, so the same edits are never reviewed twice.
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { childVerdict, closeExit } from './merge-infra-verdict.mts'
import {
  MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES,
  type KernelDeltaLines,
} from './kernel-review-memo.mts'
import type { StaleImports } from './kernel-review-staleness.mts'

const KERNEL_REVIEWER_SESSIONS_FILE = 'kernel-reviewer-sessions.jsonl'
// kovo-cap: physical:KERNEL_REVIEWER_SESSIONS_RETAINED_RECORDS
const MAX_RETAINED_KERNEL_REVIEWER_SESSIONS = 256

type DeltaScope = {
  readonly pass: 'delta'
  readonly priorFullReviewHead: string
  readonly range: string
  readonly files: readonly string[]
  readonly escalated: false
  /** The main commit whose kernel edits this delta covered (null: a record from before stale-review deltas). */
  readonly main: string | null
}
/** The review scope of one passed session (`full` = the original `{ branch, from, to }` record shape). */
type ReviewerSessionScope = { readonly pass: 'full' } | DeltaScope

interface ReviewerSession {
  readonly branch: string
  readonly from: string
  readonly to: string
  readonly scope: ReviewerSessionScope
}
type FullReviewerSession = ReviewerSession & {
  readonly scope: Extract<ReviewerSessionScope, { pass: 'full' }>
}
type SessionEnds = {
  readonly branch: string
  readonly from: string | null
  readonly to: string | null
}
/** A full-branch pass records only its ends; a delta pass carries its scope. */
type ReviewerSessionAttempt = SessionEnds | (SessionEnds & { readonly scope: DeltaScope })

type ReviewerSessionsRead =
  | { readonly kind: 'ok'; readonly sessions: readonly ReviewerSession[] }
  | { readonly kind: 'unreadable'; readonly reason: string }

type Env = Record<string, string | undefined>
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

const hermetic = (env: Env): boolean => Boolean(env.NODE_TEST_CONTEXT && !env.KOVO_STATE_DIR)

function kernelReviewerSessionsPath(env: Env): string {
  return join(resolveKovoStateDir(env), KERNEL_REVIEWER_SESSIONS_FILE)
}

const isFileList = (x: unknown): x is string[] =>
  Array.isArray(x) && x.every(f => typeof f === 'string' && f.length > 0)

function parseScope(v: Record<string, unknown>, to: string): ReviewerSessionScope | null {
  const { pass, files, priorFullReviewHead: prior, range, escalated, main = null } = v
  if (pass === undefined) return { pass: 'full' }
  if (pass !== 'delta' || !isFileList(files) || escalated !== false) return null
  if (typeof prior !== 'string' || !SHA_RE.test(prior) || prior === to) return null
  if (range !== `${prior}..${to}`) return null
  if (main !== null && (typeof main !== 'string' || !SHA_RE.test(main))) return null
  return { pass, priorFullReviewHead: prior, range, files, escalated, main }
}

function parseSession(line: string): ReviewerSession | null {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    return null // a malformed line grants nothing
  }
  if (!v || typeof v !== 'object') return null
  const { branch, from, to } = v as Record<string, unknown>
  if (typeof branch !== 'string' || !branch) return null
  if (typeof from !== 'string' || !SHA_RE.test(from)) return null
  if (typeof to !== 'string' || !SHA_RE.test(to)) return null
  const scope = parseScope(v as Record<string, unknown>, to)
  return scope ? { branch, from, to, scope } : null
}

/** One ledger line for a session (`full` keeps the original `{ branch, from, to }` shape). */
function serializeSession(s: ReviewerSession): string {
  const { scope, ...range } = s
  return JSON.stringify(scope.pass === 'full' ? range : { ...range, ...scope })
}

/** Every well-formed recorded session (all branches); `unreadable` when the ledger exists but cannot be read. */
export function readReviewerSessions(env: Env): ReviewerSessionsRead {
  if (hermetic(env)) return { kind: 'ok', sessions: [] }
  const path = kernelReviewerSessionsPath(env)
  if (!existsSync(path)) return { kind: 'ok', sessions: [] }
  let raw: string
  try {
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    return { kind: 'unreadable', reason: `${path}: ${(err as Error).message}` }
  }
  const sessions: ReviewerSession[] = []
  for (const line of raw.split('\n')) {
    const s = line.trim() ? parseSession(line) : null
    if (s) sessions.push(s)
  }
  return { kind: 'ok', sessions }
}

/** The recorded sessions as a state file a checker elsewhere reads through `KOVO_STATE_DIR`; throws when unreadable. */
export function reviewerSessionsFile(env: Env): { readonly name: string; readonly text: string } {
  const read = readReviewerSessions(env)
  if (read.kind === 'unreadable') throw new Error(`reviewer sessions unreadable: ${read.reason}`)
  const text = read.sessions.map(s => `${serializeSession(s)}\n`).join('')
  return { name: KERNEL_REVIEWER_SESSIONS_FILE, text }
}

/** Append one passed reviewer session (host only); logs RECORDED / RECORD_FAILED / PRUNED through `say`. */
export function recordReviewerSession(
  env: Env,
  attempt: ReviewerSessionAttempt,
  say: (line: string) => void,
): void {
  if (hermetic(env)) return
  const tag = '[kovo-dispatch] KERNEL_REVIEWER_SESSION'
  const range = `${attempt.from?.slice(0, 12) ?? '?'}..${attempt.to?.slice(0, 12) ?? '?'}`
  const session = parseSession(reviewerSessionJson(attempt))
  if (!session)
    return say(
      `${tag}_RECORD_FAILED branch=${attempt.branch} range=${range} (head unresolved or malformed)`,
    )
  const path = kernelReviewerSessionsPath(env)
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    appendFileSync(path, `${serializeSession(session)}\n`, { mode: 0o600 })
  } catch (err) {
    return say(`${tag}_RECORD_FAILED branch=${session.branch} error=${(err as Error).message}`)
  }
  say(`${tag}_RECORDED branch=${session.branch} range=${range} pass=${session.scope.pass}`)
  pruneSessions(path, say)
}

function pruneSessions(path: string, say: (line: string) => void): void {
  let lines: string[]
  try {
    lines = readFileSync(path, 'utf8').split('\n').filter(Boolean)
  } catch (err) {
    return say(
      `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNE_FAILED error=${(err as Error).message}`,
    )
  }
  if (lines.length <= MAX_RETAINED_KERNEL_REVIEWER_SESSIONS) return
  const kept = lines.slice(-MAX_RETAINED_KERNEL_REVIEWER_SESSIONS)
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmp, kept.map(l => `${l}\n`).join(''), { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    return say(
      `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNE_FAILED error=${(err as Error).message}`,
    )
  }
  say(
    `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNED dropped=${lines.length - kept.length} ` +
      `retained=${kept.length} max=${MAX_RETAINED_KERNEL_REVIEWER_SESSIONS}`,
  )
}

/** Read-only git answers the delta chain needs; null = git failed (the caller fails closed). */
export interface ReviewChainGit {
  isAncestor(ancestor: string, descendant: string): boolean | null
  mergeBase(a: string, b: string): string | null
  changedFiles(from: string, to: string): readonly string[] | null
  /** Commit bodies (`%B`) of `from..to`. */
  bodies(from: string, to: string): string | null
}

type Spawn = typeof nodeSpawnSync
export function reviewChainGit(repoRoot: string, spawnSync: Spawn = nodeSpawnSync): ReviewChainGit {
  const git = <T,>(args: string[], parse: (code: number, stdout: string) => T | null): T | null => {
    const result = spawnSync('git', ['-C', repoRoot, ...args], {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    const exit = result.error
      ? { kind: 'spawn_error' as const, message: result.error.message }
      : closeExit(result.status, result.signal ?? null, '')
    const verdict = childVerdict(exit, `git ${args[0]}`, code =>
      parse(code, String(result.stdout ?? '')),
    )
    return verdict.kind === 'conclusive' ? verdict.value : null
  }
  const read = (args: string[]) => git(args, (code, stdout) => (code === 0 ? stdout : null))
  return {
    isAncestor: (a, d) =>
      git(['merge-base', '--is-ancestor', a, d], code =>
        code === 0 ? true : code === 1 ? false : null,
      ),
    mergeBase: (a, b) => read(['merge-base', a, b])?.trim() || null,
    changedFiles: (from, to) =>
      read(['diff', '--name-only', '--no-renames', '-z', from, to])?.split('\0').filter(Boolean) ??
      null,
    bodies: (from, to) => read(['log', '--format=%B', `${from}..${to}`]),
  }
}

type ChainCtx = {
  readonly git: ReviewChainGit
  /** The caller's authoritative kernel predicate (dispatcher: kernel lane; checker: its protected set). */
  readonly isKernel: (path: string) => boolean
  /** Kernel-lane lines changed in `from..to` (kernel-review-memo.mts `kernelDeltaLineCount`). */
  readonly kernelLines: (from: string, to: string) => KernelDeltaLines
}

const kernelChanged = (ctx: ChainCtx, from: string, to: string): string[] | null =>
  ctx.git.changedFiles(from, to)?.filter(ctx.isKernel).sort() ?? null

type FullAnchor = { readonly mergeBase: string; readonly files: readonly string[] }

/** The kernel files a full pass audited: `merge-base(base, prior)..prior`; a string = why it is unverifiable. */
function fullAnchor(ctx: ChainCtx, base: string, full: FullReviewerSession): FullAnchor | string {
  if (ctx.git.isAncestor(full.from, full.to) !== true)
    return `prior pass=full session ${full.from.slice(0, 12)}..${full.to.slice(0, 12)} is not a commit chain`
  const mergeBase = ctx.git.mergeBase(base, full.to)
  const files = mergeBase ? kernelChanged(ctx, mergeBase, full.to) : null
  if (!mergeBase || !files)
    return `cannot diff ${base}...${full.to.slice(0, 12)} for the prior full pass`
  return { mergeBase, files }
}

function deltaBudgetProblem(ctx: ChainCtx, prior: string, head: string): string | null {
  const lines = ctx.kernelLines(prior, head)
  if (!lines.ok) return lines.reason
  return lines.lines > MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES
    ? `delta changes ${lines.lines} kernel lines > ${MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES}`
    : null
}

const isFull = (s: ReviewerSession): s is FullReviewerSession => s.scope.pass === 'full'

/** The host review commits' `Reviewer verdict:` lines of the prior full pass (kovo-dispatch-review-commit.mts). */
function priorSummary(ctx: ChainCtx, anchor: FullAnchor, prior: string): string {
  const body = ctx.git.bodies(anchor.mergeBase, prior) ?? ''
  const verdicts = body.split('\n').filter(l => l.startsWith('Reviewer verdict: '))
  return verdicts.map(l => l.trim()).join(' / ')
}

export type DeltaReviewEligibility =
  | { readonly pass: 'full'; readonly reason: string }
  | {
      readonly pass: 'delta'
      readonly prior: FullReviewerSession
      readonly priorFiles: readonly string[]
      readonly priorSummary: string
      readonly head: string
      /** Kernel files changed in `prior..head`, plus the stale imports: the reviewer audits every one. */
      readonly deltaFiles: readonly string[]
      /** Main's behavioural edits to kernel files the branch imports since the prior review (`files` may be []). */
      readonly stale: Extract<StaleImports, { kind: 'read' }>
    }

/** The commit of main the recorded review ending at `reviewedHead` judged the branch against (null = git failed). */
export function reviewedMain(
  ledger: ReviewerSessionsRead,
  git: ReviewChainGit,
  base: string,
  reviewedHead: string,
): string | null {
  const sessions = ledger.kind === 'ok' ? ledger.sessions : []
  const own = sessions.findLast(s => s.to === reviewedHead)
  const main = own?.scope.pass === 'delta' ? own.scope.main : null
  return main ?? git.mergeBase(base, reviewedHead)
}

/**
 * Whether the retry review of `branch` at `head` may run as `pass=delta`: the newest recorded `pass=full` session of
 * this branch whose `to` is an ancestor of `head` (its `from..to` a commit chain), with a `prior..head` kernel-lane
 * delta within MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES. A session ending AT `head` admits a delta only when main made it
 * stale (`staleImports`). Anything else is `pass=full`.
 */
export function deltaReviewEligibility(
  ctx: ChainCtx & {
    readonly ledger: ReviewerSessionsRead
    readonly branch: string
    readonly base: string
    readonly head: string | null
    /** Main's behavioural edits since `reviewedMain` to the kernel files `head`'s change is or imports. */
    readonly staleImports: (reviewedMain: string, head: string) => StaleImports
  },
): DeltaReviewEligibility {
  const full = (reason: string): DeltaReviewEligibility => ({ pass: 'full', reason })
  if (ctx.ledger.kind === 'unreadable') return full(`ledger unreadable: ${ctx.ledger.reason}`)
  const head = ctx.head
  if (!head) return full(`cannot resolve ${ctx.branch}`)
  const prior = ctx.ledger.sessions
    .filter(isFull)
    .findLast(s => s.branch === ctx.branch && ctx.git.isAncestor(s.to, head))
  if (!prior) return full('no recorded pass=full review of an ancestor of HEAD')
  const anchor = fullAnchor(ctx, ctx.base, prior)
  if (typeof anchor === 'string') return full(anchor)
  const problem = deltaBudgetProblem(ctx, prior.to, head)
  if (problem) return full(problem)
  // The newest review of this chain (the full pass or a later delta on it) says how much of main was already read.
  const last = ctx.ledger.sessions.findLast(
    s =>
      s.branch === ctx.branch &&
      (s === prior || (s.scope.pass === 'delta' && s.scope.priorFullReviewHead === prior.to)) &&
      ctx.git.isAncestor(s.to, head),
  )
  const from = reviewedMain(ctx.ledger, ctx.git, ctx.base, (last ?? prior).to)
  if (!from) return full(`no merge-base ${ctx.base}...${prior.to.slice(0, 12)}`)
  const stale = ctx.staleImports(from, head)
  if (stale.kind === 'unreadable') return full(`stale-review check: ${stale.reason}`)
  if (prior.to === head && stale.files.length === 0)
    return full('the recorded pass=full review already ends at HEAD and is not stale')
  const changed = kernelChanged(ctx, prior.to, head)
  if (!changed) return full(`cannot diff ${prior.to.slice(0, 12)}..${head.slice(0, 12)}`)
  const summary = priorSummary(ctx, anchor, prior.to)
  const deltaFiles = [...new Set([...changed, ...stale.files])].sort()
  const priorFiles = anchor.files
  return { pass: 'delta', prior, priorFiles, priorSummary: summary, head, deltaFiles, stale }
}

/**
 * Fail-closed verification of a proposed `pass=delta` record (check-kernel-review.ts `--delta-session`): it ends at
 * `head`, its prior is an ancestor of `head` with a recorded `pass=full` session (a `from..to` commit chain) of the same
 * branch ending there, the delta stays within the line budget, its files cover every kernel file of `prior..head`, and
 * `required` (the checker's kernel files of `base..head`) lies in the union of the full pass's
 * `merge-base(base, prior)..prior` kernel files and the delta's audited files.
 */
export function deltaSessionChainProblems(
  ctx: ChainCtx & {
    readonly ledger: ReviewerSessionsRead
    readonly proposed: string
    readonly base: string
    readonly head: string
    readonly required: readonly string[]
  },
): string[] {
  const delta = parseSession(ctx.proposed)
  if (!delta || delta.scope.pass !== 'delta')
    return ['--delta-session is not a well-formed, non-escalated pass=delta session record']
  const { priorFullReviewHead: prior, files } = delta.scope
  const at = `pass=delta ${prior.slice(0, 12)}..${delta.to.slice(0, 12)}`
  if (delta.to !== ctx.head) return [`${at} does not end at HEAD ${ctx.head.slice(0, 12)}`]
  if (ctx.git.isAncestor(prior, ctx.head) !== true)
    return [`${at}: priorFullReviewHead is not an ancestor of HEAD`]
  if (ctx.ledger.kind === 'unreadable') return [`${at}: ${ctx.ledger.reason}`]
  const full = ctx.ledger.sessions
    .filter(isFull)
    .findLast(s => s.branch === delta.branch && s.to === prior)
  if (!full) return [`${at}: no recorded pass=full session of ${delta.branch} at the prior head`]
  const anchor = fullAnchor(ctx, ctx.base, full)
  if (typeof anchor === 'string') return [`${at}: ${anchor}`]
  const problems = [deltaBudgetProblem(ctx, prior, ctx.head)]
  const changed = kernelChanged(ctx, prior, ctx.head)
  if (!changed) problems.push(`cannot diff ${at}`)
  const audited = new Set(files)
  const unaudited = (changed ?? []).filter(f => !audited.has(f))
  if (unaudited.length) problems.push(`${at} did not audit ${unaudited.join(', ')}`)
  const union = new Set([...anchor.files, ...files])
  const uncovered = ctx.required.filter(f => !union.has(f))
  if (uncovered.length)
    problems.push(`${at}: kernel files outside full ∪ delta: ${uncovered.join(', ')}`)
  return problems
    .filter((p): p is string => p !== null)
    .map(p => (p.startsWith(at) ? p : `${at}: ${p}`))
}

/** The ledger / `--delta-session` JSON of one attempt (the one serializer both the host and the checker read). */
export function reviewerSessionJson(attempt: ReviewerSessionAttempt): string {
  if (!('scope' in attempt)) return JSON.stringify(attempt)
  const { scope, ...ends } = attempt
  return JSON.stringify({ ...ends, ...scope })
}

/** The `pass=delta` session attempt the host proposes to the checker and, once it verifies, records. */
export function deltaSessionAttempt(
  branch: string,
  from: string | null,
  to: string | null,
  e: Extract<DeltaReviewEligibility, { pass: 'delta' }>,
): SessionEnds & { readonly scope: DeltaScope } {
  const prior = e.prior.to
  const scope = {
    pass: 'delta',
    priorFullReviewHead: prior,
    files: e.deltaFiles,
    escalated: false,
    main: e.stale.to,
  } as const
  return { branch, from, to, scope: { ...scope, range: `${prior}..${to}` } }
}

/** First line of a delta reviewer's final message when the delta needs a full review instead. */
const ESCALATE_FULL_REVIEW = 'ESCALATE_FULL_REVIEW'

/** The escalation reason of a delta reviewer session that exited 0 with the marker line; else null. */
export function deltaEscalation(rev: { status: number | null; stdout?: unknown }): string | null {
  if (rev.status !== 0) return null
  const lines = String(rev.stdout ?? '').split('\n')
  const at = lines.findIndex(l => l.trimStart().startsWith(ESCALATE_FULL_REVIEW))
  if (at < 0) return null
  const reason = `${lines[at]!.trim().slice(ESCALATE_FULL_REVIEW.length)} ${lines[at + 1] ?? ''}`
  return reason.replace(/^[\s:—-]+/, '').trim() || 'no reason given'
}

/** The `## Scope` section of a `pass=delta` reviewer brief (replaces the full-branch scope). */
export function deltaReviewScopeLines(
  e: Extract<DeltaReviewEligibility, { pass: 'delta' }>,
): string[] {
  const prior = e.prior.to
  const n = e.deltaFiles.length
  const files = n
    ? e.deltaFiles.map((f, i) => `  ${i + 1}. \`${f}\``)
    : [
        '  (none: the delta touches only tests / corpus / pins / plans; check it weakens no prior pin)',
      ]
  return [
    '## Scope: pass=delta (focused re-review after a verified full pass)',
    `- An independent \`pass=full\` R3-05 review already passed this branch at \`${prior}\`; it audited:`,
    ...(e.priorFiles.length ? e.priorFiles.map(f => `  - \`${f}\``) : ['  (no kernel-lane file)']),
    `- Its verdict: ${e.priorSummary || `(see the review commit in \`git log ${prior}\`)`}`,
    `- Review ONLY the delta: \`git diff ${prior}..HEAD\` and \`git log ${prior}..HEAD\` (at most`,
    `  ${MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES} kernel-lane lines). Read unchanged code only as needed to judge the delta.`,
    `- Kernel-lane files changed in the delta (${n}); you MUST audit every one:`,
    ...files,
    ...(e.stale.files.length
      ? [
          '- The prior review is STALE: main has since changed behaviour in kernel files this branch imports. This worktree may',
          '  not hold those edits yet; judge whether the branch still holds on top of them:',
          `  \`git diff ${e.stale.from} ${e.stale.to} -- ${e.stale.files.join(' ')}\``,
        ]
      : []),
    '- Escalate instead of passing when the delta alters confirmation semantics, adds a new confirmation / accept',
    '  path, or weakens, deletes or flips any prior rejecting FP pin (`tests/parity/corpus`, `pin-signatures`):',
    `  commit nothing and make the FIRST line of your final message exactly \`${ESCALATE_FULL_REVIEW}\`, then one`,
    '  line of reason. The host then runs a brand-new full review of the whole branch.',
    '- On `pass`, `bypassCaseId` may cite a rejecting pin already on this branch when it still pins the delta;',
    '  author a new pin when the delta adds or changes kernel behavior.',
    '- Binding oracle spec: `src/server/oracle-spec.ts` plus the oracle/invariant module(s) above.',
    '',
  ]
}
