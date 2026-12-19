/**
 * Enqueue autofix (operator decision TRAIN-SPEED: c): before the pre-enqueue checks run, repair the branch's oxfmt
 * drift so it never costs a merge-gate bounce. The shared drift-fix primitive (oxfmt-drift-fix.mts, the same one
 * PRE_GATE_OXFMT uses) detects drift against main, writes ONLY the drifted files and re-checks them; it also owns the
 * kernel-file policy (kernel files are oxfmt-canonical and format like any file). Legacy files are never reformatted.
 *
 * Generated JSON (every `generatedJsonRegenCommands` row and the fast-test timing seed) is NEVER written here: the
 * merge train rebuilds every train-owned row on the composed tip and folds it into the merge commit
 * (merge-train-generated-reset.mts, AUTO-REGEN-GENERATED-JSONS a), the one authoritative path. A branch-side regen /
 * seed commit only moved the enqueued sha off the tree the train gates and inflated main's regen share
 * (ENQUEUE-AUTOFIX-ATTEST); the pre-enqueue check attests the train-normalized tree instead
 * (pre-enqueue-merged-commit.mts `trainNormalizedCommit`).
 *
 * The work runs in a detached scratch worktree of the tip (callers' worktrees may be detached too). Any change is ONE
 * bot commit `style(autofix): ...` on top of the tip, and `refs/heads/<branch>` moves by compare-and-swap on the old
 * tip (`git update-ref <ref> <new> <old>`): a branch that moved meanwhile is left untouched (`result=skipped
 * reason=ref-moved`). A clean checkout of the branch follows the ref (`read-tree -m -u`); a dirty one blocks the move.
 * Tool failures never throw: the pass reports `result=skipped reason=<why>` and the checks then run on the old tip.
 * One `ENQUEUE_AUTOFIX branch=<b> result=clean|committed|skipped ...` line per call. The pass runs on every job,
 * `--no-pre-enqueue-check` ones too (it repairs, it does not check). The bot commit's author + subject
 * (dispatch-lease-rules.mts `ENQUEUE_AUTOFIX_AUTHOR` / `ENQUEUE_AUTOFIX_SUBJECT`) stay the contract the DAG lease gate
 * reads back.
 */
import { spawnSync } from 'node:child_process'
import { ENQUEUE_AUTOFIX_AUTHOR, ENQUEUE_AUTOFIX_SUBJECT } from './dispatch-lease-rules.mts'
import { detectOxfmtDrift, writeOxfmtDrift } from './oxfmt-drift-fix.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }

/** The bot commit contract the DAG lease gate reads back (`autofixRegeneratedOutOfLease`): ONE source of truth. */
export { ENQUEUE_AUTOFIX_SUBJECT }
const CO_AUTHOR = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
const BOT_IDENT = [
  '-c',
  `user.name=${ENQUEUE_AUTOFIX_AUTHOR.name}`,
  '-c',
  `user.email=${ENQUEUE_AUTOFIX_AUTHOR.email}`,
]

export type EnqueueAutofixResult =
  | { kind: 'clean'; sha: string }
  | { kind: 'committed'; sha: string; oldSha: string; files: string[] }
  | { kind: 'skipped'; sha: string; reason: string }

export interface EnqueueAutofixInput {
  repoRoot: string
  branch: string
  /** Expected branch tip (the CAS old value); null = the current `refs/heads/<branch>`. */
  sha: string | null
  git: Git
  env: Env
  say: (line: string) => void
}

/** Edits planned in the scratch worktree: the bot commit (null = already canonical) and its files, or why it stopped. */
type Plan =
  | { kind: 'planned'; commit: string | null; files: string[] }
  | { kind: 'stopped'; reason: string }

/** Git porcelain in the plan: a failing command throws (planInScratch turns it into the stop reason). */
function gitOut(git: Git, cwd: string, args: string[], what: string): string {
  const r = git(cwd, args)
  if (r.code !== 0) throw new Error(`${what} failed (git exit ${r.code})`)
  return r.stdout
}

/** oxfmt drift fix in the scratch worktree `wt` (detached at `tip`), committed there. */
function planEdits(wt: string, main: string, tip: string, i: EnqueueAutofixInput): Plan {
  const { git, env } = i
  const stop = (reason: string): Plan => ({ kind: 'stopped', reason })
  const oxfmt = { spawnSync, env }
  const drift = detectOxfmtDrift(wt, main, oxfmt)
  if (drift.kind === 'error') return stop(`oxfmt-check: ${drift.detail}`)
  const format = new Set(drift.drifted)
  const fmtFailure = writeOxfmtDrift(wt, main, drift.drifted, oxfmt)
  if (fmtFailure !== null) return stop(fmtFailure)
  const files = gitOut(git, wt, ['diff', '--name-only', '-z'], 'worktree diff')
    .split('\0')
    .filter(p => p && format.has(p))
  if (files.length === 0) return { kind: 'planned', commit: null, files }
  const message = `${ENQUEUE_AUTOFIX_SUBJECT}: oxfmt ${files.length} file(s) before enqueue\n\n${CO_AUTHOR}\n`
  gitOut(git, wt, ['add', '--', ...files], 'git add')
  gitOut(git, wt, [...BOT_IDENT, 'commit', '--no-verify', '-q', '-m', message], 'git commit')
  const commit = gitOut(git, wt, ['rev-parse', 'HEAD'], 'rev-parse HEAD')
  if (commit === tip) throw new Error('git commit left HEAD at the tip')
  return { kind: 'planned', commit, files }
}

function planInScratch(wt: string, main: string, tip: string, i: EnqueueAutofixInput): Plan {
  try {
    return planEdits(wt, main, tip, i)
  } catch (err) {
    return { kind: 'stopped', reason: (err as Error).message }
  }
}

/** Checkouts (any worktree, incl. the main one) whose HEAD is `refs/heads/<branch>`. */
function branchCheckouts(git: Git, repoRoot: string, branch: string): string[] | null {
  const r = git(repoRoot, ['worktree', 'list', '--porcelain'])
  if (r.code !== 0) return null
  return r.stdout.split('\n\n').flatMap(block => {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice('worktree '.length)
    return path && lines.includes(`branch refs/heads/${branch}`) ? [path] : []
  })
}

/** Move `refs/heads/<branch>` old -> new (CAS) and carry clean checkouts of it along; a reason on refusal. */
function moveBranch(i: EnqueueAutofixInput, oldSha: string, newSha: string): string | null {
  const { git, repoRoot, branch } = i
  const checkouts = branchCheckouts(git, repoRoot, branch)
  if (checkouts === null) return 'worktree-list-failed'
  for (const wt of checkouts) {
    const st = git(wt, ['status', '--porcelain', '--untracked-files=no'])
    if (st.code !== 0 || st.stdout) return `checkout-dirty: ${wt}`
  }
  const cas = git(repoRoot, [
    'update-ref',
    '-m',
    'enqueue-autofix',
    `refs/heads/${branch}`,
    newSha,
    oldSha,
  ])
  if (cas.code !== 0) return 'ref-moved'
  for (const wt of checkouts) {
    if (git(wt, ['read-tree', '-m', '-u', oldSha, newSha]).code !== 0)
      i.say(
        `ENQUEUE_AUTOFIX_CHECKOUT_STALE branch=${branch} worktree=${wt} (index left at ${oldSha.slice(0, 12)})`,
      )
  }
  return null
}

function autofix(i: EnqueueAutofixInput): EnqueueAutofixResult {
  // Tip + main in ONE rev-parse: an unresolvable ref fails the whole call (exit != 0).
  const refs = [i.sha ?? `refs/heads/${i.branch}`, 'refs/heads/main'].map(r => `${r}^{commit}`)
  const resolved = i.git(i.repoRoot, ['rev-parse', ...refs])
  const [sha, main] = resolved.code === 0 ? resolved.stdout.split('\n').map(l => l.trim()) : []
  if (!sha || !main) return { kind: 'skipped', sha: i.sha ?? '', reason: 'unresolved-refs' }
  const plan = withScratchWorktree(
    { repoRoot: i.repoRoot, sha, env: i.env, git: i.git, prefix: 'kovo-enqueue-autofix-' },
    (wt, env) => planInScratch(wt, main, sha, { ...i, env }),
  )
  if ('failed' in plan) return { kind: 'skipped', sha, reason: formatWorktreeAddFailure(plan) }
  if (plan.kind === 'stopped') return { kind: 'skipped', sha, reason: plan.reason }
  if (plan.commit === null) return { kind: 'clean', sha }
  const refused = moveBranch(i, sha, plan.commit)
  if (refused) return { kind: 'skipped', sha, reason: refused }
  return { kind: 'committed', sha: plan.commit, oldSha: sha, files: plan.files }
}

/** Run the autofix pass on `branch` and print its one `ENQUEUE_AUTOFIX` line; `sha` is the tip to check next. */
export function runEnqueueAutofix(i: EnqueueAutofixInput): EnqueueAutofixResult {
  const r = autofix(i)
  const short = (s: string) => s.slice(0, 12)
  const detail =
    r.kind === 'committed'
      ? ` sha=${short(r.oldSha)}..${short(r.sha)} files=${r.files.join(',')}`
      : r.kind === 'skipped'
        ? ` sha=${short(r.sha)} reason="${r.reason.replace(/\s+/g, ' ').replaceAll('"', "'")}"`
        : ` sha=${short(r.sha)}`
  i.say(`ENQUEUE_AUTOFIX branch=${i.branch} result=${r.kind}${detail}`)
  return r
}
