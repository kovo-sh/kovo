#!/usr/bin/env node
/**
 * Resolve the early-start record of a branch (kovo-dispatch-dag-early-record.mts): replay its own change onto the
 * current main and drop the record. A re-dispatch does it before planning (`resolveBeforeDispatch`); an operator runs
 *
 *   node scripts/lib/kovo-dispatch-dag-early-resolve.mts --branch agents/<stream> [--repo <dir>]
 *        [--resolved <sha>]    the branch head <sha> holds only its own change on main (checked by hand)
 *        [--own-base <commit>] with --resolved: the own change is what <sha> has after <commit>, a commit of the branch
 *
 * Exit 0: no record is left; 1: branch and record are unchanged (the reason and next step on stderr); 2: usage.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  clearEarlyStart,
  commitOf,
  plainGit,
  resolveCommand,
  recordedStartIn,
  unresolvedStart,
} from './kovo-dispatch-dag-early-record.mts'
import { replayOwnChange, type Git } from './kovo-dispatch-dag-early-replay.mts'

export type Resolved =
  | { readonly kind: 'none' }
  /** The branch holds only its own change on `base` (`tip` null = there is no such branch) and the record is gone. */
  | { readonly kind: 'replayed'; readonly base: string; readonly tip: string | null }
  /** The unreadable record is gone; the branch is unchanged (absent, or checked by hand). */
  | { readonly kind: 'cleared' }
  /** Branch and record are kept. */
  | { readonly kind: 'kept'; readonly why: string }

/** The local worktree `branch` is checked out in, or '' (none). null = git did not say. */
function worktreeOf(git: Git, repoRoot: string, branch: string): string | null {
  const r = git(repoRoot, ['worktree', 'list', '--porcelain'])
  if (r.code !== 0) return null
  const block = r.stdout
    .split('\n\n')
    .find(b => b.split('\n').includes(`branch refs/heads/${branch}`))
  return block ? block.split('\n')[0]!.slice('worktree '.length) : ''
}

interface ResolveInput {
  readonly repoRoot: string
  readonly branch: string
  /** The operator's answer: the head they checked, and the commit its own change starts after (null = its fork from main). */
  readonly answer?: { readonly tip: string; readonly ownBase: string | null }
}

export function resolveEarlyStart(git: Git, at: ResolveInput): Resolved {
  const { repoRoot, branch, answer } = at
  const tip = commitOf(git, repoRoot, `refs/heads/${branch}`)
  const kept = (why: string): Resolved => ({ kind: 'kept', why })
  const drop = (done: Resolved): Resolved => {
    const stuck = clearEarlyStart(git, repoRoot, branch)
    return stuck === null ? done : kept(`the record was not removed: ${stuck}`)
  }
  if (answer && tip !== answer.tip) return kept(`${answer.tip} is not the head of ${branch}`)
  const cmd = `\`${resolveCommand(repoRoot, branch)} --resolved $(git rev-parse ${branch})\``
  let read = unresolvedStart(git, repoRoot, branch, tip)
  if (read.kind === 'none') return read
  if (read.kind === 'unreadable') {
    const { why } = read
    // The start base is also in the branch's own history, unless the branch was rebuilt without it.
    read = tip === null ? { kind: 'none' } : recordedStartIn(git, repoRoot, tip)
    if (read.kind === 'unreadable') return kept(`git cannot read the history: ${read.why}`)
    if (read.kind === 'none') {
      if (tip === null || answer?.ownBase === null) return drop({ kind: 'cleared' })
      return kept(
        `its record is unreadable (${why}) and its history names no start base. Check that ` +
          `\`git diff main...${branch}\` is only its own change, then run ${cmd} without --own-base`,
      )
    }
  }
  let ownBase: string | null = null
  if (answer) {
    const from = answer.ownBase
    const fork = git(repoRoot, ['merge-base', 'refs/heads/main', answer.tip])
    ownBase = from === null ? fork.stdout.split('\n')[0]! : commitOf(git, repoRoot, from)
    if (!ownBase)
      return kept(from ? `${from} is not a commit` : `no merge base with main: ${fork.stderr}`)
  }
  const worktree = worktreeOf(git, repoRoot, branch)
  if (worktree === null) return kept('git worktree list failed')
  const { startBase, landedMain } = read.record
  const r = replayOwnChange(git, { repoRoot, branch, worktree, startBase, landedMain, ownBase })
  if (r.kind === 'fault') return kept(r.detail)
  if (r.kind === 'conflict') {
    return kept(
      `its own change conflicts with main in ${r.files.join(' ')}. Its own change is ` +
        `\`git diff ${ownBase ?? startBase} ${branch}\`: put only that on main, commit it on ${branch}, then run ${cmd}`,
    )
  }
  return drop({ kind: 'replayed', base: r.base, tip: r.tip })
}

interface DispatchDeps {
  readonly git: Git
  readonly say: (line: string) => void
  readonly claim: (
    stream: string,
  ) => { readonly claim: { release(): void } } | { readonly owner: string }
  readonly branchPrefix: string
  readonly UsageError: new (message: string) => Error
}

/**
 * Before a dispatch plans its jobs: replay every existing branch that still has a record, so the plan and the worker
 * see an ordinary branch of main. A branch that cannot be replayed refuses the dispatch before any worker runs. An early
 * start in progress (`nodeStart.defersJobDone()`) owns its record, and so does another process's live claim (its
 * dispatch refuses the job as repair-owned).
 */
export function resolveBeforeDispatch(
  opts: {
    readonly dryRun?: boolean
    readonly nodeStart?: { defersJobDone(): boolean } | null
    readonly jobs?: readonly { readonly stream: string; readonly targetMirror?: unknown }[]
  },
  repoRoot: string,
  deps: DispatchDeps,
): void {
  if (opts.dryRun || opts.nodeStart?.defersJobDone()) return
  const { git, say } = deps
  for (const { stream, targetMirror } of opts.jobs ?? []) {
    const branch = `${deps.branchPrefix}${stream}`
    const tip = commitOf(git, repoRoot, `refs/heads/${branch}`)
    if (targetMirror || unresolvedStart(git, repoRoot, branch, tip).kind === 'none') continue
    const probe = deps.claim(stream)
    if (!('claim' in probe)) {
      say(`[kovo-dispatch] EARLY_START_REPLAY_SKIPPED_OWNED job=${stream} owner=${probe.owner}`)
      continue
    }
    let r: Resolved
    try {
      r = resolveEarlyStart(git, { repoRoot, branch })
    } finally {
      probe.claim.release()
    }
    if (r.kind === 'kept')
      throw new deps.UsageError(`EARLY_START_UNRESOLVED job=${stream} branch=${branch}: ${r.why}`)
    if (r.kind === 'cleared') say(`[kovo-dispatch] EARLY_START_CLEARED job=${stream}`)
    if (r.kind === 'replayed')
      say(`[kovo-dispatch] EARLY_START_REPLAYED job=${stream} main=${r.base} tip=${r.tip ?? '-'}`)
  }
}

const USAGE =
  'usage: kovo-dispatch-dag-early-resolve.mts --branch <b> [--repo <dir>] ' +
  '[--resolved <sha> [--own-base <commit>]]'

function main(argv: string[]): number {
  const say = (line: string) => void process.stderr.write(`early-start: ${line}\n`)
  let values: { branch?: string; repo?: string; resolved?: string; 'own-base'?: string }
  try {
    const text = { type: 'string' } as const
    ;({ values } = parseArgs({
      args: argv,
      options: { branch: text, repo: text, resolved: text, 'own-base': text },
    }))
  } catch (err) {
    return (say(`${(err as Error).message}\n${USAGE}`), 2)
  }
  const { branch, repo, resolved, 'own-base': ownBase } = values
  if (!branch || (ownBase !== undefined && resolved === undefined)) return (say(USAGE), 2)
  const r = resolveEarlyStart(plainGit, {
    repoRoot: resolve(repo ?? process.cwd()),
    branch,
    ...(resolved !== undefined ? { answer: { tip: resolved, ownBase: ownBase ?? null } } : {}),
  })
  switch (r.kind) {
    case 'none':
      return (say(`${branch} has no early-start record`), 0)
    case 'replayed':
      return (say(`${branch} replayed onto main ${r.base}, now ${r.tip ?? 'absent'}`), 0)
    case 'cleared':
      return (say(`${branch}: record removed, branch unchanged`), 0)
    case 'kept':
      return (say(`${branch} kept as is: ${r.why}`), 1)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
