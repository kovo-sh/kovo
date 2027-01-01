/**
 * One review as one remote job of `scripts/kovo-dispatch.mjs`: both commits travel as `--extra-ref`, so the head need
 * not be on main. What comes back is the worker's final message and the commit its branch ended at. The branch never
 * lands (`--hold`) and is gone once that commit is read; the commit itself stays readable without it.
 */
import { spawn } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveLogDir } from '../run-batch-report.mts'
import { branchOwnChanges } from './dispatch-branch-changes.mts'
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import { readJobResult } from './kovo-dispatch-job-log.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { writeGeneratedBrief } from './log-redact.mts'
import { proofPrefix, reviewBrief, type ReviewRange } from './prove-review-brief.mts'

const DISPATCHER = fileURLToPath(new URL('../kovo-dispatch.mjs', import.meta.url))
const STOP_SIGNALS = ['SIGINT', 'SIGTERM'] as const

/** What the job committed: every path its own commits touch, and where they end. */
export type JobBranch =
  | { readonly kind: 'none' }
  | { readonly kind: 'commits'; readonly tip: string; readonly touched: readonly string[] }
export interface ReviewDone {
  readonly answer: string
  readonly branch: JobBranch
}
/** Throws when there is no answer: a fault of the worker or of the way to it. */
export type RunReview = (range: ReviewRange) => Promise<ReviewDone>

/** The dispatcher, its output on this process's stderr. A signal to this process ends it first, with its workers. */
function dispatch(args: readonly string[], root: string, env: NodeJS.ProcessEnv): Promise<string> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [DISPATCHER, ...args], {
      ...{ cwd: root, env, stdio: ['ignore', process.stderr, process.stderr] },
    })
    let stopped: NodeJS.Signals | null = null
    const stop = (signal: NodeJS.Signals) => {
      stopped = signal
      child.kill(signal)
    }
    for (const s of STOP_SIGNALS) process.on(s, stop)
    const off = () => STOP_SIGNALS.forEach(s => void process.off(s, stop))
    child.on('error', err => {
      off()
      fail(err)
    })
    child.on('close', (code, signal) => {
      off()
      if (stopped) fail(new Error(`stopped by ${stopped}`))
      else done(signal ?? `exit ${code}`)
    })
  })
}

/**
 * The worker's final message, from the log of the job's last attempt that has one. Only a worker that ended well leaves
 * one, so the dispatcher's own exit does not matter: it is not 0 for a review that had nothing to commit.
 */
function answerOf(stream: string, ended: string, env: NodeJS.ProcessEnv): string {
  const dir = resolveLogDir({}, env)
  const logs = readdirSync(dir).filter(f => f.startsWith('batch-') && f.endsWith(`-${stream}.log`))
  const why = [`kovo-dispatch ${ended}`]
  for (const log of logs.sort().reverse()) {
    const read = readJobResult(join(dir, log))
    if (read.kind === 'result') return read.text
    why.push(read.reason)
  }
  throw new Error(`the review job gave no answer (${why.join('; ')})`)
}

function branchOf(root: string, branch: string, dispatchedAt: string): JobBranch {
  const ref = `refs/heads/${branch}`
  const tip = gateGitProbe(root, ['rev-parse', '--verify', '--quiet', ref])
  if (!tip.ok) return { kind: 'none' }
  const touched = branchOwnChanges({ repoRoot: root, branch, baseSha: dispatchedAt })
  return { kind: 'commits', tip: tip.stdout.trim(), touched }
}

export const dispatchedReview =
  (root: string, env: NodeJS.ProcessEnv, say: (line: string) => void): RunReview =>
  async range => {
    const { stream } = range
    const branch = `agents/${stream}`
    const refs = (['base', 'head'] as const).map(
      side => [`refs/kovo/prove-review/${stream}/${side}`, range[side]] as const,
    )
    const scratch = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-prove-review-'))
    try {
      for (const [ref, sha] of refs) gateGitRead(root, ['update-ref', ref, sha])
      const brief = join(scratch, 'brief.md')
      writeGeneratedBrief(brief, reviewBrief(range))
      const dispatchedAt = gateGitRead(root, ['rev-parse', 'HEAD']).trim()
      const ended = await dispatch(
        [
          ...['--stream', stream, '--prompt-file', brief, '--lease', `${proofPrefix(stream)}*`],
          ...refs.flatMap(([ref]) => ['--extra-ref', ref]),
          ...['--pool', 'remote', '--hold', '--no-auto-escalate'],
          ...['--title', `Review ${range.head.slice(0, 12)} with proofs`],
          ...['--why', 'Proves the bugs of one change with tests'],
        ],
        root,
        env,
      )
      const answer = answerOf(stream, ended, env)
      const done = { answer, branch: branchOf(root, branch, dispatchedAt) }
      if (done.branch.kind === 'commits') {
        const gone = gateGitProbe(root, ['branch', '-D', '-q', branch])
        if (!gone.ok) say(`[prove-review] the branch ${branch} could not be removed`)
      }
      return done
    } finally {
      for (const [ref] of refs) gateGitProbe(root, ['update-ref', '-d', ref])
      rmSync(scratch, { recursive: true, force: true })
    }
  }
