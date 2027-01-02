/**
 * One wake of the merge-train consumer in a process of its own, so that a test can kill it for real (SIGKILL) at a named
 * moment: `node red-revert-consumer.ts <json WakeSpec>`. A wake that ends by itself may run in the caller (`wake`), as the
 * daemon's wakes share its process. It does what the daemon's loop does with a red main: pays what
 * the last attempt owes, then runs the red-revert lane when the lock is there. Real repo, origin, queue, lock and ledger;
 * the gate and the test re-runs read the tree (a test is red wherever its file says `broken`).
 */
import './private-sources.ts'
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { clearProvenRedLock } from '../../scripts/lib/main-red-lock-proof.mts'
import { type RerunOnBase, writeMainRedLock } from '../../scripts/lib/merge-batch-main-red.mts'
import { conclusive } from '../../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  type RedRevertDeps,
  settleOwedReopen,
} from '../../scripts/lib/merge-train-red-revert.mts'

export interface WakeSpec {
  readonly repo: string
  readonly stateDir: string
  readonly queueFile: string
  readonly lockFile: string
  readonly green: string
  readonly tests: readonly string[]
  readonly nowMs: number
  /**
   * Dies here: a moment of the gate that lands (`gate`: it starts, `pushed`: origin has the revert, `landed`: the local
   * main too), or the first log line that starts with this text. Null: the wake ends by itself.
   */
  readonly killAt: string | null
  /** The landing gate runs in a process that outlives this one, and pushes once this file exists. */
  readonly gateWaitsFor: string | null
}

const die = () => process.kill(process.pid, 'SIGKILL')

/** `out` gets every log line. */
export async function wake(s: WakeSpec, out: (line: string) => void): Promise<void> {
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: s.repo, encoding: 'utf8' }).trim()
  const failing = (rev: string, files: readonly string[]) =>
    files.filter(f => git('show', `${rev}:${f}`) === 'broken')
  const reach = (moment: string) => {
    if (moment === s.killAt) die()
  }
  const log = (line: string) => {
    out(line)
    if (s.killAt !== null && line.startsWith(s.killAt)) die()
  }
  const now = () => new Date(s.nowMs).toISOString()
  const { repo, lockFile } = s
  const rerunOnBase: RerunOnBase = async req => {
    req.ranOn(req.scope.kind === 'any' ? 'h1' : 'h2')
    return conclusive(Object.fromEntries(failing(req.baseSha, req.files).map(f => [f, ['case']])))
  }
  const rerunChecksOnBase = async () => conclusive({ failing: new Map<string, boolean>() })
  const clearProvenLock: RedRevertDeps['clearProvenLock'] = (owns, sha) =>
    clearProvenRedLock({ repo, lockFile, rerunOnBase, rerunChecksOnBase, say: log, now }, sha, owns)
  const deps: RedRevertDeps = {
    ...{ repo, lockFile, stateDir: s.stateDir, queueFile: s.queueFile, base: 'main', push: true },
    ...{ greenBound: () => s.green, rerunOnBase, clearProvenLock, log, now },
    acquireLock: () => ({ release() {} }),
    landingWait: {
      ...{ budgetMs: 0, pollMs: 1, nowMs: () => s.nowMs, sleep: async () => {} },
      signal: new AbortController().signal,
    },
    // Settles as merge-batch does: reds that main has too are stamped on the lock, a pass is pushed and then proven.
    runMergeBatch: async (branch, sha, token) => {
      const row = { verdict: 'reported', sha, note: '', fault: null } as const
      const tests = failing(sha, s.tests)
      if (tests.length) {
        const at = now()
        const baseSha = git('rev-parse', 'main')
        writeMainRedLock(lockFile, { base: 'main', baseSha, tests, checks: [], at })
        return { ...row, status: 'MAIN_RED' }
      }
      const push = ['push', '-q', 'origin', `${sha}:refs/heads/main`]
      if (s.gateWaitsFor !== null) {
        // Ends with the test's directory too, should the test fail before it lets the gate go.
        const script =
          'while [ ! -e "$1" ]; do [ -d "${1%/*}" ] || exit 1; sleep 0.02; done; shift 3; git "$@"; exit $?'
        const argv = ['-c', script, 'gate', s.gateWaitsFor, '--pin', `${branch}=${sha}`, ...push]
        execFileSync('sh', ['-c', '"$@" &', 'start', 'sh', ...argv], { cwd: repo, stdio: 'ignore' })
      }
      reach('gate')
      git(...push)
      reach('pushed')
      git('merge', '-q', '--ff-only', branch)
      reach('landed')
      await clearProvenLock(cur => cur.token === token, sha)
      return { ...row, status: 'MERGED' }
    },
  }
  settleOwedReopen(deps)
  if (existsSync(lockFile)) await attemptRedRevert(deps)
}

if (process.argv[1] === fileURLToPath(import.meta.url))
  await wake(
    JSON.parse(process.argv[2] ?? '') as WakeSpec,
    line => void process.stdout.write(`${line}\n`),
  )
