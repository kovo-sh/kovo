/**
 * MAIN_RED classification for scripts/merge-batch.mjs: a batch gate that fails ONLY on tests that also fail on
 * the batch base SHA (main without the batch) is main-wide red, not the branches' fault.
 *
 *   - failingTestFilesFromGateLog(): failing test files named by the gate log (run-fast-tests `FAIL tests/...`,
 *     `FLAKE_RETRY_FAIL: tests/...`, scoped-runner `TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG tests/...:`).
 *   - rerunTestsOnBase(): re-runs exactly those files in a detached worktree of the base SHA through the base's own
 *     scoped runner (`bash scripts/run-fast-tests.sh --files a,b`, per-file wall cap SCOPED_FILE_TIMEOUT_SEC).
 *     Only a `TEST_FAIL` verdict counts as reproduced; an errored / timed-out / missing re-run reproduces nothing
 *     (fail closed: the branches keep the normal GATE_FAILED blame).
 *   - createMainRedClassifier(): per-run memo (baseSha -> file -> reproduced) so bisect sub-gates on the same base
 *     never re-run a file twice; `redOn(baseSha)` lists the tests observed red on that base. Only a CONCLUSIVE
 *     re-run is memoized: an errored / killed re-run leaves its files unknown (the next classify re-runs them), and
 *     a gate whose failures are all red-or-unknown on base (>= 1 unknown) is `inconclusive`, never branch blame.
 *   - writeMainRedLock(): atomic `main-red.lock` (tmp + rename) with `source=merge_batch_main_red`, `sha=<base>`
 *     and the structured `failed_tests=` fields (redLockFields), removed only by a PASS landing (--clear-red-lock).
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { SCOPED_FILE_TIMEOUT_SEC } from './fast-test-hang-classifier.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { redLockFields } from './merge-train-queue.mjs'

export const MAIN_RED_LOCK_SOURCE = 'merge_batch_main_red'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const GATE_FAIL_RE =
  /^\s*(?:\[affected-first\] )?(?:FAIL|FLAKE_RETRY_FAIL:|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG) (?:\[[^\]]*\] )?(tests\/[\w./-]+\.test\.[cm]?[jt]sx?)(?![\w./-])/
const SCOPED_VERDICT_RE =
  /^(PASS|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG) (tests\/[\w./-]+\.test\.[cm]?[jt]sx?):/

/** Sorted unique failing test files named by a gate log (no traversal segments). Pure. */
export function failingTestFilesFromGateLog(text: string): string[] {
  const files = new Set<string>()
  for (const raw of String(text || '').split('\n')) {
    const m = GATE_FAIL_RE.exec(raw.replace(ANSI_RE, ''))
    if (m && !m[1].split('/').includes('..')) files.add(m[1])
  }
  return [...files].sort()
}

/** Files the scoped runner classed `TEST_FAIL` (the only "reproduced" verdict). Pure. */
export function reproducedFailures(scopedOutput: string): string[] {
  const out = new Set<string>()
  for (const line of String(scopedOutput || '').split('\n')) {
    const m = SCOPED_VERDICT_RE.exec(line.replace(ANSI_RE, '').trim())
    if (m && m[1] === 'TEST_FAIL') out.add(m[2])
  }
  return [...out].sort()
}

export interface BaseRerun {
  readonly ok: boolean
  readonly failed: readonly string[]
  readonly error: string
}
export type RerunOnBase = (req: {
  readonly repo: string
  readonly baseSha: string
  readonly files: readonly string[]
}) => Promise<BaseRerun>

const git = (cwd: string, args: string[]) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env: ensureKovoTmpEnv(), maxBuffer: 16 << 20 })

/** Re-run `files` on a detached worktree of `baseSha` with the base's own scoped fast-test runner. */
export const rerunTestsOnBase: RerunOnBase = async ({ repo, baseSha, files }) => {
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-main-red-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, baseSha])
    if (add.status !== 0)
      return { ok: false, failed: [], error: `worktree add rc=${add.status}: ${add.stderr.trim()}` }
    // A file absent on base (added by the batch) can never reproduce there.
    const present = files.filter(f => existsSync(join(wt, f)))
    if (!present.length) return { ok: true, failed: [], error: '' }
    linkWorktreeDeps(repo, wt)
    const args = ['scripts/run-fast-tests.sh', '--files', present.join(',')]
    const wallMs = (present.length + 1) * SCOPED_FILE_TIMEOUT_SEC * 1000
    const r = await new Promise<{ code: number | null; out: string; error: string }>(done => {
      const child = spawn('bash', args, {
        cwd: wt,
        env: ensureKovoTmpEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const chunks: Buffer[] = []
      child.stdout.on('data', (c: Buffer) => chunks.push(c))
      child.stderr.on('data', (c: Buffer) => chunks.push(c))
      const timer = setTimeout(() => child.kill('SIGKILL'), wallMs)
      child.on('error', err => {
        clearTimeout(timer)
        done({ code: null, out: '', error: `spawn: ${err.message}` })
      })
      child.on('close', (code, signal) => {
        clearTimeout(timer)
        const out = Buffer.concat(chunks).toString('utf8')
        done({ code, out, error: signal ? `killed by ${signal} after ${wallMs}ms` : '' })
      })
    })
    if (r.error) return { ok: false, failed: [], error: r.error }
    return {
      ok: true,
      failed: reproducedFailures(r.out).filter(f => present.includes(f)),
      error: '',
    }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

export interface MainRedVerdict {
  /** Every failing test of this gate also fails on its base: the group is main-red, not to blame. */
  readonly mainRed: boolean
  readonly tests: readonly string[]
  /** No failing test is known branch-caused, but >= 1 base re-run was inconclusive (errored / killed): blame unknown. */
  readonly inconclusive: boolean
  readonly note: string
}

export function createMainRedClassifier(opts: {
  readonly repo: string
  readonly rerunOnBase: RerunOnBase
  readonly say: (line: string) => void
}) {
  const memo = new Map<string, Map<string, boolean>>() // baseSha -> test file -> fails on base
  const short = (sha: string) => sha.slice(0, 8)
  async function classify(req: {
    readonly baseSha: string
    readonly logPath: string
  }): Promise<MainRedVerdict> {
    const none = { mainRed: false, tests: [], inconclusive: false, note: '' }
    let log = ''
    try {
      log = req.logPath ? readFileSync(req.logPath, 'utf8') : ''
    } catch (err) {
      opts.say(
        `merge-batch: gate log unreadable for MAIN_RED check (${(err as Error).message}); normal blame`,
      )
      return none
    }
    const files = failingTestFilesFromGateLog(log)
    if (!files.length) return none
    const known = memo.get(req.baseSha) ?? new Map<string, boolean>()
    memo.set(req.baseSha, known)
    const unknown = files.filter(f => !known.has(f))
    if (unknown.length) {
      const r = await opts.rerunOnBase({ repo: opts.repo, baseSha: req.baseSha, files: unknown })
      // An errored / killed re-run proves nothing either way: leave its files unknown so a later classify retries.
      if (r.ok) for (const f of unknown) known.set(f, r.failed.includes(f))
      else
        opts.say(
          `merge-batch: base re-run on ${short(req.baseSha)} inconclusive (${r.error}); retried on the next classify`,
        )
    }
    const red = files.filter(f => known.get(f) === true)
    const undecided = files.filter(f => !known.has(f))
    if (undecided.length && !files.some(f => known.get(f) === false)) {
      return {
        mainRed: false,
        tests: red,
        inconclusive: true,
        note: `MAIN_RED_UNKNOWN: base re-run on ${short(req.baseSha)} inconclusive for ${undecided.join(',')}`,
      }
    }
    if (!red.length) return none
    const mainRed = red.length === files.length
    if (!mainRed) {
      opts.say(
        `merge-batch: ${red.length}/${files.length} failing test(s) also fail on base ${short(req.baseSha)} ` +
          `(main-red noise: ${red.join(',')}); bisecting the rest`,
      )
    }
    return {
      mainRed,
      tests: red,
      inconclusive: false,
      note: `MAIN_RED: ${red.join(',')} also fail on base ${short(req.baseSha)}`,
    }
  }
  /** Tests observed failing on `baseSha` during this run. */
  const redOn = (baseSha: string) =>
    [...(memo.get(baseSha) ?? new Map<string, boolean>())]
      .filter(([, red]) => red)
      .map(([f]) => f)
      .sort()
  return { classify, redOn }
}

/** Write / refresh `main-red.lock` atomically for a base SHA whose tests are red on their own. */
export function writeMainRedLock(
  lockFile: string,
  req: {
    readonly base: string
    readonly baseSha: string
    readonly tests: readonly string[]
    readonly at: string
  },
): void {
  const reason = `merge-batch MAIN_RED: ${req.tests.length} gate-failing test(s) also fail on ${req.base}@${req.baseSha.slice(0, 8)}`
  const head = `locked_at=${req.at}\nbase=${req.base}\nsha=${req.baseSha}\nreason=${reason}\nsource=${MAIN_RED_LOCK_SOURCE}\n`
  const tmp = `${lockFile}.tmp.${process.pid}`
  mkdirSync(dirname(lockFile), { recursive: true })
  writeFileSync(
    tmp,
    head + redLockFields({ failedJobs: [], failedTests: [...req.tests], error: '' }),
  )
  renameSync(tmp, lockFile)
}
