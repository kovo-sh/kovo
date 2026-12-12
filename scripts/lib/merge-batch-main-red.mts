/**
 * MAIN_RED classification for scripts/merge-batch.mjs: a batch gate that fails ONLY on tests that also fail on
 * the batch base SHA (main without the batch) is main-wide red, not the branches' fault.
 *
 *   - failingTestFilesFromGateLog(): failing test files named by the gate log (run-fast-tests `FAIL tests/...`,
 *     `FLAKE_RETRY_FAIL: tests/...`, scoped-runner `TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG tests/...:`).
 *   - rerunTestsOnBase(): re-runs exactly those files in a detached worktree of the base SHA through the base's own
 *     scoped runner (`bash scripts/run-fast-tests.sh --files a,b`, per-file wall cap SCOPED_FILE_TIMEOUT_SEC).
 *     Only a `TEST_FAIL` verdict counts as reproduced (with the case names it lists). An errored / timed-out /
 *     killed re-run, or a non-zero exit that names no per-file verdict for some file, is `inconclusive`
 *     (merge-infra-verdict.mts): base state unknown, never "0 failures" (no main-red, no branch blame).
 *   - createMainRedClassifier(): red confirmation (FLAKY-TESTS rule a). Each failing file is re-run on base
 *     BASE_CONFIRM_RUNS (3) times: >= RED_CONFIRM_MIN_FAILS (2) fails = red (locks main), 1 = FLAKY, 0 = branch
 *     blame. Kernel / critical suites are never FLAKY: any base reproduction is red (as before). A FLAKY file only
 *     explains this gate's failure when the gate log lists EVERY failing case of it and each one also failed on
 *     base (case-level, so a branch breaking case B beside a base-flaky case A is still blamed); else the file is
 *     branch-caused. A flaky-only verdict never lands the failed gate itself: merge-batch re-gates once.
 *     Per-run memo (baseSha -> file -> fails/runs) so bisect sub-gates on the same base never re-run a file twice;
 *     `redOn(baseSha)` lists the tests confirmed red on that base. Only CONCLUSIVE runs are memoized: an errored /
 *     killed re-run leaves its files unknown (the next classify re-runs them), and a gate whose failures are all
 *     red/flaky-or-unknown on base (>= 1 unknown) is `inconclusive`, never branch blame.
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
import {
  type InfraVerdict,
  childVerdict,
  closeExit,
  conclusive,
  inconclusive,
} from './merge-infra-verdict.mts'
import { redLockFields } from './merge-train-queue.mjs'

export const MAIN_RED_LOCK_SOURCE = 'merge_batch_main_red'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const GATE_FAIL_RE =
  /^\s*(?:\[affected-first\] )?(?:FAIL|FLAKE_RETRY_FAIL:|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG) (?:\[[^\]]*\] )?(tests\/[\w./-]+\.test\.[cm]?[jt]sx?)(?![\w./-])/
const SCOPED_VERDICT_RE =
  /^(PASS|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG) (tests\/[\w./-]+\.test\.[cm]?[jt]sx?):(?: (.*))?$/
// fast-test-hang-classifier TEST_FAIL detail: `<n> of <m> test(s) failed: <case>; <case>`.
const SCOPED_CASES_RE = /^(\d+) of \d+ test\(s\) failed: (.+)$/

/** Sorted unique failing test files named by a gate log (no traversal segments). Pure. */
export function failingTestFilesFromGateLog(text: string): string[] {
  const files = new Set<string>()
  for (const raw of String(text || '').split('\n')) {
    const m = GATE_FAIL_RE.exec(raw.replace(ANSI_RE, ''))
    if (m && !m[1].split('/').includes('..')) files.add(m[1])
  }
  return [...files].sort()
}

/** file -> failing case names for every file the scoped runner classed `TEST_FAIL` (the only "reproduced"
 *  verdict). A crash / unparseable case list names no case (`[]`): it can never explain a branch case. Pure. */
export function reproducedFailures(scopedOutput: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const line of String(scopedOutput || '').split('\n')) {
    const m = SCOPED_VERDICT_RE.exec(line.replace(ANSI_RE, '').trim())
    if (!m || m[1] !== 'TEST_FAIL') continue
    const c = SCOPED_CASES_RE.exec(m[3] ?? '')
    const names = c ? c[2].split('; ') : []
    const complete = c !== null && names.length === Number(c[1])
    out[m[2]] = [...new Set([...(out[m[2]] ?? []), ...(complete ? names : [])])].sort()
  }
  return out
}

/** Reproduced file -> failing case names the scoped runner listed (`[]`: failed without a usable case list). */
export type FailedCases = Readonly<Record<string, readonly string[]>>
/** One base re-run: conclusive reproduced failures, or inconclusive (base state unknown). */
export type BaseRerun = InfraVerdict<FailedCases>
export type RerunOnBase = (req: {
  readonly repo: string
  readonly baseSha: string
  readonly files: readonly string[]
}) => Promise<BaseRerun>

/** `failedCases` restricted to `files` (a re-run never reproduces a file it was not asked to run). Pure. */
const onlyFiles = (cases: FailedCases, files: readonly string[]): FailedCases =>
  Object.fromEntries(Object.entries(cases).filter(([f]) => files.includes(f)))

/** Files the scoped runner named ANY per-file verdict for (PASS / TEST_FAIL / TEST_TIMEOUT / OPEN_HANDLE_HANG). */
function verdictFiles(scopedOutput: string): Set<string> {
  const named = new Set<string>()
  for (const line of String(scopedOutput || '').split('\n')) {
    const m = SCOPED_VERDICT_RE.exec(line.replace(ANSI_RE, '').trim())
    if (m) named.add(m[2])
  }
  return named
}

/**
 * A completed scoped-runner exit -> reproduced failures, or null (no verdict) when the runner exited non-zero
 * without naming a per-file verdict for every file (a crashed loader / runner: base state unknown). Pure.
 */
export function scopedRerunCases(
  code: number,
  scopedOutput: string,
  files: readonly string[],
): FailedCases | null {
  const named = verdictFiles(scopedOutput)
  if (code !== 0 && files.some(f => !named.has(f))) return null
  return onlyFiles(reproducedFailures(scopedOutput), files)
}

const git = (cwd: string, args: string[]) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env: ensureKovoTmpEnv(), maxBuffer: 16 << 20 })

/** Re-run `files` on a detached worktree of `baseSha` with the base's own scoped fast-test runner. */
export const rerunTestsOnBase: RerunOnBase = async ({ repo, baseSha, files }) => {
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-main-red-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, baseSha])
    if (add.status !== 0)
      return inconclusive('setup', `worktree add rc=${add.status}: ${add.stderr.trim()}`)
    // A file absent on base (added by the batch) can never reproduce there.
    const present = files.filter(f => existsSync(join(wt, f)))
    if (!present.length) return conclusive<FailedCases>({})
    linkWorktreeDeps(repo, wt)
    const args = ['scripts/run-fast-tests.sh', '--files', present.join(',')]
    const wallMs = (present.length + 1) * SCOPED_FILE_TIMEOUT_SEC * 1000
    return await new Promise<BaseRerun>(done => {
      const child = spawn('bash', args, {
        cwd: wt,
        env: ensureKovoTmpEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const chunks: Buffer[] = []
      child.stdout.on('data', (c: Buffer) => chunks.push(c))
      child.stderr.on('data', (c: Buffer) => chunks.push(c))
      let timedOut = ''
      const timer = setTimeout(() => {
        timedOut = `wall clock ${wallMs}ms`
        child.kill('SIGKILL')
      }, wallMs)
      child.on('error', err => {
        clearTimeout(timer)
        done(
          childVerdict<FailedCases>(
            { kind: 'spawn_error', message: err.message },
            'base re-run',
            () => null,
          ),
        )
      })
      child.on('close', (code, signal) => {
        clearTimeout(timer)
        const out = Buffer.concat(chunks).toString('utf8')
        const exit = closeExit(code, signal, timedOut)
        done(childVerdict(exit, 'base re-run', rc => scopedRerunCases(rc, out, present)))
      })
    })
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/** Base re-runs per failing file before a verdict (FLAKY-TESTS rule a). */
export const BASE_CONFIRM_RUNS = 3
/** Fails out of BASE_CONFIRM_RUNS that confirm a file red on base (lock); 1..below = FLAKY; 0 = branch blame. */
export const RED_CONFIRM_MIN_FAILS = 2

/** A failing file that reproduced on base in fewer than RED_CONFIRM_MIN_FAILS of BASE_CONFIRM_RUNS runs. */
export interface FlakyHit {
  readonly test: string
  /** Case names observed failing on BASE (the flaky evidence; quarantined); empty when base named none. */
  readonly cases: readonly string[]
  readonly baseSha: string
  readonly fails: number
  readonly runs: number
  readonly logPath: string
}

export interface MainRedVerdict {
  /** Every failing test of this gate also fails on its base: the group is main-red, not to blame. */
  readonly mainRed: boolean
  readonly tests: readonly string[]
  /** No failing test is known branch-caused, but >= 1 base re-run was inconclusive (errored / killed): blame unknown. */
  readonly inconclusive: boolean
  /** Every failing case is FLAKY on base (no red, no branch-caused): noise; merge-batch re-gates once, lands on a pass. */
  readonly flakyOnly: boolean
  /** Failing tests of this gate observed FLAKY on base (ledgered whatever the group's verdict). */
  readonly flaky: readonly FlakyHit[]
  readonly note: string
}

const UNLISTED_CASE_RE = /^\s+- \[unlisted\] (.+?)(?: \([^()]*\))?$/
const FAIL_FILE_RE = /^\s*FAIL (tests\/[\w./-]+\.test\.[cm]?[jt]sx?) \((\d+) unlisted\b/

/** Gate-log failing cases of one file; `complete` only when the listed names cover the FAIL line's unlisted count. */
export interface GateFailCases {
  readonly cases: readonly string[]
  readonly complete: boolean
}

/** file -> failing cases from the gate log's `FAIL <file> (<n> unlisted ...)` + `- [unlisted] <case>` blocks.
 *  Placeholder (`<timeout>`) / truncated (> 5 listed) blocks are incomplete: they can never be explained. Pure. */
export function failingCasesFromGateLog(text: string): Map<string, GateFailCases> {
  const names = new Map<string, Set<string>>()
  const counts = new Map<string, number>()
  let cur = ''
  for (const raw of String(text || '').split('\n')) {
    const line = raw.replace(ANSI_RE, '')
    const f = FAIL_FILE_RE.exec(line)
    if (f) {
      cur = f[1]
      counts.set(cur, Math.max(counts.get(cur) ?? 0, Number(f[2])))
      names.set(cur, names.get(cur) ?? new Set())
      continue
    }
    const c = cur ? UNLISTED_CASE_RE.exec(line) : null
    if (c && !c[1].startsWith('<')) names.get(cur)?.add(c[1])
    else if (!/^\s/.test(line)) cur = ''
  }
  return new Map(
    [...names].map(([f, set]) => {
      const cases = [...set].sort()
      return [f, { cases, complete: cases.length > 0 && cases.length >= (counts.get(f) ?? 0) }]
    }),
  )
}

/** Per-file base outcome over BASE_CONFIRM_RUNS conclusive runs. */
interface BaseTally {
  readonly fails: number
  readonly runs: number
  /** Union of the case names the base runs listed failing (the only cases base flakiness can explain). */
  readonly cases: readonly string[]
}

export function createMainRedClassifier(opts: {
  readonly repo: string
  readonly rerunOnBase: RerunOnBase
  readonly say: (line: string) => void
  /** Kernel / critical (FP-corpus) suites: never FLAKY, any base reproduction locks red (scripts/test-tiers.ts). */
  readonly isKernelTest: (file: string) => boolean
}) {
  const memo = new Map<string, Map<string, BaseTally>>() // baseSha -> test file -> base fails / runs
  const short = (sha: string) => sha.slice(0, 8)
  const isRed = (f: string, t: BaseTally) =>
    t.fails >= RED_CONFIRM_MIN_FAILS || (t.fails > 0 && opts.isKernelTest(f))
  const isFlaky = (f: string, t: BaseTally) => t.fails > 0 && !isRed(f, t)
  /** BASE_CONFIRM_RUNS conclusive re-runs of `files`; any errored / killed run leaves every file unknown. */
  async function confirm(
    baseSha: string,
    files: readonly string[],
  ): Promise<Map<string, BaseTally> | null> {
    const fails = new Map(files.map(f => [f, 0]))
    const cases = new Map(files.map(f => [f, new Set<string>()]))
    for (let i = 0; i < BASE_CONFIRM_RUNS; i += 1) {
      const r = await opts.rerunOnBase({ repo: opts.repo, baseSha, files })
      if (r.kind === 'inconclusive') {
        opts.say(
          `merge-batch: base re-run on ${short(baseSha)} inconclusive (${r.fault}: ${r.detail}; ` +
            `run ${i + 1}/${BASE_CONFIRM_RUNS}); retried on the next classify`,
        )
        return null
      }
      for (const f of files) {
        const named = Object.hasOwn(r.value, f) ? r.value[f] : null
        if (!named) continue
        fails.set(f, (fails.get(f) ?? 0) + 1)
        for (const c of named) cases.get(f)?.add(c)
      }
    }
    return new Map(
      files.map(f => {
        const t = { fails: fails.get(f) ?? 0, runs: BASE_CONFIRM_RUNS }
        return [f, { ...t, cases: [...(cases.get(f) ?? [])].sort() }]
      }),
    )
  }
  async function classify(req: {
    readonly baseSha: string
    readonly logPath: string
  }): Promise<MainRedVerdict> {
    const none = {
      mainRed: false,
      tests: [],
      inconclusive: false,
      flakyOnly: false,
      flaky: [],
      note: '',
    }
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
    const known = memo.get(req.baseSha) ?? new Map<string, BaseTally>()
    memo.set(req.baseSha, known)
    const unknown = files.filter(f => !known.has(f))
    // An errored / killed re-run proves nothing either way: leave its files unknown so a later classify retries.
    const tallies = unknown.length ? await confirm(req.baseSha, unknown) : null
    for (const [f, t] of tallies ?? []) known.set(f, t)
    const gateCases = failingCasesFromGateLog(log)
    const flaky: FlakyHit[] = files.flatMap(f => {
      const t = known.get(f)
      return t && isFlaky(f, t)
        ? [{ test: f, baseSha: req.baseSha, ...t, logPath: req.logPath }]
        : []
    })
    // Case-level: a flaky file explains this gate only if every branch-failing case of it also failed on base.
    const explained = (f: string, t: BaseTally) => {
      const g = gateCases.get(f)
      return !!g?.complete && g.cases.every(c => t.cases.includes(c))
    }
    const red = files.filter(f => known.has(f) && isRed(f, known.get(f) as BaseTally))
    const clean = files.filter(f => {
      const t = known.get(f)
      return !!t && (t.fails === 0 || (isFlaky(f, t) && !explained(f, t)))
    })
    const undecided = files.filter(f => !known.has(f))
    const base = short(req.baseSha)
    if (undecided.length && !clean.length) {
      return {
        ...none,
        tests: red,
        inconclusive: true,
        flaky,
        note: `MAIN_RED_UNKNOWN: base re-run on ${base} inconclusive for ${undecided.join(',')}`,
      }
    }
    const tally = (f: string) => `${f} ${known.get(f)?.fails}/${known.get(f)?.runs}`
    if (clean.length) {
      const noise = [...red, ...flaky.map(h => h.test).filter(f => !clean.includes(f))]
      if (noise.length)
        opts.say(
          `merge-batch: ${noise.length}/${files.length} failing test(s) red/flaky on base ${base} ` +
            `(noise: ${noise.map(tally).join(',')}); bisecting the rest`,
        )
      return { ...none, tests: red, flaky }
    }
    if (!red.length) {
      return {
        ...none,
        flakyOnly: true,
        flaky,
        note: `FLAKY: ${flaky.map(h => tally(h.test)).join(',')} on base ${base}; gate failure is noise`,
      }
    }
    return {
      ...none,
      mainRed: true,
      tests: red,
      flaky,
      note: `MAIN_RED: ${red.map(tally).join(',')} also fail on base ${base}`,
    }
  }
  /** Tests confirmed red (>= RED_CONFIRM_MIN_FAILS / BASE_CONFIRM_RUNS, kernel: any) on `baseSha` this run. */
  const redOn = (baseSha: string) =>
    [...(memo.get(baseSha) ?? new Map<string, BaseTally>())]
      .filter(([f, t]) => isRed(f, t))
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
