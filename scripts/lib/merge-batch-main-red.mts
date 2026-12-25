/**
 * MAIN_RED classification for scripts/merge-batch.mjs: a batch gate that fails ONLY on tests that also fail on
 * the batch base SHA (main without the batch) is main-wide red, not the branches' fault.
 *
 *   - failingTestFilesFromGateLog(): failing test files named by the gate log (run-fast-tests `FAIL tests/...`,
 *     `FLAKE_RETRY_FAIL: tests/...`, scoped-runner `TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG tests/...:`).
 *   - rerunTestsOnBase(): re-runs exactly those files present on the base SHA (`git cat-file -e`; none present =
 *     conclusive clean, nothing run) through the base's own scoped runner (`bash scripts/run-fast-tests.sh --files
 *     a,b`, per-file wall cap SCOPED_FILE_TIMEOUT_SEC): in a detached worktree here, or, when the pool registry
 *     disables `local`, on one merge-gate-class pool node (merge-batch-base-rerun-place, `--base-ref <base>`); a pool
 *     with no online node (or no gate slot within the budget) is inconclusive `remote`, never a local run.
 *     Only a `TEST_FAIL` verdict counts as reproduced (with the case names it lists). An errored / timed-out /
 *     killed re-run, a per-file TEST_TIMEOUT / OPEN_HANDLE_HANG / INCONCLUSIVE, or a non-zero exit that names no
 *     per-file verdict for some file, is `inconclusive`
 *     (merge-infra-verdict.mts): base state unknown, never "0 failures" (no main-red, no branch blame).
 *   - createMainRedClassifier(): red confirmation (FLAKY-TESTS rule a). Each failing file is re-run on base
 *     BASE_CONFIRM_RUNS (3) times: red (locks main) only at N/N (RED_CONFIRM_MIN_FAILS, the count red-revert's
 *     bisect probes confirm with) AND with no open FLAKY ledger record (openFlakyTests: bounded by the record's age,
 *     `flakyRedWaiverMaxMs`, so an unfixed FLAKY record never waives a red main forever); any other reproduction is
 *     FLAKY (normal flaky handling, never a lock), 0 = branch blame. An N/N then re-runs on a second, distinct
 *     host (confirmOnSecondHost, RED-RERUN-HOSTS a): a clean pass there is host-specific FLAKY, a same-case failure
 *     confirms red, no eligible / an inconclusive second host keeps the lock on the first host's N/N
 *     (`MAIN_RED_SECOND_HOST_UNAVAILABLE`). Kernel / critical suites are never FLAKY: any
 *     base reproduction is red (as before). A FLAKY file only
 *     explains this gate's failure when the gate log lists EVERY failing case of it and each one also failed on
 *     base (case-level, so a branch breaking case B beside a base-flaky case A is still blamed); else the file is
 *     branch-caused. A flaky-only verdict never lands the failed gate itself: merge-batch re-gates once.
 *     Per-run memo (baseSha -> file -> fails/runs) so bisect sub-gates on the same base never re-run a file twice;
 *     `redOn(baseSha)` lists the tests confirmed red on that base. Only CONCLUSIVE runs are memoized: an errored /
 *     killed re-run leaves its files unknown (the next classify re-runs them), and a gate whose failures are all
 *     red/flaky-or-unknown on base (>= 1 unknown) is `inconclusive`, never branch blame.
 *   - writeMainRedLock(): stamps `main-red.lock` through main-red-lock-ownership.mts with
 *     `source=merge_batch_main_red`, `sha=<base>` and the structured `failed_tests=` fields (redLockFields), removed
 *     only by a PASS landing (--clear-red-lock); a lock another writer owns (manual / CI) is never overwritten.
 */
import { readFileSync } from 'node:fs'
import { readGateLog } from './merge-batch-gate-log.mts'
import {
  type GitRun,
  probeBaseFiles,
  rerunInLocalWorktree,
  spawnGit,
} from './merge-batch-base-rerun-io.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  type BaseRerunGate,
  gatePlacement,
  loadBaseRerunGate,
} from './merge-batch-base-rerun-place.mts'
import { stampRedLock } from './main-red-lock-ownership.mts'
import { type InfraVerdict, assertNever, conclusive, inconclusive } from './merge-infra-verdict.mts'
import { gateFailFile, redLockFields } from './merge-train-red-lock.mts'
import type { PoolOutcome, SchedulerSpawn } from './post-job-remote-offload.mts'
import { foldFlakyLedger, readFlakyRows } from './flaky-test-ledger.mts'
import {
  type BaseCheckVerdict,
  type RerunChecksOnBase,
  createBaseCheckClassifier,
  failedGatePhases,
} from './merge-batch-main-red-checks.mts'
export { rerunChecksAtCommits, rerunChecksOnBase } from './merge-batch-main-red-checks.mts'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'

export const MAIN_RED_LOCK_SOURCE = 'merge_batch_main_red'
/**
 * Structured red-main fact (`mainRed` field) of a merge-batch row whose status alone is not red: GATE_UNAVAILABLE
 * after an inconclusive base re-run (base state unknown = red). Carried row -> queue ticket -> merge result, read
 * only by redMainVerdict (kovo-dispatch-red-main.mts); never re-derived from the row's note text.
 */
export const MAIN_RED_UNKNOWN = 'MAIN_RED_UNKNOWN'
export type MainRedFact = typeof MAIN_RED_UNKNOWN

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const SCOPED_VERDICT_RE =
  /^(PASS|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG|INCONCLUSIVE) (tests\/[\w./-]+\.test\.[cm]?[jt]sx?):(?: (.*))?$/
// fast-test-hang-classifier TEST_FAIL detail: `<n> of <m> test(s) failed: <case>; <case>`.
const SCOPED_CASES_RE = /^(\d+) of \d+ test\(s\) failed: (.+)$/

/** Sorted unique failing test files named by a gate log (no traversal segments). Pure. */
export function failingTestFilesFromGateLog(text: string): string[] {
  const files = new Set<string>()
  for (const raw of String(text || '').split('\n')) {
    const file = gateFailFile(raw)
    if (file) files.add(file)
  }
  return [...files].sort()
}

/** One file's scoped-runner verdict that matters on base: a `TEST_FAIL` reproduction (with the case names it
 *  listed, `[]` when its summary named none), or no verdict: `INCONCLUSIVE` (killed / spawn failure / no TAP
 *  summary), `TEST_TIMEOUT` or `OPEN_HANDLE_HANG` (the base run never finished: base state unknown, never clean). */
export type ScopedFileVerdict =
  | { readonly kind: 'reproduced'; readonly cases: readonly string[] }
  | { readonly kind: 'inconclusive'; readonly detail: string }

/** Scoped-runner statuses that are no verdict on base (the file never reached a conclusive TAP summary). */
const NO_VERDICT_STATUSES: ReadonlySet<string> = new Set([
  'INCONCLUSIVE',
  'TEST_TIMEOUT',
  'OPEN_HANDLE_HANG',
])

/** file -> verdict for every file the scoped runner classed `TEST_FAIL` or no-verdict (`INCONCLUSIVE` /
 *  `TEST_TIMEOUT` / `OPEN_HANDLE_HANG`); only PASS is absent (clean). A file named both ways stays inconclusive. Pure. */
export function scopedFileVerdicts(scopedOutput: string): Record<string, ScopedFileVerdict> {
  const out: Record<string, ScopedFileVerdict> = {}
  for (const line of String(scopedOutput || '').split('\n')) {
    const m = SCOPED_VERDICT_RE.exec(line.replace(ANSI_RE, '').trim())
    if (!m) continue
    const prev = Object.hasOwn(out, m[2]) ? out[m[2]] : null
    if (NO_VERDICT_STATUSES.has(m[1])) {
      const detail = m[1] === 'INCONCLUSIVE' ? (m[3] ?? '') : `${m[1]}${m[3] ? `: ${m[3]}` : ''}`
      out[m[2]] = { kind: 'inconclusive', detail }
    }
    if (m[1] !== 'TEST_FAIL' || prev?.kind === 'inconclusive') continue
    const c = SCOPED_CASES_RE.exec(m[3] ?? '')
    const names = c ? c[2].split('; ') : []
    const complete = c !== null && names.length === Number(c[1])
    const had = prev?.kind === 'reproduced' ? prev.cases : []
    out[m[2]] = {
      kind: 'reproduced',
      cases: [...new Set([...had, ...(complete ? names : [])])].sort(),
    }
  }
  return out
}

/** Reproduced file -> failing case names the scoped runner listed (`[]`: failed without a usable case list). */
export type FailedCases = Readonly<Record<string, readonly string[]>>
/** One base re-run: conclusive reproduced failures, or inconclusive (base state unknown). */
export type BaseRerun = InfraVerdict<FailedCases>
/** Which hosts a base re-run may use: any eligible one, or (second-host confirmation) none of `hosts`. */
export type RerunScope =
  | { readonly kind: 'any' }
  | { readonly kind: 'other_than'; readonly hosts: readonly string[] }
export interface RerunReq {
  readonly repo: string
  readonly baseSha: string
  readonly files: readonly string[]
  readonly scope: RerunScope
  /** Told the host a run executed on (`local`: this host's worktree); a run that names none never calls it. */
  readonly ranOn: (host: string) => void
}
export type RerunOnBase = (req: RerunReq) => Promise<BaseRerun>
const scopeAllows = (scope: RerunScope, host: string): boolean =>
  scope.kind === 'any' || !scope.hosts.includes(host)

/** Reproduced cases of `files` only (a re-run never reproduces a file it was not asked to run), or null when any of them is INCONCLUSIVE (base state unknown). Pure. */
function reproducedOf(scopedOutput: string, files: readonly string[]): FailedCases | null {
  const verdicts = scopedFileVerdicts(scopedOutput)
  const cases: Record<string, readonly string[]> = {}
  for (const f of files) {
    if (!Object.hasOwn(verdicts, f)) continue
    const v = verdicts[f] as ScopedFileVerdict
    switch (v.kind) {
      case 'inconclusive':
        return null
      case 'reproduced':
        cases[f] = v.cases
        break
      default:
        return assertNever(v)
    }
  }
  return cases
}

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
 * without naming a per-file verdict for every file (a crashed loader / runner: base state unknown), or named any
 * of them INCONCLUSIVE (killed / no TAP summary). Pure.
 */
export function scopedRerunCases(
  code: number,
  scopedOutput: string,
  files: readonly string[],
): FailedCases | null {
  const named = verdictFiles(scopedOutput)
  if (code !== 0 && files.some(f => !named.has(f))) return null
  return reproducedOf(scopedOutput, files)
}

/** Where a base re-run executes: this host's detached worktree, or one pool node when the registry parks `local`. */
type RerunPlace =
  | { readonly kind: 'local' }
  | { readonly kind: 'pool' }
  | { readonly kind: 'refused'; readonly verdict: BaseRerun }

/**
 * `pool` (never a local run) when the pool registry parks `local` (post-job-remote-offload `isLocalNodeDisabled`,
 * the one owner of that answer); a malformed registry is `refused` (fail closed). Loaded lazily: that module's
 * run-batch.mjs top-level import stays off every main-red importer's load path.
 */
async function rerunPlace(): Promise<RerunPlace> {
  const { isLocalNodeDisabled } = await import('./post-job-remote-offload.mts')
  try {
    return { kind: isLocalNodeDisabled() ? 'pool' : 'local' }
  } catch (err) {
    const msg = (err as Error).message
    const why = `pool registry unreadable (${msg}); base re-run never falls back to this host`
    return { kind: 'refused', verdict: inconclusive('setup', why) }
  }
}

/** The pool transport of a `local`-disabled base re-run (tests inject it: no real ssh). */
export interface BaseRerunPoolIo {
  /** Every base-side `git` call (the commit check, the per-file base probe, the worktree add/remove). */
  readonly git: GitRun
  readonly scheduler: () => Promise<SchedulerSpawn>
  /** The re-run's merge-gate-class placement (merge-batch-base-rerun-place: the sharded gate's one-node rule). */
  readonly gate: () => Promise<BaseRerunGate>
  readonly say: (line: string) => void
}
const LOCAL_DISABLED = 'local node disabled in the pool registry'

/**
 * The scoped re-run of `present` on one pool node at `baseSha`, placed merge-gate-class (merge-batch-base-rerun-place:
 * worker saturation waits for a gate slot, never refuses) and run through post-job-remote-offload
 * `runOnPlacedPoolNodeAtRef`, with merge-batch-remote-rerun's wall-capped, sentinel-terminated command and parser.
 * Unplaced (no online node, or no slot within the budget), a faulted remote-exec or no completion sentinel is
 * inconclusive; never a local run.
 */
async function rerunOnPoolNode(
  req: { readonly repo: string; readonly baseSha: string; readonly ranOn: (host: string) => void },
  present: readonly string[],
  io: BaseRerunPoolIo,
): Promise<BaseRerun> {
  const { runOnPlacedPoolNodeAtRef } = await import('./post-job-remote-offload.mts')
  const { parseRemoteRerun, remoteRerunBudgetMs, remoteRerunCmd } =
    await import('./merge-batch-remote-rerun.mts')
  const { LANDING_GIT_TIMEOUT_MS } = await import('./merge-batch-publish.mts')
  let out: PoolOutcome
  try {
    // The runner's wall cap + one landing-git bound of ship time: the remote-exec spawn, its held lease, slot wait.
    const timeoutMs = remoteRerunBudgetMs(present, LANDING_GIT_TIMEOUT_MS)
    const [scheduler, gate] = [await io.scheduler(), await io.gate()]
    const place = gatePlacement(gate, { label: 'base-rerun', budgetMs: timeoutMs, say: io.say })
    const run = { label: 'base-rerun', cwd: req.repo, baseRef: req.baseSha, jobKind: 'merge-gate' }
    const argv = ['bash', '-c', remoteRerunCmd(present)]
    const via = { scheduler, env: ensureKovoTmpEnv(), say: io.say }
    out = await runOnPlacedPoolNodeAtRef({ ...run, ...via, argv, writes: [], timeoutMs }, place)
  } catch (err) {
    return inconclusive(
      'remote',
      `${LOCAL_DISABLED}; pool re-run faulted: ${(err as Error).message}`,
    )
  }
  switch (out.where) {
    case 'unplaced':
      return inconclusive(
        'remote',
        `${LOCAL_DISABLED}; no pool node ran the base re-run: ${out.reason}`,
      )
    case 'remote': {
      const { status, stdout, stderr } = out.result
      // `remote-exec --json` routes the remote command's output to stderr; the command itself always exits 0.
      if (status !== 0) {
        const tail = stderr.trim().split('\n').slice(-1)[0] ?? ''
        return inconclusive(
          'crash',
          `remote re-run @${out.node} remote-exec exit=${status ?? 'signal'}: ${tail}`,
        )
      }
      req.ranOn(out.node)
      return parseRemoteRerun(`${stderr}\n${stdout}`, present, out.node)
    }
    default:
      return assertNever(out)
  }
}

/**
 * Re-run `files` on `baseSha` with the base's own scoped fast-test runner. Files absent on base (added by the batch)
 * can never reproduce there: all absent = conclusive clean, nothing run. With `local` enabled the present files run in
 * a detached worktree here; with `local` disabled on one pool node (`rerunOnPoolNode`), never on this host.
 */
export function makeRerunTestsOnBase(io: BaseRerunPoolIo): RerunOnBase {
  return async ({ repo, baseSha, files, scope, ranOn }) => {
    // A probe fault is inconclusive: never "absent on base", which would read as a clean re-run of nothing.
    const probe = probeBaseFiles(io.git, repo, baseSha, files)
    if (probe.kind === 'inconclusive') return probe
    const present = probe.value
    if (!present.length) return conclusive<FailedCases>({})
    const place = await rerunPlace()
    switch (place.kind) {
      case 'refused':
        return place.verdict
      case 'pool':
        // The pool picker takes no exclusion: a second-host confirmation is never placed blind.
        if (scope.kind === 'other_than')
          return inconclusive(
            'remote',
            `${LOCAL_DISABLED}; pool placement cannot exclude ${scope.hosts}`,
          )
        return rerunOnPoolNode({ repo, baseSha, ranOn }, present, io)
      case 'local':
        if (!scopeAllows(scope, 'local'))
          return inconclusive('remote', 'this host already ran the base re-run; no second host')
        ranOn('local')
        return rerunInLocalWorktree(io.git, repo, baseSha, present, (rc, out) =>
          scopedRerunCases(rc, out, present),
        )
      default:
        return assertNever(place)
    }
  }
}

/** The production base re-run: the real pool-scheduler transport (loaded lazily), routing lines on stderr. */
export const rerunTestsOnBase: RerunOnBase = makeRerunTestsOnBase({
  git: spawnGit,
  scheduler: async () => (await import('./post-job-remote-offload.mts')).spawnPoolScheduler,
  gate: loadBaseRerunGate,
  say: line => process.stderr.write(`${line}\n`),
})

/** Base re-runs per failing file before a verdict (FLAKY-TESTS rule a). */
export const BASE_CONFIRM_RUNS = 3
/**
 * Fails out of BASE_CONFIRM_RUNS that confirm a file red: N/N, shared by the MAIN_RED lock and red-revert's bisect
 * probes so a lock is only ever written on a base those probes also call red; 1..below = FLAKY; 0 = branch blame.
 */
export const RED_CONFIRM_MIN_FAILS = BASE_CONFIRM_RUNS

/**
 * One N/N file's second-host confirmation (RED-RERUN-HOSTS a): after BASE_CONFIRM_RUNS / BASE_CONFIRM_RUNS on host(s)
 * `first`, the same file re-runs up to BASE_CONFIRM_RUNS times on a distinct host. A failure there of the same cases
 * confirms red; a clean pass on every run is a host-specific FLAKY (never a lock); an inconclusive run, no eligible
 * second host or an unrecorded first host keeps today's lock on `first`'s N/N.
 */
export type SecondHostVerdict =
  | {
      readonly kind: 'confirmed_two_hosts'
      readonly first: readonly string[]
      readonly second: readonly string[]
      readonly fails: number
      readonly runs: number
    }
  | {
      readonly kind: 'host_specific_flaky'
      readonly first: readonly string[]
      readonly second: readonly string[]
      readonly runs: number
    }
  | { readonly kind: 'second_host_unavailable'; readonly reason: string }

/** Did base cases `b` reproduce `a`'s failure: any shared case, or either side named none (fail closed: red). Pure. */
const sameCases = (a: readonly string[], b: readonly string[]) =>
  !a.length || !b.length || b.some(c => a.includes(c))

/**
 * Re-run `firstCases`' files (each N/N on `first`) on a host outside `first`, BASE_CONFIRM_RUNS times, stopping once
 * every file reproduced. Shared by the MAIN_RED classifier and red-revert's bisect probes (one confirm rule). Logs
 * `MAIN_RED_SECOND_HOST_UNAVAILABLE` / `MAIN_RED_HOST_SPECIFIC_FLAKY` / `MAIN_RED_CONFIRMED_TWO_HOSTS`.
 */
export async function confirmOnSecondHost(req: {
  readonly repo: string
  readonly baseSha: string
  readonly rerunOnBase: RerunOnBase
  readonly first: readonly string[]
  readonly firstCases: ReadonlyMap<string, readonly string[]>
  readonly say: (line: string) => void
}): Promise<ReadonlyMap<string, SecondHostVerdict>> {
  const files = [...req.firstCases.keys()]
  const base = req.baseSha.slice(0, 8)
  const all = (v: SecondHostVerdict) => new Map(files.map(f => [f, v]))
  const unavailable = (reason: string) => {
    req.say(
      `MAIN_RED_SECOND_HOST_UNAVAILABLE base=${base} files=${files.join(',')} ` +
        `first=${req.first.join('+') || '?'} reason=${reason}; locking on the first host's N/N`,
    )
    return all({ kind: 'second_host_unavailable', reason })
  }
  if (!files.length) return new Map()
  if (!req.first.length) return unavailable('first host unrecorded')
  const second = new Set<string>()
  const fails = new Map(files.map(f => [f, 0]))
  let runs = 0
  while (runs < BASE_CONFIRM_RUNS && files.some(f => !fails.get(f))) {
    const r = await req.rerunOnBase({
      repo: req.repo,
      baseSha: req.baseSha,
      files,
      scope: { kind: 'other_than', hosts: req.first },
      ranOn: h => second.add(h),
    })
    runs += 1
    if (r.kind === 'inconclusive') return unavailable(`${r.fault}: ${r.detail}`)
    for (const f of files) {
      if (!Object.hasOwn(r.value, f)) continue
      const b = r.value[f] as readonly string[]
      if (sameCases(req.firstCases.get(f) ?? [], b)) fails.set(f, (fails.get(f) ?? 0) + 1)
    }
  }
  const hosts = [...second].sort()
  if (!hosts.length) return unavailable('second host unrecorded')
  if (hosts.some(h => req.first.includes(h))) return unavailable(`ran on first host ${hosts}`)
  const out = new Map<string, SecondHostVerdict>()
  for (const f of files) {
    const n = fails.get(f) ?? 0
    out.set(
      f,
      n
        ? { kind: 'confirmed_two_hosts', first: req.first, second: hosts, fails: n, runs }
        : { kind: 'host_specific_flaky', first: req.first, second: hosts, runs },
    )
  }
  const pick = (k: SecondHostVerdict['kind']) => files.filter(f => out.get(f)?.kind === k)
  const tag = `first=${req.first.join('+')} second=${hosts.join('+')} base=${base}`
  const flaky = pick('host_specific_flaky')
  const red = pick('confirmed_two_hosts')
  if (flaky.length)
    req.say(`MAIN_RED_HOST_SPECIFIC_FLAKY ${tag} files=${flaky.join(',')}: FLAKY, no lock`)
  if (red.length) req.say(`MAIN_RED_CONFIRMED_TWO_HOSTS ${tag} files=${red.join(',')}`)
  return out
}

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

/** Per-file base outcome over BASE_CONFIRM_RUNS conclusive runs (plus any second-host runs). */
interface BaseTally {
  readonly fails: number
  readonly runs: number
  /** N/N on base and not host-specific (kernel: N/N alone): the red candidate a MAIN_RED lock may name. */
  readonly confirmed: boolean
  /** Union of the case names the base runs listed failing (the only cases base flakiness can explain). */
  readonly cases: readonly string[]
}

/**
 * Tests with an open FLAKY record in `<state>/flaky-tests.jsonl`: flaky observations and no fix landed since (or the
 * test went FLAKY again after its fix), opened less than `flakyRedWaiverMaxMs` ago (run-safety-budgets merge-gate
 * leaf). The record opens at its first flaky row since the last landed fix; later rows never extend it, so a test
 * whose fix never lands stops waiving an N/N base reproduction and that red main is real (MAIN_RED). An unparseable
 * opening `ts` is expired (fail closed: red). A malformed ledger throws (the caller fails closed: no verdict, no lock).
 */
export function openFlakyTests(stateDir: string): ReadonlySet<string> {
  const rows = readFlakyRows(stateDir)
  const openedAt = new Map<string, string>()
  for (const r of rows) {
    if (r.kind === 'flaky_fix_landed') openedAt.delete(r.test)
    else if (r.kind === 'flaky_test' && !openedAt.has(r.test)) openedAt.set(r.test, r.ts)
  }
  const maxAgeMs = resolveMergeGateHangBudget('flakyRedWaiverMaxMs', process.env)
  const now = Date.now()
  const open = new Set<string>()
  for (const s of foldFlakyLedger(rows).values()) {
    if (!s.last || (s.fixLanded && s.repeatsAfterFix === 0)) continue
    const opened = Date.parse(openedAt.get(s.test) ?? '')
    if (Number.isFinite(opened) && now - opened < maxAgeMs) open.add(s.test)
  }
  return open
}

export function createMainRedClassifier(opts: {
  readonly repo: string
  readonly rerunOnBase: RerunOnBase
  readonly say: (line: string) => void
  /** Kernel / critical (FP-corpus) suites: never FLAKY, any base reproduction locks red (scripts/test-tiers.ts). */
  readonly isKernelTest: (file: string) => boolean
  /** Tests with an open FLAKY ledger record (openFlakyTests): never red / locked, always normal flaky handling. */
  readonly openFlakyTests: () => ReadonlySet<string>
  /** Failing gate checks re-run on base (merge-batch-main-red-checks.mts): a base that fails them today is red. */
  readonly rerunChecksOnBase: RerunChecksOnBase
}) {
  const checksOnBase = createBaseCheckClassifier(opts)
  const memo = new Map<string, Map<string, BaseTally>>() // baseSha -> test file -> base fails / runs
  const redChecks = new Map<string, Set<string>>() // baseSha -> gate checks a MAIN_RED verdict found red on it
  const short = (sha: string) => sha.slice(0, 8)
  const confirmedRun = (t: BaseTally) => t.confirmed
  /** Kernel: any reproduction. Else N/N on base with no open FLAKY record (`open`: openFor). */
  const isRed = (f: string, t: BaseTally, open: ReadonlySet<string>) =>
    t.fails > 0 && (opts.isKernelTest(f) || (confirmedRun(t) && !open.has(f)))
  const isFlaky = (f: string, t: BaseTally, open: ReadonlySet<string>) =>
    t.fails > 0 && !isRed(f, t, open)
  /** The open FLAKY records, read only when one decides a verdict (a non-kernel file failing N/N on base). */
  function openFor(files: readonly string[], known: Map<string, BaseTally>, base: string) {
    const decides = files.filter(f => {
      const t = known.get(f)
      return !!t && confirmedRun(t) && !opts.isKernelTest(f)
    })
    if (!decides.length) return new Set<string>()
    const open = opts.openFlakyTests()
    for (const f of decides.filter(x => open.has(x)))
      opts.say(
        `merge-batch: ${f} failed N/N on base ${base} but has an open FLAKY record: FLAKY, never MAIN_RED`,
      )
    return open
  }
  /** BASE_CONFIRM_RUNS conclusive re-runs of `files`; any errored / killed run leaves every file unknown. */
  async function confirm(
    baseSha: string,
    files: readonly string[],
  ): Promise<Map<string, BaseTally> | null> {
    const fails = new Map(files.map(f => [f, 0]))
    const cases = new Map(files.map(f => [f, new Set<string>()]))
    const first = new Set<string>()
    const scope = { kind: 'any' } as const
    for (let i = 0; i < BASE_CONFIRM_RUNS; i += 1) {
      const r = await opts.rerunOnBase({
        repo: opts.repo,
        baseSha,
        files,
        scope,
        ranOn: h => first.add(h),
      })
      if (r.kind === 'inconclusive') {
        opts.say(
          `merge-batch: base re-run on ${short(baseSha)} inconclusive (${r.fault}: ${r.detail}; ` +
            `run ${i + 1}/${BASE_CONFIRM_RUNS}); retried on the next classify`,
        )
        return null
      }
      for (const f of files) {
        // Presence (never array truthiness) is the reproduction: inconclusive files made the run inconclusive.
        if (!Object.hasOwn(r.value, f)) continue
        fails.set(f, (fails.get(f) ?? 0) + 1)
        for (const c of r.value[f] as readonly string[]) cases.get(f)?.add(c)
      }
    }
    const caseList = (f: string) => [...(cases.get(f) ?? [])].sort()
    // Kernel suites are red on any reproduction: no second host decides them.
    const nn = files.filter(
      f => (fails.get(f) ?? 0) >= RED_CONFIRM_MIN_FAILS && !opts.isKernelTest(f),
    )
    const second = await confirmOnSecondHost({
      repo: opts.repo,
      baseSha,
      rerunOnBase: opts.rerunOnBase,
      first: [...first].sort(),
      firstCases: new Map(nn.map(f => [f, caseList(f)])),
      say: opts.say,
    })
    return new Map(
      files.map(f => {
        const n = fails.get(f) ?? 0
        const v = second.get(f)
        const extra =
          v?.kind === 'confirmed_two_hosts' || v?.kind === 'host_specific_flaky' ? v : null
        const t = {
          fails: n + (extra?.kind === 'confirmed_two_hosts' ? extra.fails : 0),
          runs: BASE_CONFIRM_RUNS + (extra?.runs ?? 0),
          confirmed: n >= RED_CONFIRM_MIN_FAILS && v?.kind !== 'host_specific_flaky',
        }
        return [f, { ...t, cases: caseList(f) }]
      }),
    )
  }
  const none: MainRedVerdict = {
    mainRed: false,
    tests: [],
    inconclusive: false,
    flakyOnly: false,
    flaky: [],
    note: '',
  }
  async function classify(req: {
    readonly baseSha: string
    readonly logPath: string
  }): Promise<MainRedVerdict> {
    const read = readGateLog(req.logPath)
    if (read.kind === 'unknown') {
      opts.say(`merge-batch: ${MAIN_RED_UNKNOWN}: ${read.why}`)
      return { ...none, inconclusive: true, note: `${MAIN_RED_UNKNOWN}: ${read.why}` }
    }
    const log = read.text
    const files = failingTestFilesFromGateLog(log)
    const t = files.length ? await classifyTests(req, log, files) : null
    const phases = failedGatePhases(log)
    const c: BaseCheckVerdict = phases.length
      ? await checksOnBase(req.baseSha, phases)
      : { kind: 'none' }
    const v = withBaseChecks(t, c)
    // A check-only MAIN_RED names no test: remember its red checks so redOn's lock names them (else nothing locks).
    if (v.mainRed && c.kind === 'red') {
      const seen = redChecks.get(req.baseSha) ?? new Set<string>()
      for (const p of c.red) seen.add(p)
      redChecks.set(req.baseSha, seen)
    }
    return v
  }
  /**
   * Fold the base check verdict into the test verdict `t` (null: no failing test file). A check passing on base is
   * branch-caused; an unknown base check state leaves only a conclusive test blame standing; a check red on base
   * makes the gate main-red unless a failing test is branch-caused, or (no failing test file) a failing phase the
   * base registry does not declare stays unexplained (normal blame, as before).
   */
  function withBaseChecks(t: MainRedVerdict | null, c: BaseCheckVerdict): MainRedVerdict {
    const testBlame = !!t && !t.mainRed && !t.inconclusive && !t.flakyOnly
    const base = t ?? none
    switch (c.kind) {
      case 'none':
        return base
      case 'branch':
        return {
          ...base,
          mainRed: false,
          inconclusive: false,
          flakyOnly: false,
          note: `${c.clean.join(' | ')} pass on base`,
        }
      case 'inconclusive':
        if (testBlame) return base
        return {
          ...base,
          mainRed: false,
          flakyOnly: false,
          inconclusive: true,
          note: `${MAIN_RED_UNKNOWN}: ${c.detail}`,
        }
      case 'red': {
        if (testBlame || t?.inconclusive || (!t && c.unmatched.length)) return base
        const note = `MAIN_RED: gate check(s) ${c.red.join(' | ')} also fail on base today${t ? `; ${t.note}` : ''}`
        return { ...base, mainRed: true, flakyOnly: false, note }
      }
      default:
        return assertNever(c)
    }
  }
  async function classifyTests(
    req: { readonly baseSha: string; readonly logPath: string },
    log: string,
    files: readonly string[],
  ): Promise<MainRedVerdict> {
    const known = memo.get(req.baseSha) ?? new Map<string, BaseTally>()
    memo.set(req.baseSha, known)
    const unknown = files.filter(f => !known.has(f))
    // An errored / killed re-run proves nothing either way: leave its files unknown so a later classify retries.
    const tallies = unknown.length ? await confirm(req.baseSha, unknown) : null
    for (const [f, t] of tallies ?? []) known.set(f, t)
    const base = short(req.baseSha)
    let open: ReadonlySet<string>
    try {
      open = openFor(files, known, base)
    } catch (err) {
      const why = `flaky ledger unreadable (${(err as Error).message})`
      return { ...none, inconclusive: true, note: `${MAIN_RED_UNKNOWN}: ${why}` }
    }
    const gateCases = failingCasesFromGateLog(log)
    const flaky: FlakyHit[] = files.flatMap(f => {
      const t = known.get(f)
      return t && isFlaky(f, t, open)
        ? [
            {
              test: f,
              baseSha: req.baseSha,
              fails: t.fails,
              runs: t.runs,
              cases: t.cases,
              logPath: req.logPath,
            },
          ]
        : []
    })
    // Case-level: a flaky file explains this gate only if every branch-failing case of it also failed on base.
    const explained = (f: string, t: BaseTally) => {
      const g = gateCases.get(f)
      return !!g?.complete && g.cases.every(c => t.cases.includes(c))
    }
    const red = files.filter(f => known.has(f) && isRed(f, known.get(f) as BaseTally, open))
    const clean = files.filter(f => {
      const t = known.get(f)
      return !!t && (t.fails === 0 || (isFlaky(f, t, open) && !explained(f, t)))
    })
    const undecided = files.filter(f => !known.has(f))
    if (undecided.length && !clean.length) {
      return {
        ...none,
        tests: red,
        inconclusive: true,
        flaky,
        note: `${MAIN_RED_UNKNOWN}: base re-run on ${base} inconclusive for ${undecided.join(',')}`,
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
  /**
   * Tests confirmed red on `baseSha` this run (the MAIN_RED lock's tests): N/N with no open FLAKY record (re-read
   * now, so a FLAKY row this run ledgered counts), kernel: any. An unreadable ledger confirms nothing: no lock.
   */
  const redOn = (baseSha: string): RedOnBase => {
    const known = memo.get(baseSha) ?? new Map<string, BaseTally>()
    const checks = [...(redChecks.get(baseSha) ?? [])].sort()
    let open: ReadonlySet<string>
    try {
      open = openFor([...known.keys()], known, short(baseSha))
    } catch (err) {
      opts.say(
        `merge-batch: MAIN_RED lock not written: flaky ledger unreadable (${(err as Error).message})`,
      )
      return { tests: [], checks: [] }
    }
    const tests = [...known]
      .filter(([f, t]) => isRed(f, t, open))
      .map(([f]) => f)
      .sort()
    return { tests, checks }
  }
  return { classify, redOn }
}

/** What is red on one base this run: confirmed red test files and gate checks a MAIN_RED verdict found red there. */
export interface RedOnBase {
  readonly tests: readonly string[]
  readonly checks: readonly string[]
}

/**
 * merge-batch's post-run lock step: red tests or red gate checks on the CURRENT base (no green landing since) lock
 * main (checks are named in `failed_jobs`), so a check-only MAIN_RED stops the drain instead of re-gating forever.
 */
export function lockRedBase(
  red: RedOnBase,
  req: {
    readonly lockFile: string
    readonly base: string
    readonly baseSha: string
    readonly at: string
    readonly dryRun: boolean
  },
): void {
  if (!red.tests.length && !red.checks.length) return
  const checks = red.checks.length ? ` checks=${red.checks.join(' | ')}` : ''
  process.stderr.write(`MAIN_RED base=${req.baseSha} tests=${red.tests.join(',')}${checks}\n`)
  if (!req.dryRun) writeMainRedLock(req.lockFile, { ...req, tests: red.tests, checks: red.checks })
}

/**
 * Stamp `main-red.lock` for a base SHA whose tests are red on their own, never over a lock someone else owns:
 * main-red-lock-ownership.mts `stampRedLock(…, 'refresh-own')` creates the lock (create-only link, fresh `lockId=`)
 * or rewrites an existing `merge_batch_main_red` lock keeping its id (red-revert's `--clear-red-lock-if <lockId>`
 * stays valid across the re-stamp). A lock of any other source (manual `--set-red-lock`, `ci_check` /
 * `ci_auto_heal`) stays byte-identical and is reported as `MAIN_RED_LOCK_KEPT` on stderr: main is locked either way,
 * and red-revert only reverts its own.
 */
export function writeMainRedLock(
  lockFile: string,
  req: {
    readonly base: string
    readonly baseSha: string
    readonly tests: readonly string[]
    readonly checks: readonly string[]
    readonly at: string
  },
): void {
  const what = [
    ...(req.tests.length ? [`${req.tests.length} gate-failing test(s)`] : []),
    ...(req.checks.length ? [`${req.checks.length} gate check(s)`] : []),
  ].join(' and ')
  const reason = `merge-batch MAIN_RED: ${what} also fail on ${req.base}@${req.baseSha.slice(0, 8)}`
  const head = `locked_at=${req.at}\nbase=${req.base}\nsha=${req.baseSha}\nreason=${reason}\nsource=${MAIN_RED_LOCK_SOURCE}\n`
  const body =
    head + redLockFields({ failedJobs: [...req.checks], failedTests: [...req.tests], error: '' })
  const r = stampRedLock(lockFile, body, 'refresh-own')
  if (r.outcome === 'kept') keptForeignLock(lockFile, r.lock.source)
}

function keptForeignLock(lockFile: string, source: string): void {
  process.stderr.write(
    `MAIN_RED_LOCK_KEPT file=${lockFile} source=${source || 'manual'} reason=lock_owned_by_other_writer\n`,
  )
}
