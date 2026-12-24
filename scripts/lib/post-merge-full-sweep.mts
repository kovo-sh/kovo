/**
 * FAST_IMPACT_P0 merge-gate lane + its async full-suite post-merge sweep (SPEED-PROCESS-V2: b).
 *
 * Admission (`admitFastImpactGate`, called by merge-batch-default-gate.mts for a default-selection gate):
 * a batch whose EVERY member holds a live (`in_flight`) `critical` (p0) merge-train ticket gates on its bounded
 * reverse-import closure instead of the default merge gate. `planFastImpactGate` decides, fail-closed:
 *   - `normal`: any member is not a live p0 ticket (p1/p2/p3, a carry ref, a manual run): the default gate, unchanged.
 *   - `full_sync`: the default synchronous merge gate (every suite its own plan selects, R3-05, KIS), unchanged, when
 *     the diff touches `src/server/{kernel,proof-kernel}/**`, a package manifest / lockfile, a `tsconfig*.json`, or
 *     the gate runners (`scripts/worker-gate.sh`, `scripts/merge-batch.mjs`, `scripts/run-fast-tests.*`); when the
 *     merge gate's own selector (gate-graph-select.mts) or test-impact's closure lane says FULL or kernel-dependency;
 *     when the closure reaches more than FAST_IMPACT_MAX_CLOSURE_SUITES suites; or on any error.
 *   - `fast_impact_p0`: the closure suites + FAST_IMPACT_GUARD_SUITES, run through the gate's own
 *     `--shard 1/1 --shard-files-from <list>` (merge-batch-shard-files.mts; shard 1 keeps every static check, tsc,
 *     strict scope, unwired, prod-deps).
 * An admitted tip is marked in `refs/notes/fast-impact-p0` BEFORE it gates (an unwritable note fails closed to the
 * default gate), so the landing can never lose its sweep.
 *
 * Every other merge gate whose PASS ran a non-full fast lane (graph / scripts selection) or skipped a test unit on an
 * enforced gate unit cache hit is marked `SCOPED_GATE` in the same notes ref after it passes (`markScopedGatePass`, post-merge-full-sweep-mark.mts;
 * merge-batch-default-gate.mts), so scoped selection always has this full-suite backstop on the base. A failing file the
 * swept tips' gates skipped on a cache hit latches the gate unit cache consult off (`latchOnSkippedUnitDisagreement`).
 *
 * Sweep (`scheduleFullSweepAfterLanding`, called by merge-batch-landing.mts `fastForward`): a tip carrying that note
 * (either lane) owes a sweep — its `scheduled` row in `<state>/post-merge-full-sweep.jsonl` is appended only once the tip
 * is published (the --push `follow` stage after origin accepted it, or a `full` landing once the base moved; a rejected
 * push ledgers nothing). Ledger I/O, missing-object retirement and compaction: post-merge-full-sweep-ledger.mts.
 * Landings never spawn a runner: the
 * hourly systemd user timer `kovo-merge-hourly-sweep.timer` (installed on the train host by
 * scripts/install-merge-hourly-sweep-timer.sh) runs `run` (below), which sweeps the newest owed base head (local or
 * origin, so a published landing whose local <base> did not follow is still swept). A missed hour shows up as the
 * `FULL_SWEEP_OVERDUE` line of `merge-queue-daemon.mjs --status` (merge-queue-full-sweep-overdue.mts). The obligation settles only on a conclusive row (`passed` / `regression` /
 * `not_reproduced`) for a head containing it; an `inconclusive` sweep leaves it pending for the next runner. The runner
 * holds `<state>/post-merge-full-sweep.lock` (a live holder => `coalesced`; it re-reads the base heads after each
 * sweep and once more after releasing, even after an inconclusive one), so rapid landings sweep the newest base head
 * once instead of piling up; a head whose sweep was inconclusive is not retried within the same run (no spin). One
 * sweep = the full fast suite (`KOVO_POST_MERGE_SWEEP_CMD`, default run-fast-tests.sh `--suites-only`) on a detached
 * worktree of that head: a local one, or (the registry parks `local`, remote-sharded-gate `tipExecutor`) a pool
 * node's through `remote-gate`, never this host; no node placed => an `unplaced` row (still owed, like inconclusive).
 * Admission's tip ports (impact closure, graph selection) likewise run on a pool node then (`fast-impact-ports`).
 * Every child exit is read through merge-infra-verdict.mts: a crash / timeout / unnamed
 * failure is `inconclusive` (recorded, nothing locked). Failing files are confirmed on the
 * same SHA by the MAIN_RED classifier (merge-batch-main-red.mts, BASE_CONFIRM_RUNS re-runs, open FLAKY records never
 * red); confirmed-red files stamp `main-red.lock` (`source=merge_batch_main_red`, `failed_tests=`; only while the swept
 * head is still a base head: post-merge-full-sweep-red-lock.mts), which the existing red-lock / auto-revert hook
 * (merge-train-red-revert.mts) consumes, plus a `regression` incident record.
 *
 *   node scripts/lib/post-merge-full-sweep.mts run --repo <dir> --base <ref> --state-dir <dir>
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isKernelOrCriticalTestFile } from '../test-tiers.ts'
import { type MergeGraphSelection, selectMergeGateTests } from './gate-graph-select.mts'
import { SHARD_FILE_RE } from './merge-batch-shard-files.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { latchConsult, sweepCacheOffCmd, sweepCacheOffEnv } from './gate-unit-cache-latch.mts'
import { readFileTextOrNull } from './file-lock.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import {
  type ScheduledSweep,
  type SweepEvent,
  type SweepRecord,
  appendConclusiveSweepRow,
  appendSweepRow,
  containsCommit,
  reachableFrom,
  readSweepLedger,
} from './post-merge-full-sweep-ledger.mts'
import { acquireSweepLock, releaseSweepLock } from './post-merge-full-sweep-lock.mts'
import {
  FAST_IMPACT_P0_LANE,
  latchOnSkippedUnitDisagreement,
  readSweepMark,
  writeSweepMark,
} from './post-merge-full-sweep-mark.mts'
import {
  createMainRedClassifier,
  failingTestFilesFromGateLog,
  openFlakyTests,
  rerunTestsOnBase,
} from './merge-batch-main-red.mts'
import { stampSweptRedLock } from './post-merge-full-sweep-red-lock.mts'
import { rerunChecksOnBase } from './merge-batch-main-red-checks.mts'
import {
  type ChildExit,
  type InfraVerdict,
  assertNever,
  childVerdict,
  closeExit,
  gateVerdict,
  type VerdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import { computeImpactedTests, importGraphSession, type ImpactResult } from './test-impact.ts'

export { FAST_IMPACT_P0_LANE }
export type { ScheduledSweep, SweepRecord }
const LOCK_FILE = 'post-merge-full-sweep.lock'
const DEFAULT_SWEEP_CMD =
  'bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json'
/** Contract / parity guards every FAST_IMPACT_P0 gate runs beside its closure. */
const FAST_IMPACT_GUARD_SUITES = [
  'tests/kernel-parity-pin.test.ts',
  'tests/sys-contract-canary.test.ts',
] as const
/**
 * Human-approved admission bound (SPEED-PROCESS-V2: b): a closure wider than this cannot meet the lane's `< 90s`
 * gate wall clock, so it fails closed to the default synchronous gate (never truncated).
 */
// kovo-cap: physical:FAST_IMPACT_P0_GATE_WALL_MS
const FAST_IMPACT_MAX_CLOSURE_SUITES = 400
const FULL_SYNC_PREFIXES = ['src/server/kernel/', 'src/server/proof-kernel/'] as const
const FULL_SYNC_FILES: ReadonlySet<string> = new Set([
  'scripts/worker-gate.sh',
  'scripts/merge-batch.mjs',
])
const FULL_SYNC_RE =
  /(?:^|\/)(?:package(?:-lock)?\.json|tsconfig[^/]*\.json)$|^scripts\/run-fast-tests\./

export type FastImpactPlan =
  | {
      readonly kind: 'fast_impact_p0'
      readonly tests: readonly string[]
      readonly closure: number
      readonly reason: string
    }
  | { readonly kind: 'full_sync'; readonly reason: string }
  | { readonly kind: 'normal'; readonly reason: string }

/** Ports of the pure admission decision (production: test-impact + gate-graph-select on the tip checkout). */
export interface FastImpactInput {
  /** One entry per batch member: its live merge-train ticket priority, null when it has none. */
  readonly priorities: readonly (TicketPriority | null)[]
  readonly changedFiles: readonly string[]
  /** test-impact `pre-enqueue-closure` lane (no ratio fallback). */
  readonly impact: (files: readonly string[]) => ImpactResult
  /** The merge gate's own fail-closed selector (kernel manifest, protected tests, test-impact FULL triggers). */
  readonly select: (files: readonly string[]) => MergeGraphSelection
  readonly exists: (file: string) => boolean
}

const fullSyncPath = (f: string): boolean =>
  FULL_SYNC_PREFIXES.some(p => f.startsWith(p)) || FULL_SYNC_FILES.has(f) || FULL_SYNC_RE.test(f)

/** `normal` unless every batch member is a live p0 (`critical`) ticket. */
function nonP0Lane(priorities: readonly (TicketPriority | null)[]): FastImpactPlan | null {
  const at = priorities.findIndex(p => p !== 'critical')
  if (priorities.length && at < 0) return null
  const reason =
    at >= 0 ? `member ${at} is ${priorities[at] ?? 'not a live ticket'}` : 'no batch members'
  return { kind: 'normal', reason }
}

/** The port-free part of admission (lane, empty diff, hard full-sync paths), or null when the ports must decide. */
function admissionPrecheck(
  priorities: readonly (TicketPriority | null)[],
  changedFiles: readonly string[],
): FastImpactPlan | null {
  const lane = nonP0Lane(priorities)
  if (lane) return lane
  if (!changedFiles.length) return { kind: 'full_sync', reason: 'empty diff' }
  const hard = changedFiles.find(fullSyncPath)
  if (hard)
    return { kind: 'full_sync', reason: `touches kernel/build-config/gate-runner path: ${hard}` }
  return null
}

/** FAST_IMPACT_P0 / full_sync / normal for one gate. Pure over its ports; a throwing port is the caller's to catch. */
export function planFastImpactGate(i: FastImpactInput): FastImpactPlan {
  const pre = admissionPrecheck(i.priorities, i.changedFiles)
  if (pre) return pre
  const full = (reason: string): FastImpactPlan => ({ kind: 'full_sync', reason })
  const impact = i.impact(i.changedFiles)
  if (impact.mode !== 'scoped') return full(`test-impact: ${impact.reason}`)
  if (impact.kernelTouched) return full(`kernel dependency: ${impact.reason}`)
  const closure = impact.closureTests.length
  if (closure > FAST_IMPACT_MAX_CLOSURE_SUITES)
    return full(`closure ${closure} suites > ${FAST_IMPACT_MAX_CLOSURE_SUITES} (high fan-out)`)
  const sel = i.select(i.changedFiles)
  if (sel.kind !== 'graph') return full(`merge-gate selector: ${sel.reason}`)
  const missing = FAST_IMPACT_GUARD_SUITES.find(g => !i.exists(g))
  if (missing) return full(`guard suite missing: ${missing}`)
  const tests = [...new Set([...impact.closureTests, ...FAST_IMPACT_GUARD_SUITES])].sort()
  const unsafe = tests.find(t => !SHARD_FILE_RE.test(t))
  if (unsafe) return full(`unsafe test path: ${unsafe}`)
  return {
    kind: 'fast_impact_p0',
    tests,
    closure,
    reason: `${tests.length} suites (${closure} closure + guards) of ${impact.fastTestCount}`,
  }
}

const git = (cwd: string, args: readonly string[], extra: Readonly<Record<string, string>> = {}) =>
  spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...process.env, ...extra }),
    maxBuffer: 64 << 20,
  })
/** stdout of a git command, or a thrown error naming its exit (callers fail closed). */
function gitOut(cwd: string, args: readonly string[]): string {
  const r = git(cwd, args)
  const exit: ChildExit = r.error
    ? { kind: 'spawn_error', message: r.error.message }
    : r.status === null
      ? { kind: 'signaled', signal: r.signal ?? 'unknown' }
      : { kind: 'exited', code: r.status }
  const v = childVerdict(exit, `git ${args[0]}`, code => (code === 0 ? r.stdout : null))
  if (v.kind === 'inconclusive') throw new Error(`${v.detail}: ${(r.stderr || '').trim()}`)
  return v.value
}

/** Live (`in_flight`) merge-train ticket priority of each branch (null: no live ticket). */
async function ticketPriorities(branches: readonly string[]): Promise<(TicketPriority | null)[]> {
  const { readQueue, queuePath } = await import('./merge-train-queue.mjs')
  const { entryPriority } = await import('./merge-train-priority.mts')
  const live = readQueue(queuePath()).entries.filter(e => e.state === 'in_flight')
  return branches.map(b => {
    const mine = live.filter(e => e.branch === b)
    if (!mine.length) return null
    const lanes = new Set(mine.map(e => entryPriority({ priority: e.priority ?? undefined })))
    return lanes.size === 1 ? [...lanes][0]! : null
  })
}

export interface FastImpactRequest {
  readonly repo: string
  readonly baseSha: string
  readonly tipSha: string
  readonly branches: readonly string[]
}

/** `git diff --name-only` of base..tip in `cwd` (throws on a git fault). */
const changedBetween = (cwd: string, base: string, tip: string): string[] =>
  gitOut(cwd, ['diff', '--name-only', '-z', '--no-renames', base, tip]).split('\0').filter(Boolean)

/** The tip checkout's answers to the admission ports (`fast-impact-ports`, run where `tipExecutor` says). */
interface FastImpactPorts {
  readonly changedFiles: readonly string[]
  readonly impact: ImpactResult
  readonly selection: MergeGraphSelection
  readonly missingGuards: readonly string[]
}

/** The admission ports evaluated inside checkout `root` (this module's copy there: the tip's on a pool node). */
function portsInCheckout(root: string, baseSha: string): FastImpactPorts {
  const changedFiles = changedBetween(root, baseSha, 'HEAD')
  // One tree, one import-graph + repo-guard scan for both answers.
  const graphs = importGraphSession()
  return {
    changedFiles,
    impact: computeImpactedTests(root, changedFiles, {
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
    }),
    selection: selectMergeGateTests(root, changedFiles, baseSha, 'full', graphs),
    missingGuards: FAST_IMPACT_GUARD_SUITES.filter(g => !existsSync(join(root, g))),
  }
}

const strings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

/** A pool node's `fast-impact-ports` answer, checked against this host's own diff; null when off-contract. */
function portsOf(v: unknown, changedFiles: readonly string[]): FastImpactPorts | null {
  const o = (v ?? {}) as Partial<Record<keyof FastImpactPorts, unknown>>
  const impact = (o.impact ?? {}) as Partial<Record<keyof ImpactResult, unknown>>
  const selection = (o.selection ?? {}) as Partial<Record<keyof MergeGraphSelection, unknown>>
  if (!strings(o.changedFiles) || o.changedFiles.join('\0') !== changedFiles.join('\0')) return null
  if (!strings(o.missingGuards)) return null
  const impactOk =
    typeof impact.mode === 'string' &&
    typeof impact.reason === 'string' &&
    typeof impact.kernelTouched === 'boolean' &&
    strings(impact.closureTests) &&
    Number.isInteger(impact.fastTestCount)
  if (!impactOk || typeof selection.kind !== 'string' || typeof selection.reason !== 'string')
    return null
  return {
    changedFiles: o.changedFiles,
    impact: impact as ImpactResult,
    selection: selection as MergeGraphSelection,
    missingGuards: o.missingGuards,
  }
}

/** Admission when the registry parks `local`: the ports run on a pool node, the decision stays here. */
async function planFastImpactOnPool(
  req: FastImpactRequest,
  priorities: readonly (TicketPriority | null)[],
  changedFiles: readonly string[],
): Promise<FastImpactPlan> {
  const { planOnPoolTip } = await import('./remote-sharded-gate.mts')
  const cmd = `node scripts/lib/post-merge-full-sweep.mts fast-impact-ports --base-sha ${req.baseSha}`
  const label = `fast-impact admission ${req.tipSha.slice(0, 12)}`
  // The ports read no stream env (the local path sets none): the base commit stands in for the stream base.
  const at = { repo: req.repo, tipSha: req.tipSha, baseSha: req.baseSha, baseRef: req.baseSha }
  const p = await planOnPoolTip({ ...at, cmd, label })
  if (p.kind === 'failed')
    return { kind: 'full_sync', reason: `admission on a pool node failed: ${p.reason}` }
  const ports = portsOf(p.value, changedFiles)
  if (!ports) return { kind: 'full_sync', reason: `admission ports off-contract (${p.node})` }
  return planFastImpactGate({
    priorities,
    changedFiles,
    impact: () => ports.impact,
    select: () => ports.selection,
    exists: f => !ports.missingGuards.includes(f),
  })
}

/**
 * planFastImpactGate on the tip (no checkout for a non-p0 batch or a hard full-sync diff). `tipExecutor` decides
 * where the ports run: a detached local worktree, or (registry parks `local`) a pool node, never a local worktree
 * then. Never throws.
 */
export async function planFastImpactInTip(req: FastImpactRequest): Promise<FastImpactPlan> {
  let wt = ''
  try {
    const priorities = await ticketPriorities(req.branches)
    const lane = nonP0Lane(priorities)
    if (lane) return lane
    const changedFiles = changedBetween(req.repo, req.baseSha, req.tipSha)
    const pre = admissionPrecheck(priorities, changedFiles)
    if (pre) return pre
    const { tipExecutor } = await import('./remote-sharded-gate.mts')
    const where = tipExecutor()
    switch (where.kind) {
      case 'unplaced':
        return { kind: 'full_sync', reason: `admission unplaced: ${where.reason}` }
      case 'pool':
        return await planFastImpactOnPool(req, priorities, changedFiles)
      case 'local':
        break
      default:
        return assertNever(where)
    }
    wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-fast-impact-'))
    rmSync(wt, { recursive: true, force: true })
    gitOut(req.repo, ['worktree', 'add', '--quiet', '--detach', wt, req.tipSha])
    linkWorktreeDeps(req.repo, wt)
    const root = wt
    const graphs = importGraphSession()
    return planFastImpactGate({
      priorities,
      changedFiles,
      impact: files =>
        computeImpactedTests(root, files, {
          kernelScope: 'pre-enqueue-closure',
          maxClosureRatio: 1,
          graphs,
        }),
      select: files => selectMergeGateTests(root, files, req.baseSha, 'full', graphs),
      exists: f => existsSync(join(root, f)),
    })
  } catch (err) {
    return { kind: 'full_sync', reason: `admission error (fail-closed): ${(err as Error).message}` }
  } finally {
    if (wt) {
      git(req.repo, ['worktree', 'remove', '--force', wt])
      rmSync(wt, { recursive: true, force: true })
    }
  }
}

/**
 * The gate selection for this request: `{ files }` = the FAST_IMPACT_P0 closure the gate runs as its
 * `--shard-files-from` list (tip marked for its sweep), or `{ files: null }` = the default gate. `line`: one greppable
 * admission line (empty for a non-p0 batch).
 */
export async function admitFastImpactGate(
  req: FastImpactRequest,
  ctx: { readonly stateDir: string },
  plan: (r: FastImpactRequest) => Promise<FastImpactPlan> = planFastImpactInTip,
): Promise<{ readonly files: readonly string[] | null; readonly line: string }> {
  const p = await plan(req)
  const tip = req.tipSha.slice(0, 12)
  switch (p.kind) {
    case 'normal':
      return { files: null, line: '' }
    case 'full_sync':
      return {
        files: null,
        line: `${FAST_IMPACT_P0_LANE} full_sync tip=${tip} reason=${JSON.stringify(p.reason)}`,
      }
    case 'fast_impact_p0': {
      const marked = writeSweepMark(req.repo, req.tipSha, {
        lane: FAST_IMPACT_P0_LANE,
        stateDir: ctx.stateDir,
        baseSha: req.baseSha,
        suites: p.tests.length,
      })
      if (!marked.ok) {
        const why = `tip mark failed (${marked.detail}); default gate`
        return {
          files: null,
          line: `${FAST_IMPACT_P0_LANE} full_sync tip=${tip} reason=${JSON.stringify(why)}`,
        }
      }
      return {
        files: p.tests,
        line: `${FAST_IMPACT_P0_LANE} admitted tip=${tip} suites=${p.tests.length} closure=${p.closure} (${p.reason})`,
      }
    }
    default:
      return assertNever(p)
  }
}

const COVERING: ReadonlySet<SweepEvent> = new Set(['passed', 'regression', 'not_reproduced'])

/**
 * merge-batch-landing `fastForward` / merge-stream-sweep-mark `landed` hook: a FAST_IMPACT_P0- or SCOPED_GATE-marked
 * tip ledgers its owed full sweep (a `scheduled` row) and nothing else — no runner is spawned per landing. The hourly
 * `kovo-merge-hourly-sweep.timer` (scripts/install-merge-hourly-sweep-timer.sh) runs `run`, which sweeps the newest owed base head once (`sweepTarget`); that head
 * contains, and so settles, every older owed landing. An unmarked (full-gate) tip owes nothing. Never throws.
 */
export function scheduleFullSweepAfterLanding(repo: string, base: string, landedSha: string): void {
  const read = readSweepMark(repo, landedSha)
  switch (read.kind) {
    case 'none':
      return
    case 'invalid':
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_UNSCHEDULED sha=${landedSha} reason=${JSON.stringify(read.detail)}\n`,
      )
      return
    case 'error': {
      // The mark could not be read: fail closed, the sweep is owed, ledgered in the ONE merge-train state dir.
      const stateDir = resolveKovoStatePath('gate')
      appendSweepRow(stateDir, landedSha, { event: 'scheduled', base })
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_SCHEDULED sha=${landedSha} state=${stateDir} runner=hourly-timer ` +
          `reason=mark_read_fault detail=${JSON.stringify(read.detail)}\n`,
      )
      return
    }
    case 'mark':
      // Ledgered once the tip is published (never for a rejected push): the next hourly runner always sees it.
      appendSweepRow(read.mark.stateDir, landedSha, { event: 'scheduled', base })
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_SCHEDULED sha=${landedSha} state=${read.mark.stateDir} runner=hourly-timer\n`,
      )
      return
    default:
      return assertNever(read)
  }
}

const contains = containsCommit

/** The base heads a landing counts as landed on: local `<base>` and/or `origin/<base>` (both when diverged). */
function baseHeads(repo: string, base: string): string[] {
  const ref = (r: string) =>
    git(repo, ['rev-parse', '--verify', '--quiet', `${r}^{commit}`]).stdout.trim()
  const local = ref(`refs/heads/${base}`)
  const origin = ref(`refs/remotes/origin/${base}`)
  if (!local && !origin) throw new Error(`base ${base} does not resolve`)
  return !origin || (local && contains(repo, origin, local))
    ? [local]
    : !local || contains(repo, local, origin)
      ? [origin]
      : [origin, local]
}

/**
 * Newest base head holding an unswept landing. A head containing the other base head subsumes it; when local
 * `<base>` and `origin/<base>` diverged (a published landing whose local follow lost to another writer), each is a
 * candidate, origin first — a landing published on origin is swept even though local `<base>` never held it.
 */
function sweepTarget(repo: string, base: string, stateDir: string): string | null {
  const heads = baseHeads(repo, base)
  const pending = owedFullSweeps(repo, stateDir).map(r => r.sha)
  if (!pending.length) return null
  return (
    heads.find(h => {
      const reach = reachableFrom(repo, [h])
      return pending.some(s => reach.has(s))
    }) ?? null
  )
}

/**
 * Every still-owed `scheduled` row of `<state>/post-merge-full-sweep.jsonl` in ledger (append) order: no conclusive row
 * (`passed` / `regression` / `not_reproduced`) names a head containing it. The runner's `sweepTarget` and the
 * merge-queue `--status` FULL_SWEEP_OVERDUE line both read the obligation here. Coverage is one `rev-list` walk over
 * every covering head, then a set lookup per row (git spawns stay constant in the ledger size). A git fault throws.
 */
export function owedFullSweeps(repo: string, stateDir: string): ScheduledSweep[] {
  const rows = readSweepLedger(repo, stateDir)
  const retired = new Set(rows.filter(r => r.event === 'retired').map(r => r.sha))
  const open = rows.filter(
    (r): r is ScheduledSweep => r.event === 'scheduled' && !retired.has(r.sha),
  )
  if (!open.length) return []
  const covered = reachableFrom(
    repo,
    rows.filter(r => COVERING.has(r.event) && !retired.has(r.sha)).map(r => r.sha),
  )
  return open.filter(r => !covered.has(r.sha))
}

/**
 * The owed rows whose tip actually landed: reachable from a head of the row's own `base`. A legacy row ledgered at
 * the --push `prepare` stage whose push origin rejected never reached either head, so it owes nothing (the runner
 * could never sweep it anyway). The merge-queue `--status` FULL_SWEEP_OVERDUE line reads this. A git fault throws.
 */
export function landedOwedFullSweeps(repo: string, stateDir: string): ScheduledSweep[] {
  return landedOf(repo, owedFullSweeps(repo, stateDir))
}

/** The `owed` rows reachable from a head of their own `base` (one `rev-list` walk per distinct base). */
export function landedOf(repo: string, owed: readonly ScheduledSweep[]): ScheduledSweep[] {
  const landed = new Map<string, ReadonlySet<string>>()
  const landedOn = (base: string) => {
    const hit = landed.get(base)
    if (hit) return hit
    const got = reachableFrom(repo, baseHeads(repo, base))
    landed.set(base, got)
    return got
  }
  return owed.filter(r => landedOn(r.base).has(r.sha))
}

type SweepRun =
  | { readonly kind: 'clean' }
  | { readonly kind: 'failing'; readonly files: readonly string[] }

/** A sweep attempt: the run's verdict, or `unplaced` (no executor took it; nothing ran anywhere). */
type SweepAttempt = InfraVerdict<SweepRun> | { readonly kind: 'unplaced'; readonly reason: string }

/**
 * One full fast-suite run on `sha` -> its verdict (a run naming no failing file is no verdict). `tipExecutor`
 * decides where: a detached local worktree, or (registry parks `local`) a pool node through remote-gate, whose
 * output is the same log; never this host then, and `unplaced` when no node takes it.
 */
async function runSweep(
  repo: string,
  base: string,
  sha: string,
  logPath: string,
): Promise<SweepAttempt> {
  // The sweep falsifies the gate unit cache: never a consumer of it, locally or on a pool node.
  const cmd = sweepCacheOffCmd(process.env.KOVO_POST_MERGE_SWEEP_CMD || DEFAULT_SWEEP_CMD)
  const label = `post-merge full sweep @${sha.slice(0, 8)}`
  // run-fast-tests.sh: 0 clean, 1 FAIL (naming its failing files); any other exit names no verdict.
  const parse = verdictExitsReading([0, 1], (code): SweepRun | null => {
    if (code === 0) return { kind: 'clean' }
    const files = failingTestFilesFromGateLog(readFileSync(logPath, 'utf8'))
    return files.length ? { kind: 'failing', files } : null
  })
  const rsg = await import('./remote-sharded-gate.mts')
  const where = rsg.tipExecutor()
  switch (where.kind) {
    case 'unplaced':
      return { kind: 'unplaced', reason: where.reason }
    case 'pool': {
      // The local run's env: KOVO_GATE_BASE_REF = the swept sha itself, KOVO_MERGE_STREAM_BASE = the base branch.
      const at = { repo, tipSha: sha, baseSha: sha, baseRef: base, cmd, logPath, label }
      const r = await rsg.runOnPoolTip({ ...at, timeoutMs: null })
      return r.kind === 'unplaced' ? r : gateVerdict(r.status, `${label} on ${r.node}`, parse)
    }
    case 'local':
      return runSweepLocally({ repo, base, sha, logPath, cmd, label, parse })
    default:
      return assertNever(where)
  }
}

async function runSweepLocally(o: {
  readonly repo: string
  readonly base: string
  readonly sha: string
  readonly logPath: string
  readonly cmd: string
  readonly label: string
  readonly parse: VerdictExits<SweepRun>
}): Promise<InfraVerdict<SweepRun>> {
  const { repo, base, sha, logPath, cmd, label, parse } = o
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-post-merge-sweep-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    gitOut(repo, ['worktree', 'add', '--quiet', '--detach', wt, sha])
    linkWorktreeDeps(repo, wt)
    const fd = openSync(logPath, 'a')
    const exit = await new Promise<ChildExit>(done => {
      const child = spawn('bash', ['-c', cmd], {
        cwd: wt,
        stdio: ['ignore', fd, fd],
        env: ensureKovoTmpEnv({
          ...sweepCacheOffEnv(process.env),
          KOVO_GATE_BASE_REF: sha,
          KOVO_MERGE_STREAM_BASE: base,
        }),
      })
      child.on('error', err => done({ kind: 'spawn_error', message: err.message }))
      child.on('close', (code, signal) => done(closeExit(code, signal, '')))
    }).finally(() => closeSync(fd))
    return exit.kind === 'exited'
      ? gateVerdict(exit.code, label, parse)
      : childVerdict<SweepRun>(exit, label, () => null)
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/** Sweep `sha`, confirm any failure on it, record the outcome; returns the recorded event. */
async function sweepOnce(
  repo: string,
  base: string,
  stateDir: string,
  sha: string,
): Promise<SweepEvent> {
  const logDir = join(stateDir, 'merge-logs')
  mkdirSync(logDir, { recursive: true })
  const logPath = join(logDir, `post-merge-full-sweep-${sha.slice(0, 12)}-${Date.now()}.log`)
  appendSweepRow(stateDir, sha, { event: 'started', logPath })
  const v = await runSweep(repo, base, sha, logPath)
  if (v.kind === 'unplaced') {
    appendSweepRow(stateDir, sha, { event: 'unplaced', detail: v.reason })
    process.stderr.write(
      `POST_MERGE_FULL_SWEEP_UNPLACED sha=${sha} reason=${JSON.stringify(v.reason)}\n`,
    )
    return 'unplaced'
  }
  if (v.kind === 'inconclusive') {
    appendSweepRow(stateDir, sha, { event: 'inconclusive', detail: `${v.fault}: ${v.detail}` })
    return 'inconclusive'
  }
  const run = v.value
  switch (run.kind) {
    case 'clean':
      appendConclusiveSweepRow(repo, stateDir, sha, { event: 'passed', logPath })
      return 'passed'
    case 'failing': {
      const say = (l: string) => void process.stderr.write(`${l}\n`)
      // GATE-CACHE S3 falsifier: a failing file a swept tip's gate skipped on a cache hit latches every consult off,
      // whatever the classifier says below (it runs before the conclusive row settles those tips).
      latchOnSkippedUnitDisagreement({
        repo,
        sha,
        failing: run.files,
        env: process.env,
        log: say,
        tips: () => {
          const swept = reachableFrom(repo, [sha])
          return owedFullSweeps(repo, stateDir)
            .filter(r => swept.has(r.sha))
            .map(r => r.sha)
        },
      })
      const classifier = createMainRedClassifier({
        repo,
        rerunOnBase: rerunTestsOnBase,
        say,
        isKernelTest: isKernelOrCriticalTestFile,
        openFlakyTests: () => openFlakyTests(stateDir),
        rerunChecksOnBase,
      })
      const red = await classifier.classify({ baseSha: sha, logPath })
      if (red.tests.length) {
        const lock = stampSweptRedLock({
          lockFile: join(stateDir, 'main-red.lock'),
          base,
          sha,
          tests: red.tests,
          checks: [],
          heads: () => baseHeads(repo, base),
          say,
        })
        appendConclusiveSweepRow(repo, stateDir, sha, {
          event: 'regression',
          tests: red.tests,
          lock,
          note: red.note,
        })
        const where = lock.kind === 'locked' ? `lock=${lock.file}` : `lock=none(${lock.reason})`
        say(`POST_MERGE_FULL_SWEEP_RED sha=${sha} tests=${red.tests.join(',')} ${where}`)
        latchConsult(process.env, { reason: 'full_sweep_regression', sha }, say)
        return 'regression'
      }
      if (red.inconclusive) {
        appendSweepRow(stateDir, sha, { event: 'inconclusive', detail: red.note })
        return 'inconclusive'
      }
      appendConclusiveSweepRow(repo, stateDir, sha, {
        event: 'not_reproduced',
        tests: run.files,
        note: red.note,
      })
      return 'not_reproduced'
    }
    default:
      return assertNever(run)
  }
}

/**
 * The detached runner: sweep the newest unswept base head until none is left. An inconclusive head stays pending
 * (never settled) and is not retried in this run — never spin on a fault — but a NEWER head (a landing that coalesced
 * into this runner meanwhile) is still swept, both before and after the lock is released.
 */
async function runFullSweep(
  repo: string,
  base: string,
  stateDir: string,
): Promise<SweepEvent | 'idle'> {
  const lock = join(stateDir, LOCK_FILE)
  mkdirSync(stateDir, { recursive: true })
  let last: SweepEvent | 'idle' = 'idle'
  let faulted = '' // the head whose sweep was inconclusive / unplaced in this run: left pending for the next runner
  const target = () => {
    const sha = sweepTarget(repo, base, stateDir)
    return sha && sha !== faulted ? sha : null
  }
  for (;;) {
    if (!acquireSweepLock(lock)) {
      const holder = readFileTextOrNull(lock)?.trim() ?? ''
      appendSweepRow(stateDir, sweepTarget(repo, base, stateDir) ?? '', {
        event: 'coalesced',
        holder,
      })
      return last === 'idle' ? 'coalesced' : last
    }
    try {
      for (let sha = target(); sha; sha = target()) {
        last = await sweepOnce(repo, base, stateDir, sha)
        if (last === 'inconclusive' || last === 'unplaced') faulted = sha
      }
    } finally {
      releaseSweepLock(lock)
    }
    // A landing whose runner found this lock held moved the base before it spawned: re-check after release.
    if (!target()) return last
  }
}

async function cli(argv: readonly string[]): Promise<number> {
  const [cmd, ...rest] = argv
  const flags = new Map<string, string>()
  for (let i = 0; i < rest.length; i += 2) flags.set(rest[i]!.replace(/^--/, ''), rest[i + 1] ?? '')
  const baseSha = flags.get('base-sha') ?? ''
  // A pool node's admission ports over its tip checkout (planFastImpactOnPool reads the plan line).
  if (cmd === 'fast-impact-ports' && /^[0-9a-f]{40}$/.test(baseSha) && rest.length === 2) {
    const { emitTipPlan } = await import('./remote-sharded-gate.mts')
    emitTipPlan(portsInCheckout(process.cwd(), baseSha))
    return 0
  }
  const [repo, base, stateDir] = ['repo', 'base', 'state-dir'].map(k => flags.get(k) ?? '')
  if (cmd !== 'run' || !repo || !base || !stateDir)
    throw new Error(
      'usage: post-merge-full-sweep.mts run --repo <dir> --base <ref> --state-dir <dir> | ' +
        'fast-impact-ports --base-sha <sha>',
    )
  const out = await runFullSweep(repo, base, stateDir)
  process.stderr.write(`POST_MERGE_FULL_SWEEP_DONE outcome=${out}\n`)
  return out === 'regression' ? 1 : out === 'inconclusive' || out === 'unplaced' ? 75 : 0
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  cli(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      process.stderr.write(`post-merge-full-sweep: ${(err as Error)?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
