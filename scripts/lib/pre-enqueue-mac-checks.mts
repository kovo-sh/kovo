/**
 * The checks step of a pre-queue check (`tree --checks-only`: type check and static checks) on tests-only machines.
 * `pre-enqueue-sharded.mts` starts it beside the first plan, before the check asks for a worker.
 *
 *   - Place (`checksOnMacs`): the step takes a lease of its own, the same one a test shard takes. So it starts on a
 *     machine that already runs a shard only when the pool's memory numbers admit both. A machine is asked once.
 *   - Pass: a receipt whose type check really ran. The worker then runs neither the type check nor the static checks.
 *   - Red (`redEvidence`): only a type error or a static finding that names a file of the merged commit counts, and only
 *     when a second machine reports the same kind of failure for the same file. When that second machine is the worker,
 *     its own verdict decides, as without these machines.
 *   - Anything else is no verdict, and the next machine runs the step. The worker takes it when no machine is left, when
 *     two machines disagree, or when no machine took it in time (pre-enqueue-mac-wait.mts). A step that runs when the
 *     worker comes is left to end.
 *
 * Linux only (`linuxOnlyReason`), because the step would pass on macOS without having checked what a landing checks:
 *   - a branch of the kernel lane: the cassette replay passes with `skipped_no_cassettes` where the private cassettes are
 *     missing, and the clean-twin fuzz and parity steps belong to the same lane;
 *   - changed npm manifests: the step installs the packages for the machine's own system;
 *   - two paths that differ only in case: the usual macOS disk keeps one of them.
 * A type check that skipped itself (`skipped:*`) is no pass either.
 */
import { join } from 'node:path'
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import { landingNeedsDocker } from './docker-landing-lane.mts'
import { forkDiff } from './fork-diff.mts'
import { BATCH_POLL_MS } from './gate-batch-dispatch.mts'
import type { PreEnqueuePhaseMs } from './pre-enqueue-phase-ms.mts'
import { git, type MacFirst, type UnplacedRequest } from './pre-enqueue-mac-first.mts'
import { type MacPlaces, type MacTurn, takeMac } from './pre-enqueue-mac-wait.mts'
import { awaitPlanLine, type ShardPlan } from './pre-enqueue-plan-overlap.mts'
import type { ShardFailure } from './pre-enqueue-shard-failures.mts'
import type { ShardResult } from './pre-enqueue-shard-run.mts'
import { fanoutReply } from './pre-enqueue-tree-result.mts'
import { quoteUntrusted, quoteUntrustedLines } from './tests-only-trust.mts'

type Say = (line: string) => void
type Range = Pick<UnplacedRequest, 'repo' | 'main' | 'tip' | 'merged'>

// --- what may run there ----------------------------------------------------------------------------------------

/** The files of commit `sha`. */
export function trackedFiles(repo: string, sha: string): string[] {
  const tree = git(repo, ['ls-tree', '-r', '-z', '--name-only', sha])
  if (tree.code !== 0) throw new Error(`git ls-tree ${sha} exited ${tree.code}`)
  return tree.stdout.split('\0').filter(Boolean)
}

const NPM_MANIFEST_RE = /(^|\/)package(-lock)?\.json$/

/** Two paths, files or directories, that are one path on a disk that ignores case; null: there are none. */
function caseClash(files: readonly string[]): string | null {
  const seen = new Map<string, string>()
  for (const file of files) {
    const parts = file.split('/')
    for (let n = 1; n <= parts.length; n++) {
      const path = parts.slice(0, n).join('/')
      const first = seen.get(path.toLowerCase())
      if (first === undefined) seen.set(path.toLowerCase(), path)
      else if (first !== path) return `${first} and ${path}`
    }
  }
  return null
}

/** Why the checks step of `req` must run on Linux (module doc); null: a tests-only machine may run it. */
export function linuxOnlyReason(req: Range, tracked: readonly string[]): string | null {
  const { repo, main, tip, merged } = req
  // The branch's own files, as the step itself reads them: the merge takes main's copy of a generated manifest.
  const fork = forkDiff((cwd, args) => git(cwd, args), repo, main, tip)
  if (fork.kind === 'no-common-history') return 'the branch shares no history with main'
  const { changed } = fork.diff
  const listed = git(repo, ['show', `${merged}:${KERNEL_MANIFEST_REL}`])
  if (listed.code !== 0) return `${KERNEL_MANIFEST_REL} cannot be read`
  const { files } = JSON.parse(listed.stdout) as { readonly files: readonly string[] }
  const kernel = kernelLaneFilesTouched(changed, new Set(files))
  if (kernel.length) return `kernel lane: ${kernel.join(',')}`
  const manifest = changed.find(f => NPM_MANIFEST_RE.test(f))
  if (manifest) return `npm manifest: ${manifest}`
  const clash = caseClash(tracked)
  return clash && `paths that differ only in case: ${clash}`
}

// --- one machine's answer --------------------------------------------------------------------------------------

type Pass = Extract<ShardResult, { kind: 'conclusive' }>
interface Red {
  readonly failure: ShardFailure
  readonly files: readonly string[]
}
type Answer =
  | { readonly kind: 'pass'; readonly result: Pass; readonly tsc: string }
  | { readonly kind: 'red'; readonly red: Red }
  | { readonly kind: 'none'; readonly why: string }

const TSC_ERROR_RE = /^\s*(.+?)\(\d+,\d+\): error TS\d+: \S/
/** `== <label> (node scripts/<check>)`: names the check that ran, not what it found. */
const CHECK_HEADER_RE = /^\s*== /
const PATH_RE = /[\w@.$[\]-]+(?:\/[\w@.$[\]-]+)*/g

/** The files of the commit that a red checks step names together with a message; none: it says nothing of the branch. */
export function redEvidence(failure: ShardFailure, tracked: ReadonlySet<string>): string[] {
  const lines = `${failure.firstError}\n${failure.detail}`.split('\n')
  const named = (line: string): string[] => {
    if (failure.reason === 'tsc') return TSC_ERROR_RE.exec(line)?.slice(1) ?? []
    if (CHECK_HEADER_RE.test(line)) return []
    const paths = (line.match(PATH_RE) ?? []).map(p => p.replace(/^\.\/|\.+$/g, ''))
    return paths.filter(p => line.trim() !== p)
  }
  switch (failure.reason) {
    case 'tsc':
    case 'static':
    case 'unwired':
      return [...new Set(lines.flatMap(named))].filter(f => tracked.has(f))
    default:
      return [] // a missing package, the wrong node, a conflict: not what the two checks report
  }
}

function answerOf(r: ShardResult, tracked: ReadonlySet<string>): Answer {
  if (r.kind === 'inconclusive') return { kind: 'none', why: r.detail }
  const { value } = r
  if (value.ok)
    return value.tsc === 'ok' || value.tsc === 'memo-hit'
      ? { kind: 'pass', result: r, tsc: value.tsc }
      : { kind: 'none', why: `no type check ran (${value.tsc})` }
  const files = redEvidence(value, tracked)
  if (!files.length) return { kind: 'none', why: `red without a finding: ${value.firstError}` }
  const detail = quoteUntrustedLines(value.detail)
  const failure = { ...value, detail, firstError: quoteUntrusted(value.firstError) }
  return { kind: 'red', red: { failure: { ...failure, failedFiles: files }, files } }
}

const sameFinding = (a: Red, b: Red): boolean =>
  a.failure.reason === b.failure.reason && a.files.some(f => b.files.includes(f))

// --- the step --------------------------------------------------------------------------------------------------

export type ChecksStep =
  | {
      readonly kind: 'passed'
      readonly node: string
      readonly tsc: string
      readonly phases: PreEnqueuePhaseMs | null
      readonly result: Pass
    }
  | { readonly kind: 'failed'; readonly node: string; readonly failure: ShardFailure }
  /** The worker runs it. */
  | { readonly kind: 'worker' }

export interface MacChecks {
  readonly done: Promise<ChecksStep>
  /** It waits for this machine, among others: one that gave its answer is free for tests. */
  waitsFor(node: string): boolean
  /** It passed, runs on a machine or still waits for one: a worker that comes now does not start it. */
  held(): boolean
}

const ON_WORKER: ChecksStep = { kind: 'worker' }
export const checksOnWorker: MacChecks = {
  done: Promise.resolve(ON_WORKER),
  waitsFor: () => false,
  held: () => false,
}

interface Machine {
  readonly name: string
}
interface Placed {
  readonly node: string
}

/** Run the step on the machines (module doc). */
export function checksOnMacs<P extends Placed, N extends Machine>(o: {
  readonly nodes: readonly N[]
  readonly req: Range
  readonly turn: MacTurn
  readonly places: MacPlaces<P, N>
  /** `tree --checks-only` on `pick`, under its lease. */
  readonly run: (pick: P) => Promise<ShardResult>
  readonly say: Say
}): MacChecks {
  let state: 'waiting' | 'running' | 'passed' | 'over' = 'waiting'
  /** The machines not asked yet. */
  let left = o.nodes
  const step = async (): Promise<ChecksStep> => {
    const files = trackedFiles(o.req.repo, o.req.merged)
    const why = linuxOnlyReason(o.req, files)
    if (why !== null) {
      o.say(`PRE_ENQUEUE_CHECKS_LINUX_ONLY reason=${why}`)
      return ON_WORKER
    }
    const tracked = new Set(files)
    let red: Red | null = null
    while (left.length) {
      const pick = await takeMac(o.turn, left, o.places)
      if (!pick) break
      const { node } = pick
      state = 'running'
      const started = performance.now()
      const answer = answerOf(await o.run(pick), tracked)
      const wall = `wall_ms=${Math.round(performance.now() - started)}`
      const why = answer.kind === 'none' ? `: ${quoteUntrusted(answer.why)}` : ''
      o.say(`PRE_ENQUEUE_CHECKS_FIRST node=${node} verdict=${answer.kind} ${wall}${why}`)
      left = left.filter(n => n.name !== node)
      if (answer.kind === 'pass' && !red) {
        const { result, tsc } = answer
        return { kind: 'passed', node, tsc, phases: result.value.phasesMs ?? null, result }
      }
      if (answer.kind === 'red' && red && sameFinding(red, answer.red))
        return { kind: 'failed', node, failure: answer.red.failure }
      if (answer.kind !== 'none' && red) break // two machines disagree
      if (answer.kind === 'red') red = answer.red
      state = 'waiting'
    }
    return ON_WORKER
  }
  const done = step()
    .catch((err: unknown) => {
      if (state === 'running') throw err
      o.say(`PRE_ENQUEUE_CHECKS_LINUX_ONLY reason=${String(err)}`)
      return ON_WORKER
    })
    .then(end => {
      state = end.kind === 'passed' ? 'passed' : 'over'
      return end
    })
  return {
    done,
    waitsFor: node => state === 'waiting' && left.some(n => n.name === node),
    held: () =>
      state === 'running' || state === 'passed' || (state === 'waiting' && !o.turn.linux.aborted),
  }
}

// --- the worker ------------------------------------------------------------------------------------------------

interface Worker {
  readonly node: string
  readonly host: string
}

/**
 * What the worker does of the checks step and the plan, once it came:
 *   - the step is the worker's: both, in one checkout;
 *   - the machines have the step but gave no plan: the plan alone, and the checks only if no machine passes them;
 *   - a machine passed the step and the plan is there: neither.
 */
export function checksOnTheWorker(o: {
  /** null: the check was cancelled before it came. */
  readonly worker: Promise<Worker | null>
  readonly early: Pick<MacChecks, 'held'>
  readonly step: Promise<ChecksStep>
  /** Whether a machine gave the plan; settles when that is known. */
  readonly planned: Promise<boolean>
  readonly clock: { planMs: number; fanStart: number }
  readonly dir: string
  readonly signal: AbortSignal
  readonly spawn: (
    node: Worker,
    role: { readonly kind: 'plan' | 'plan-checks' | 'checks' },
    log: string,
  ) => Promise<number>
  readonly settle: (node: Worker, status: number, log: string) => ShardResult
  readonly cancelled: () => ShardResult
  readonly say: Say
}): {
  readonly checks: Promise<ShardResult>
  /** The worker's own plan; null: it gave none (asked for one, the check is no fan-out then). */
  readonly plan: Promise<ShardPlan | null>
  /** The checks step ended, wherever it ran. */
  ended(): boolean
} {
  const planLog = join(o.dir, 'shard-1-checks.log')
  let planExited = false
  let ended = false
  /** It runs the plan without the checks. */
  let alone = false
  void o.worker.then(node => {
    if (node) o.clock.fanStart = performance.now()
  })
  const plansAlone = Promise.all([o.worker, o.planned]).then(([node, planned]) => {
    if (!node || planned || !o.early.held()) return false
    alone = true
    void o.spawn(node, { kind: 'plan' }, planLog).then(() => (planExited = true))
    return true
  })
  /** The worker's checks, once started; null: it runs none. */
  const started = o.step.then(async step => {
    const node = step.kind === 'worker' ? await o.worker : null
    if (!node) return null
    // A plan of the machines may still be on its way: this one starts beside the checks, and is there to compare.
    const log = alone ? join(o.dir, 'worker-checks.log') : planLog
    return {
      node,
      log,
      alone,
      done: o.spawn(node, { kind: alone ? 'checks' : 'plan-checks' }, log),
    }
  })
  const checks = started.then(async (run): Promise<ShardResult> => {
    if (!run) {
      const step = await o.step
      return step.kind === 'passed' ? step.result : o.cancelled()
    }
    const status = await run.done
    planExited ||= !run.alone
    return o.settle(run.node, status, run.log)
  })
  const plan = o.worker.then(async (node): Promise<ShardPlan | null> => {
    if (!node || (!(await plansAlone) && !(await started))) return null
    const arrival = await awaitPlanLine({
      logPath: planLog,
      exited: () => planExited,
      signal: o.signal,
      pollMs: BATCH_POLL_MS,
    })
    if (arrival.kind === 'planned') {
      o.clock.planMs = arrival.planMs
      return arrival.plan
    }
    o.say(
      `[pre-enqueue] PRE_ENQUEUE_PLAN_REMOTE host=${node.host} ${arrival.detail}: ` +
        'no fanout (the single-node remote check selects on its node)',
    )
    return null
  })
  return { checks: checks.finally(() => (ended = true)), plan, ended: () => ended }
}

// --- the coordinator's wait ------------------------------------------------------------------------------------

/** Whether the landing of `merged` runs Docker suites (or cannot tell): they need a worker whatever the machines prove. */
export function needsDockerWorker(
  { repo, main, merged }: Pick<Range, 'repo' | 'main' | 'merged'>,
  env: Record<string, string | undefined>,
): boolean {
  const v = landingNeedsDocker(repo, main, merged, env)
  return v.kind === 'inconclusive' || v.value === 'needs_docker'
}

/** True once the fan-out settled the check and it needs no worker any more, so its wait for one may end. */
export const settledWithoutWorker =
  (fanout: Pick<MacFirst, 'settled'> | null, docker: boolean): (() => boolean) =>
  () => {
    const verdict = fanout?.settled() ?? null
    return verdict === 'fail' || (verdict === 'pass' && !docker)
  }

/** The verdict `fanout` gave without a worker, as the check's result; null: it has none. */
export function unplacedVerdict(
  fanout: MacFirst | null | undefined,
  stats: Parameters<typeof fanoutReply>[1],
  say: Say,
): ShardResult | null {
  const reply = fanout?.settled() ? fanout.join(null, 0) : null
  if (reply?.stderr) say(reply.stderr.trimEnd())
  return reply && fanoutReply(reply, stats)
}
