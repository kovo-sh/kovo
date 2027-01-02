/**
 * Every pre-queue check starts on the tests-only machines, before it asks for a Linux worker (the primary).
 *
 *   - Coordinator (`startMacFirst`): its process blocks, so the fan-out CLI (`pre-enqueue-sharded.mts pre-enqueue-fanout
 *     <dir>`) is a process of its own, reading its request from `<dir>/request.json`. `untilWanted` waits for its verdict
 *     or for `<dir>/wanted`, which the fan-out writes once it needs a worker; until then the check holds no Linux lease
 *     and stands in no line for one. When the placement gave a worker, `join` writes `<dir>/primary.json` and waits for
 *     `<dir>/result.json`; `abandon` stops the process when no worker came (whatever the machines proved is dropped).
 *     A verdict that needs no worker may be there before one is placed (`settled`): the wait ends, and `join` takes it.
 *     The process stops by itself when its coordinator dies.
 *   - Fan-out (`watchForPrimary`, `planFirst`): one tests-only machine computes the plan (`PLAN_SCRIPT` without
 *     `--checks`), then test-only shards start from it (`pre-enqueue-sharded.mts`). A machine that gives no plan, or one
 *     that is refused, is not asked again; the next one is. When none is left, or none took the plan in time
 *     (pre-enqueue-mac-wait.mts), the worker computes the plan and the fan-out goes on as with a worker from the start.
 *
 * A tests-only machine's plan is untrusted text (tests-only-trust.mts). `planRefusal` checks what this host can know
 * without the import graph: the merged commit has every named file, and every test that a selection always holds is in it.
 * It cannot see a missing test of the graph's own finding. A worker that runs the checks computes its own plan beside them
 * and runs what the first one lacks, so its pass covers its own selection. When a tests-only machine passed the checks
 * (pre-enqueue-mac-checks.mts), nobody plans again and the first plan stands; the merge gate selects on its own.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { writeFileAtomic } from './atomic-write.mts'
import { type BootIdentity, bootIdentity, currentOwner, ownerAlive } from './boot-safe-lock.mts'
import { FAST_TEST_RE, RUN_FAST_TESTS, tierExcluded } from './fast-test-inventory.mts'
import { forkDiff } from './fork-diff.mts'
import { BATCH_POLL_MS, canShardPreEnqueue } from './gate-batch-dispatch.mts'
import type { SentGateFailures } from './gate-failure-history.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'
import { type MacPlaces, type MacTurn, takeMac } from './pre-enqueue-mac-wait.mts'
import { parsePlanLine, PLAN_MARKER, type ShardPlan } from './pre-enqueue-plan-overlap.mts'
import { quoteUntrusted } from './tests-only-trust.mts'

type Env = NodeJS.ProcessEnv
type Say = (line: string) => void
interface Node {
  readonly node: string
  readonly host: string
}
/** What the fan-out checks; the worker it runs on comes later. */
export interface UnplacedRequest {
  readonly repo: string
  readonly main: string
  readonly tip: string
  readonly merged: string
  readonly gateFailures: SentGateFailures
}
interface Owner {
  readonly pid: number
  readonly owner: BootIdentity | null
}

const REQUEST = 'request.json'
const WANTED = 'wanted'
const PRIMARY = 'primary.json'
const RESULT = 'result.json'
const LOG = 'log'

// --- the coordinator's side ------------------------------------------------------------------------------------

type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export interface MacFirst {
  /** Block until the fan-out needs a worker, gave its verdict or ended, at most `timeoutMs`. */
  untilWanted(timeoutMs: number): void
  /** Hand the placed worker over and wait for the fan-out's reply; null: its process is gone without one. */
  join(primary: Node | null, timeoutMs: number): SpawnSyncReturns<string> | null
  /** The verdict it already gave without a worker; null: it has none yet. `join(null, ...)` then takes its reply. */
  settled(): 'pass' | 'fail' | null
  /** No worker takes the check: stop the fan-out (nothing to do once it was joined). */
  abandon(): void
}

const CELL = new Int32Array(new SharedArrayBuffer(4))
/** Block until `done()`; false when `stopAt` came first. */
function waitUntil(done: () => boolean, stopAt: number): boolean {
  while (!done()) {
    if (Date.now() >= stopAt) return false
    Atomics.wait(CELL, 0, 0, BATCH_POLL_MS)
  }
  return true
}

function terminate(pid: number): void {
  try {
    process.kill(pid, 'SIGTERM')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err // it ended just now
  }
}

/** Pass or fail of a reply; null: it leaves the check to its worker. */
function replyVerdict(reply: string): 'pass' | 'fail' | null {
  const outcome = JSON.parse(reply) as {
    readonly kind: string
    readonly value?: { readonly result: { readonly ok: boolean } } | null
  }
  if (outcome.kind !== 'conclusive' || !outcome.value) return null
  return outcome.value.result.ok ? 'pass' : 'fail'
}

/** `sh` starts the CLI in the background and ends, so the CLI is no child of the blocked coordinator (no zombie). */
const DETACH_SH = 'log=$1; shift; "$@" >"$log" 2>&1 </dev/null & echo $!'

/** Start the fan-out `cli` for `request` without a worker; null: no tests-only machine could take a shard. */
export function startMacFirst(o: {
  readonly cli: string
  readonly request: UnplacedRequest
  readonly env: Env
  readonly spawn: SpawnText
  readonly say: Say
}): MacFirst | null {
  const { env, say } = o
  if (env.KOVO_PRE_ENQUEUE_NO_SHARD === '1' || leasesDisabled(env, [])) return null
  if (!loadPoolConfig({ env, includeTestsOnlyNodes: true }).some(n => n.testsOnly === true))
    return null
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-pre-enqueue-mac-first-'))
  const coordinator: Owner = { pid: process.pid, owner: currentOwner() }
  writeFileAtomic(join(dir, REQUEST), JSON.stringify({ ...o.request, coordinator }))
  const cli = [process.execPath, o.cli, 'pre-enqueue-fanout', dir]
  const r = o.spawn('sh', ['-c', DETACH_SH, 'sh', join(dir, LOG), ...cli], {
    env: ensureKovoTmpEnv(env),
    cwd: o.request.repo,
    encoding: 'utf8',
  })
  const pid = Number(r.stdout)
  if (r.status !== 0 || !Number.isSafeInteger(pid) || pid <= 1) {
    say(`PRE_ENQUEUE_MAC_FIRST_FAILED ${r.stderr || String(r.error ?? r.status)}`)
    rmSync(dir, { recursive: true, force: true })
    return null
  }
  const owner = bootIdentity(pid)
  const ended = () => !ownerAlive(pid, owner)
  const replied = () => existsSync(join(dir, RESULT))
  let open = true
  let verdict: 'pass' | 'fail' | null | undefined
  /** Stop the process if it still runs, and take what it said. */
  const close = (): string => {
    open = false
    if (!replied() && !ended()) terminate(pid)
    waitUntil(ended, Number.POSITIVE_INFINITY)
    const text = readFileSync(join(dir, LOG), 'utf8')
    rmSync(dir, { recursive: true, force: true })
    return text
  }
  say(`PRE_ENQUEUE_MAC_FIRST started pid=${pid}`)
  return {
    untilWanted(timeoutMs) {
      const over = () => replied() || existsSync(join(dir, WANTED)) || ended()
      waitUntil(over, Date.now() + timeoutMs)
    },
    join(primary, timeoutMs) {
      if (!open) return null
      if (primary) writeFileAtomic(join(dir, PRIMARY), JSON.stringify(primary))
      const inTime = waitUntil(() => replied() || ended(), Date.now() + timeoutMs)
      const stdout = replied() ? readFileSync(join(dir, RESULT), 'utf8') : ''
      const stderr = close()
      const reply = { pid, output: [], stdout, stderr, signal: null }
      if (stdout) return { ...reply, status: 0 }
      if (!inTime) {
        const error = Object.assign(new Error(`no reply in ${timeoutMs} ms`), { code: 'ETIMEDOUT' })
        return { ...reply, status: null, error }
      }
      say(`PRE_ENQUEUE_MAC_FIRST ended without a reply:\n${stderr.trimEnd()}`)
      return null
    },
    settled() {
      if (verdict === undefined && open && replied())
        verdict = replyVerdict(readFileSync(join(dir, RESULT), 'utf8'))
      return verdict ?? null
    },
    abandon() {
      if (open) say(`${close().trimEnd()}\nPRE_ENQUEUE_MAC_FIRST abandoned: no worker was placed`)
    },
  }
}

// --- the fan-out's side ----------------------------------------------------------------------------------------

/** The request `startMacFirst` left in `dir`, unparsed. */
export const readUnplacedRequest = (dir: string): string => readFileSync(join(dir, REQUEST), 'utf8')
const coordinatorAlive = (dir: string): boolean => {
  const { coordinator } = JSON.parse(readUnplacedRequest(dir)) as { coordinator: Owner }
  return ownerAlive(coordinator.pid, coordinator.owner)
}
/** The outcome for `join`; with the coordinator gone nobody reads it, and `dir` goes too. */
export function replyToCoordinator(dir: string, outcome: string): void {
  if (coordinatorAlive(dir)) writeFileAtomic(join(dir, RESULT), outcome)
  else rmSync(dir, { recursive: true, force: true })
}

/** Tells the coordinator, once, that the check needs a Linux worker. */
export function askForWorker(dir: string, stopped: AbortSignal, say: Say): (why: string) => void {
  let asked = false
  return why => {
    if (asked || stopped.aborted) return
    asked = true
    say(`PRE_ENQUEUE_WORKER_WANTED reason=${why}`)
    writeFileAtomic(join(dir, WANTED), why)
  }
}

function readPrimary(dir: string): Node | null {
  const path = join(dir, PRIMARY)
  if (!existsSync(path)) return null
  const o = JSON.parse(readFileSync(path, 'utf8')) as Partial<Node>
  if (typeof o.node !== 'string' || typeof o.host !== 'string') throw new Error(`malformed ${path}`)
  return { node: o.node, host: o.host }
}

/** The worker once `join` names it; null when `signal` aborts first. `lost` is called when the coordinator is gone. */
export async function watchForPrimary(
  dir: string,
  signal: AbortSignal,
  lost: () => void,
): Promise<Node | null> {
  while (!signal.aborted) {
    const primary = readPrimary(dir)
    if (primary) return primary
    if (!coordinatorAlive(dir)) lost()
    else await delay(BATCH_POLL_MS)
  }
  return null
}

/** How long tests ran before the worker came: from the first shard's start to the worker, or to the last shard's end. */
export function earlyTestClock(now: () => number = () => performance.now()) {
  let first: number | null = null
  let last = 0
  let running = 0
  return {
    ran(done: Promise<unknown>): void {
      first ??= now()
      running += 1
      void done.then(() => {
        running -= 1
        last = now()
      })
    },
    elapsedMs: (): number => (first === null ? 0 : Math.round((running ? now() : last) - first)),
  }
}

export function git(repo: string, args: readonly string[]): { code: number; stdout: string } {
  const r = spawnSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  if (r.error) throw r.error
  return { code: r.status ?? 1, stdout: r.stdout.trim() }
}

/** Why a tests-only machine's `plan` for `req` cannot be a selection (module doc); null: nothing speaks against it. */
export function planRefusal(req: UnplacedRequest, plan: ShardPlan, env: Env): string | null {
  const { repo, main, tip, merged } = req
  const named = new Set(plan.tests)
  if (named.size !== plan.tests.length) return 'it names a file twice'
  if (!canShardPreEnqueue(plan.tests, env)) return `${named.size} file(s) are no fan-out`
  const tree = git(repo, ['ls-tree', '-r', '-z', '--name-only', merged, '--', 'tests'])
  if (tree.code !== 0) return `git ls-tree exited ${tree.code}`
  const there = new Set(tree.stdout.split('\0'))
  const missing = plan.tests.filter(f => !there.has(f))
  if (missing.length) return `the merged commit has no ${missing[0]} (${missing.length} such)`
  const runner = git(repo, ['show', `${merged}:${RUN_FAST_TESTS}`])
  const excluded = tierExcluded(runner.code === 0 ? runner.stdout : '')
  const fork = forkDiff((cwd, args) => git(cwd, args), repo, main, tip)
  if (fork.kind === 'no-common-history') return 'the branch shares no history with main'
  const { changed } = fork.diff
  // Changed tests and recorded failures of an overlapping change are always selected (pre-enqueue-test-scope.mts).
  const always = [...changed, ...req.gateFailures.overlap].filter(
    f => FAST_TEST_RE.test(f) && there.has(f) && !excluded.has(f),
  )
  const left = always.find(f => !named.has(f))
  return left ? `it leaves out ${left}, which every selection holds` : null
}

/** The one plan line of a finished plan run; a reason when it printed none, several or a malformed one. */
function readPlan(log: string): ShardPlan | null | string {
  const lines = log.split('\n').filter(l => l.startsWith(PLAN_MARKER))
  if (lines.length !== 1) return `${lines.length} plan lines`
  const line = parsePlanLine(lines[0].slice(PLAN_MARKER.length))
  return typeof line === 'string' ? line : line.plan
}

export interface PlannedFirst<P> {
  readonly plan: ShardPlan
  /** The machine that planned; its lease is still held, for its first shard. */
  readonly planner: P
}
export type FirstPlan<P> =
  | ({ readonly kind: 'planned' } & PlannedFirst<P>)
  /** A machine says that the selection is no fan-out: one worker runs the whole check. */
  | { readonly kind: 'no_fanout' }
  /** The worker plans: no machine gave a usable plan, or none took it in time. */
  | { readonly kind: 'worker' }

/** The plan of the first tests-only machine that gives a usable one. */
export async function planFirst<P extends Node, N extends { readonly name: string }>(o: {
  readonly nodes: readonly N[]
  readonly turn: MacTurn
  readonly places: MacPlaces<P, N>
  readonly run: (pick: P) => { readonly done: Promise<number>; log(): string }
  readonly refusal: (plan: ShardPlan) => string | null
  readonly say: Say
}): Promise<FirstPlan<P>> {
  const { release } = o.places
  let left = o.nodes
  while (left.length) {
    const pick = await takeMac(o.turn, left, o.places)
    if (!pick) break
    const started = performance.now()
    const run = o.run(pick)
    await run.done
    if (o.turn.linux.aborted) {
      await release(pick) // the check is over
      break
    }
    const plan = readPlan(run.log())
    if (plan === null) {
      await release(pick)
      return { kind: 'no_fanout' }
    }
    const why = typeof plan === 'string' ? plan : o.refusal(plan)
    const ms = Math.round(performance.now() - started)
    if (typeof plan !== 'string' && why === null) {
      o.say(`PRE_ENQUEUE_PLAN_FIRST node=${pick.node} selected=${plan.tests.length} wall_ms=${ms}`)
      const selection = quoteUntrusted(plan.selection)
      return { kind: 'planned', plan: { tests: plan.tests, selection }, planner: pick }
    }
    await release(pick)
    o.say(`PRE_ENQUEUE_PLAN_REFUSED node=${pick.node} wall_ms=${ms}: ${quoteUntrusted(why ?? '')}`)
    left = left.filter(n => n.name !== pick.node)
  }
  return { kind: 'worker' }
}
