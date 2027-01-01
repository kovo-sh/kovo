/**
 * The share of a sharded merge gate that tests-only machines (pool-registry `testsOnly`) run. `sharded-gate-run.mts`
 * runs the gate; its verdict rests on the pool shards. A tests-only machine only takes work off their tail queue:
 *
 *   - Plan: every machine that is free when the gate is planned is leased then, as for a pre-queue test shard
 *     (`leaseForPlan`). It is no shard, and the gate demand and the check lane never see it, but the gate starts with only
 *     as many pool shards as it needs beside these machines, and leaves the files they may run at the front of the
 *     queue (gate-shard-balance.mts `fewestShards`, `besideMachines`). Without one the plan is the same as ever. A gate
 *     that gets no pool node, or ends, gives them back at once. A machine another gate holds counts from the time that
 *     gate has published for it (tests-only-board.mts), in the plan and in the judgment of the queue.
 *   - Pool shards: they take what the machines may not run, or decline, and wait while the rest is left to the machines
 *     (`judgeQueue`, tests-only-work.mts): as long as the gate ends no later for it than its pool shards alone would.
 *     Once no machine takes work, or the machines are too few for the rest, they share the queue.
 *   - Join: once the pool shards run, each gets the longest queued work it may run as its head, then pulls more
 *     (`BatchDispatch.takeLongest`). It gets files only while the rest of the queue takes longer than they do, plus a
 *     second run (`QueueJudgment.pays`): near the end of a run that is short work, then none.
 *   - Come back: while queued work would still pay, the gate looks for machines that ended their run or became free later,
 *     as soon as one is given back (tests-only-wake.mts) and on a timer.
 *     One that left a file open, for whatever reason, does not come back to this gate.
 *   - Run: the pre-queue check's own streamed test-only shard (`treeGateArgv`, `gate-batch-dispatch.mts` markers).
 *   - Proof: `openFiles` (tests-only-failures.mts) over everything the machine was handed. A file it does not prove is
 *     open, whatever happened there. Open files go back to the head of the tail queue while a pool shard still pulls;
 *     else a new pool shard runs them (`GateSide.rerun`). END is never held back for them.
 *   - End: once no pool shard runs, no machine gets more files, and the gate waits for one only while that is predicted
 *     to end sooner than all its files on the free pool nodes (`soonerOnPool`, `TestsOnlyShares.stopSlower`). Its log
 *     says what it has finished. This is judged all the time, so a machine that hangs or is lost is cancelled too.
 *   - Accounting: the proven files join the exact cover of the gate beside the pool shards' files, so a file nobody
 *     proved, or two did, leaves the gate without a verdict.
 *
 * Never handed out (`openTestsOnlySide`): files that name Docker's or KVM's own switches or have a recorded second run
 * that did not skip the same cases (`testsOnlyRules`, as in the pre-queue check), files that read build/, and UI suites.
 * Kernel tests are handed out like any other, also when the diff touches the kernel. An entry marked `gateDisabled` never joins a gate.
 *
 * Order: a gate that still wants such a machine stands on a board of its own (`waits`, tests-only-board.mts), and a
 * pre-queue check on the shard line (pre-enqueue-shard-line.mts). A coding session's run (session-tests-broker.mts) reads both (`machinesWanted`): it
 * takes a machine only while nobody stands there, and gives it back after its current batch once somebody does.
 *
 * A coding session hears of each finished list at once (`runOnMachine` `onList`): its run alone asks for a receipt per
 * list. A gate and a pre-queue check judge the one receipt at the end, as ever: a receipt per list proves less. It comes
 * before the run's exit status, and before the runner's last look at benchmarks/results/ and at the quarantined cases,
 * each of which can still void the whole run. So a run the gate cancels proves nothing.
 *
 * What a machine printed stays in its own file beside the gate log. The gate log gets our words only (`shareLines`): the
 * readers of a gate log (blame, machine health, flake ledger, timings) must find nothing of it there.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import {
  BATCH_POLL_MS,
  type BatchDispatch,
  createBatchDispatch,
  type DeliverBatch,
  deliverGateBatch,
  shardLossText,
} from './gate-batch-dispatch.mts'
import { BATCH_RECEIPTS_FLAG, readBatchReceipt } from './fast-test-batch-receipts.mts'
import { readGateFileManifest } from './gate-file-manifest.mts'
import { type HeldMachines, openBatches } from './gate-shard-balance.mts'
import { newJobWait } from './pool-critical-waiter.mts'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'
import type { ShardHandle } from './remote-sharded-gate.mts'
import { shardPickCapacity } from './pool-shard-floor-foreign.mts'
import { shardLineBoard } from './pre-enqueue-shard-line.mts'
import { shellQuote } from './shell-quote.mts'
import { type GateLine, gatesBoard, joinGateLine } from './tests-only-board.mts'
import {
  type OpenFile,
  openFiles,
  recordSecondRun,
  testsOnlyRules,
} from './tests-only-failures.mts'
import { nodeTrust, quoteUntrusted, sshSession } from './tests-only-trust.mts'
import {
  filesWallMs,
  judgeQueue,
  longestThatPays,
  type Machine,
  type QueueNow,
  soonerOnPool,
} from './tests-only-work.mts'
import { type MachineWake, openMachineWake } from './tests-only-wake.mts'

const SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
type Say = (line: string) => void

// --- the command ----------------------------------------------------------------------------------------------

/** One `pool-scheduler.mjs remote-gate` run of the pre-queue check's tree CLI. */
interface TreeGate {
  readonly repo: string
  readonly node: { readonly name: string; readonly host: string }
  readonly main: string
  readonly baseRef: string
  /** The commit the node checks out. */
  readonly sha: string
  readonly cmd: string
  /** `cmd` is a run a tests-only machine may take: test files, or a part of a pre-queue check (plan, checks step). */
  readonly testOnly: boolean
}

export const treeGateArgv = (g: TreeGate): string[] => [
  ...[process.execPath, SCHEDULER, 'remote-gate', '--repo', g.repo],
  ...['--host', g.node.host, '--node-name', g.node.name],
  ...['--sha', g.sha, '--base-sha', g.main, '--base-ref', g.baseRef],
  ...['--gate-cmd', g.cmd, '--gate-role', 'pre-enqueue'],
  ...(g.testOnly ? ['--test-only-shard'] : []),
  '--json',
]

/** The tree CLI over `files`, then over every batch delivered under `stream` (null: none). */
export const treeTestsCmd = (
  range: { readonly main: string; readonly tip: string },
  files: readonly string[],
  stream: string | null,
): string =>
  `node scripts/lib/pre-enqueue-check.mts tree --main ${range.main} --tip ${range.tip} ` +
  `--files ${shellQuote(JSON.stringify(files))} --test-only` +
  (stream === null ? '' : ` --files-stream ${stream}`)

// --- one gate's machines --------------------------------------------------------------------------------------

export interface TestsOnlyNode {
  readonly name: string
  readonly host: string
  readonly os: string
  /** Free cores at the pick, as of a pool shard's node. */
  readonly capacity: number
  /** Give its lease back, which is held until then; again: nothing. */
  release(): Promise<void>
}

/** The tests-only machines one gate may use, and how to run on them (`openTestsOnlySide`). `waits`: see `machinesWanted`. */
export interface TestsOnlySide extends GateLine {
  /** How many machines there are. */
  readonly machines: number
  may(file: string): boolean
  /** Lease `every` machine outside `taken` that is free now, or just `one` of them. */
  place(taken: readonly string[], want: 'every' | 'one'): Promise<TestsOnlyNode[]>
  /** Ends a wait for one of these machines once one is given back; the caller closes it. */
  wake(): MachineWake
  /** `receipts`: the run prints one per finished list too. */
  argv(
    node: TestsOnlyNode,
    head: readonly string[],
    token: string,
    receipts: boolean,
  ): readonly string[]
  readonly deliver: DeliverBatch
  /** The files of `handed` that the ended run does not prove. */
  judge(
    status: number,
    output: string,
    node: TestsOnlyNode,
    handed: readonly string[],
  ): Promise<OpenFile[]>
  /** The files of the finished list `files` that its `receipt` does not prove; null: only the end of the run can tell. */
  judgeList(receipt: string, files: readonly string[]): OpenFile[] | null
}

/** What the gate lets these machines see and do. */
interface GateSide {
  /** This gate's machines; null: none. */
  open(): Promise<TestsOnlySide | null>
  /** Those the gate was planned for (`leaseForPlan`). */
  readonly planned: readonly TestsOnlyNode[]
  readonly dispatch: Pick<BatchDispatch, 'takeLongest' | 'giveBack' | 'pending' | 'handOutBy'>
  readonly logPath: string
  /** Pool shards run and batches are queued. */
  live(): boolean
  /** The gate failed or was dropped: nothing starts any more. */
  over(): boolean
  /** Every pool shard that still pulls. */
  pullers(): QueueNow['pool']
  readonly leaveUntilMs: QueueNow['leaveUntilMs']
  /** Expected duration of a file. */
  msOf(file: string): number
  /** A pool shard will ask for another batch. */
  stillPulls(): boolean
  /** Run `files` in a new pool shard; false: no pool node took them. */
  rerun(files: readonly string[], from: { readonly name: string }): Promise<boolean>
  spawn(argv: readonly string[], logPath: string): ShardHandle
  /** The timer between two rounds of placement; ends early with the gate. */
  wait(): Promise<void>
  say: Say
}

/** What one run of a machine did for the gate. */
interface Share {
  readonly node: TestsOnlyNode
  readonly handed: readonly string[]
  readonly proven: readonly string[]
  readonly open: readonly OpenFile[]
  readonly logPath: string
}

export interface TestsOnlyShares {
  /** A machine still runs, or its open files have no place yet. */
  busy(): boolean
  /** The gate is over: end every run. */
  cancel(): void
  /**
   * No pool shard runs any more: end each run whose files take less time on the free pool nodes (`freeSlots`, next
   * first), so that they get a new pool shard (`GateSide.rerun`).
   */
  stopSlower(freeSlots: readonly number[]): void
  /** Resolves once nothing of it runs. */
  settled(): Promise<void>
  readonly shares: readonly Share[]
  /** Lists of open files that no pool shard was given (the gate ended first, or no node took them). */
  stranded(): number
}

const tick = () => new Promise(resolveP => setTimeout(resolveP, BATCH_POLL_MS))
const readLog = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : '')
const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]
const unrun = (files: readonly string[], reason: string): OpenFile[] =>
  files.map(file => ({ file, why: 'unrun', reason }))

/** The files the run that writes `path` has a result for so far. It only steers the wait for that run, and proves nothing. */
function finishedIn(path: string): () => ReadonlySet<string> {
  let size = 0
  let finished: ReadonlySet<string> = new Set()
  return () => {
    const now = existsSync(path) ? statSync(path).size : 0
    if (now === size) return finished
    size = now
    const text = readLog(path)
    try {
      // The last line may still be written.
      const { pass, fail, timeout } = readGateFileManifest(
        text.slice(0, text.lastIndexOf('\n') + 1),
      )
      finished = new Set([...pass, ...fail, ...timeout])
    } catch {
      finished = new Set() // a garbled manifest names no result: the run is taken to have all its files open
    }
    return finished
  }
}

/** A run of a machine, until its open files have a place. */
interface LiveRun {
  readonly node: TestsOnlyNode
  readonly handed: string[]
  readonly finished: () => ReadonlySet<string>
  /** When it is predicted to be done with what it was handed (`performance.now`). */
  dueAt: number
  /** null: its process is over, or never started. */
  handle: ShardHandle | null
  /** Its files are on their way to the pool. */
  cancelled: boolean
}

/** What one run of a machine was handed, as the lists it got, and what of it is open. */
interface MachineRun {
  readonly lists: readonly (readonly string[])[]
  readonly handed: readonly string[]
  readonly open: readonly OpenFile[]
}

/**
 * One streamed run on a leased machine: `head`, then every list `more` hands out (null: no more). The lease is given back
 * when the run ends, before its receipt is judged. A run that broke, or could not start, leaves its files open.
 * `onList` hears once of every list whose own receipt could be judged while the run went on. The result speaks for all
 * files all the same, so a file `onList` has heard of may be open in it.
 */
export async function runOnMachine(o: {
  readonly side: TestsOnlySide
  readonly node: TestsOnlyNode
  readonly head: readonly string[]
  readonly more: () => readonly string[] | null
  readonly token: string
  readonly logPath: string
  /** null: nobody waits for a part of the run, and it prints no receipt per list. */
  readonly onList: ((files: readonly string[], open: readonly OpenFile[]) => void) | null
  /** Throws when nothing may start any more. */
  spawn(argv: readonly string[]): ShardHandle
}): Promise<MachineRun> {
  const { side, node, head, token, logPath, onList } = o
  const own = createBatchDispatch([{ token, logPath, host: node.host }], o.more, side.deliver)
  const [ledger] = own.ledgers
  const heard = new Set<number>()
  const poll = async () => {
    const lost = await own.poll()
    for (const [n, receipt] of onList ? ledger.receipts : []) {
      if (heard.has(n)) continue
      heard.add(n)
      const batch = [...ledger.done, ...ledger.claimed].find(b => b.n === n)
      const files = n === 0 ? head : (batch?.files ?? [])
      const open = side.judgeList(receipt, files)
      if (open) onList?.(files, open)
    }
    return lost
  }
  let fault: string | null = null
  const run = async (): Promise<number> => {
    const handle = o.spawn(side.argv(node, head, token, onList !== null))
    let exited = false
    const done = handle.done.finally(() => (exited = true))
    try {
      while (!exited) {
        if ((await poll()).length > 0) handle.cancel()
        await tick()
      }
      own.stop() // a WANT it printed before it ended takes no batch with it
      await poll()
    } catch (err) {
      fault = `batch dispatch failed: ${errText(err)}`
      handle.cancel()
    }
    return done
  }
  let status = -1
  try {
    status = await run()
  } catch (err) {
    fault = errText(err)
  } finally {
    await node.release()
  }
  const lists = [head, ...[...ledger.done, ...ledger.claimed].map(b => b.files)]
  const handed = lists.flat()
  if (ledger.lost?.kind === 'protocol_violation') fault ??= shardLossText(ledger.lost)
  const open =
    fault === null
      ? await side
          .judge(status, readLog(logPath), node, handed)
          .catch(err => unrun(handed, errText(err)))
      : unrun(handed, fault)
  return { lists, handed, open }
}

/** Offer the gate's tail to its tests-only machines until the gate is nearly drained. Never throws, never fails a gate. */
export function startTestsOnlyShares(gate: GateSide): TestsOnlyShares {
  const shares: Share[] = []
  const live = new Map<string, LiveRun>() // by machine
  const runs = new Set<Promise<void>>()
  const id = randomBytes(6).toString('hex')
  /** What a machine left open: only a pool shard runs it from then on. */
  const left = new Set<string>()
  let started = 0
  let stranded = 0
  /** Machines that run something for this gate, and those that left a file open: neither may join. */
  const here = new Set<string>()
  const away = new Set<string>()
  /** The machines that still take work, and the longest file each was handed in its run. */
  const taking = new Map<TestsOnlyNode, Machine>()
  const fresh = (node: TestsOnlyNode): Machine => ({ slots: node.capacity, heldMs: 0 })
  for (const node of gate.planned) taking.set(node, fresh(node)) // until `start`, or none of them can be used
  let may = (_: string) => true
  const mayRun = (f: string) => may(f) && !left.has(f)
  /** The machines of other gates that are still to come; a gate that was not planned beside any just lets them join. */
  let coming: GateLine['coming'] = () => []
  const notComing = () => [...here, ...away, ...[...taking.keys()].map(n => n.name)]
  /** The queue as it stands, with `more` beside the machines that take work. */
  const judge = (more: readonly Machine[]) =>
    judgeQueue({
      queued: gate.dispatch.pending(),
      pool: gate.pullers(),
      machines: [...taking.values(), ...more],
      coming: gate.leaveUntilMs === null ? [] : coming(notComing()),
      may: mayRun,
      msOf: gate.msOf,
      leaveUntilMs: gate.leaveUntilMs,
    })
  gate.dispatch.handOutBy(() => judge([]).poolTurn())
  /** Some queued file would pay on one more machine; one slot is all that a single file needs. */
  const wanted = () => {
    const one: Machine = { slots: 1, heldMs: 0 }
    const now = judge([one])
    const pays = (files: readonly string[]) => now.pays(one, files)
    return longestThatPays(gate.dispatch.pending(), mayRun, pays, gate.msOf) !== null
  }
  /** The next work for `node`; null: its run gets none any more. */
  const take = (node: TestsOnlyNode) => {
    const me = taking.get(node) ?? fresh(node)
    taking.delete(node)
    if (gate.over()) return null
    const now = judge([me])
    const files = gate.dispatch.takeLongest(mayRun, asked => now.pays(me, asked), gate.msOf)
    if (files) {
      const heldMs = files.reduce((ms, f) => Math.max(ms, gate.msOf(f)), me.heldMs)
      taking.set(node, { ...me, heldMs })
    }
    return files
  }

  /** Tell the other gates when each machine that runs for this one is predicted to be done: with its files, or the queue. */
  const publish = (side: TestsOnlySide) => {
    const now = performance.now()
    const runs = [...live.values()]
      .filter(r => r.handle !== null)
      .map(r => ({ node: r.node, slots: r.node.capacity, dueMs: Math.max(0, r.dueAt - now) }))
    const pulls = runs.filter(r => taking.has(r.node))
    const sum = (ms: (r: (typeof runs)[number]) => number) => pulls.reduce((a, r) => a + ms(r), 0)
    const { lastsMs } = judge([])
    const queueMs = lastsMs === 0 ? 0 : sum(r => r.slots * r.dueMs) / sum(r => r.slots) + lastsMs
    side.frees(
      runs.map(({ node, slots, dueMs }) => ({
        ...{ node: node.name, slots },
        at: Date.now() + (taking.has(node) ? Math.max(dueMs, queueMs) : dueMs),
      })),
    )
  }

  const share = async (side: TestsOnlySide, node: TestsOnlyNode, head: readonly string[]) => {
    const n = ++started
    const logPath = `${gate.logPath}.tests-only-${n}`
    const finished = finishedIn(logPath)
    const run: LiveRun = { node, handed: [], finished, dueAt: 0, handle: null, cancelled: false }
    live.set(node.name, run)
    const hand = (files: readonly string[]) => {
      run.handed.push(...files)
      const done = finished()
      const open = run.handed.filter(f => !done.has(f))
      run.dueAt = performance.now() + filesWallMs(open, node.capacity, gate.msOf)
      publish(side)
    }
    const more = () => {
      const files = take(node)
      if (files) hand(files)
      else publish(side) // it is free once it is done with what it runs
      return files
    }
    const { lists, handed, open } = await runOnMachine({
      ...{ side, node, head, more, token: `${id}-${n}`, logPath, onList: null },
      spawn: argv => {
        if (gate.over()) throw new Error('the gate ended first')
        const handle = gate.spawn(argv, logPath)
        run.handle = handle
        hand(head)
        const ended = () => {
          run.handle = null
          taking.delete(node) // before its receipt is judged: nobody waits for it any more
          publish(side)
        }
        handle.done.then(ended, ended)
        return handle
      },
    })
    taking.delete(node)
    const why = new Set(open.map(o => o.file))
    for (const f of why) left.add(f)
    if (why.size > 0) away.add(node.name)
    const proven = handed.filter(f => !why.has(f))
    shares.push({ node, handed, proven, open, logPath })
    const again = lists.map(l => l.filter(f => why.has(f))).filter(l => l.length > 0)
    if (again.length === 0) return
    if (gate.over()) stranded += again.length
    else if (gate.stillPulls())
      gate.dispatch.giveBack(openBatches(again.flat(), gate.pullers().length, gate.msOf))
    else if (!(await gate.rerun(again.flat(), node))) stranded++
  }

  /** Run what pays on `node`, or give it back (false). */
  const start = (side: TestsOnlySide, node: TestsOnlyNode): boolean => {
    const head = gate.live() ? take(node) : null
    if (!head) {
      taking.delete(node)
      void node.release()
      return false
    }
    here.add(node.name)
    gate.say(`TESTS_ONLY_JOIN node=${node.name} head=${head.length}`)
    const running = share(side, node, head)
      .catch(err => {
        stranded++ // its files are in no account: the gate has no verdict
        away.add(node.name)
        gate.say(`tests-only run on ${node.name} failed: ${errText(err)}`)
      })
      .finally(() => {
        here.delete(node.name)
        live.delete(node.name)
      })
    runs.add(running)
    void running.finally(() => runs.delete(running))
    return true
  }

  const join = async () => {
    const side = await gate.open()
    if (!side) return taking.clear()
    may = f => side.may(f)
    coming = taken => side.coming(taken)
    /** Every machine of `nodes` was given back unused: two gates that did so would wake each other without end. */
    const unused = (nodes: readonly TestsOnlyNode[]) =>
      nodes.length > 0 && nodes.map(node => start(side, node)).every(started => !started)
    let timed = unused(gate.planned)
    const wantsOne = () => here.size + away.size < side.machines && wanted()
    const wake = side.wake()
    let due: Promise<void> | null = null
    try {
      while (gate.live() && away.size < side.machines) {
        side.waits(wantsOne())
        due ??= gate.wait()
        if (timed) await due
        if (timed) wake.looks()
        if (timed || (await wake.wait(due)) === 'due') due = null
        timed = false
        if (!gate.live() || !wantsOne()) continue
        timed = unused(await side.place([...here, ...away], 'every'))
      }
    } finally {
      wake.close()
      side.waits(false)
    }
  }
  // Never awaited: an ended gate abandons it, and a machine leased after that is let go by the `live` check above.
  void join().catch(err => {
    if (started === 0) taking.clear() // the planned ones never start
    gate.say(`tests-only machines left out: ${errText(err)}`)
  })

  return {
    shares,
    busy: () => runs.size > 0,
    cancel: () => live.forEach(r => r.handle?.cancel()),
    stopSlower: freeSlots => {
      if (gate.over()) return // every run is cancelled already
      const now = performance.now()
      const rest = [...live.values()]
        .filter(r => r.cancelled || r.handle !== null)
        .map(run => ({
          run,
          slots: run.node.capacity,
          handed: run.handed,
          finished: run.finished(),
          dueInMs: run.dueAt - now,
          cancelled: run.cancelled,
        }))
      for (const { run, handed, finished } of soonerOnPool(rest, freeSlots, gate.msOf)) {
        run.cancelled = true
        const done = handed.filter(f => finished.has(f)).length
        gate.say(
          `TESTS_ONLY_STOPPED node=${run.node.name} reason=no_pool_shard_runs finished=${done}/${handed.length}`,
        )
        run.handle?.cancel() // it leaves no receipt: `judge` finds every file it held open
      }
    },
    settled: async () => {
      while (runs.size > 0) await Promise.all(runs)
    },
    stranded: () => stranded,
  }
}

// --- the gate log and the record ------------------------------------------------------------------------------

/** The gate log's lines on these machines: one of counts and one of the proven files each, and what was left open. */
export function shareLines(shares: readonly Share[]): { counts: string[]; files: string[] } {
  const names = (s: Share, why: OpenFile['why']) =>
    s.open
      .filter(o => o.why === why)
      .map(o => o.file)
      .join(',') || '-'
  return {
    counts: shares.map(
      s =>
        `MAC_SHARES node=${s.node.name} handed=${s.handed.length} proven=${s.proven.length} open=${s.open.length}`,
    ),
    files: shares.flatMap(s => [
      `MAC_PROVEN node=${s.node.name} files=${s.proven.join(',') || '-'}`,
      ...(s.open.length
        ? [
            `MAC_OPEN node=${s.node.name} red=${names(s, 'failed')} skipped=${names(s, 'skipped')} ` +
              `unrun=${names(s, 'unrun')} log=${s.logPath}`,
          ]
        : []),
    ]),
  }
}

/** Record every open file that a pool shard passed (`recordSecondRun`): it stays off these machines until it changes,
 *  for a gate log does not name the cases that were skipped. */
export function recordOpenFiles(
  shares: readonly Share[],
  ran: readonly { readonly node: string; readonly output: string }[],
  at: { readonly repo: string; readonly tip: string; readonly say: Say },
): void {
  const open = shares.filter(s => s.open.length > 0)
  if (open.length === 0) return
  const passed = ran.map(r => ({ node: r.node, files: passedFiles(r.output) }))
  for (const s of open)
    for (const { node, files } of passed) {
      const suites = s.open
        .filter(o => files.has(o.file))
        .map(o => ({ file: o.file, ok: true, skipped: null, skippedNames: null }))
      if (suites.length === 0) continue
      recordSecondRun({
        ...{ repo: at.repo, tip: at.tip, merged: at.tip, env: process.env, say: at.say },
        first: { node: s.node.name, os: s.node.os },
        second: { node, os: 'linux' },
        open: s.open,
        suites,
      })
    }
}

function passedFiles(output: string): ReadonlySet<string> {
  try {
    return new Set(readGateFileManifest(output).pass)
  } catch {
    return new Set() // a cut manifest names no pass: the file just runs twice again next time
  }
}

// --- production -----------------------------------------------------------------------------------------------

const UI_SUITES = 'tests/ui/'

const gateMachines = () =>
  loadPoolConfig({ includeTestsOnlyNodes: true, warn: () => {} }).filter(
    n => n.testsOnly === true && n.gateDisabled !== true,
  )
// Loaded only when such a machine exists: the pre-queue check's modules are a large graph.
const shardRuns = () => import('./pre-enqueue-shard-run.mts')
/** No gate ever drains to these rows, so a waiting gate's demand and core reserve must not hold them back from it. */
const rowsOf = (entries: ReturnType<typeof gateMachines>) =>
  entries.map(n => ({ ...n, gateDisabled: true }))

/** A merge gate or a pre-queue check waits for a tests-only machine now. Throws when the boards cannot be read. */
export function machinesWanted(env: NodeJS.ProcessEnv): boolean {
  const machines = new Set(gateMachines().map(n => n.name))
  return [gatesBoard(env), shardLineBoard(env)].some(board =>
    board.list().some(w => w.nodes.some(n => machines.has(n))),
  )
}

/** The machines a gate is planned for. */
export interface PlannedMachines {
  /** Leased, and the gate's to give back. */
  readonly nodes: readonly TestsOnlyNode[]
  /** What the plan reads of them and of those that are still to come; null: there is none. */
  readonly held: HeldMachines | null
}

/**
 * Lease every machine that is free now, and ask when the others will be; none when they cannot be used (the gate goes on
 * without them). Never rejects.
 */
export async function leaseForPlan(
  open: () => Promise<TestsOnlySide | null>,
  say: Say,
): Promise<PlannedMachines> {
  const none: PlannedMachines = { nodes: [], held: null }
  const side = await open().catch(() => null) // the join reports the same fault
  if (!side) return none
  try {
    const nodes = await side.place([], 'every')
    const coming = side.coming(nodes.map(n => n.name))
    if (nodes.length + coming.length === 0) return none
    return { nodes, held: { capacities: nodes.map(n => n.capacity), coming, may: side.may } }
  } catch (err) {
    say(`tests-only machines not leased for the plan: ${errText(err)}`)
    return none
  }
}

/**
 * The tests-only machines of this gate, or null: none is registered for gates, or the lease ledger is off (a test run).
 * Throws when a fact it needs cannot be read; the gate then goes on without them.
 */
export async function openTestsOnlySide(
  req: {
    readonly repo: string
    readonly baseSha: string
    readonly tipSha: string
    readonly baseRef: string
  },
  selection: {
    readonly files: readonly string[]
    readonly buildConsumers?: readonly string[]
  },
  say: Say,
): Promise<TestsOnlySide | null> {
  if (leasesDisabled()) return null
  const entries = gateMachines()
  if (entries.length === 0) return null
  const { repo, baseSha: main, tipSha: tip, baseRef } = req
  const rules = testsOnlyRules({ repo, commit: tip, env: process.env, say }, selection.files)
  const barred = new Set([...(selection.buildConsumers ?? []), ...rules.keptOff])
  const [{ headroomPick, holdShardLease, preEnqueuePoolLibs, withCriticalWaitScope }, tree] =
    await Promise.all([shardRuns(), import('./pre-enqueue-tree-result.mts')])
  const lib = await preEnqueuePoolLibs()
  /** The gate's wait for one more of these machines; its own shards run meanwhile. */
  const wait = newJobWait('pre-enqueue-check', false)
  /** Hold a lease from now on; returns how to give it back. */
  const hold = (leaseId: string): (() => Promise<void>) => {
    const { promise, resolve } = Promise.withResolvers<void>()
    const held = holdShardLease(leaseId, () => promise, say)
    return () => (resolve(), held)
  }
  const nodes = entries.map(n => n.name)
  /** The one judgment of a receipt, whether it is of a list or of the whole run. */
  const openOf = (r: Parameters<typeof openFiles>[0], files: readonly string[]) =>
    openFiles(r, files, rules.usual).map(o => ({ ...o, reason: quoteUntrusted(o.reason) }))
  const hostOf = (n: { readonly name: string; readonly host?: string }) => n.host ?? n.name
  return {
    machines: entries.length,
    may: f => !barred.has(f) && !f.startsWith(UI_SUITES),
    wake: () => openMachineWake({ nodes, env: process.env, say }),
    ...joinGateLine(gatesBoard(process.env), nodes, say),
    async place(taken, want) {
      const rest = entries.filter(n => !taken.includes(n.name))
      const online = (await lib.probePool({ nodes: rowsOf(rest) })).nodes.filter(
        n => n.online === true,
      )
      const picked: TestsOnlyNode[] = []
      try {
        await withCriticalWaitScope(lib, async () => {
          while (want === 'every' || picked.length === 0) {
            const free = online.filter(n => !picked.some(p => p.host === hostOf(n)))
            const next = free.length ? headroomPick(lib, free, wait) : null
            if (!next?.lease) return
            const name = (next.decision as { readonly node?: unknown }).node
            const entry = rest.find(n => n.name === name)
            const os = entry?.os ?? 'linux'
            const host = entry ? hostOf(entry) : ''
            const capacity = shardPickCapacity(next.decision, 0)
            picked.push({ name: String(name), host, os, capacity, release: hold(next.lease.id) })
            if (!(capacity > 0))
              throw new Error(`pick for ${String(name)} carries no free capacity`)
            if (!entry) throw new Error(`pick leased an unknown tests-only node ${String(name)}`)
          }
        })
      } catch (err) {
        await Promise.all(picked.map(p => p.release()))
        throw err
      }
      return picked
    },
    argv: (node, head, token, receipts) => {
      const tests = treeTestsCmd({ main, tip }, head, token)
      const cmd = receipts ? `${tests} ${BATCH_RECEIPTS_FLAG}` : tests
      return treeGateArgv({ repo, node, main, baseRef, sha: tip, cmd, testOnly: true })
    },
    deliver: (shard, inbox, n, files) => {
      const entry = entries.find(e => hostOf(e) === shard.host)
      return deliverGateBatch(shard, inbox, n, files, sshSession(nodeTrust(entry), process.env))
    },
    async judge(status, output, node, handed) {
      const v = tree.shardVerdict(status, output, node.name, handed, true)
      if (v.kind === 'inconclusive') return unrun(handed, quoteUntrusted(v.detail))
      const known = new Set(handed)
      if (v.value.suites?.some(s => !known.has(s.file)))
        return unrun(handed, 'its receipt names a file it was not handed')
      return openOf(v.value, handed)
    },
    judgeList(receipt, files) {
      const suites = readBatchReceipt(receipt, files)
      return suites && openOf({ ok: suites.every(s => s.ok), suites }, files)
    },
  }
}
