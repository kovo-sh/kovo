/**
 * The share of a sharded merge gate that tests-only machines (pool-registry `testsOnly`) run. `sharded-gate-run.mts`
 * runs the gate; its verdict rests on the pool shards. A tests-only machine only takes work off their tail queue:
 *
 *   - Join: once the pool shards run, every free machine is leased as for a pre-queue test shard and gets the longest
 *     queued work it may run as its head, then pulls more (`BatchDispatch.takeLongest`). It gets files only while the
 *     pool needs longer for the rest of the queue than they take, plus a second run (`paysNow`, tests-only-work.mts): near
 *     the end of the gate that is short work, then none. A machine joins a gate once.
 *   - Plan: it is no shard, and K, the gate demand and the check lane never see it. While such machines are free when the
 *     gate starts (`freeTestsOnlyMachines`), the slow files they may run are left at the front of the queue instead of in
 *     a shard's head (gate-shard-balance.mts `leftForMachines`); without one the plan is the same as ever.
 *   - Run: the pre-queue check's own streamed test-only shard (`treeGateArgv`, `gate-batch-dispatch.mts` markers).
 *   - Proof: `openFiles` (tests-only-failures.mts) over everything the machine was handed. A file it does not prove is
 *     open, whatever happened there. Open files go back to the head of the tail queue while a pool shard still pulls;
 *     else a new pool shard runs them (`GateSide.rerun`). END is never held back for them, and the gate never waits for
 *     a machine alone: once no pool shard runs, what still runs there is stopped and is open (`TestsOnlyShares.stop`).
 *   - Accounting: the proven files join the exact cover of the gate beside the pool shards' files, so a file nobody
 *     proved, or two did, leaves the gate without a verdict.
 *
 * Never handed out (`openTestsOnlySide`): files with a recorded second run (`filesKeptOff`), files that read build/, UI
 * suites, and files that name Docker's or KVM's own switches or the kernel corpus (`POOL_ONLY_RE`). A gate whose diff
 * touches the kernel lane takes no such machine, nor does one with an entry marked `gateDisabled` (that entry only).
 *
 * What a machine printed stays in its own file beside the gate log. The gate log gets our words only (`shareLines`): the
 * readers of a gate log (blame, machine health, flake ledger, timings) must find nothing of it there.
 */
import { existsSync, readFileSync } from 'node:fs'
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
import { readGateFileManifest } from './gate-file-manifest.mts'
import type { FreeMachines } from './gate-shard-balance.mts'
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import { newJobWait } from './pool-critical-waiter.mts'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'
import { execFilePromise } from './pool-remote-run.mts'
import type { ShardHandle } from './remote-sharded-gate.mts'
import { shardPickCapacity } from './pool-shard-floor-foreign.mts'
import { shellQuote } from './shell-quote.mts'
import { filesKeptOff, type OpenFile, openFiles, recordSecondRun } from './tests-only-failures.mts'
import { nodeTrust, quoteUntrusted, sshSession } from './tests-only-trust.mts'
import { paysNow } from './tests-only-work.mts'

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

interface TestsOnlyNode {
  readonly name: string
  readonly host: string
  readonly os: string
  readonly leaseId: string
  /** Free cores at the pick, as of a pool shard's node. */
  readonly capacity: number
}

/** The tests-only machines one gate may use, and how to run on them (`openTestsOnlySide`). */
export interface TestsOnlySide {
  /** How many machines there are: each joins at most once. */
  readonly machines: number
  may(file: string): boolean
  /** Lease every machine outside `taken` that is free now. */
  place(taken: readonly string[]): Promise<TestsOnlyNode[]>
  /** Hold a lease for exactly the life of `run`. */
  hold<T>(leaseId: string, run: () => Promise<T>): Promise<T>
  argv(node: TestsOnlyNode, head: readonly string[], token: string): readonly string[]
  readonly deliver: DeliverBatch
  /** The files of `handed` that the ended run does not prove. */
  judge(
    status: number,
    output: string,
    node: TestsOnlyNode,
    handed: readonly string[],
  ): Promise<OpenFile[]>
}

/** What the gate lets these machines see and do. */
interface GateSide {
  /** This gate's machines; null: none. */
  open(): Promise<TestsOnlySide | null>
  readonly dispatch: Pick<BatchDispatch, 'takeLongest' | 'giveBack' | 'pending'>
  readonly logPath: string
  /** Pool shards run and batches are queued. */
  live(): boolean
  /** The gate failed or was dropped: nothing starts any more. */
  over(): boolean
  /** `ShardNode.capacity` of every pool shard that still pulls. */
  pullers(): readonly number[]
  /** Expected duration of a file. */
  msOf(file: string): number
  /** A pool shard will ask for another batch. */
  stillPulls(): boolean
  /** Run `files` in a new pool shard; false: no pool node took them. */
  rerun(files: readonly string[], from: { readonly name: string }): Promise<boolean>
  spawn(argv: readonly string[], logPath: string): ShardHandle
  /** One wait between two rounds of placement; ends early with the gate. */
  wait(): Promise<void>
  say: Say
}

/** What one machine did for the gate. */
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
  /** No pool shard runs any more: end every run, so that its files get a new pool shard (`GateSide.rerun`). */
  stop(): void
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

/** Offer the gate's tail to its tests-only machines until the gate is nearly drained. Never throws, never fails a gate. */
export function startTestsOnlyShares(gate: GateSide): TestsOnlyShares {
  const shares: Share[] = []
  const handles = new Map<ShardHandle, TestsOnlyNode>()
  const stopped = new WeakSet<ShardHandle>()
  const runs = new Set<Promise<void>>()
  const id = randomBytes(6).toString('hex')
  /** What a machine left open: only a pool shard runs it from then on. */
  const left = new Set<string>()
  let started = 0
  let stranded = 0
  /** The machines that still take work. */
  const taking = new Set<TestsOnlyNode>()
  /** The next work for `node`, which was handed `held` before; null: it gets none any more. */
  const take = (side: TestsOnlySide, node: TestsOnlyNode, held: readonly string[]) => {
    taking.delete(node)
    if (gate.over()) return null
    const files = gate.dispatch.takeLongest(
      f => side.may(f) && !left.has(f),
      paysNow(
        {
          queued: gate.dispatch.pending(),
          pool: gate.pullers(),
          own: node.capacity,
          others: [...taking].map(o => o.capacity),
          msOf: gate.msOf,
        },
        held,
      ),
      gate.msOf,
    )
    if (files) taking.add(node)
    return files
  }

  const share = async (side: TestsOnlySide, node: TestsOnlyNode, head: readonly string[]) => {
    const n = ++started
    const got = [...head]
    const more = () => {
      const files = take(side, node, got)
      got.push(...(files ?? []))
      return files
    }
    const at = {
      token: `${id}-${n}`,
      logPath: `${gate.logPath}.tests-only-${n}`,
      host: node.host,
    }
    const own = createBatchDispatch([at], more, side.deliver)
    let fault: string | null = null
    const run = async (): Promise<number> => {
      if (gate.over()) throw new Error('the gate ended first')
      const handle = gate.spawn(side.argv(node, head, at.token), at.logPath)
      handles.set(handle, node)
      let exited = false
      const done = handle.done.finally(() => {
        exited = true
        handles.delete(handle)
      })
      try {
        while (!exited) {
          if ((await own.poll()).length > 0) handle.cancel()
          await tick()
        }
        own.stop() // a WANT it printed before it ended takes no batch with it
        await own.poll()
      } catch (err) {
        fault = `batch dispatch failed: ${errText(err)}`
        handle.cancel()
      }
      return done
    }
    let status = -1
    try {
      status = await side.hold(node.leaseId, run)
    } catch (err) {
      fault = errText(err)
    }
    taking.delete(node)
    const [ledger] = own.ledgers
    const lists = [head, ...[...ledger.done, ...ledger.claimed].map(b => b.files)]
    const handed = lists.flat()
    if (ledger.lost?.kind === 'protocol_violation') fault ??= shardLossText(ledger.lost)
    const open =
      fault === null
        ? await side
            .judge(status, readLog(at.logPath), node, handed)
            .catch(err => unrun(handed, errText(err)))
        : unrun(handed, fault)
    const why = new Set(open.map(o => o.file))
    for (const f of why) left.add(f)
    const proven = handed.filter(f => !why.has(f))
    shares.push({ node, handed, proven, open, logPath: at.logPath })
    const again = lists.map(l => l.filter(f => why.has(f))).filter(l => l.length > 0)
    if (again.length === 0) return
    if (gate.over()) stranded += again.length
    else if (gate.stillPulls()) gate.dispatch.giveBack(again)
    else if (!(await gate.rerun(again.flat(), node))) stranded++
  }

  const join = async () => {
    const side = await gate.open()
    const taken: string[] = []
    let dry = false // the queue only gets shorter: once it has nothing for these machines, none joins any more
    while (side && !dry && taken.length < side.machines && gate.live()) {
      for (const node of await side.place(taken)) {
        taken.push(node.name)
        const head = gate.live() ? take(side, node, []) : null
        if (!head) {
          dry = true
          await side.hold(node.leaseId, async () => undefined)
          continue
        }
        gate.say(`TESTS_ONLY_JOIN node=${node.name} head=${head.length}`)
        const running = share(side, node, head).catch(err => {
          stranded++ // its files are in no account: the gate has no verdict
          gate.say(`tests-only run on ${node.name} failed: ${errText(err)}`)
        })
        runs.add(running)
        void running.finally(() => runs.delete(running))
      }
      if (!dry && taken.length < side.machines) await gate.wait()
    }
  }
  // Never awaited: an ended gate abandons it, and a machine leased after that is let go by the `live` check above.
  void join().catch(err => gate.say(`tests-only machines left out: ${errText(err)}`))

  return {
    shares,
    busy: () => runs.size > 0,
    cancel: () => handles.forEach((_, h) => h.cancel()),
    stop: () => {
      for (const [h, node] of handles) {
        if (stopped.has(h)) continue
        stopped.add(h)
        gate.say(`TESTS_ONLY_STOPPED node=${node.name} reason=no_pool_shard_runs`)
        h.cancel() // it leaves no receipt: `judge` finds every file it held open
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

/** Record every open file that a pool shard passed (`recordSecondRun`): it stays off these machines until it changes. */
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
        .map(o => ({ file: o.file, ok: true, skipped: null }))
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

/**
 * A test file that names one of these needs a pool node: the switch and header of the Docker suites, the KVM device, and
 * the kernel corpus (`tests/parity/**`). Whatever else skips cases elsewhere is found by its first run (`filesKeptOff`).
 */
const POOL_ONLY_RE = `KOVO_REQUIRE_DOCKER_TESTS|@landing-docker-images|/dev/kvm|parity/|'parity'`
const UI_SUITES = 'tests/ui/'

async function git(repo: string, args: readonly string[], ok: readonly number[] = [0]) {
  const r = await execFilePromise('git', ['-C', repo, ...args], {
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  if (r.code === null || !ok.includes(r.code))
    throw new Error(`git ${args[0]}: ${r.stderr.trim() || r.error || `exit ${r.code}`}`)
  return r.stdout
}

/** The kernel-lane files of the gate's own diff, by the manifest it would land (a change of the manifest is one). */
async function kernelFiles(repo: string, base: string, tip: string): Promise<string[]> {
  const [diff, manifest] = await Promise.all([
    git(repo, ['diff', '--name-only', '--no-renames', '-z', base, tip]),
    git(repo, ['show', `${tip}:${KERNEL_MANIFEST_REL}`]),
  ])
  const { files } = JSON.parse(manifest) as { files?: unknown }
  if (!Array.isArray(files)) throw new Error(`${KERNEL_MANIFEST_REL} at ${tip} lists no files`)
  return kernelLaneFilesTouched(diff.split('\0'), new Set(files.map(String)))
}

const gateMachines = () =>
  loadPoolConfig({ includeTestsOnlyNodes: true, warn: () => {} }).filter(
    n => n.testsOnly === true && n.gateDisabled !== true,
  )
// Loaded only when such a machine exists: the pre-queue check's modules are a large graph.
const shardRuns = () => import('./pre-enqueue-shard-run.mts')
/** No gate ever drains to these rows, so a waiting gate's demand and core reserve must not hold them back from it. */
const rowsOf = (entries: ReturnType<typeof gateMachines>) =>
  entries.map(n => ({ ...n, gateDisabled: true }))

/** How many of these machines would be leased now. It leases none, and any fault counts as none. */
export async function freeTestsOnlyMachines(say: Say): Promise<number> {
  try {
    const entries = leasesDisabled() ? [] : gateMachines()
    if (entries.length === 0) return 0
    const { preEnqueuePoolLibs, wouldPick } = await shardRuns()
    const lib = await preEnqueuePoolLibs()
    const { nodes } = await lib.probePool({ nodes: rowsOf(entries) })
    return nodes.filter(n => n.online === true && wouldPick(lib, n)).length
  } catch (err) {
    say(`tests-only machines not counted: ${errText(err)}`)
    return 0
  }
}

/** The machines a gate is planned for: `count` free ones and what they may run; null: none, or they cannot be used. */
export async function planFor(
  count: Promise<number>,
  open: () => Promise<TestsOnlySide | null>,
): Promise<FreeMachines | null> {
  const free = await count
  if (free === 0) return null
  const side = await open().catch(() => null) // the join reports the same fault
  return side && { count: free, may: side.may }
}

/**
 * The tests-only machines of this gate, or null: none is registered for gates, the lease ledger is off (a test run), or
 * the diff touches the kernel lane. Throws when a fact it needs cannot be read; the gate then goes on without them.
 */
export async function openTestsOnlySide(
  req: {
    readonly repo: string
    readonly baseSha: string
    readonly tipSha: string
    readonly baseRef: string
  },
  selection: { readonly files: readonly string[]; readonly buildConsumers?: readonly string[] },
  say: Say,
): Promise<TestsOnlySide | null> {
  if (leasesDisabled()) return null
  const entries = gateMachines()
  if (entries.length === 0) return null
  const { repo, baseSha: main, tipSha: tip, baseRef } = req
  const kernel = await kernelFiles(repo, main, tip)
  if (kernel.length > 0) {
    say(`TESTS_ONLY_GATE_SKIPPED reason=kernel_branch files=${kernel.join(',')}`)
    return null
  }
  const poolOnly = await git(
    repo,
    ['grep', '-lzE', '--full-name', POOL_ONLY_RE, tip, '--', 'tests'],
    [0, 1],
  )
  const barred = new Set([
    ...poolOnly.split('\0').map(l => l.slice(tip.length + 1)),
    ...(selection.buildConsumers ?? []),
    ...filesKeptOff({ repo, commit: tip, env: process.env, say }, selection.files),
  ])
  const [{ headroomPick, holdShardLease, preEnqueuePoolLibs, withCriticalWaitScope }, tree] =
    await Promise.all([shardRuns(), import('./pre-enqueue-tree-result.mts')])
  const lib = await preEnqueuePoolLibs()
  /** The gate's wait for one more of these machines; its own shards run meanwhile. */
  const wait = newJobWait('pre-enqueue-check', false)
  const hold = <T,>(leaseId: string, run: () => Promise<T>) => holdShardLease(leaseId, run, say)
  const hostOf = (n: { readonly name: string; readonly host?: string }) => n.host ?? n.name
  return {
    machines: entries.length,
    may: f => !barred.has(f) && !f.startsWith(UI_SUITES),
    async place(taken) {
      const rest = entries.filter(n => !taken.includes(n.name))
      const online = (await lib.probePool({ nodes: rowsOf(rest) })).nodes.filter(n => n.online === true)
      const picked: TestsOnlyNode[] = []
      try {
        await withCriticalWaitScope(lib, async () => {
          for (;;) {
            const free = online.filter(n => !picked.some(p => p.host === hostOf(n)))
            const next = free.length ? headroomPick(lib, free, wait) : null
            if (!next?.lease) return
            const name = (next.decision as { readonly node?: unknown }).node
            const entry = rest.find(n => n.name === name)
            const os = entry?.os ?? 'linux'
            const host = entry ? hostOf(entry) : ''
            const capacity = shardPickCapacity(next.decision, 0)
            picked.push({ name: String(name), host, os, leaseId: next.lease.id, capacity })
            if (!(capacity > 0)) throw new Error(`pick for ${String(name)} carries no free capacity`)
            if (!entry) throw new Error(`pick leased an unknown tests-only node ${String(name)}`)
          }
        })
      } catch (err) {
        await Promise.all(picked.map(p => hold(p.leaseId, async () => undefined)))
        throw err
      }
      return picked
    },
    hold,
    argv: (node, head, token) => {
      const cmd = treeTestsCmd({ main, tip }, head, token)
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
      return openFiles(v.value, handed).map(o => ({ ...o, reason: quoteUntrusted(o.reason) }))
    },
  }
}
