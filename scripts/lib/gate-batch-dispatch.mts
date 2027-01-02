/**
 * Merge-gate dynamic batch distribution: the coordinator side (`remote-sharded-gate.mts`) of the tail queue that
 * shards pull from (shard side: `fast-test-file-stream.mts`, behind `run-fast-tests.sh --files-stream <token>`).
 *
 * Transport: the shard announces `[gate-batch] WANT <token> <n> <inbox>` on its gate output, which already streams
 * into the coordinator's shard log (pool-scheduler remote-gate -> ssh stdout; worker-gate relays the marker file).
 * The coordinator tails that log and answers each WANT by writing `<inbox>/<n>` (the next batch's file list, or
 * `END` once the queue is empty) through a short side ssh to the same node (a LOCAL_SHARD_HOST shard's inbox is
 * written in place): `cat > n.tmp && mv n.tmp n`, so the
 * shard never reads a partial batch. Why this transport: the shard's own ssh channel has no stdin (pool-scheduler
 * spawns ssh with stdin ignored), and a shard cannot reach the coordinator; the side channel costs one ssh round
 * trip per batch, which the shard hides by asking for the next batch while its current run drains. The token is per shard per gate, so a stale or foreign
 * marker never claims a batch, and the inbox must sit at `<abs>/.kovo/gate-batches/<token>` inside the remote gate
 * worktree (removed by the remote cleanup trap even when the shard is killed).
 *
 * Ledger, fail-closed: a batch moves queue -> claimed (delivered) -> done (DONE marker). A shard WANTs strictly in
 * order and holds its running batch plus, while that drains, the next one.
 * A lost shard (`ShardLoss`) is settled by the ONE rule every caller shares, `settleLostShard`:
 *   - `protocol_violation` (out-of-order or unsafe WANT, a DONE it never claimed, STARVED: it gave up waiting for a
 *     batch): lost at once. `poll` returns it, the caller cancels it, and whatever it printed is no verdict.
 *   - `delivery_failed`: often only the symptom of a shard that failed a test, closed its inbox and is exiting, so it
 *     is not cancelled for it. It runs to its own end (bounded by the runner's batch wait and the gate's wall cap)
 *     and its own conclusive failure stands; a pass, a kill or no verdict is inconclusive. It gets no further batch (a
 *     later WANT is answered END) and the undelivered batch stays claimed, a DONE for it included. Only a shard that
 *     was told to wait for that batch is cancelled at once, unless it said END: it closed its inbox and is exiting.
 * At the end, the caller proves heads + done batches are an exact disjoint cover of the selection; a claimed batch
 * without DONE, or a batch still queued, is never treated as having passed.
 * A shard that ended on timeouts alone is `retire`d instead (sharded-gate-cross-host-retry.mts `timedOutShard`): its
 * later markers are ignored, so a WANT it printed before it died takes no batch with it, and its caller accounts for
 * every file it was handed, one by one. A shard that runs the files it left opens its ledger with them (`adopt`).
 *
 * Tests-only machines (tests-only-gate.mts) take the longest work that pays there (tests-only-work.mts): `takeLongest`
 * hands it out without the files they may not run, and `giveBack` puts what one of them left open at the head of the
 * queue. Such a machine has a dispatch of its own (its `source` is `takeLongest`), so a slow answer to it never delays a pool shard's.
 * Beside them a rule (`handOutBy`; the pre-queue check has none) says what a pool shard gets: some queued files, the next
 * batch, or nothing yet. Then its WANT stays open and every poll asks the rule again, until it gets files or, once the
 * queue is empty, END. A shard gives up a wait nobody answers (STARVED after BATCH_WAIT_MS), so it is told that its batch
 * is not forgotten: an empty list, which the delivery writes as `<inbox>/<n>.hold`. The shard removes it and its wait
 * starts anew; the polls renew it every HOLD_RENEW_MS. An undelivered one loses nothing: the next one is due in time.
 *
 * A run started with `--batch-receipts` (fast-test-batch-receipts.mts; only a coding session's) also prints a RECEIPT per
 * finished list. The ledger keeps its text; the runner of that machine judges it (tests-only-gate.mts `runOnMachine`).
 *
 * Delivery telemetry: each answered WANT records `deliveries` {n, ms} = the poll that read the marker -> `deliver`
 * resolved (inbox written; END included). The shard's own clock (`t=` stamps, `GATE_POOL_TIMING waitBatchMs`) adds
 * the log relay + poll latency the coordinator cannot see. Telemetry only: it never steers dispatch.
 */
import { spawn, type SpawnSyncReturns } from 'node:child_process'
import {
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { BATCH_RECEIPTS_FLAG } from './fast-test-batch-receipts.mts'
import { SAFE_TEST_PATH_RE } from './gate-shard-balance.mts'
import { assertNever, closeExit, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { underTestRunner } from './pool-leases.mjs'
import { sshConnectArgs } from './pool-remote-run.mts'
import { sharedSshMux, sshMuxOpts } from './gate-ssh-mux.mts'
import { type SlowTest, slowTestsField } from './pre-enqueue-slow-tests.mts'
import { reportSuiteCases, type SuiteCases } from './tests-only-failures.mts'
import type { SshSession } from './tests-only-trust.mts'
import { longestThatPays, type PoolTurn } from './tests-only-work.mts'
const { verifyExactCover } = createRequire(import.meta.url)('./remote-sharded-gate.mjs') as {
  verifyExactCover(
    files: readonly string[],
    shards: readonly (readonly string[])[],
  ): { ok: boolean; total: number }
}

export const BATCH_END = 'END'
/** `host` of a shard running in a coordinator-local worktree (merge-batch's local gate): its inbox is on this host. */
export const LOCAL_SHARD_HOST = 'local'
/** Per-shard, per-gate batch token: `<gate id>-<k>` (also the inbox directory name). */
export const GATE_BATCH_TOKEN_RE = /^[A-Za-z0-9-]{1,64}$/
/** Coordinator poll period over the shard logs (WANT -> delivery latency is about this plus one ssh round trip). */
export const BATCH_POLL_MS = 50
/** Longest wait of a shard for its next batch without a sign of life (a batch is delivered within seconds). */
export const BATCH_WAIT_MS = 600_000
/** Several renewals fall into one wait: a failed or slow one does not end it. */
const HOLD_RENEW_MS = BATCH_WAIT_MS / 4
const DELIVERY_TIMEOUT_MS = 10_000
const MARKER_RE = /^\[gate-batch\] (WANT|DONE|END|STARVED|RECEIPT) (\S+) (\d+)(?: (\S+))?/
const INBOX_PATH_RE = /^\/[A-Za-z0-9._/@+-]+$/

/** A shard's inbox: `<root>/.kovo/gate-batches/<token>` (root = the gate worktree, the runner's cwd). */
export function gateBatchInbox(root: string, token: string): string {
  return join(root, '.kovo', 'gate-batches', token)
}

/** The coordinator's sign of life to a shard that waits for the batch at `path`; the shard removes it. */
export const batchHoldPath = (path: string) => `${path}.hold`

export interface BatchClaim {
  readonly n: number
  readonly files: readonly string[]
}
/** One answered WANT: batch `n` (END included) reached the inbox `ms` after the coordinator read the marker. */
export interface BatchDelivery {
  readonly n: number
  readonly ms: number
}
export interface BatchShard {
  readonly token: string
  readonly logPath: string
  readonly host: string
}
/**
 * Write batch `n` into the shard's `inbox`: `files`, null = END, or an empty list = it has to wait for that batch.
 * Resolves false when delivery failed.
 */
export type DeliverBatch = (
  shard: BatchShard,
  inbox: string,
  n: number,
  files: readonly string[] | null,
) => Promise<boolean>

/** Why the coordinator can no longer count a shard's run as complete (see the header). */
export type ShardLoss =
  | { readonly kind: 'delivery_failed'; readonly n: number; readonly host: string }
  | { readonly kind: 'protocol_violation'; readonly why: string }

export function shardLossText(loss: ShardLoss): string {
  switch (loss.kind) {
    case 'delivery_failed':
      return `delivery of batch ${loss.n} to ${loss.host} failed`
    case 'protocol_violation':
      return loss.why
    default:
      return assertNever(loss)
  }
}

/**
 * An ended shard's verdict given its `loss`: `own` (its own exit and output) decides when nothing was lost, and after
 * a failed delivery only when it is a conclusive failure. Never a pass for a lost shard.
 */
export function settleLostShard<T>(
  loss: ShardLoss | null,
  label: string,
  own: () => InfraVerdict<T>,
  isFailure: (value: T) => boolean,
): InfraVerdict<T> {
  if (loss === null) return own()
  const unproven = inconclusive('no_verdict', `${label}: ${shardLossText(loss)}`)
  switch (loss.kind) {
    case 'protocol_violation':
      return unproven
    case 'delivery_failed': {
      const v = own()
      return v.kind === 'conclusive' && isFailure(v.value) ? v : unproven
    }
    default:
      return assertNever(loss)
  }
}

interface ShardLedger {
  readonly done: BatchClaim[]
  readonly claimed: BatchClaim[]
  readonly deliveries: BatchDelivery[]
  /** List (0: the head) -> the text of its first RECEIPT. */
  readonly receipts: Map<number, string>
  lost: ShardLoss | null
  want: number
  /** Its open WANT: the rule has nothing for it yet. */
  waiting: {
    readonly n: number
    readonly inbox: string
    readonly since: number
    /** When it was last told that its batch is not forgotten. */
    readonly toldAt: number
  } | null
  /** How long its earlier WANTs stayed open. */
  waitedMs: number
  offset: number
  partial: string
  /** Its last WANT was answered END: it never pulls another batch. */
  ended: boolean
  /** It said END: it reads its inbox no more. */
  closed: boolean
  /** The shard is over and its files are accounted for by the caller (`retire`): its markers are ignored. */
  retired: boolean
}

export interface BatchDispatch {
  /**
   * Read every shard log's new markers and answer them; returns the indexes of shards to cancel: those that broke the
   * protocol in this poll, or had waited for a batch whose delivery failed in it. Any other failed delivery only sets
   * the ledger's `lost`: that shard ends on its own.
   */
  poll(): Promise<number[]>
  /** Stop answering WANTs (fail-fast: the gate already failed). */
  stop(): void
  /**
   * Answer every later WANT with END and hand out no more batches (a sibling's conclusive test failure): running
   * shards finish their head + claimed batches and exit on their own, so their failures are reported too.
   */
  drain(): void
  /**
   * A late-joining shard (index = ledgers.length): dequeues the next tail batch as its static head (`--shard-files`)
   * and opens its ledger. Null (nothing attached) when the queue is empty or withheld, or dispatch stopped. Heads + finished
   * batches stay an exact cover: the head left the queue here and is counted with that shard's files.
   */
  attach(shard: BatchShard): readonly string[] | null
  /**
   * Open the ledger of a shard whose static head the caller already holds (files a `retire`d shard left): nothing is
   * dequeued. False (nothing opened) once dispatch stopped.
   */
  adopt(shard: BatchShard): boolean
  /** The files of every batch shard `i` was handed so far, finished or not. */
  handed(i: number): readonly string[]
  /** End shard `i`'s ledger: later markers are ignored. */
  retire(i: number): void
  /**
   * The longest queued file that `may` run and that `pays`, with the files of its batch that pay beside it
   * (`longestThatPays`; the others stay queued); null when there is none, or no batch is handed out any more.
   */
  takeLongest(
    may: (file: string) => boolean,
    pays: (files: readonly string[]) => boolean,
    msOf: (file: string) => number,
  ): readonly string[] | null
  /** Hand out to pool shards by `rule` from now on; it is asked only while batches are queued. */
  handOutBy(rule: () => PoolTurn): void
  /** Batches are queued, and the rule has none of them for a pool shard now. */
  withheld(): boolean
  /** How long shard `i` waited for the rule so far. */
  waitedMs(i: number): number
  /** Queue `batches` again, next first. The caller knows a shard that still pulls. */
  giveBack(batches: readonly (readonly string[])[]): void
  /** Batches `giveBack` or a split added minus those `takeLongest` emptied: the pool's share of the plan changed by this. */
  sideBatches(): number
  readonly ledgers: readonly Readonly<ShardLedger>[]
  /** Batches never handed to any shard, next first (the late-join widening rule weighs them). */
  pending(): readonly (readonly string[])[]
}

/** Where the batches come from: the coordinator's own tail queue, or another dispatch's (asked once per WANT). */
type BatchSource = readonly (readonly string[])[] | (() => readonly string[] | null)

/** The coordinator's tail queue over `shards` (index = shard index), answering WANT markers via `deliver`. */
export function createBatchDispatch(
  shards: readonly BatchShard[],
  source: BatchSource,
  deliver: DeliverBatch,
): BatchDispatch {
  const queue: (readonly string[])[] = typeof source === 'function' ? [] : source.map(b => [...b])
  let side = 0
  let rule = (): PoolTurn => ({ kind: 'next' })
  /** Take `files`, all of one batch; the others of it stay queued. True: none is left of it. */
  const cut = (files: readonly string[]): boolean => {
    const at = queue.findIndex(b => b.includes(files[0]))
    const rest = queue[at].filter(f => !files.includes(f))
    queue.splice(at, 1, ...(rest.length ? [rest] : []))
    return rest.length === 0
  }
  const turn = (): readonly string[] | 'wait' | null => {
    if (queue.length === 0) return null
    const t = rule()
    switch (t.kind) {
      case 'next':
        return queue.shift() ?? null
      case 'these':
        if (!cut(t.files)) side++
        return t.files
      case 'wait':
        return 'wait'
      default:
        return assertNever(t)
    }
  }
  const nextBatch = typeof source === 'function' ? source : turn
  const members = [...shards]
  const ledger = (): ShardLedger => ({
    done: [],
    claimed: [],
    deliveries: [],
    receipts: new Map(),
    lost: null,
    want: 1,
    waiting: null,
    waitedMs: 0,
    offset: 0,
    partial: '',
    ended: false,
    closed: false,
    retired: false,
  })
  const ledgers: ShardLedger[] = members.map(ledger)
  let stopped = false
  let draining = false
  const inflight: Promise<void>[] = []
  /** Shards that waited for a batch whose delivery failed. */
  const stranded = new Set<number>()
  const broken = (l: ShardLedger) => l.lost?.kind === 'protocol_violation'
  const lose = (l: ShardLedger, why: string) =>
    void (l.lost = {
      kind: 'protocol_violation',
      why: l.lost ? `${shardLossText(l.lost)}; ${why}` : why,
    })

  function onMarker(i: number, kind: string, n: number, extra: string): void {
    const l = ledgers[i]
    const s = members[i]
    if (kind === 'STARVED') return lose(l, `gave up waiting for batch ${n}`)
    if (kind === 'DONE') {
      if (l.lost?.kind === 'delivery_failed' && l.lost.n === n) return // undelivered: never counted as run
      const at = l.claimed.findIndex(c => c.n === n)
      if (at >= 0) l.done.push(...l.claimed.splice(at, 1))
      else if (!l.done.some(d => d.n === n)) lose(l, `DONE ${n} for a batch it never claimed`)
      return
    }
    if (kind === 'RECEIPT') {
      if (n > 0 && ![...l.claimed, ...l.done].some(b => b.n === n))
        return lose(l, `RECEIPT ${n} for a batch it never claimed`)
      if (!l.receipts.has(n)) l.receipts.set(n, extra)
      return
    }
    if (kind === 'END') {
      l.closed = l.ended = true
      l.waiting = null
      return
    }
    if (kind !== 'WANT' || n < l.want || stopped) return // a relayed duplicate
    if (n > l.want) return lose(l, `WANT ${n} out of order (next ${l.want})`)
    if (!INBOX_PATH_RE.test(extra) || extra.split('/').includes('..'))
      return lose(l, `WANT ${n} with an unsafe inbox ${JSON.stringify(extra)}`)
    if (!extra.endsWith(`/.kovo/gate-batches/${s.token}`))
      return lose(l, `WANT ${n} inbox ${extra} is not its gate-batches/${s.token}`)
    l.want = n + 1
    answer(i, n, extra)
  }

  /** Answer shard `i`'s WANT `n`, or leave it open while the rule has nothing for it. */
  function answer(i: number, n: number, inbox: string): void {
    const l = ledgers[i]
    const s = members[i]
    const next = draining || l.lost ? null : nextBatch()
    const t0 = performance.now()
    const held = l.waiting !== null
    if (next === 'wait') {
      if (l.waiting && t0 - l.waiting.toldAt < HOLD_RENEW_MS) return
      l.waiting = { n, inbox, since: l.waiting?.since ?? t0, toldAt: t0 }
    } else {
      if (l.waiting) l.waitedMs += t0 - l.waiting.since
      l.waiting = null
      if (next) l.claimed.push({ n, files: next })
      else l.ended = true
    }
    inflight.push(
      deliver(s, inbox, n, next === 'wait' ? [] : next).then(ok => {
        if (next === 'wait') return
        if (ok) return void l.deliveries.push({ n, ms: Math.round(performance.now() - t0) })
        l.lost ??= { kind: 'delivery_failed', n, host: s.host }
        if (held) stranded.add(i)
      }),
    )
  }

  function readNew(i: number): string {
    const l = ledgers[i]
    let fd: number
    try {
      fd = openSync(members[i].logPath, 'r')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return ''
      throw err
    }
    try {
      const size = fstatSync(fd).size
      if (size <= l.offset) return ''
      const buf = Buffer.alloc(size - l.offset)
      const got = readSync(fd, buf, 0, buf.length, l.offset)
      l.offset += got
      return buf.subarray(0, got).toString('utf8')
    } finally {
      closeSync(fd)
    }
  }

  function readMarkers(i: number): void {
    const l = ledgers[i]
    if (l.retired) return
    const lines = (l.partial + readNew(i)).split('\n')
    l.partial = lines.pop() ?? ''
    for (const line of lines) {
      const m = MARKER_RE.exec(line)
      if (m && m[2] === members[i].token && !broken(l)) onMarker(i, m[1], Number(m[3]), m[4] ?? '')
    }
  }

  const open = (shard: BatchShard) => {
    members.push(shard)
    ledgers.push(ledger())
  }

  return {
    ledgers,
    pending: () => queue,
    stop: () => void (stopped = true),
    drain: () => void (draining = true),
    attach(shard) {
      const head = stopped || draining ? null : turn()
      if (head === null || head === 'wait') return null
      open(shard)
      return head
    },
    adopt(shard) {
      if (stopped) return false
      open(shard)
      return true
    },
    takeLongest(may, pays, msOf) {
      const files = stopped || draining ? null : longestThatPays(queue, may, pays, msOf)
      if (!files) return null
      if (cut(files)) side--
      return files
    },
    handOutBy: next => void (rule = next),
    withheld: () => queue.length > 0 && rule().kind === 'wait',
    waitedMs: i => {
      const { waitedMs, waiting } = ledgers[i]
      return waitedMs + (waiting ? performance.now() - waiting.since : 0)
    },
    giveBack(batches) {
      queue.unshift(...batches)
      side += batches.length
    },
    sideBatches: () => side,
    handed: i => [...ledgers[i].done, ...ledgers[i].claimed].flatMap(b => b.files),
    retire: i => void (ledgers[i].retired = true),
    async poll() {
      const before = ledgers.map(broken)
      for (const i of ledgers.keys()) readMarkers(i)
      for (const [i, { waiting, retired }] of ledgers.entries())
        if (waiting && !retired && !stopped && !broken(ledgers[i]))
          answer(i, waiting.n, waiting.inbox)
      await Promise.all(inflight.splice(0))
      const left = [...stranded]
      stranded.clear()
      left.forEach(readMarkers) // it may have closed its inbox meanwhile: then its own end decides
      return ledgers.flatMap((l, i) => {
        const strands = left.includes(i) && !l.closed && !l.retired
        return strands || (broken(l) && !before[i]) ? [i] : []
      })
    },
  }
}

/** An empty list is no batch yet: it says so beside the place where the batch will be. */
const batchPath = (inbox: string, n: number, files: readonly string[] | null) =>
  files?.length === 0 ? batchHoldPath(`${inbox}/${n}`) : `${inbox}/${n}`

const batchBody = (files: readonly string[] | null) =>
  files === null ? `${BATCH_END}\n` : `${files.join('\n')}\n`

/**
 * Production delivery: a LOCAL_SHARD_HOST shard's `<inbox>/<n>` is written in place (tmp + rename); any other
 * shard's through one side ssh to its host (`sshDeliverBatch`). Either way the shard never reads a partial batch.
 * `session`: the closed ssh session of a tests-only node.
 */
export const deliverGateBatch = async (
  shard: BatchShard,
  inbox: string,
  n: number,
  files: readonly string[] | null,
  session: SshSession = { opts: [], env: process.env },
): Promise<boolean> => {
  if (shard.host !== LOCAL_SHARD_HOST) return sshDeliverBatch(shard, inbox, n, files, session)
  const dst = batchPath(inbox, n, files)
  try {
    writeFileSync(`${dst}.tmp`, batchBody(files), { mode: 0o600 })
    renameSync(`${dst}.tmp`, dst)
    return true
  } catch {
    return false // the ledger records `delivery_failed`: the shard can no longer pass, never silent
  }
}

/**
 * One side ssh to the shard's host writes `<inbox>/<n>` atomically (tmp + mv), retried once, over the shared per-host
 * mux (gate-ssh-mux.mts): a gate's tens of deliveries per node pay one handshake, not one each.
 * The inbox path was validated against INBOX_PATH_RE (no quotes, no `..`) before it reaches the remote shell.
 */
async function sshDeliverBatch(
  shard: BatchShard,
  inbox: string,
  n: number,
  files: readonly string[] | null,
  session: SshSession,
): Promise<boolean> {
  const body = batchBody(files)
  const dst = batchPath(inbox, n, files)
  const script = `umask 077 && cat > '${dst}.tmp' && mv -f '${dst}.tmp' '${dst}'`
  const mux = sshMuxOpts(sharedSshMux())
  const opts = [...mux, ...session.opts, ...sshConnectArgs(DELIVERY_TIMEOUT_MS)]
  const argv = [...opts, '--', shard.host, script]
  for (let attempt = 0; attempt < 2; attempt++)
    if (await sshOnce(argv, body, session.env)) return true
  return false
}

function sshOnce(argv: readonly string[], body: string, env: NodeJS.ProcessEnv): Promise<boolean> {
  return new Promise(resolveP => {
    const child = spawn(process.env.KOVO_SSH_BIN || 'ssh', argv, {
      env,
      stdio: ['pipe', 'ignore', 'ignore'],
    })
    let timedOut = ''
    const timer = setTimeout(() => {
      timedOut = `${DELIVERY_TIMEOUT_MS}ms`
      child.kill('SIGKILL')
    }, DELIVERY_TIMEOUT_MS * 2)
    child.on('error', () => resolveP(false))
    child.on('close', (code, signal) => {
      clearTimeout(timer)
      const exit = closeExit(code, signal, timedOut)
      resolveP(exit.kind === 'exited' && exit.code === 0)
    })
    child.stdin.on('error', () => {}) // EPIPE when ssh dies first: reported by its exit
    child.stdin.end(body)
  })
}

type Env = NodeJS.ProcessEnv
export function preEnqueueCommand(wt: string, childEnv: Env, spawnSync: SpawnText): Run {
  return (cmd: string, args: string[], extraEnv: Env, timeout?: number) =>
    spawnSync(cmd, args, {
      cwd: wt,
      env: { ...childEnv, ...extraEnv },
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
      maxBuffer: 64 << 20,
    })
}

type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Run = (cmd: string, args: string[], env: Env, timeout?: number) => SpawnSyncReturns<string>
const RUNNER = 'scripts/run-fast-tests.sh'
const SELECTION_FILE = '.kovo/pre-enqueue-tests.txt'
const SUITE_ARGS = [RUNNER, '--suites-only', '--quarantine', 'tests/QUARANTINE.json', '--no-pool']

/** A file's row. `ms` / `limitMs` / `loadPerCore`, not named here: read by pre-enqueue-slow-tests.mts only. */
export interface RunnerRow {
  readonly file: string
  readonly ok: boolean
  /** The file's processor time and how much it may use: numbers, or anything else for none (pre-enqueue-test-cpu.mts). */
  readonly cpuMs?: unknown
  readonly cpuLimitMs?: unknown
  /** The runner stopped the file at a limit before any case failed; `cpuMs`: its processor time by then, a number or none. */
  readonly killed?: { readonly cpuMs?: unknown } | null
}

interface RunnerReport {
  ok: boolean
  files: RunnerRow[]
  failedFiles: {
    file: string
    reason: string
    unlistedFailures: { error: string }[]
  }[]
  staleEntries: { message: string }[]
  ledgerDrift: string[]
  /** A streamed run: the head plus every delivered batch, and the handed files no tier of this runner executes. */
  selectedFiles?: string[]
  skippedExcludedSelected?: string[]
}

function json(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return null // Missing or malformed receipts cannot authorize a pass.
  }
}

function runnerReport(text: string): RunnerReport | null {
  const value = json(text) as Partial<RunnerReport> | null
  if (
    !value ||
    typeof value.ok !== 'boolean' ||
    !Array.isArray(value.files) ||
    !Array.isArray(value.failedFiles) ||
    !Array.isArray(value.staleEntries) ||
    !Array.isArray(value.ledgerDrift)
  )
    return null
  return value as RunnerReport
}

const outputOf = (r: SpawnSyncReturns<string>) =>
  [r.stdout, r.stderr, r.error?.message, r.signal].filter(Boolean).join('\n')

/**
 * Runs the selection through the merge gate's own runner (native `node --test`). There is deliberately no
 * second runtime: a unit PASS here can seed the gate unit cache the merge gate consults instead of re-running the
 * suite, so a file the gate's runtime cannot load must fail here too.
 */
export function runPreEnqueueSuites(
  root: string,
  tests: readonly string[],
  base: string,
  run: Run,
  requireReceipt = true,
): {
  status: number | null
  output: string
  /** The report's rows, when it covers `tests`. */
  rows?: readonly RunnerRow[]
  slowTests?: SlowTest[]
  suites?: SuiteCases[]
} {
  const r = run('bash', suiteRunnerArgs(root, tests), { KOVO_AFFECTED_BASE: base })
  const report = runnerReport(r.stdout)
  const native = {
    status: r.error ? null : r.status,
    output: outputOf(r),
  }
  if (!report)
    return (requireReceipt || !underTestRunner()) && native.status === 0
      ? { ...native, status: 1, output: `fast-test runner returned no receipt\n${native.output}` }
      : native
  const cover = verifyExactCover(tests, [report.files.map(f => f.file)])
  if (!cover.ok)
    return {
      ...native,
      status: r.status || 1,
      output: `fast-test selection mismatch: ${JSON.stringify(cover)}\n${r.stderr}`,
    }
  const fields = { ...slowTestsField(report.files), ...reportSuiteCases(report) }
  return { ...judgeReport(report, native.status, r.stderr), rows: report.files, ...fields }
}

/**
 * The row of `file` from one run of that file alone in `root`, by the runner of that checkout; null: it gave none. It is a
 * measurement: no stored pass stands in for the run, and no second run for a failure.
 */
export function runTestAlone(root: string, file: string, run: Run): RunnerRow | null {
  const env = { KOVO_GATE_UNIT_CACHE: 'off', KOVO_NO_FLAKE_RETRY: '1' }
  const r = run('bash', suiteRunnerArgs(root, [file]), env)
  return runnerReport(r.stdout ?? '')?.files.find(f => f.file === file) ?? null
}

/** The suite runner's argv (after `bash`) over `tests`, handed to it as a file. */
function suiteRunnerArgs(root: string, tests: readonly string[]): string[] {
  mkdirSync(join(root, '.kovo'), { recursive: true })
  writeFileSync(join(root, SELECTION_FILE), `${tests.join('\n')}\n`)
  return [...SUITE_ARGS, '--files-from', SELECTION_FILE, '--json']
}

/** The streamed shard's one runner: its head from the selection file, then every batch delivered under `token`. */
export const streamRunnerArgs = (
  root: string,
  head: readonly string[],
  token: string,
  batchReceipts: boolean,
): string[] => [
  ...suiteRunnerArgs(root, head),
  ...['--files-stream', token],
  ...(batchReceipts ? [BATCH_RECEIPTS_FLAG] : []),
]

/** What a streamed runner that exited 0 / 1 proved. `no-verdict`: a handed file has no result (never a pass). */
export type StreamedSuites =
  | {
      readonly kind: 'ran'
      readonly ok: boolean
      readonly output: string
      readonly files: string[]
      readonly rows: readonly RunnerRow[]
      readonly slowTests?: SlowTest[]
      readonly suites?: SuiteCases[]
    }
  | { readonly kind: 'refused'; readonly output: string }
  | { readonly kind: 'no-verdict'; readonly detail: string }

/**
 * Judge a streamed run's report. The stream names its own selection (head + delivered batches), so exact cover is
 * proven against that; a red report is conclusive whatever else is missing. A report of `errors` alone is the runner
 * refusing the tree (quarantine manifest, bundle build).
 */
export function judgeStreamedSuites(
  head: readonly string[],
  status: number,
  stdout: string,
  diagnostics: string,
): StreamedSuites {
  const report = runnerReport(stdout)
  if (!report) {
    const { errors } = (json(stdout) ?? {}) as { errors?: unknown }
    if (status !== 0 && Array.isArray(errors) && errors.length > 0)
      return { kind: 'refused', output: [...errors.map(String), diagnostics].join('\n') }
    return { kind: 'no-verdict', detail: `fast-test runner returned no receipt\n${diagnostics}` }
  }
  const files = report.files.map(f => f.file)
  const verdict = judgeReport(report, status, diagnostics)
  const rows = report.files
  const fields = { rows, ...slowTestsField(rows), ...reportSuiteCases(report) }
  if (verdict.status !== 0)
    return { kind: 'ran', ok: false, output: verdict.output, files, ...fields }
  const handed = [
    ...new Set([
      ...head,
      ...(report.selectedFiles ?? []),
      ...(report.skippedExcludedSelected ?? []),
    ]),
  ]
  const cover = verifyExactCover(handed, [files])
  return cover.ok
    ? { kind: 'ran', ok: true, output: verdict.output, files, ...fields }
    : { kind: 'no-verdict', detail: `fast-test selection mismatch: ${JSON.stringify(cover)}` }
}

/** A complete report's verdict: exit 0 stands only when the report is clean throughout. */
function judgeReport(
  report: RunnerReport,
  status: number | null,
  stderr: string,
): { status: number | null; output: string } {
  const failures = (file: string, error: string) =>
    `  FAIL ${file} (unlisted)\n    - [unlisted] ${error}`
  const details = [
    ...report.failedFiles.map(f =>
      failures(
        f.file,
        [f.reason, ...f.unlistedFailures.map(c => c.error)].filter(Boolean).join('\n'),
      ),
    ),
    ...report.staleEntries.map(e => `STALE ${e.message}`),
    ...report.ledgerDrift,
    stderr,
  ]
    .filter(Boolean)
    .join('\n')
  const cleanLedger = report.staleEntries.length === 0 && report.ledgerDrift.length === 0
  if (
    status === 0 &&
    (!report.ok ||
      !cleanLedger ||
      report.failedFiles.length ||
      report.files.some(f => f.ok !== true))
  ) {
    return { status: 1, output: details || 'fast-test runner reported an inconsistent pass' }
  }
  return { status, output: details }
}

// The existing post-job lease covers this whole fanout (the leaf module owns the one registered value).
export { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './pre-enqueue-remote-budget.mts'
/**
 * A pre-enqueue selection of at least this many test files shards (`canShardPreEnqueue`; the perf digest reads it): a
 * 1-file edit carrying ~50 guard suites already pays a multi-minute single-node run.
 */
export const PRE_ENQUEUE_SHARD_THRESHOLD = 40
function isShardTestPath(file: unknown): file is string {
  return typeof file === 'string' && SAFE_TEST_PATH_RE.test(file) && !file.split('/').includes('..')
}
export function parseShardTestList(text: string, allowEmpty = false): string[] | null {
  const files = json(text)
  return Array.isArray(files) && (allowEmpty || files.length > 0) && files.every(isShardTestPath)
    ? files
    : null
}
export function canShardPreEnqueue(tests: readonly string[], env: Env): boolean {
  return (
    env.KOVO_PRE_ENQUEUE_NO_SHARD !== '1' &&
    tests.length >= PRE_ENQUEUE_SHARD_THRESHOLD &&
    tests.every(isShardTestPath)
  )
}
