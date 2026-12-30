/**
 * velocity-watchdog `hung_test_process` signal ($0): one `ps -eo pid=,ppid=,etimes=,args=` snapshot, flagging every
 * `node --test` process whose elapsed wall time is at/above `hungTestSec`. The watchdog's own PID and its ancestor
 * chain are never flagged (a watchdog launched from a test runner must not report its own parent). The `ps` probe is
 * injectable so unit tests stay deterministic; the default resolves `ps` from PATH and fails closed on any error.
 *
 * Escalation (scripts/lib/lease-hang-policy.mts): a flagged runner whose live /proc entry matches the ps row, carries a
 * `KOVO_RUN_TAG`, and is hung (>= NODE_TEST_HANG_CEILING_MS, stdout/stderr silent >= HANG_LOG_IDLE_MS) gets SIGTERM on
 * its tree (runner + same-tag descendants); still alive ESCALATE_GRACE_MS after that, SIGKILL. Untagged processes,
 * tree members without the same tag, and runners under a pool job kind with no hang ceiling (warm-farm, kvm-cert,
 * generic) are never signalled. The outcome rides on the signal as `detail.escalation`.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import {
  NODE_TEST_HANG_CEILING_MS,
  hasHangCeiling,
  judgeHang,
  outputMtimeMs,
} from './lease-hang-policy.mts'

interface PsRow {
  pid: number
  ppid: number
  etimes: number
  args: string
}

export interface HungTestSignal {
  signal: 'hung_test_process'
  job: string
  code: 'node_test_over_threshold'
  elapsedSec: number
  turns: null
  detail: {
    pid: number
    ppid: number
    command: string
    thresholdSec: number
    escalation?: HungEscalation
  }
}

export interface HungEscalation {
  action: 'sigterm' | 'sigkill' | 'awaiting_grace'
  runTag: string
  idleSec: number
  pids: number[]
}

/** /proc reads + signal delivery the escalation needs (real by default; tests inject a clock). */
export interface EscalationDeps {
  now: () => number
  /** NUL-separated `/proc/<pid>/<file>` contents, or null when the process is gone / unreadable. */
  readProc: (pid: number, file: 'cmdline' | 'environ' | 'stat') => string | null
  kill: (pid: number, signal: 'SIGTERM' | 'SIGKILL') => void
}

export interface HungTestScanOptions {
  hungTestSec: number
  selfPid: number
  psProbe: () => string
  escalation?: EscalationDeps
}

/** Command-line render width in the signal detail (display bound; the full row is still matched). */
const COMMAND_RENDER_CHARS = 240 // kovo-cap: render:lane=velocity-watchdog-hung-command
const PS_ROW_RE = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/
const NODE_BIN_RE = /^node(?:js)?(?:\d+(?:\.\d+)*)?$/

/** Live process table via `ps` on PATH; throws (no `code`, so callers never mistake it for a missing file). */
/** ps output scales with live process count x argv length; Node's 1 MiB default hit ENOBUFS under load. */
const PS_PROBE_MAX_BUFFER_BYTES = 16 * 1024 * 1024

export function defaultPsProbe(): string {
  const r = spawnSync('ps', ['-eo', 'pid=,ppid=,etimes=,args='], {
    encoding: 'utf8',
    maxBuffer: PS_PROBE_MAX_BUFFER_BYTES,
  })
  if (r.error)
    throw new Error(`ps unavailable: ${(r.error as NodeJS.ErrnoException).code ?? r.error.message}`)
  if (r.status !== 0) throw new Error(`ps exited ${r.status}: ${String(r.stderr).trim()}`)
  return r.stdout
}

function parsePsTable(text: string): PsRow[] {
  const rows: PsRow[] = []
  for (const line of text.split('\n')) {
    const m = PS_ROW_RE.exec(line)
    if (!m) continue
    rows.push({ pid: Number(m[1]), ppid: Number(m[2]), etimes: Number(m[3]), args: m[4]!.trim() })
  }
  return rows
}

/**
 * Argv token a warm fast-test driver declares (`fast-test-worker-pool.mts` forks it after the driver's `--test`): the
 * driver is long-lived by design and its pool stops a stuck file (fast-test-stuck-watch.mts), so it is never a hung runner.
 */
export const WARM_TEST_DRIVER_ARGV_MARKER = '--kovo-warm-test-driver'

/**
 * `node ... --test ...` (the runner itself, not its per-file children which carry no `--test` flag), minus warm
 * fast-test drivers, which carry `--test` only so spawned helpers see a test-runner parent.
 */
function isNodeTestCommand(args: string): boolean {
  const argv = args.split(/\s+/).filter(Boolean)
  if (argv.length === 0 || !NODE_BIN_RE.test(basename(argv[0]!))) return false
  if (argv.includes(WARM_TEST_DRIVER_ARGV_MARKER)) return false
  return argv.slice(1).some(a => a === '--test' || a.startsWith('--test='))
}

/** `selfPid` plus every ancestor reachable through the snapshot's ppid links. */
function selfAndAncestors(rows: PsRow[], selfPid: number): Set<number> {
  const parent = new Map(rows.map(r => [r.pid, r.ppid]))
  const chain = new Set<number>()
  for (
    let pid: number | undefined = selfPid;
    pid && pid > 0 && !chain.has(pid);
    pid = parent.get(pid)
  ) {
    chain.add(pid)
  }
  return chain
}

/** Grace between the SIGTERM and SIGKILL of one escalated tree. */
const ESCALATE_GRACE_MS = 10_000
/** First-SIGTERM time per escalated runner (`<pid>@<start ticks>`); pruned to the live ps snapshot on every scan. */
const termSentAt = new Map<string, number>()

const READ_PROC_ABSENT = new Set(['ENOENT', 'ESRCH', 'EACCES', 'EPERM'])

function realReadProc(pid: number, file: 'cmdline' | 'environ' | 'stat'): string | null {
  try {
    return readFileSync(`/proc/${pid}/${file}`, 'utf8')
  } catch (err) {
    if (READ_PROC_ABSENT.has(String((err as NodeJS.ErrnoException).code))) return null
    throw err
  }
}

function realKill(pid: number, signal: 'SIGTERM' | 'SIGKILL'): void {
  try {
    process.kill(pid, signal)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err // exited since the snapshot
  }
}

const REAL_ESCALATION: EscalationDeps = { now: Date.now, readProc: realReadProc, kill: realKill }

function envVar(environ: string, name: string): string | undefined {
  const hit = environ.split('\0').find(e => e.startsWith(`${name}=`))
  return hit === undefined ? undefined : hit.slice(name.length + 1)
}

/** `/proc/<pid>/stat` start time (field 22), the PID-reuse-proof identity of a runner. */
function startTicks(stat: string): string | undefined {
  return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
}

/** Runner + every descendant (ps ppid links) whose environ carries the same run tag. */
function taggedTree(rows: PsRow[], root: number, tag: string, deps: EscalationDeps): number[] {
  const tree = [root]
  for (let i = 0; i < tree.length; i++) {
    for (const r of rows) {
      if (r.ppid !== tree[i] || tree.includes(r.pid)) continue
      const env = deps.readProc(r.pid, 'environ')
      if (env !== null && envVar(env, 'KOVO_RUN_TAG') === tag) tree.push(r.pid)
    }
  }
  return tree
}

function escalate(row: PsRow, rows: PsRow[], deps: EscalationDeps): HungEscalation | undefined {
  const cmdline = deps.readProc(row.pid, 'cmdline')
  // The ps row must describe the live process (never act on a stale or synthetic row).
  if (cmdline === null || cmdline.split('\0').filter(Boolean).join(' ') !== row.args)
    return undefined
  const environ = deps.readProc(row.pid, 'environ')
  const runTag = environ === null ? undefined : envVar(environ, 'KOVO_RUN_TAG')
  if (environ === null || !runTag) return undefined
  const poolKind = envVar(environ, 'KOVO_POOL_JOB_KIND')
  if (poolKind && !hasHangCeiling(poolKind)) return undefined // long-lived by design (warm-farm, kvm-cert)
  const stat = deps.readProc(row.pid, 'stat')
  const ticks = stat === null ? undefined : startTicks(stat)
  if (ticks === undefined) return undefined
  const t = deps.now()
  const outputs = [1, 2].map(fd => outputMtimeMs(`/proc/${row.pid}/fd/${fd}`))
  const seen = outputs.filter((m): m is number => m !== null)
  const verdict = judgeHang({
    ceilingMs: NODE_TEST_HANG_CEILING_MS,
    startedAtMs: t - row.etimes * 1000,
    nowMs: t,
    lastOutputMs: seen.length > 0 ? Math.max(...seen) : null,
  })
  if (!verdict.hung) return undefined
  const key = `${row.pid}@${ticks}`
  const sentAt = termSentAt.get(key)
  const pids = taggedTree(rows, row.pid, runTag, deps)
  const idleSec = Math.round(verdict.idleMs / 1000)
  if (sentAt !== undefined && t - sentAt < ESCALATE_GRACE_MS) {
    return { action: 'awaiting_grace', runTag, idleSec, pids }
  }
  const signal = sentAt === undefined ? 'SIGTERM' : 'SIGKILL'
  if (sentAt === undefined) termSentAt.set(key, t)
  for (const pid of pids) deps.kill(pid, signal)
  return { action: signal === 'SIGTERM' ? 'sigterm' : 'sigkill', runTag, idleSec, pids }
}

export function scanHungTestProcesses(opts: HungTestScanOptions): HungTestSignal[] {
  const rows = parsePsTable(opts.psProbe())
  const exempt = selfAndAncestors(rows, opts.selfPid)
  const deps = opts.escalation ?? REAL_ESCALATION
  const livePids = new Set(rows.map(r => r.pid))
  for (const key of termSentAt.keys())
    if (!livePids.has(Number(key.split('@')[0]))) termSentAt.delete(key)
  const signals: HungTestSignal[] = []
  for (const row of rows) {
    if (exempt.has(row.pid) || row.etimes < opts.hungTestSec || !isNodeTestCommand(row.args))
      continue
    const clipped = row.args.length > COMMAND_RENDER_CHARS
    const command = clipped ? `${row.args.slice(0, COMMAND_RENDER_CHARS)}…` : row.args
    const escalation = escalate(row, rows, deps)
    signals.push({
      signal: 'hung_test_process',
      job: `pid-${row.pid}`,
      code: 'node_test_over_threshold',
      elapsedSec: row.etimes,
      turns: null,
      detail: {
        pid: row.pid,
        ppid: row.ppid,
        command,
        thresholdSec: opts.hungTestSec,
        ...(escalation ? { escalation } : {}),
      },
    })
  }
  return signals
}
