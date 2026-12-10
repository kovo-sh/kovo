/**
 * velocity-watchdog `hung_test_process` signal ($0): one `ps -eo pid=,ppid=,etimes=,args=` snapshot, flagging every
 * `node --test` process whose elapsed wall time is at/above `hungTestSec`. The watchdog's own PID and its ancestor
 * chain are never flagged (a watchdog launched from a test runner must not report its own parent). The `ps` probe is
 * injectable so unit tests stay deterministic; the default resolves `ps` from PATH and fails closed on any error.
 */
import { spawnSync } from 'node:child_process'
import { basename } from 'node:path'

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
  detail: { pid: number; ppid: number; command: string; thresholdSec: number }
}

export interface HungTestScanOptions {
  hungTestSec: number
  selfPid: number
  psProbe: () => string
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

/** `node ... --test ...` (the runner itself, not its per-file children which carry no `--test` flag). */
function isNodeTestCommand(args: string): boolean {
  const argv = args.split(/\s+/).filter(Boolean)
  if (argv.length === 0 || !NODE_BIN_RE.test(basename(argv[0]!))) return false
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

export function scanHungTestProcesses(opts: HungTestScanOptions): HungTestSignal[] {
  const rows = parsePsTable(opts.psProbe())
  const exempt = selfAndAncestors(rows, opts.selfPid)
  const signals: HungTestSignal[] = []
  for (const row of rows) {
    if (exempt.has(row.pid) || row.etimes < opts.hungTestSec || !isNodeTestCommand(row.args))
      continue
    const clipped = row.args.length > COMMAND_RENDER_CHARS
    const command = clipped ? `${row.args.slice(0, COMMAND_RENDER_CHARS)}…` : row.args
    signals.push({
      signal: 'hung_test_process',
      job: `pid-${row.pid}`,
      code: 'node_test_over_threshold',
      elapsedSec: row.etimes,
      turns: null,
      detail: { pid: row.pid, ppid: row.ppid, command, thresholdSec: opts.hungTestSec },
    })
  }
  return signals
}
