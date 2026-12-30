/**
 * pool-node-probe: live telemetry of every pool node (`probePool`), split from scripts/pool-scheduler.mjs, which
 * re-exports the public symbols. Local /proc + ps probe, the one-call ssh probe, the fixed probe source for tests and
 * the probe journal event. The probe contract (fields, fixture env) is documented in pool-scheduler.mjs's header.
 */
import { execFile, spawn } from 'node:child_process'
import type { ChildProcessByStdio } from 'node:child_process'
import { accessSync, constants as fsConstants, readFileSync } from 'node:fs'
import { cpus, freemem, loadavg, totalmem } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import type { Readable } from 'node:stream'
import { underTestRunner } from './pool-leases.mjs'
import { sharedSshMux, sshMuxOpts } from './gate-ssh-mux.mts'
import { appendPoolEvent } from './pool-events.mjs'
import { REMOTE_PATH_PREFIX } from './kovo-paths.mts'
import { NODE_NAME_RE, PoolConfigError, loadPoolConfig, poolConfigPath } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { DEFAULT_POOL } from './pool-profiles.mjs'
import {
  REMOTE_DISK_PROBE_FIELDS,
  REMOTE_DISK_PROBE_SH,
  parseRemoteDiskFields,
} from './pool-disk-quota.mjs'
import { probeLocalContainerActivity, probeLocalDiskAndContainers } from './pool-disk-quota.mjs'
import type { ContainerActivity, DiskAndContainers } from './pool-disk-quota.mjs'
import {
  CPU_SAMPLE_WINDOW_MS,
  readFastNodePressure,
  readProcStatCpuTotals,
} from './pool-psi-probe.mts'
import type { FastNodePressure } from './pool-psi-probe.mts'
import {
  REMOTE_FAST_PSI_PROBE_FIELDS,
  REMOTE_FAST_PSI_PROBE_SH,
  parseRemotePressureFields,
} from './pool-psi-probe.mts'
import {
  REMOTE_BENCH_PROC_AWK,
  countBenchmarkProcesses,
  parseBenchmarkField,
} from './pool-placement-spread.mts'
import {
  REMOTE_KVM_PROBE_SH,
  localClaudeAvailable,
  localCodexAvailable,
  localKvmAvailable,
} from './pool-capabilities.mts'
import type { HeavyCensus } from './pool-heavy-procs.mjs'
import {
  HEAVY_PS_ARGS,
  PGID_PS_ARGS,
  REMOTE_HEAVY_PROC_AWK,
  countHeavyProcesses,
  parseHeavyField,
} from './pool-heavy-procs.mjs'
import { SSH_KILL_GRACE_MS, execFilePromise } from './pool-remote-run.mts'
import { MAC_PROBE_PS_SH, MAC_PROBE_READ_SH } from './host-counters.mts'

export const DEFAULT_SSH_TIMEOUT_MS = 3000

type Say = (line: string) => void
type EnvCheck = (env: NodeJS.ProcessEnv) => boolean
interface LocalProbeDeps {
  readonly env?: NodeJS.ProcessEnv
  readonly readFile?: (path: string) => string
  readonly loadavg?: () => number[]
  readonly cpuCount?: number
  readonly ps?: (psArgs: readonly string[]) => string | null | Promise<string | null>
  readonly kvmAvailable?: EnvCheck
  readonly codexAvailable?: EnvCheck
  readonly dockerWritable?: EnvCheck
  readonly totalmem?: () => number
  readonly freemem?: () => number
  readonly disk?: (deps: { env: NodeJS.ProcessEnv }) => Partial<DiskAndContainers>
  readonly containers?: () => Partial<ContainerActivity>
  readonly cpuSampleMs?: number
}
interface SshExecOpts {
  readonly sshTimeoutMs?: number
  readonly sshBin?: string
  readonly sshOpts?: readonly string[]
}
interface SshExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly error?: string
}
/** The short-lived ssh port (`sshExec`; tests inject a fake). */
export type SshExec = (host: string, script: string, opts?: SshExecOpts) => Promise<SshExecResult>
interface OrphanReap {
  readonly say: Say
  readonly claim: (nodes: readonly PoolNodeConfig[]) => Set<string>
  readonly runLocal: (
    script: string,
    o: { timeoutMs: number },
  ) => Promise<{ stdout: string; error?: string }>
}
interface RemoteProbeOpts {
  readonly sshTimeoutMs?: number
  readonly exec?: SshExec
  readonly reap?: OrphanReap | null
}
interface PoolProbeOpts {
  readonly nodes?: readonly PoolNodeConfig[]
  readonly sshTimeoutMs?: number
  readonly deps?: {
    readonly local?: LocalProbeDeps
    readonly exec?: SshExec
    readonly reap?: OrphanReap
  }
}
/** The probe fields a remote line carries; a local probe adds `hasCodex` and `probeNote`. */
type ProbeFields = Partial<DiskAndContainers & ContainerActivity> & {
  readonly load1: number
  readonly load5: number
  readonly nproc: number
  readonly memTotalKb: number
  readonly memAvailKb: number
  readonly hasClaude: boolean
  readonly hasDocker: boolean
  readonly hasKvm: boolean
  readonly hasPodman: boolean
  /** Live warm-farm scans (REMOTE_SCAN_LOCKS_SH). */
  readonly scanLocks: number
  readonly heavyProcs: HeavyCensus | null
  readonly benchmarkProcs?: number | null
  readonly pressure?: FastNodePressure
}
type OnlineNodeState = PoolNodeConfig &
  ProbeFields & {
    readonly online: true
    readonly hasCodex?: boolean
    readonly probeNote?: string
    readonly probeMs?: number
  }
type PoolNodeState =
  | OnlineNodeState
  | (PoolNodeConfig & {
      readonly online: false
      readonly offlineReason: string
      readonly probeMs: number
    })
type ProbeLines = Readonly<Record<string, string | null>>
type ProbeSource =
  | { readonly kind: 'live' }
  | { readonly kind: 'fixed'; readonly lines: ProbeLines }

const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException | null)?.code

export function parseMeminfo(text: string): { memTotalKb?: number; memAvailKb?: number } {
  const kb = (key: string) => {
    const m = new RegExp(`^${key}:\\s+(\\d+)\\s*kB`, 'm').exec(text)
    return m ? Number(m[1]) : undefined
  }
  return { memTotalKb: kb('MemTotal'), memAvailKb: kb('MemAvailable') }
}

function onPath(bin: string, env: NodeJS.ProcessEnv): boolean {
  for (const dir of String(env.PATH ?? '').split(delimiter)) {
    if (!dir) continue
    try {
      accessSync(join(dir, bin), fsConstants.X_OK)
      return true
    } catch {
      // not in this PATH entry; keep looking
    }
  }
  return false
}

/** Docker counts as usable only when the daemon socket is writable (docker-group access), not merely on PATH. */
export function dockerSocketWritable(env: NodeJS.ProcessEnv = process.env): boolean {
  const host = String(env.DOCKER_HOST ?? '')
  const sock = host.startsWith('unix://') ? host.slice('unix://'.length) : '/var/run/docker.sock'
  try {
    accessSync(sock, fsConstants.W_OK)
    return true
  } catch {
    return false // absent socket or no docker-group access: the node must not advertise the `docker` cap
  }
}

function defaultPs(psArgs: readonly string[]): Promise<string | null> {
  return new Promise(r => {
    const opts = { encoding: 'utf8' as const, timeout: 2000, maxBuffer: 8 * 1024 * 1024 }
    execFile('ps', [...psArgs], opts, (err, stdout) => r(err ? null : stdout))
  })
}

/**
 * Probe this host. deps: { env, readFile, loadavg, cpuCount, ps, kvmAvailable, codexAvailable, totalmem, freemem, disk,
 * containers, dockerWritable, cpuSampleMs }. The busy-CPU window (`cpuSampleMs`, default CPU_SAMPLE_WINDOW_MS) runs
 * concurrently with the ps census; 0 skips it (cpuBusyRatio null -> load1 fallback).
 */
export async function probeLocal(
  node: PoolNodeConfig = DEFAULT_POOL[0],
  deps: LocalProbeDeps = {},
): Promise<OnlineNodeState> {
  const env = deps.env ?? process.env
  const readFile = deps.readFile ?? ((p: string) => readFileSync(p, 'utf8'))
  const [load1, load5] = (deps.loadavg ?? loadavg)()
  let mem: ReturnType<typeof parseMeminfo> & { probeNote?: string } = {}
  try {
    mem = parseMeminfo(readFile('/proc/meminfo'))
  } catch (err) {
    mem = { probeNote: `meminfo unavailable (${errCode(err) ?? 'error'}); os.freemem fallback` }
  }
  const memTotalKb = mem.memTotalKb ?? Math.round((deps.totalmem ?? totalmem)() / 1024)
  const memAvailKb = mem.memAvailKb ?? Math.round((deps.freemem ?? freemem)() / 1024)
  const ps = deps.ps ?? defaultPs
  const cpuSampleMs = deps.cpuSampleMs ?? CPU_SAMPLE_WINDOW_MS
  const cpuBefore = cpuSampleMs > 0 ? readProcStatCpuTotals({ readFile }) : null // instant busy cores (POOL-INSTANT-CPU a)
  const window = cpuBefore ? new Promise(r => setTimeout(r, cpuSampleMs)) : null
  const [psText, benchPsText] = await Promise.all([ps(HEAVY_PS_ARGS), ps(PGID_PS_ARGS), window]) // tree vs pgid census
  return {
    ...node,
    online: true,
    load1,
    load5,
    nproc: deps.cpuCount ?? cpus().length,
    memTotalKb,
    memAvailKb,
    hasClaude: localClaudeAvailable(env),
    hasCodex: (deps.codexAvailable ?? localCodexAvailable)(env),
    hasDocker: onPath('docker', env) && (deps.dockerWritable ?? dockerSocketWritable)(env),
    hasKvm: (deps.kvmAvailable ?? localKvmAvailable)(env),
    hasPodman: onPath('podman', env),
    scanLocks: 0, // read on remote workers only: a scan never runs on the coordinator host
    heavyProcs: psText == null ? null : countHeavyProcesses(psText),
    benchmarkProcs: benchPsText == null ? null : countBenchmarkProcesses(benchPsText),
    ...(deps.disk ?? probeLocalDiskAndContainers)({ env }),
    ...(deps.containers ?? probeLocalContainerActivity)(),
    pressure: readFastNodePressure({ readFile, cpuBefore }), // PSI + run/IO queues + cpuBusyRatio; unreadable -> null
    ...(mem.probeNote ? { probeNote: mem.probeNote } : {}),
  }
}

/**
 * `sl` = warm-farm scans that hold a node lock: `~/.cache/kovo/node-locks/<app>.lock/pid` names a live process. The scan's
 * shell removes its lock on exit; a lock whose process died counts for nothing.
 */
const REMOTE_SCAN_LOCKS_SH =
  'sl=0; for q in "$HOME"/.cache/kovo/node-locks/*.lock/pid; do [ -r "$q" ] || continue; read -r qp < "$q" || :; ' +
  'case "$qp" in ""|*[!0-9]*) ;; *) kill -0 "$qp" 2>/dev/null && sl=$((sl + 1));; esac; done'

/** Stdout line of a probe that could not read a value: the node is offline with this reason. */
const PROBE_FAULT_MARKER = 'KOVO_PROBE_FAULT '
/** Stdout line of a probe that runs on macOS, printed before anything is read. */
const PROBE_DARWIN_LINE = 'KOVO_PROBE_SYSTEM darwin'
/**
 * What a complete probe exits with on macOS. Released Tailscale versions report exit 0 for every ssh command on a Mac, so
 * failed tests would look green: each probe of a Mac must bring this code back, or the node is offline
 * (`ssh_exit_code_lost`).
 */
const DARWIN_PROBE_EXIT = 97

const LINUX_PROBE_READ_SH = [
  'read l1 l5 _r < /proc/loadavg',
  'n=$(nproc)',
  "t=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)",
  "a=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)",
  `ps_tree=$(ps ${HEAVY_PS_ARGS.join(' ')} 2>/dev/null) || fault ps_failed`,
  `ps_groups=$(ps ${PGID_PS_ARGS.join(' ')} 2>/dev/null) || fault ps_failed`,
].join('; ')

/**
 * Remote probe script (POSIX sh, read-only). The KOVO_POOL_PROBE marker keeps the probe's own command line out of
 * the heavy-process count (REMOTE_HEAVY_PROC_AWK: parity with countHeavyProcesses, scripts/lib/pool-heavy-procs.mjs).
 * Linux reads /proc, macOS its own commands (host-counters.mts); any other system is a fault.
 */
export const REMOTE_PROBE_SCRIPT = [
  'KOVO_POOL_PROBE=1',
  `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
  `fault() { echo "${PROBE_FAULT_MARKER}$1"; exit 1; }`,
  `os=$(uname -s); probe_exit=0; case "$os" in Linux) ${LINUX_PROBE_READ_SH};; ` +
    `Darwin) echo "${PROBE_DARWIN_LINE}"; probe_exit=${DARWIN_PROBE_EXIT}; ${MAC_PROBE_READ_SH}; ${MAC_PROBE_PS_SH};; ` +
    '*) fault "unsupported_system_$os";; esac',
  'c=0; { command -v claude || [ -x "$HOME/.local/bin/claude" ]; } >/dev/null 2>&1 && c=1',
  'dsock=/var/run/docker.sock; case "$DOCKER_HOST" in unix://*) dsock="${DOCKER_HOST#unix://}";; esac',
  'd=0; command -v docker >/dev/null 2>&1 && [ -w "$dsock" ] && d=1',
  REMOTE_KVM_PROBE_SH,
  'pm=0; command -v podman >/dev/null 2>&1 && pm=1',
  REMOTE_SCAN_LOCKS_SH,
  `h=$(printf '%s\\n' "$ps_tree" | awk -v by=1 '${REMOTE_HEAVY_PROC_AWK}')`,
  `b=$(printf '%s\\n' "$ps_groups" | awk '${REMOTE_BENCH_PROC_AWK}')`,
  ...REMOTE_DISK_PROBE_SH,
  '[ "$os" != Darwin ] || [ "$dk" -ge 0 ] || fault mac_df',
  REMOTE_FAST_PSI_PROBE_SH,
  // Field 13: live scan locks; 14: retired avg60 PSI (`-1`); 15: podman on PATH; fast pressure follows bench.
  `echo "$l1 $l5 $n $t $a $c $d $k $h ${REMOTE_DISK_PROBE_FIELDS} $sl -1 $pm $b ${REMOTE_FAST_PSI_PROBE_FIELDS}"`,
  'exit "$probe_exit"',
].join('; ')

/** Why a finished probe call names no usable node, or null. */
function remoteProbeFault(res: SshExecResult): string | null {
  const lines = res.stdout.split('\n').map(l => l.trim())
  const darwin = lines.includes(PROBE_DARWIN_LINE)
  if (darwin && res.code === 0) return 'ssh_exit_code_lost'
  const fault = lines.find(l => l.startsWith(PROBE_FAULT_MARKER))
  if (fault !== undefined) return fault.slice(PROBE_FAULT_MARKER.length)
  return res.code === (darwin ? DARWIN_PROBE_EXIT : 0) ? null : (res.error ?? 'ssh_failed')
}

/** Parse `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [disk.. [scanLocks -1 [hasPodman [bench [fast-psi..]]]]]]`. */
export function parseRemoteProbe(stdout: unknown): ProbeFields | null {
  const line = String(stdout).trim().split('\n').at(-1) ?? ''
  const f = line.trim().split(/\s+/)
  const nums = f.map(Number)
  if (
    f.length < 7 ||
    nums.slice(0, 7).some(v => !Number.isFinite(v)) ||
    nums[2] < 1 ||
    nums[3] <= 0
  )
    return null
  return {
    load1: nums[0],
    load5: nums[1],
    nproc: nums[2],
    memTotalKb: nums[3],
    memAvailKb: nums[4],
    hasClaude: nums[5] === 1,
    hasDocker: nums[6] === 1,
    hasKvm: f.length > 7 ? nums[7] === 1 : false,
    hasPodman: nums[15] === 1,
    scanLocks: Math.max(0, nums[13] || 0), // `-1` / absent: a line without the field
    heavyProcs: f.length > 8 ? parseHeavyField(f[8]) : null,
    ...(f.length > 9 ? parseRemoteDiskFields(nums.slice(9, 13)) : {}),
    // No `hasCodex`: CODEX-LOCAL-ONLY, a remote node never advertises codex.
    ...(f.length > 16 ? { benchmarkProcs: parseBenchmarkField(nums[16]) } : {}), // arena-race / experiment-smoke groups
    ...(f.length > 17 ? parseRemotePressureFields(f.slice(17)) : {}), // pool-psi-probe REMOTE_FAST_PSI_FIELDS
  }
}

/** Run ssh with a hard timeout over the shared per-host mux (gate-ssh-mux.mts). Resolves { code, stdout, error }. */
export function sshExec(
  host: string,
  script: string,
  opts: SshExecOpts = {},
): Promise<SshExecResult> {
  const { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, sshBin = process.env.KOVO_SSH_BIN || 'ssh' } = opts
  const sshOpts = opts.sshOpts ?? sshMuxOpts(sharedSshMux())
  return new Promise(r => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child: ChildProcessByStdio<null, Readable, null>
    try {
      const argv = [
        ...sshOpts,
        '-o',
        `ConnectTimeout=${connectSec}`,
        '-o',
        'BatchMode=yes',
        '--',
        host,
        script,
      ]
      child = spawn(sshBin, argv, { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      r({ code: null, stdout: '', error: errCode(err) ?? 'spawn_failed' })
      return
    }
    let stdout = ''
    let settled = false
    const done = (res: SshExecResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      r(res)
    }
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      done({ code: null, stdout, error: 'timeout' })
    }, sshTimeoutMs + SSH_KILL_GRACE_MS)
    timer.unref?.()
    child.stdout.on('data', c => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', err => done({ code: null, stdout, error: errCode(err) ?? 'spawn_failed' }))
    child.on('close', code =>
      done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` }),
    )
  })
}

/** Probe one SSH node. A failure marks it offline (`offlineReason`) and never throws. */
export async function probeRemote(
  node: PoolNodeConfig,
  { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, exec = sshExec, reap = null }: RemoteProbeOpts = {},
): Promise<PoolNodeState> {
  const started = Date.now()
  const reaper = reap ? await loadOrphanReaper() : null
  const script = reaper ? reaper.withOrphanReap(REMOTE_PROBE_SCRIPT) : REMOTE_PROBE_SCRIPT // e: reaper rides the probe ssh call
  const res = await exec(node.host ?? node.name, script, { sshTimeoutMs })
  if (reaper && reap) reaper.reportOrphanReap(node.name, res.stdout, res.error ?? null, reap.say)
  const fault = remoteProbeFault(res)
  const parsed = fault === null ? parseRemoteProbe(res.stdout) : null
  if (!parsed)
    return {
      ...node,
      online: false,
      offlineReason: fault ?? 'unparseable_probe',
      probeMs: Date.now() - started,
    }
  return { ...node, online: true, ...parsed, probeMs: Date.now() - started }
}

/**
 * Probe every node in parallel. Resolves { probedAt, nodes: [state...] } in pool order.
 * deps: { local: probeLocal deps, exec: ssh executor (tests), reap: { claim, runLocal, say } orphan reaper (tests) }.
 */
export async function probePool({
  nodes = loadPoolConfig(),
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  deps = {},
}: PoolProbeOpts = {}): Promise<{ probedAt: number; nodes: PoolNodeState[] }> {
  const source = probeSource(process.env)
  if (source.kind === 'fixed')
    return { probedAt: Date.now(), nodes: nodes.map(n => fixedProbe(n, source.lines)) }
  const reap = deps.reap ?? (underTestRunner() ? null : await defaultOrphanReap()) // e: rate-limited per node
  const due = reap ? reap.claim(nodes) : new Set<string>()
  const reaper = due.size > 0 ? await loadOrphanReaper() : null
  const probeOne = (n: PoolNodeConfig): Promise<PoolNodeState> => {
    if (!n.local)
      return probeRemote(n, { sshTimeoutMs, exec: deps.exec, reap: due.has(n.name) ? reap : null })
    const local =
      reaper && reap && due.has(n.name)
        ? reaper.reapLocalOrphans(n.name, reap.runLocal, reap.say)
        : null
    return Promise.all([probeLocal(n, deps.local), local]).then(([state]) => state)
  }
  const states = await Promise.all(nodes.map(probeOne))
  const probedAt = Date.now()
  for (const n of states) if (n.online) appendPoolEvent(probeEvent(n, probedAt))
  return { probedAt, nodes: states }
}

/** Env naming the fixed probe source (tests only; see the header's Telemetry section). */
const PROBE_FIXTURE_ENV = 'KOVO_POOL_PROBE_FIXTURE'

/** The probe source in effect: `{ kind: 'live' }` or `{ kind: 'fixed', lines }` (node name -> remote probe line). */
function probeSource(env: NodeJS.ProcessEnv): ProbeSource {
  const raw = env[PROBE_FIXTURE_ENV]
  if (raw === undefined || raw === '') return { kind: 'live' }
  let lines: unknown
  try {
    lines = JSON.parse(raw)
  } catch (err) {
    throw new PoolConfigError(`${PROBE_FIXTURE_ENV} is not JSON: ${(err as Error).message}`)
  }
  const isMap = lines !== null && typeof lines === 'object' && !Array.isArray(lines)
  const valid =
    isMap && Object.values(lines as object).every(v => typeof v === 'string' || v === null)
  if (!valid)
    throw new PoolConfigError(
      `${PROBE_FIXTURE_ENV} must map node name -> probe line or null (offline)`,
    )
  return { kind: 'fixed', lines: lines as ProbeLines }
}

/** One node's state from its fixed probe line (fail closed: a missing or unparseable line throws). */
function fixedProbe(node: PoolNodeConfig, lines: ProbeLines): PoolNodeState {
  if (!Object.hasOwn(lines, node.name))
    throw new PoolConfigError(`${PROBE_FIXTURE_ENV} has no probe line for node "${node.name}"`)
  if (lines[node.name] === null)
    return { ...node, online: false, offlineReason: 'fixture_offline', probeMs: 0 }
  const parsed = parseRemoteProbe(lines[node.name])
  if (!parsed)
    throw new PoolConfigError(
      `${PROBE_FIXTURE_ENV} probe line for node "${node.name}" is unparseable`,
    )
  return { ...node, online: true, ...parsed, probeMs: 0 }
}

/**
 * The orphan reaper module, loaded at the call site: dispatcher-side housekeeping that only the reaping subcommands
 * run (its edits are graph-scoped like any helper; only the runner file itself is `gateRunnerFiles`).
 */
const loadOrphanReaper = () => import('./pool-orphan-reaper.mts')

/** FIX-LOCAL-CPU-SATURATION e: the >30m `kf-*` orphan reaper (pool-orphan-reaper.mts), per-node stamp in the state dir. */
async function defaultOrphanReap(): Promise<OrphanReap> {
  const { claimOrphanReaps } = await loadOrphanReaper()
  const say = (l: string) => process.stderr.write(`${l}\n`)
  const stampFile = join(dirname(poolConfigPath()), 'orphan-kf-reap.json')
  return {
    say,
    claim: nodes => claimOrphanReaps(nodes, { stampFile, now: Date.now(), say }),
    runLocal: (script, { timeoutMs }) => execFilePromise('/bin/sh', ['-c', script], { timeoutMs }),
  }
}

/** pool-events `probe` record for one online node: PSI some max(avg10, avg60), run/IO queues + container counts. */
function probeEvent(n: OnlineNodeState, ts: number) {
  const count = (v: number | null | undefined) =>
    typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : undefined
  return {
    type: 'probe',
    ts,
    node: n.name,
    cores: count(n.nproc), // online capacity for scripts/lib/cluster-capacity.mts (bottleneck-radar idle check)
    psi: { cpu: n.pressure?.cpu?.peak, mem: n.pressure?.memory?.peak, io: n.pressure?.io?.peak },
    queues: { running: n.pressure?.procsRunning, blocked: n.pressure?.procsBlocked },
    containers: {
      standing: count(n.standingWarmContainers),
      active: count(n.activeEphemeralContainers),
    },
  }
}
