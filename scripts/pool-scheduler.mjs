#!/usr/bin/env node
/**
 * pool-scheduler: load-aware compute placement across the pool {local, kovo-worker-1, ...}.
 *
 * Replaces arbitrary static concurrency caps. It places each job on the node with the most
 * live + predicted headroom, and it applies admission backpressure when every node is saturated.
 *
 * Pool registry (first match wins):
 *   1. `KOVO_COMPUTE_POOL`: JSON (`[...]` / `{"nodes": [...]}`) or a comma list (`local,kovo-worker-1`).
 *   2. `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`: same JSON shape.
 *   3. `DEFAULT_POOL` (`local` + `kovo-worker-1..3`, scripts/lib/pool-profiles.mjs).
 * Node entry: "<name>" or { name, host?, interactive?, reserveCoresRatio?, reserveRamGb?, disabled? }.
 * The node named `local` is this host. Every other node is an SSH alias (`host` defaults to `name`),
 * probed with BatchMode SSH only. No credentials, no interactive prompts, no remote writes.
 *
 * Telemetry (`probePool`):
 *  - local: os.loadavg(), os.cpus().length, /proc/meminfo (MemTotal, MemAvailable), /proc/pressure/{cpu,memory},
 *    and heavy process groups classified by executable, deduplicated by pgid, weighted per kind with a 45s
 *    launch ramp (scripts/lib/pool-heavy-procs.mjs).
 *  - remote: ONE `ssh -o ConnectTimeout=3 -o BatchMode=yes -- <host> <probe>` call. It prints `load1 load5 nproc
 *    memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [diskKb containers rssKb [standing [psiCpu psiMem [0 [bench]]]]]]`
 *    (`heavy` = a bare total from legacy probes, or the per-kind `total:counts:cores` breakdown).
 *  - capabilities (CAPS: claude, codex, docker, kvm): scripts/lib/pool-capabilities.mts. `codex` is local-only policy
 *    (CODEX-LOCAL-ONLY): only `local` advertises it, when the codex CLI resolves where dispatch-codex spawns it; remote
 *    probes never set `hasCodex` (field 15 is a reserved `0`). `kvm` = /dev/kvm R/W + qemu-system-x86_64 on PATH.
 *  - both: `diskAvailGb`, `activeContainers`, `containerRssGb`, `standingWarmContainers`, `activeEphemeralContainers`
 *    (scripts/lib/pool-disk-quota.mjs). A timeout or error marks the node `offline` and never throws.
 *
 * Placement (`selectNode`, math in scripts/lib/pool-headroom.mjs): reserves, per-kind heavy reserve, PSI ceilings,
 * in-flight ramp, `headlessOnly` tier, disk floors, the active-ephemeral container ceiling, headless-first, and
 * near-tie breaking. `opts.requiredCap` (a job's backend capability, e.g. `codex`) refuses nodes without it
 * (`requires_<cap>`) first. Wait reasons: `no_eligible_node`, `pool_saturated` (admission backpressure), and
 * `insufficient_cores` / `insufficient_ram` (a healthy node exists but the job does not fit it right now).
 * Rank-only spread (scripts/lib/pool-placement-spread.mts): among nodes that fit, each live lease costs one near-tie
 * band and each active arena-race / experiment-smoke process costs 20% (coding-worker / merge-gate / code-audit).
 *
 * Cross-process leases (`scripts/lib/pool-leases.mjs`): `pick` folds every live lease into the
 *    in-flight load (pool-headroom `leaseInflight`: 45s decay-only CPU launch reservation, I/O-bound Claude
 *    billing) plus pending container reservations, and records its own placement lease (`leaseId`) in one
 *    locked transaction, so concurrent picks from separate processes never stampede the same node. A ledger
 *    error is a `lease_ledger_unavailable` wait (never a lease-less placement); `renew` heartbeats long jobs.
 *
 * CLI:
 *   node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
 *   node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>] [--no-lease] [--dry-run]
 *        [--lease-pid <pid>] [--node-name <name>] [--exclude-node <name>] [--require-cap <cap>]
 *        [--min-headroom <ratio>]   (admission floor override, 0..1; default: the job's admissionFloor tier)
 *   node scripts/pool-scheduler.mjs release --lease-id <id>
 *   node scripts/pool-scheduler.mjs renew --lease-id <id>   (exit 0 renewed, 3 lease gone)
 *     (exit 0 = placed, 3 = wait / no eligible node, 2 = usage error)
 *
 * Zero dependencies.
 */

import { execFile, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { accessSync, constants as fsConstants, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { cpus, freemem, loadavg, totalmem } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  createMemoryLeaseStore,
  leasesDisabled,
  readLeaseSnapshot,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './lib/pool-leases.mjs'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { appendPoolEvent } from './lib/pool-events.mjs'
import { formatPlaceScores, scoreGatePlacement } from './lib/pool-coordinator-reserve.mts'
import { CANONICAL_LAYOUT, REMOTE_PATH_PREFIX, remoteDirExpr, remotePrelude, remoteTmpExpr, resolveRemoteTarget } from './lib/kovo-paths.mts'
import { REMOTE_TSC_OUT_MARKER, pullBackTscSeed, shipTscSeeds } from './lib/remote-tsc-seed.mts'
import { remoteSeedExportLines, remoteSeedPullBackLines } from './lib/remote-tsc-seed.mts'
import { NODE_NAME_RE, PoolConfigError, loadPoolConfig, poolConfigPath, validateRemoteRepoDir } from './lib/pool-registry.mts'
import { runTagEnv } from './lib/pool-run-tag.mts'
import { DEFAULT_JOB_KIND, DEFAULT_POOL, JOB_PROFILES, RESERVES, leaseTtlMs } from './lib/pool-profiles.mjs'
import { REMOTE_DISK_PROBE_FIELDS, REMOTE_DISK_PROBE_SH, parseRemoteDiskFields } from './lib/pool-disk-quota.mjs'
import { probeLocalContainerActivity, probeLocalDiskAndContainers, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { REMOTE_PSI_PROBE_FIELDS, REMOTE_PSI_PROBE_SH, computeHeadroom } from './lib/pool-headroom.mjs'
import { parseRemotePsiFields, probeLocalPsi, inflightWeight } from './lib/pool-headroom.mjs'
import { billedProfile, leaseInflight } from './lib/pool-headroom.mjs'
import { REMOTE_BENCH_PROC_AWK, countBenchmarkProcesses, parseBenchmarkField, selectWithPlacementSpread } from './lib/pool-placement-spread.mts'
import { gcPool } from './lib/docker-node-gc.mjs'
import { REMOTE_KVM_PROBE_SH, assertNodeCapability, localCodexAvailable, localKvmAvailable } from './lib/pool-capabilities.mts'
import { nodeCapabilities, partitionByCapability } from './lib/pool-capabilities.mts'
import { HEAVY_PS_ARGS, REMOTE_HEAVY_PROC_AWK, countHeavyProcesses, parseHeavyField } from './lib/pool-heavy-procs.mjs'
import {
  REMOTE_CMD_PID_LINE,
  REMOTE_SIGNAL_PID_WAIT_MS,
  buildRemoteCmdSignalScript,
  createRemoteRescue,
  remoteJobExitCode,
} from './lib/kovo-dispatch-timeout-rescue.mjs'
export { HEAVY_KIND_CORES, HEAVY_PS_ARGS, HEAVY_RAMP_MS, REMOTE_HEAVY_PROC_AWK, classifyHeavyArgs } from './lib/pool-heavy-procs.mjs'
export { countHeavyProcesses, heavyGroupCores, parseHeavyField } from './lib/pool-heavy-procs.mjs'
export { CAPACITY_WAIT_REASONS, HEADLESS_FIRST_MIN_RATIO, HEALTHY_HEADROOM_RATIO, HEAVY_PROC_BURST_CORES } from './lib/pool-headroom.mjs'
export { INFLIGHT_RAMP_MS, INFLIGHT_RESIDUAL, MEM_PSI_WEIGHT, MIN_HEADROOM, NEAR_TIE_RATIO } from './lib/pool-headroom.mjs'
export { admissionRefusal, computeHeadroom, inflightWeight, untrackedHeavyCores } from './lib/pool-headroom.mjs'
export { GATE_JOB_KINDS, HEADLESS_GATE_FLOOR, IO_BOUND_JOB_COST, LAUNCH_CPU_DECAY_MS } from './lib/pool-headroom.mjs'
export { billedProfile, launchCpuWeight, leaseInflight } from './lib/pool-headroom.mjs'
export { DEFAULT_JOB_KIND, DEFAULT_LEASE_TTL_MS, DEFAULT_POOL, JOB_PROFILES, LEASE_TTL_MS, RESERVES, leaseTtlMs } from './lib/pool-profiles.mjs'

export { PoolConfigError, loadPoolConfig, poolConfigPath, validateRemoteRepoDir } from './lib/pool-registry.mts'
export const USAGE_EXIT_CODE = 2
export const WAIT_EXIT_CODE = 3
export const REMOTE_UNREACHABLE_EXIT_CODE = 75
export const DEFAULT_SSH_TIMEOUT_MS = 3000
export { REMOTE_PATH_PREFIX } from './lib/kovo-paths.mts'
export const DEFAULT_REMOTE_REPO_DIR = CANONICAL_LAYOUT.repo
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
const REMOTE_OUT_SHA_MARKER = '__KOVO_REMOTE_OUT_SHA__='
/** Build stamp (one line, full commit sha the shared build/ was produced from); written by merge-stream / sync-remote-main. */
export const BUILD_SHA_STAMP = 'build/.kovo-build-sha'
/** SSH keepalives for long remote jobs: a dead link fails within ~90s instead of hanging until the job timeout. */
export const SSH_KEEPALIVE_OPTS = Object.freeze(['-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3'])
const REMOTE_PREFLIGHT_MARKER = '__KOVO_PREFLIGHT__='
/** Remote probe hard kill = ssh timeout + this grace (ConnectTimeout only bounds the TCP connect). */
export const SSH_KILL_GRACE_MS = 2000
const KB_PER_GB = 1024 * 1024

const GIT_SHA_RE = /^[0-9a-f]{7,40}$/i
const GIT_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/

export function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

/** `~/...` / absolute remote dir -> shell expression (kovo-paths remoteDirExpr: the one remote path quoting). */
export function remotePathExpr(dir) {
  return remoteDirExpr(dir)
}

export function validateBranchName(branch) {
  if (
    typeof branch !== 'string' ||
    !GIT_BRANCH_RE.test(branch) ||
    branch.includes('..') ||
    branch.includes('//') ||
    branch.endsWith('/') ||
    branch.endsWith('.lock') ||
    branch.startsWith('-')
  ) {
    throw new PoolConfigError(`invalid git branch name ${JSON.stringify(branch)}`)
  }
  return branch
}

export function validateSha(sha, label = 'sha') {
  if (typeof sha !== 'string' || !GIT_SHA_RE.test(sha)) {
    throw new PoolConfigError(`invalid ${label} ${JSON.stringify(sha)}`)
  }
  return sha
}

// ---------------------------------------------------------------------------------------------
// Telemetry probes
// ---------------------------------------------------------------------------------------------

export function parseMeminfo(text) {
  const kb = (key) => {
    const m = new RegExp(`^${key}:\\s+(\\d+)\\s*kB`, 'm').exec(text)
    return m ? Number(m[1]) : undefined
  }
  return { memTotalKb: kb('MemTotal'), memAvailKb: kb('MemAvailable') }
}

function onPath(bin, env) {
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
export function dockerSocketWritable(env = process.env) {
  const host = String(env.DOCKER_HOST ?? '')
  const sock = host.startsWith('unix://') ? host.slice('unix://'.length) : '/var/run/docker.sock'
  try {
    accessSync(sock, fsConstants.W_OK)
    return true
  } catch {
    return false // absent socket or no docker-group access: the node must not advertise the `docker` cap
  }
}

function defaultPs() {
  return new Promise((r) => {
    const opts = { encoding: 'utf8', timeout: 2000, maxBuffer: 8 * 1024 * 1024 };
    execFile('ps', [...HEAVY_PS_ARGS], opts, (err, stdout) => r(err ? null : stdout));
  })
}

/** Probe this host. deps: { env, readFile, loadavg, cpuCount, ps, kvmAvailable, codexAvailable, totalmem, freemem, disk, containers, dockerWritable }. */
export async function probeLocal(node = DEFAULT_POOL[0], deps = {}) {
  const env = deps.env ?? process.env
  const readFile = deps.readFile ?? ((p) => readFileSync(p, 'utf8'))
  const [load1, load5] = (deps.loadavg ?? loadavg)()
  let mem = {}
  try {
    mem = parseMeminfo(readFile('/proc/meminfo'))
  } catch (err) {
    mem = { probeNote: `meminfo unavailable (${err?.code ?? 'error'}); os.freemem fallback` }
  }
  const memTotalKb = mem.memTotalKb ?? Math.round((deps.totalmem ?? totalmem)() / 1024)
  const memAvailKb = mem.memAvailKb ?? Math.round((deps.freemem ?? freemem)() / 1024)
  const psText = await (deps.ps ?? defaultPs)()
  return {
    ...node,
    online: true,
    load1,
    load5,
    nproc: deps.cpuCount ?? cpus().length,
    memTotalKb,
    memAvailKb,
    hasClaude: onPath('claude', env),
    hasCodex: (deps.codexAvailable ?? localCodexAvailable)(env),
    hasDocker: onPath('docker', env) && (deps.dockerWritable ?? dockerSocketWritable)(env),
    hasKvm: (deps.kvmAvailable ?? localKvmAvailable)(env),
    heavyProcs: psText == null ? null : countHeavyProcesses(psText),
    benchmarkProcs: psText == null ? null : countBenchmarkProcesses(psText),
    ...(deps.disk ?? probeLocalDiskAndContainers)({ env }),
    ...(deps.containers ?? probeLocalContainerActivity)(),
    ...probeLocalPsi(readFile),
    ...(mem.probeNote ? { probeNote: mem.probeNote } : {}),
  }
}

/**
 * Remote probe script (POSIX sh, read-only). The KOVO_POOL_PROBE marker keeps the probe's own command line out of
 * the heavy-process count (REMOTE_HEAVY_PROC_AWK: parity with countHeavyProcesses, scripts/lib/pool-heavy-procs.mjs).
 */
export const REMOTE_PROBE_SCRIPT = [
  'KOVO_POOL_PROBE=1',
  `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
  'read l1 l5 _r < /proc/loadavg',
  'n=$(nproc)',
  "t=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)",
  "a=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)",
  'c=0; { command -v claude || [ -x "$HOME/.local/bin/claude" ]; } >/dev/null 2>&1 && c=1',
  'dsock=/var/run/docker.sock; case "$DOCKER_HOST" in unix://*) dsock="${DOCKER_HOST#unix://}";; esac',
  'd=0; command -v docker >/dev/null 2>&1 && [ -w "$dsock" ] && d=1',
  REMOTE_KVM_PROBE_SH,
  `h=$(ps ${HEAVY_PS_ARGS.join(' ')} 2>/dev/null | awk -v by=1 '${REMOTE_HEAVY_PROC_AWK}')`,
  `b=$(ps ${HEAVY_PS_ARGS.join(' ')} 2>/dev/null | awk '${REMOTE_BENCH_PROC_AWK}')`,
  ...REMOTE_DISK_PROBE_SH,
  ...REMOTE_PSI_PROBE_SH,
  // Field 15 is a reserved `0`: codex is local-only (CODEX-LOCAL-ONLY), so a remote node never advertises it.
  `echo "$l1 $l5 $n $t $a $c $d $k $h ${REMOTE_DISK_PROBE_FIELDS} ${REMOTE_PSI_PROBE_FIELDS} 0 $b"`,
].join('; ')

/** Parse `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [disk... [standing [psi... [0 [bench]]]]]]`. */
export function parseRemoteProbe(stdout) {
  const line = String(stdout).trim().split('\n').at(-1) ?? ''
  const f = line.trim().split(/\s+/)
  const nums = f.map(Number)
  if (f.length < 7 || nums.slice(0, 7).some((v) => !Number.isFinite(v)) || nums[2] < 1 || nums[3] <= 0) return null
  return {
    load1: nums[0],
    load5: nums[1],
    nproc: nums[2],
    memTotalKb: nums[3],
    memAvailKb: nums[4],
    hasClaude: nums[5] === 1,
    hasDocker: nums[6] === 1,
    hasKvm: f.length > 7 ? nums[7] === 1 : false,
    heavyProcs: f.length > 8 ? parseHeavyField(f[8]) : null,
    ...(f.length > 9 ? parseRemoteDiskFields(nums.slice(9, 13)) : {}),
    ...(f.length > 13 ? parseRemotePsiFields(nums.slice(13, 15)) : {}),
    // No `hasCodex`: CODEX-LOCAL-ONLY, a remote node never advertises codex (field 15 is a reserved `0`).
    ...(f.length > 16 ? { benchmarkProcs: parseBenchmarkField(nums[16]) } : {}), // arena-race / experiment-smoke groups
  }
}

/** Run ssh with a hard timeout. Resolves { code, stdout, error } and never rejects. */
export function sshExec(host, script, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, sshBin = process.env.KOVO_SSH_BIN || 'ssh' } = {}) {
  return new Promise((r) => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child
    try {
      child = spawn(sshBin, ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, script], { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      r({ code: null, stdout: '', error: err?.code ?? 'spawn_failed' })
      return
    }
    let stdout = ''
    let settled = false
    const done = (res) => {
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
    child.stdout.on('data', (c) => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', (err) => done({ code: null, stdout, error: err?.code ?? 'spawn_failed' }))
    child.on('close', (code) => done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` }))
  })
}

/** Probe one SSH node. A failure marks it offline (`offlineReason`) and never throws. */
export async function probeRemote(node, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, exec = sshExec } = {}) {
  const started = Date.now()
  const res = await exec(node.host ?? node.name, REMOTE_PROBE_SCRIPT, { sshTimeoutMs })
  const parsed = res.code === 0 ? parseRemoteProbe(res.stdout) : null
  if (!parsed) return { ...node, online: false, offlineReason: res.error ?? (res.code === 0 ? 'unparseable_probe' : 'ssh_failed'), probeMs: Date.now() - started }
  return { ...node, online: true, ...parsed, probeMs: Date.now() - started }
}

/**
 * Probe every node in parallel. Resolves { probedAt, nodes: [state...] } in pool order.
 * deps: { local: probeLocal deps, exec: ssh executor (tests) }.
 */
export async function probePool({ nodes = loadPoolConfig(), sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, deps = {} } = {}) {
  const states = await Promise.all(
    nodes.map((n) => (n.local ? probeLocal(n, deps.local) : probeRemote(n, { sshTimeoutMs, exec: deps.exec }))),
  )
  const probedAt = Date.now()
  for (const n of states) if (n.online) appendPoolEvent(probeEvent(n, probedAt))
  return { probedAt, nodes: states }
}

/** pool-events `probe` record for one online node: PSI some-avg60 + standing/active container counts. */
function probeEvent(n, ts) {
  const count = (v) => (Number.isInteger(v) && v >= 0 ? v : undefined)
  return {
    type: 'probe',
    ts,
    node: n.name,
    psi: { cpu: n.psiCpuSome60, mem: n.psiMemSome60 },
    containers: { standing: count(n.standingWarmContainers), active: count(n.activeEphemeralContainers) },
  }
}

// ---------------------------------------------------------------------------------------------
// Placement
// ---------------------------------------------------------------------------------------------

export function resolveProfile(jobKind) {
  if (jobKind && typeof jobKind === 'object') return jobKind
  const p = JOB_PROFILES[jobKind]
  if (!p) throw new PoolConfigError(`unknown job kind "${jobKind}" (known: ${Object.keys(JOB_PROFILES).join(', ')})`)
  return billedProfile(p, jobKind) // SCHEDULER-TURBO cost model (I/O-bound Claude billing, headless gate floor)
}

/** Admission tiers (effective free headroom): standard jobs stop at 22%, keeping a reserve band that merge / worker */
/** gates alone may admit into (down to 8%), so finished work drains to main instead of queueing behind new coders. */
export const STANDARD_ADMISSION_RATIO = 0.22
export const GATE_PRIORITY_ADMISSION_RATIO = 0.08
export const GATE_PRIORITY_JOB_KINDS = Object.freeze(['merge-gate', 'worker-gate', 'preflight-review'])

/** The admission floor of one job kind (a resolved profile object has no kind: standard tier). */
export function admissionFloor(jobKind) {
  return GATE_PRIORITY_JOB_KINDS.includes(jobKind) ? GATE_PRIORITY_ADMISSION_RATIO : STANDARD_ADMISSION_RATIO
}

/**
 * Pick the node for one job (pool-headroom selectNodeForProfile + pool-placement-spread rank-only spread).
 * `poolState` is probePool()'s
 * result (or its `nodes` array); `inflightByNode` maps node name -> { cores, ramGb, jobs } already scheduled there
 * (pool-headroom leaseInflight). `lastPlacedAt` maps node name -> epoch ms of its last placement.
 * `opts.minHeadroom` defaults to the job's admission tier (`admissionFloor`); an explicit value overrides it.
 * `opts.profile` replaces the kind's cost profile (pool-daemon per-request cores/ramGb) while `jobKind` stays the
 * string that drives the gate-priority tier, coordinator reserve and benchmark aversion.
 */
export function selectNode(poolState, jobKind = DEFAULT_JOB_KIND, inflightByNode = {}, opts = {}) {
  const { requiredCap, minHeadroom = admissionFloor(jobKind), profile = resolveProfile(jobKind), ...rest } = opts
  const { capable, rejected } = partitionByCapability(Array.isArray(poolState) ? poolState : poolState?.nodes ?? [], requiredCap)
  const tiered = { ...rest, minHeadroom }
  const pick = (ns) => selectWithPlacementSpread(ns, profile, jobKind, inflightByNode, tiered) // rank-only spread
  const base = pick(capable)
  // Gate kinds score `local` minus its coordinator reserve (non-pool cores) against every admitted remote.
  const d = GATE_PRIORITY_JOB_KINDS.includes(jobKind) ? scoreGatePlacement(capable, base, inflightByNode, pick) : base
  return rejected.length ? { ...d, rejected: [...rejected, ...(d.rejected ?? [])] } : d
}

/** Sum predicted in-flight cost per node from [{ node, kind, startedAt }]. */
export function inflightLoad(entries, { now = Date.now(), rampMs, residual } = {}) {
  const out = {}
  for (const e of entries) {
    if (!e?.node) continue
    const p = resolveProfile(e.kind ?? DEFAULT_JOB_KIND)
    const w = e.startedAt ? inflightWeight(now - e.startedAt, { rampMs, residual }) : 1
    const acc = (out[e.node] ??= { cores: 0, ramGb: 0, jobs: 0 })
    acc.cores += p.cores * w
    acc.ramGb += p.ramGb * w
    acc.jobs++
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Remote git-bundle execution (runRemoteGate + runRemoteJob)
// ---------------------------------------------------------------------------------------------

function execFilePromise(cmd, args, { cwd, env, timeoutMs } = {}) {
  return new Promise((r) => {
    execFile(cmd, args, { cwd, env, encoding: 'utf8', timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (!err) {
        r({ code: 0, stdout: stdout ?? '', stderr: stderr ?? '' })
        return
      }
      const code = typeof err.code === 'number' ? err.code : null
      r({ code, stdout: stdout ?? '', stderr: stderr ?? '', error: err.killed ? 'timeout' : String(err.code ?? err.message) })
    })
  })
}

function spawnStreamingPromise(cmd, args, { cwd, env, stdout, stderr, onStderrLine, detached = false, onSpawn } = {}) {
  return new Promise((r) => {
    let child
    try {
      child = spawn(cmd, args, { cwd, env, detached, stdio: ['ignore', 'pipe', 'pipe'] })
      onSpawn?.(child)
    } catch (err) {
      r({ code: null, error: err?.code ?? 'spawn_failed' })
      return
    }
    let errBuf = ''
    child.stdout?.on('data', (chunk) => stdout?.write?.(chunk))
    child.stderr?.on('data', (chunk) => {
      if (!onStderrLine) {
        stderr?.write?.(chunk)
        return
      }
      errBuf += chunk.toString('utf8')
      let nl
      while ((nl = errBuf.indexOf('\n')) !== -1) {
        const line = errBuf.slice(0, nl)
        errBuf = errBuf.slice(nl + 1)
        if (!onStderrLine(line)) stderr?.write?.(`${line}\n`)
      }
    })
    child.on('error', (err) => r({ code: null, error: err?.code ?? 'spawn_failed' }))
    child.on('close', (code, sig) => {
      if (onStderrLine && errBuf) {
        if (!onStderrLine(errBuf)) stderr?.write?.(errBuf)
      }
      const exitCode = typeof code === 'number' ? code : 128 + (sig === 'SIGKILL' ? 9 : sig === 'SIGINT' ? 2 : 15)
      r({ code: exitCode, error: exitCode === 0 ? undefined : `exit_${exitCode}` })
    })
  })
}

/** Build the remote preflight POSIX sh script (checks repo + existing commits + allocates 0700 temp dir). */
export function buildRemotePreflightScript({ remoteRepoDir = DEFAULT_REMOTE_REPO_DIR, sha, baseSha, layout = {} } = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : null
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `R=${repoExpr}`,
    `if [ ! -d "$R/.git" ] && [ ! -f "$R/.git" ]; then echo ${shellQuote(`${REMOTE_PREFLIGHT_MARKER}NO_REPO`)}; exit 0; fi`,
    `hs=0; git -C "$R" cat-file -e ${shellQuote(`${validSha}^{commit}`)} 2>/dev/null && hs=1`,
    validBase
      ? `hb=0; git -C "$R" cat-file -e ${shellQuote(`${validBase}^{commit}`)} 2>/dev/null && hb=1`
      : 'hb=0',
    'rh=$(git -C "$R" rev-parse --verify HEAD 2>/dev/null || echo none)',
    `kt=${remoteTmpExpr(layout)}; mkdir -p "$kt"`,
    'td=$(mktemp -d "$kt/kovo-remote-XXXXXX") && chmod 700 "$td"',
    `echo "${REMOTE_PREFLIGHT_MARKER}OK $hs $hb $rh $td"`,
  ].join('; ')
}

const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/
/** Pool env the remote prelude owns (identity line); job/exec builders export the rest of their poolEnv. */
export const PRELUDE_POOL_ENV = new Set(['KOVO_POOL_NODE', 'KOVO_POOL_REMOTE', 'KOVO_POOL_JOB_KIND'])

/** Parse stdout from buildRemotePreflightScript(). */
export function parseRemotePreflight(stdout) {
  const lines = String(stdout ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  const line = [...lines].reverse().find((l) => l.startsWith(REMOTE_PREFLIGHT_MARKER))
  if (!line) return null
  const payload = line.slice(REMOTE_PREFLIGHT_MARKER.length).trim()
  if (payload === 'NO_REPO') return { ok: false, noRepo: true }
  const parts = payload.split(/\s+/)
  if (parts[0] !== 'OK' || parts.length < 5) return null
  const hasSha = parts[1] === '1'
  const hasBase = parts[2] === '1'
  const remoteHead = GIT_SHA_RE.test(parts[3]) ? parts[3] : null
  const remoteTmp = parts[4]
  if (!REMOTE_TMP_RE.test(remoteTmp) || remoteTmp.split('/').includes('..')) return null
  return { ok: true, noRepo: false, hasSha, hasBase, remoteHead, remoteTmp }
}

/** Build the POSIX sh script that unpacks a bundle (if transferred) and runs worker-gate in an isolated worktree. */
export function buildRemoteGateScript({
  remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
  remoteTmp,
  runId,
  sha,
  baseSha,
  baseRef = 'main',
  gateCmd = DEFAULT_GATE_CMD,
  forceFullGate = false,
  hasBundle = true,
  hasBaseRef = false,
  nodeName,
  layout = {},
  tscSeedNames = [],
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  if (!NODE_NAME_RE.test(nodeName ?? '')) throw new PoolConfigError(`invalid nodeName ${JSON.stringify(nodeName)}`)
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : ''
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const lines = [
    'set -eu',
    // Pool role for worker-gate.sh (worker-memcap nodeRole): a headless node gets the headless gate slice.
    ...remotePrelude({ nodeName, jobKind: 'merge-gate', layout: { ...layout, repo: remoteRepoDir } }),
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    `SHA=${shellQuote(validSha)}`,
    `BASE_SHA=${shellQuote(validBase)}`,
    'KEEP_TMP=0',
    'cleanup() {',
    '  rc=$?',
    '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
    '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(baseTransferRef)} >/dev/null 2>&1 || true`,
    // KEEP_TMP=1 (green gate, tsc buildinfo staged for the pull-back): runRemoteGate removes the dir after the scp.
    '  if [ "$KEEP_TMP" = "1" ]; then rm -f "$REMOTE_TMP/in.bundle" "$REMOTE_TMP"/seed-*.tsbuildinfo >/dev/null 2>&1 || true',
    '  else rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    const refspecs = [shellQuote(`+${transferRef}:${transferRef}`)]
    if (hasBaseRef) refspecs.push(shellQuote(`+${baseTransferRef}:${baseTransferRef}`))
    lines.push(`git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${refspecs.join(' ')}`)
  }
  lines.push(
    'git -C "$REMOTE_REPO" worktree add --quiet --detach "$WT" "$SHA"',
    // Self-heal: a nested `<dep>/node_modules` symlink is always poison (loops/dangles, ELOOPs walkers).
    'for d in "$REMOTE_REPO/node_modules" "$REMOTE_REPO/worker/node_modules"; do' +
      ' if [ -L "$d/node_modules" ]; then rm -f "$d/node_modules"; fi; done',
    'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then ln -sfnT "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
    'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ] && [ ! -L "$WT/worker/node_modules" ]; then ln -sfnT "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
    // BH7-11: share the remote build/ only when its `.kovo-build-sha` stamp proves which commit built it
    // (the gated SHA itself, or BASE_SHA with no UI/build-config change in BASE..SHA); no stamp -> rebuild.
    `BUILD_STAMP=$(head -n1 "$REMOTE_REPO/${BUILD_SHA_STAMP}" 2>/dev/null | tr -d '[:space:]' || true)`,
    'if [ -f "$REMOTE_REPO/build/server/server.js" ] && [ -d "$REMOTE_REPO/build/client" ] && [ ! -e "$WT/build" ] && [ ! -L "$WT/build" ] && [ -n "$BUILD_STAMP" ]; then',
    '  if [ "$BUILD_STAMP" = "$SHA" ]; then',
    '    ln -s "$REMOTE_REPO/build" "$WT/build"',
    '  elif [ -n "$BASE_SHA" ] && [ "$BUILD_STAMP" = "$BASE_SHA" ] && ! git -C "$WT" diff --name-only "$BASE_SHA..$SHA" | grep -Eq \'^src/(components|routes|styles|root\\.tsx|app\\.css|entry\\.|findings-view)|^(vite|react-router|tsconfig)\\.config|^package\\.json\'; then',
    '    ln -s "$REMOTE_REPO/build" "$WT/build"',
    '  fi',
    'fi',
    'cd "$WT"',
    ...(validBase ? [`export KOVO_CONTRACT_BASE=${shellQuote(validBase)}`, `export KOVO_GATE_BASE_REF=${shellQuote(validBase)}`] : []),
    `export KOVO_MERGE_STREAM_BASE=${shellQuote(baseRef)}`,
    ...(forceFullGate ? ['export KOVO_GATE_FULL=1'] : []),
    // Fresh host tsc seeds win over the remote's stale shared caches (scripts/lib/remote-tsc-seed.mts).
    ...remoteSeedExportLines(tscSeedNames),
    `bash -c ${shellQuote(gateCmd)}`,
    ...remoteSeedPullBackLines(),
  )
  return lines.join('\n')
}

/** POSIX sh script: run a job in an isolated remote worktree; bundle new commits whenever HEAD moved (any exit). */
export function buildRemoteJobScript({
  remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
  remoteTmp,
  runId,
  baseSha,
  branch,
  cmd,
  hasBundle = true,
  poolEnv = {},
  layout = {},
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validBase = validateSha(baseSha, 'baseSha')
  const validBranch = branch ? validateBranchName(branch) : ''
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof cmd !== 'string' || !cmd.trim()) throw new PoolConfigError('remote job cmd must be non-empty')
  const transferRef = `refs/kovo-transfer/${runId}`
  const outRef = `refs/kovo-out/${runId}`
  const jobBranch = `kovo-job-${runId}`
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k) && !PRELUDE_POOL_ENV.has(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    // Identity from poolEnv (runRemoteJob always sets it); a bare script fails closed at run time instead.
    ...remotePrelude({
      nodeName: poolEnv.KOVO_POOL_NODE ?? null,
      jobKind: poolEnv.KOVO_POOL_JOB_KIND ?? null,
      layout: { ...layout, repo: remoteRepoDir },
    }),
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    `BASE_SHA=${shellQuote(validBase)}`,
    `TARGET_BRANCH=${shellQuote(validBranch)}`,
    'KEEP_TMP=0',
    'cleanup() {',
    '  rc=$?',
    '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
    '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
    `  git -C "$REMOTE_REPO" branch -D ${shellQuote(jobBranch)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(outRef)} >/dev/null 2>&1 || true`,
    '  rm -f "$REMOTE_TMP/in.bundle" >/dev/null 2>&1 || true',
    '  if [ "$KEEP_TMP" != "1" ]; then rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    lines.push(`git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${shellQuote(`+${transferRef}:${transferRef}`)}`)
  }
  lines.push(
    `git -C "$REMOTE_REPO" worktree add --quiet -B ${shellQuote(jobBranch)} "$WT" "$BASE_SHA"`,
    // Self-heal: a nested `<dep>/node_modules` symlink is always poison (loops/dangles, ELOOPs walkers).
    'for d in "$REMOTE_REPO/node_modules" "$REMOTE_REPO/worker/node_modules"; do' +
      ' if [ -L "$d/node_modules" ]; then rm -f "$d/node_modules"; fi; done',
    'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then ln -sfnT "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
    'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ] && [ ! -L "$WT/worker/node_modules" ]; then ln -sfnT "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
    ...envExports,
    ...(validBranch ? [`export KOVO_REMOTE_BRANCH=${shellQuote(validBranch)}`] : []),
    // BH7-08: run the job in its own session/process group so an ssh hangup / INT / TERM terminates the
    // whole remote tree (no orphaned workers), then exits 128+signal through the cleanup trap.
    'CMD_PID=""',
    'on_signal() {',
    '  sig_rc=$1',
    '  trap - INT TERM HUP',
    '  if [ -n "$CMD_PID" ]; then',
    '    kill -TERM -- "-$CMD_PID" 2>/dev/null || kill -TERM "$CMD_PID" 2>/dev/null || true',
    '    i=0; while [ "$i" -lt 30 ] && kill -0 -- "-$CMD_PID" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done',
    '    kill -KILL -- "-$CMD_PID" 2>/dev/null || true',
    '  fi',
    '  exit "$sig_rc"',
    '}',
    "trap 'on_signal 130' INT",
    "trap 'on_signal 143' TERM",
    "trap 'on_signal 129' HUP",
    'set +e',
    'if command -v setsid >/dev/null 2>&1; then',
    `  (cd "$WT" && exec setsid bash -c ${shellQuote(cmd)}) &`,
    'else',
    `  (cd "$WT" && exec bash -c ${shellQuote(cmd)}) &`,
    'fi',
    'CMD_PID=$!',
    REMOTE_CMD_PID_LINE, // C29 S1: the local SIGTERM rescue signals this group, then pulls back a moved HEAD
    'wait "$CMD_PID"',
    'cmd_rc=$?',
    'CMD_PID=""',
    'set -e',
    'OUT_SHA=""',
    'HEAD_SHA=$(git -C "$WT" rev-parse HEAD 2>/dev/null || true)',
    'if [ -n "$HEAD_SHA" ] && [ "$HEAD_SHA" != "$BASE_SHA" ]; then',
    '  OUT_SHA="$HEAD_SHA"',
    'elif [ "$cmd_rc" -eq 0 ] && [ -n "$TARGET_BRANCH" ]; then',
    '  BR_SHA=$(git -C "$REMOTE_REPO" rev-parse --verify "refs/heads/${TARGET_BRANCH}^{commit}" 2>/dev/null || true)',
    '  if [ -n "$BR_SHA" ] && [ "$BR_SHA" != "$BASE_SHA" ]; then OUT_SHA="$BR_SHA"; fi',
    'fi',
    'if [ -n "$OUT_SHA" ]; then',
    `  git -C "$REMOTE_REPO" update-ref ${shellQuote(outRef)} "$OUT_SHA"`,
    '  if git -C "$REMOTE_REPO" merge-base --is-ancestor "$BASE_SHA" "$OUT_SHA" 2>/dev/null; then',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" "^$BASE_SHA" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  else',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  fi',
    '  KEEP_TMP=1',
    // Leading newline: a job whose last stderr write lacked a trailing \n must not glue the marker onto it.
    `  printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_SHA_MARKER)} "$OUT_SHA" >&2`,
    'fi',
    'exit "$cmd_rc"',
  )
  return lines.join('\n')
}

/**
 * Best-effort removal of a run's remote 0700 temp dir. The local caller owns the dir from preflight until the remote
 * script launches (its trap owns it from then on), so bundle / seed / pre-stream failures never leak it.
 */
function removeRemoteTmp({ host, remoteTmp, sshTimeoutMs, sshBin, execCmd, env }) {
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  const args = ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, `rm -rf ${shellQuote(remoteTmp)}`]
  return execCmd(sshBin, args, { env, timeoutMs: sshTimeoutMs + SSH_KILL_GRACE_MS })
}

async function prepareAndShipBundle({
  host,
  repoDir,
  sha,
  baseSha,
  preflight,
  runId,
  localTmp,
  sshTimeoutMs,
  scpBin,
  execCmd,
  env,
}) {
  const needSha = !preflight.hasSha
  const needBase = Boolean(baseSha && baseSha !== sha && !preflight.hasBase)
  if (!needSha && !needBase) return { hasBundle: false, hasBaseRef: false, bundleMode: 'none' }

  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const bundlePath = join(localTmp, 'in.bundle')
  const createdRefs = []
  try {
    const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
    if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
    createdRefs.push(transferRef)

    let includeBaseRef = false
    if (needBase) {
      const anc = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha], { env })
      if (anc.code !== 0) {
        const ub = await execCmd('git', ['-C', repoDir, 'update-ref', baseTransferRef, baseSha], { env })
        if (ub.code !== 0) return { error: 'bundle_failed', detail: ub.stderr || ub.error }
        createdRefs.push(baseTransferRef)
        includeBaseRef = true
      }
    }

    let prereq = null
    if (baseSha && baseSha !== sha && preflight.hasBase) {
      const anc = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha], { env })
      if (anc.code === 0) prereq = baseSha
    }
    if (!prereq && preflight.remoteHead && preflight.remoteHead !== sha) {
      const hasLocal = await execCmd('git', ['-C', repoDir, 'cat-file', '-e', `${preflight.remoteHead}^{commit}`], { env })
      if (hasLocal.code === 0) {
        const ancSha = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, sha], { env })
        let baseOk = true
        if (needBase) {
          const ancBase = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, baseSha], { env })
          baseOk = ancBase.code === 0
        }
        if (ancSha.code === 0 && baseOk) prereq = preflight.remoteHead
      }
    }

    const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
    if (prereq) bundleArgs.push(`^${prereq}`)
    bundleArgs.push(transferRef)
    if (includeBaseRef) bundleArgs.push(baseTransferRef)
    const bRes = await execCmd('git', bundleArgs, { env })
    if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const scpRes = await execCmd(
      scpBin,
      ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', bundlePath, `${host}:${preflight.remoteTmp}/in.bundle`],
      { env },
    )
    if (scpRes.code !== 0) return { error: 'scp_failed', detail: scpRes.stderr || scpRes.error }
    return { hasBundle: true, hasBaseRef: includeBaseRef, bundleMode: prereq ? 'incremental' : 'full' }
  } finally {
    for (const ref of createdRefs) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', ref], { env })
    }
  }
}

/**
 * Ship a candidate commit to a remote host via git bundle + scp, run worker-gate in an isolated
 * remote worktree under remoteRepoDir (default ~/guardian-lab/repo), and fail closed on non-zero
 * gate exit. Returns fallbackLocal=true ONLY when SSH is unreachable or the remote repo is missing
 * before the gate runs.
 */
export async function runRemoteGate({
  host,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  sha,
  baseSha,
  baseRef = 'main',
  gateCmd = DEFAULT_GATE_CMD,
  forceFullGate = false,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  nodeName,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  const loadPool = deps.loadPool ?? loadPoolConfig
  // One registry read: checkout, KOVO_POOL_NODE identity (explicit, else the node behind this ssh host), layout.
  const target = resolveRemoteTarget({ host, nodeName: nodeName ?? null, remoteRepoDir, env, loadPool })
  const targetRepoDir = target.repoDir
  if (branch) validateBranchName(branch)
  if (baseSha) validateSha(baseSha, 'baseSha')

  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))

  let targetSha = sha
  if (!targetSha) {
    const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${branch || 'HEAD'}^{commit}`], { env })
    if (rev.code !== 0 || !rev.stdout.trim()) {
      throw new PoolConfigError(`cannot resolve commit for ${branch || 'HEAD'} in ${repoDir}`)
    }
    targetSha = rev.stdout.trim()
  }
  validateSha(targetSha, 'sha')

  const preflightScript = buildRemotePreflightScript({ remoteRepoDir: targetRepoDir, sha: targetSha, baseSha, layout: target.layout })
  const preflightRes = await sshProbe(host, preflightScript, { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error ?? 'ssh_preflight_failed',
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-gate-'))
  const rmIo = { host, remoteTmp: preflight.remoteTmp, sshTimeoutMs, sshBin, execCmd, env }
  let cleanRemoteTmp = true // owned locally until the gate script (and its trap) launches
  try {
    const shipped = await prepareAndShipBundle({
      host,
      repoDir,
      sha: targetSha,
      baseSha,
      preflight,
      runId,
      localTmp,
      sshTimeoutMs,
      scpBin,
      execCmd,
      env,
    })
    if (shipped.error) {
      return {
        ok: false,
        exitCode: shipped.error === 'scp_failed' ? REMOTE_UNREACHABLE_EXIT_CODE : 1,
        host,
        sha: targetSha,
        ...(baseSha ? { baseSha } : {}),
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const seedIo = { host, remoteTmp: preflight.remoteTmp, localTmp, connectSec, scpBin, execCmd, env }
    const seeds = await shipTscSeeds(seedIo)
    stderr?.write?.(`[pool-scheduler] remote gate tsc seeds: shipped=[${seeds.shipped}] skipped=[${seeds.notes}]\n`)
    const gateScript = buildRemoteGateScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      sha: targetSha,
      baseSha,
      baseRef,
      gateCmd,
      forceFullGate,
      hasBundle: shipped.hasBundle,
      hasBaseRef: shipped.hasBaseRef,
      nodeName: target.nodeName,
      layout: target.layout,
      tscSeedNames: seeds.shipped,
    })
    let tscOut = false
    const onStderrLine = (line) => line.startsWith(REMOTE_TSC_OUT_MARKER) && (tscOut = true)
    cleanRemoteTmp = false
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, gateScript],
      { env, stdout, stderr, onStderrLine },
    )
    if (tscOut) {
      // Green gate kept its temp dir for the buildinfo pull-back: promote it, then always remove the remote dir.
      const seed = await pullBackTscSeed(seedIo, targetSha, baseRef)
      await removeRemoteTmp(rmIo)
      const why = seed.reason ? ` reason=${seed.reason}` : ''
      stderr?.write?.(`[pool-scheduler] remote gate tsc buildinfo: promoted=${seed.promoted}${why} file=${seed.file}\n`)
    }
    if (runRes.code === 0) {
      return {
        ok: true,
        exitCode: 0,
        host,
        sha: targetSha,
        ...(baseSha ? { baseSha } : {}),
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'pass',
        bundleMode: shipped.bundleMode,
      }
    }
    // Fail-closed: never map an actual remote gate failure to REMOTE_UNREACHABLE_EXIT_CODE (75).
    const gateExit = !runRes.code || runRes.code === REMOTE_UNREACHABLE_EXIT_CODE ? 1 : runRes.code
    return {
      ok: false,
      exitCode: gateExit,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: false,
      reason: 'gate_failed',
      bundleMode: shipped.bundleMode,
      error: runRes.error,
    }
  } finally {
    if (cleanRemoteTmp) await removeRemoteTmp(rmIo)
    rmSync(localTmp, { recursive: true, force: true })
  }
}

/**
 * Ship a local commit to a remote host via git bundle + scp, run `cmd` in an isolated worktree
 * under remoteRepoDir, and on exit 0 pull back any new branch commit(s) via git bundle into local
 * refs/heads/<branch>.
 */
export async function runRemoteJob({
  host,
  cmd,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  baseRef = 'HEAD',
  jobName = 'remote-job',
  jobKind = DEFAULT_JOB_KIND,
  nodeName,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  if (typeof cmd !== 'string' || !cmd.trim()) {
    throw new PoolConfigError('remote-exec requires a non-empty --cmd')
  }
  const loadPool = deps.loadPool ?? loadPoolConfig
  const target = resolveRemoteTarget({ host, nodeName: nodeName ?? null, remoteRepoDir, env, loadPool })
  const targetRepoDir = target.repoDir
  const destBranch = branch
    ? validateBranchName(branch)
    : validateBranchName(`kovo-remote/${String(jobName).replace(/[^A-Za-z0-9._-]/g, '_') || 'job'}`)

  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))

  const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${baseRef}^{commit}`], { env })
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve base commit for ${baseRef} in ${repoDir}`)
  }
  const baseSha = validateSha(rev.stdout.trim(), 'baseSha')

  const preflightScript = buildRemotePreflightScript({ remoteRepoDir: targetRepoDir, sha: baseSha, layout: target.layout })
  const preflightRes = await sshProbe(host, preflightScript, { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error ?? 'ssh_preflight_failed',
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-job-'))
  let cleanRemoteTmp = true // owned locally until the job script launches; again after a successful pull-back
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  const signalArgs = (tmp) => ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, buildRemoteCmdSignalScript(tmp)]
  const signalTimeoutMs = sshTimeoutMs + SSH_KILL_GRACE_MS + REMOTE_SIGNAL_PID_WAIT_MS
  const signalRemote = (tmp) => execCmd(sshBin, signalArgs(tmp), { env, timeoutMs: signalTimeoutMs })
  const say = (l) => stderr?.write?.(`${l}\n`)
  const rescue = createRemoteRescue({ signalRemote, say, ...(deps.rescueGraceMs ? { graceMs: deps.rescueGraceMs } : {}) })
  const unlisten = rescue.listen(deps.signalTarget)
  try {
    const shipped = await prepareAndShipBundle({
      host,
      repoDir,
      sha: baseSha,
      preflight,
      runId,
      localTmp,
      sshTimeoutMs,
      scpBin,
      execCmd,
      env,
    })
    if (shipped.error) {
      return {
        ok: false,
        exitCode: shipped.error === 'scp_failed' ? REMOTE_UNREACHABLE_EXIT_CODE : 1,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }

    const poolEnv = {
      KOVO_POOL_NODE: target.nodeName,
      KOVO_POOL_HOST: host,
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: jobKind,
      ...runTagEnv(env), // a babysitter's tag-scoped remote abort sweep must match this run's remote cells
    }
    const jobScript = buildRemoteJobScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      baseSha,
      branch: branch ?? undefined,
      cmd,
      hasBundle: shipped.hasBundle,
      poolEnv,
      layout: target.layout,
    })
    let outSha = null
    if (rescue.signal) return { ok: false, exitCode: remoteJobExitCode(0, rescue.signal), host, baseSha, reason: 'job_failed' }
    cleanRemoteTmp = false
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, jobScript],
      {
        env,
        stdout,
        stderr,
        // Own process group under a signal target: a run-batch group SIGTERM reaches only us, never the stream.
        detached: Boolean(deps.signalTarget),
        onSpawn: (child) => rescue.attach(child, preflight.remoteTmp),
        onStderrLine: (line) => {
          if (line.startsWith(REMOTE_OUT_SHA_MARKER)) {
            const cand = line.slice(REMOTE_OUT_SHA_MARKER.length).trim()
            if (GIT_SHA_RE.test(cand)) outSha = cand
            return true
          }
          return false
        },
      },
    ).finally(() => rescue.settle())
    const base = { host, baseSha, remoteRepoDir: targetRepoDir, fallbackLocal: false, bundleMode: shipped.bundleMode }
    // C29 S1: a failed / timed-out run whose HEAD moved is still pulled back (never lose completed commits).
    const failed = runRes.code !== 0 || rescue.signal
    const fail = failed
      ? { ok: false, exitCode: remoteJobExitCode(runRes.code, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE), reason: 'job_failed' }
      : null
    if (!outSha) return fail ? { ...base, ...fail, error: runRes.error ?? rescue.signal }
      : { ...base, ok: true, exitCode: 0, reason: 'pass' }

    // The remote trap already deleted the job's refs: out.bundle is the ONLY copy of its commits. Retry the
    // pull-back once; if it still fails, KEEP the remote dir and hand back its bundle path for manual recovery.
    const outBundle = join(localTmp, 'out.bundle')
    const remoteBundle = `${host}:${preflight.remoteTmp}/out.bundle`
    const outRef = `+refs/kovo-out/${runId}:refs/heads/${destBranch}`
    const scpArgs = ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', remoteBundle, outBundle]
    const fetchArgs = ['-C', repoDir, 'fetch', '--quiet', '--no-tags', '--force', outBundle, outRef]
    let pull
    for (let attempt = 1; attempt <= 2; attempt++) {
      const scp = await execCmd(scpBin, scpArgs, { env })
      pull = scp.code === 0 ? { step: 'fetch', res: await execCmd('git', fetchArgs, { env }) } : { step: 'scp', res: scp }
      if (pull.res.code === 0) break
      const why = pull.res.stderr || pull.res.error
      say(`[pool-scheduler] pull-back ${pull.step} attempt ${attempt}/2 failed for ${destBranch} from ${host}: ${why}`)
    }
    if (pull.res.code !== 0) {
      say(`[pool-scheduler] REMOTE_BUNDLE_KEPT ${remoteBundle} (recover: scp it here, then git fetch <bundle> ${outRef})`)
      return { ...base, ok: false, exitCode: 1, reason: 'pull_bundle_failed', error: pull.res.stderr || pull.res.error, remoteBundle }
    }
    cleanRemoteTmp = true
    const rescued = fail ? ` rescued_exit=${fail.exitCode}` : ''
    stderr?.write?.(`[pool-scheduler] REMOTE_PULL host=${host} branch=${destBranch} sha=${outSha.slice(0, 8)}${rescued}\n`)
    return { ok: true, exitCode: 0, ...base, resultSha: outSha, resultBranch: destBranch, reason: 'pass', ...fail }
  } finally {
    unlisten()
    if (cleanRemoteTmp) await removeRemoteTmp({ host, remoteTmp: preflight.remoteTmp, sshTimeoutMs, sshBin, execCmd, env })
    rmSync(localTmp, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export const USAGE = `Usage:
  node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
  node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>] [--no-lease] [--dry-run]
      [--lease-pid <pid>] [--node-name <name>] [--exclude-node <name>] [--require-cap <cap>]
      [--min-headroom <ratio>]
  node scripts/pool-scheduler.mjs release --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs renew --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs gc [--node-name <name>] [--dry-run] [--json]
  node scripts/pool-scheduler.mjs remote-gate --host <host> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--sha <sha>] [--base-sha <sha>] [--base-ref <ref>] [--gate-cmd <cmd>] [--full]
      [--node-name <name>] [--json]
  node scripts/pool-scheduler.mjs remote-exec --host <host> --cmd <cmd> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--base-ref <ref>] [--job-name <name>] [--job-kind <kind>] [--node-name <name>] [--json]

Load-aware placement across the compute pool (KOVO_COMPUTE_POOL, else
\${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, else local + kovo-worker-1..3).
Job kinds: ${Object.keys(JOB_PROFILES).join(', ')}.
pick records a cross-process placement lease (leaseId) in \${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json
(KOVO_POOL_LEASES_PATH overrides, KOVO_POOL_LEASES_OFF=1 disables); the lease pid defaults to the caller (ppid).
Docker kinds need >= 25 GiB free disk + room under the container ceiling; status shows the Claude usage-quota tier.
gc prunes builder cache + orphan dev.kovo.lab=1 networks/volumes on idle nodes below 45 GiB free disk.
pick exit: 0 placed, ${WAIT_EXIT_CODE} wait (pool saturated / no eligible node / lease ledger unavailable), ${USAGE_EXIT_CODE} usage error.
renew (lease heartbeat for long jobs) exit: 0 renewed, ${WAIT_EXIT_CODE} lease gone (expired / released: re-place, never run lease-less).
remote-gate / remote-exec exit: 0 pass, ${REMOTE_UNREACHABLE_EXIT_CODE} ssh/repo unreachable (fallback), non-zero fail-closed.
`

const CLI_CMDS = new Set(['status', 'pick', 'release', 'renew', 'gc', 'remote-gate', 'remote-exec'])

export function parseCliArgs(argv) {
  const opts = {
    cmd: undefined,
    json: false,
    job: undefined,
    sshTimeoutMs: DEFAULT_SSH_TIMEOUT_MS,
    help: false,
    host: undefined,
    repoDir: undefined,
    remoteRepoDir: undefined,
    branch: undefined,
    sha: undefined,
    baseSha: undefined,
    baseRef: undefined,
    gateCmd: undefined,
    forceFullGate: false,
    execCmd: undefined,
    jobName: undefined,
    jobKind: undefined,
    nodeName: undefined,
    excludeNode: undefined,
    noLease: false,
    dryRun: false,
    leasePid: undefined,
    leaseId: undefined,
    requiredCap: undefined,
    minHeadroom: undefined,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const [flag, inline] = a.startsWith('--') && a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined]
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= argv.length) throw new PoolConfigError(`${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (flag === '--json') opts.json = true
    else if (flag === '--full') opts.forceFullGate = true
    else if (flag === '--no-lease') opts.noLease = true
    else if (flag === '--dry-run') opts.dryRun = true
    else if (flag === '--lease-id') opts.leaseId = take()
    else if (flag === '--lease-pid') {
      const v = take()
      if (!/^[1-9]\d{0,9}$/.test(v)) throw new PoolConfigError(`${flag} must be a positive integer (got "${v}")`)
      opts.leasePid = Number(v)
    }
    else if (flag === '--job') opts.job = take()
    else if (flag === '--host') opts.host = take()
    else if (flag === '--repo') opts.repoDir = take()
    else if (flag === '--remote-repo') opts.remoteRepoDir = take()
    else if (flag === '--branch') opts.branch = take()
    else if (flag === '--sha') opts.sha = take()
    else if (flag === '--base-sha') opts.baseSha = take()
    else if (flag === '--base-ref') opts.baseRef = take()
    else if (flag === '--gate-cmd') opts.gateCmd = take()
    else if (flag === '--cmd') opts.execCmd = take()
    else if (flag === '--job-name') opts.jobName = take()
    else if (flag === '--job-kind') opts.jobKind = take()
    else if (flag === '--node-name') opts.nodeName = take()
    else if (flag === '--exclude-node') opts.excludeNode = take()
    else if (flag === '--require-cap') opts.requiredCap = assertNodeCapability(take(), PoolConfigError)
    else if (flag === '--min-headroom') {
      const v = take()
      if (!/^(?:0(?:\.\d{1,6})?|1(?:\.0{1,6})?)$/.test(v)) throw new PoolConfigError(`--min-headroom must be a ratio 0..1 (got "${v}")`)
      opts.minHeadroom = Number(v)
    }
    else if (flag === '--ssh-timeout-ms') {
      const v = take()
      if (!/^[1-9]\d{2,5}$/.test(v)) throw new PoolConfigError(`--ssh-timeout-ms must be 100..999999 (got "${v}")`)
      opts.sshTimeoutMs = Number(v)
    } else if (!flag.startsWith('-') && !opts.cmd && CLI_CMDS.has(flag)) opts.cmd = flag
    else throw new PoolConfigError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument "${flag}"`)
  }
  if (opts.help) return opts
  if (!opts.cmd) throw new PoolConfigError('expected a command: status | pick | release | renew | gc | remote-gate | remote-exec')
  for (const n of [opts.nodeName, opts.excludeNode]) {
    if (n !== undefined && !NODE_NAME_RE.test(n)) throw new PoolConfigError(`invalid node name ${JSON.stringify(n)}`)
  }
  if (opts.minHeadroom !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--min-headroom applies to pick only')
  if (opts.cmd === 'pick') {
    if (!opts.job) throw new PoolConfigError('pick requires --job <kind>')
    resolveProfile(opts.job)
  } else if (opts.cmd === 'release' || opts.cmd === 'renew') {
    if (!opts.leaseId || !/^[\w.-]{1,80}$/.test(opts.leaseId)) throw new PoolConfigError(`${opts.cmd} requires a valid --lease-id <id>`)
  } else if (opts.cmd === 'remote-gate') {
    if (!opts.host || !NODE_NAME_RE.test(opts.host)) throw new PoolConfigError(`remote-gate requires a valid --host (got ${JSON.stringify(opts.host)})`)
    if (opts.remoteRepoDir) validateRemoteRepoDir(opts.remoteRepoDir)
    if (opts.sha) validateSha(opts.sha, 'sha')
    if (opts.baseSha) validateSha(opts.baseSha, 'baseSha')
    if (opts.branch) validateBranchName(opts.branch)
  } else if (opts.cmd === 'remote-exec') {
    if (!opts.host || !NODE_NAME_RE.test(opts.host)) throw new PoolConfigError(`remote-exec requires a valid --host (got ${JSON.stringify(opts.host)})`)
    if (!opts.execCmd || !opts.execCmd.trim()) throw new PoolConfigError('remote-exec requires --cmd <shell command>')
    if (opts.remoteRepoDir) validateRemoteRepoDir(opts.remoteRepoDir)
    if (opts.branch) validateBranchName(opts.branch)
    if (opts.jobKind) resolveProfile(opts.jobKind)
  }
  return opts
}

const pct = (r) => (r == null ? '-' : `${Math.round(r * 100)}%`)
/** CTRS cell: `<active>+<standing>w` when the standing/ephemeral split is known, else the raw count. */
const ctrs = (n) =>
  Number.isFinite(n.activeEphemeralContainers)
    ? `${n.activeEphemeralContainers}+${n.standingWarmContainers}w`
    : Number.isFinite(n.activeContainers) ? String(n.activeContainers) : '-'
const psi = (v) => (Number.isFinite(v) ? `${Math.round(v)}%` : '-')

/** Text status table + per-job-kind recommendation. */
export function formatStatus(state, inflightByNode = {}, { lastPlacedAt = {}, activeLeases } = {}) {
  const head = ['NODE', 'STATE', 'LOAD1/5', 'CORES', 'FREE_RAM', 'HEADROOM', 'HEAVY', 'PSI', 'DISK', 'CTRS', 'CAPS']
  const rows = state.nodes.map((n) => {
    if (!n.online) return [n.name, `offline(${n.offlineReason ?? '?'})`, ...Array(head.length - 2).fill('-')]
    const h = computeHeadroom(n, inflightByNode[n.name])
    const caps = nodeCapabilities(n).join(',') || '-'
    return [
      n.name,
      n.interactive ? 'online(interactive)' : 'online(headless)',
      `${n.load1.toFixed(2)}/${n.load5.toFixed(2)}`,
      String(n.nproc),
      `${(n.memAvailKb / KB_PER_GB).toFixed(1)}/${(n.memTotalKb / KB_PER_GB).toFixed(1)}G`,
      `${pct(h.effectiveFreeRatio)} (cpu ${pct(h.freeCpuRatio)} ram ${pct(h.freeRamRatio)})`,
      `${n.heavyProcs ? `${n.heavyProcs.total} (${h.heavyBurstCores}c)` : '-'}${n.benchmarkProcs > 0 ? ` +${n.benchmarkProcs}bench` : ''}`,
      `cpu ${psi(n.psiCpuSome60)} mem ${psi(n.psiMemSome60)}`,
      Number.isFinite(n.diskAvailGb) ? `${Math.round(n.diskAvailGb)}G` : '-',
      ctrs(n),
      caps,
    ]
  })
  const widths = head.map((h, c) => Math.max(h.length, ...rows.map((r) => r[c].length)))
  const fmt = (r) => r.map((cell, c) => cell.padEnd(widths[c])).join('  ').trimEnd()
  const leaseLine = activeLeases == null ? [] : [`active cross-process leases: ${activeLeases}`]
  const out = [fmt(head), ...rows.map(fmt), ...leaseLine, '', 'next placement per job kind:']
  for (const kind of Object.keys(JOB_PROFILES)) {
    const d = selectNode(state, kind, inflightByNode, { lastPlacedAt })
    out.push(`  ${kind.padEnd(14)} ${d.action === 'place' ? `${d.node} (headroom ${pct(d.effectiveFreeRatio)})` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}`}`)
  }
  return `${out.join('\n')}\n`
}

/** Live cross-process leases folded into inflightByNode (empty when disabled or the ledger is unreadable). */
function readLeaseView() {
  if (leasesDisabled()) return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {}, leases: [] }
  try {
    const { leases, lastPlacedAt } = readLeaseSnapshot()
    return { inflightByNode: leaseInflight(leases, Date.now()), activeLeases: leases.length, lastPlacedAt, leases }
  } catch (err) {
    process.stderr.write(`[pool-scheduler] warn: pool-leases unreadable (${err?.message ?? err}); status ignores leases\n`)
    return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {}, leases: [] }
  }
}

/** Process-local ledger used when the file ledger is disabled, so an in-process caller never places lease-less. */
let memoryLeaseStore = null

/**
 * `pick`: ONE pool-leases transaction (the same accounting run-batch and pool-daemon use): live leases folded with
 * the turbo model (`leaseInflight`), pending container reservations (`withContainerReservations`), select, record.
 * `--dry-run` / `--no-lease` select against leases without recording; `--node-name` pins the candidates to one node and
 * `--exclude-node` drops one (name or ssh host; bisect pins / sibling retries). `--min-headroom` replaces the job's
 * admission floor inside the same transaction (a pinned pick that only has to beat a caller-measured bar, e.g. the
 * post-job saturated fallback's dispatcher headroom). A disabled file ledger falls back to a
 * process-local memory store; a ledger I/O error (a coded fs / lock-busy error) is a `lease_ledger_unavailable` wait,
 * never a lease-less placement. Any other throw (a TypeError, an unknown job kind) is a bug: it propagates, so a
 * polling caller fails instead of waiting forever.
 */
export function pickWithLeases(state, opts = {}, leaseOpts = {}) {
  const { job, dryRun = false, noLease = false, leasePid, nodeName, excludeNode, requiredCap } = opts
  const floor = opts.minHeadroom === undefined ? {} : { minHeadroom: opts.minHeadroom }
  const prof = resolveProfile(job)
  const is = (n, x) => n.name === x || n.host === x || (x === 'local' && n.local)
  const nodes = (Array.isArray(state) ? state : state?.nodes ?? [])
    .filter((n) => (!nodeName || is(n, nodeName)) && !(excludeNode && is(n, excludeNode)))
  const now = leaseOpts.now ?? Date.now()
  const select = ({ lastPlacedAt, leases }) =>
    selectNode(withContainerReservations(nodes, leases, now), job, leaseInflight(leases, now), { lastPlacedAt, requiredCap, ...floor })
  const lease = dryRun || noLease
    ? null
    : () => ({
      jobKind: job, pid: leasePid ?? process.ppid, ttlMs: leaseTtlMs(job),
      cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers,
    })
  const fileOff = !leaseOpts.store && (leaseOpts.path ? false : leasesDisabled(leaseOpts.env ?? process.env))
  const store = leaseOpts.store ?? (fileOff ? (memoryLeaseStore ??= createMemoryLeaseStore()) : undefined)
  try {
    const res = transactPlacement({ select, lease, jobKind: job, journal: !dryRun, ...leaseOpts, ...(store ? { store } : {}), now })
    for (const line of formatPlaceScores(res.decision, job)) process.stderr.write(`[pool-scheduler] ${line}\n`)
    return res
  } catch (err) {
    if (typeof err?.code !== 'string') throw err
    process.stderr.write(`[pool-scheduler] POOL_LEASE_UNAVAILABLE job=${job} (${err.code}: ${err.message}); not placing\n`)
    const decision = { action: 'wait', reason: 'lease_ledger_unavailable', bestHeadroom: null, bestNode: null, rejected: [] }
    if (!dryRun) appendPoolEvent({ type: 'wait', jobKind: job }, { env: leaseOpts.env ?? process.env })
    return { decision, lease: null, activeLeases: 0 }
  }
}

async function main() {
  let opts
  let nodes
  try {
    opts = parseCliArgs(process.argv.slice(2))
    if (opts.help) {
      process.stdout.write(USAGE)
      return
    }
    if (opts.cmd === 'status' || opts.cmd === 'pick' || opts.cmd === 'gc') {
      nodes = loadPoolConfig()
    }
  } catch (err) {
    if (err instanceof PoolConfigError) {
      process.stderr.write(`[pool-scheduler] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.cmd === 'remote-gate') {
    const res = await runRemoteGate({
      host: opts.host,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      sha: opts.sha,
      baseSha: opts.baseSha,
      baseRef: opts.baseRef,
      gateCmd: opts.gateCmd,
      forceFullGate: opts.forceFullGate,
      sshTimeoutMs: opts.sshTimeoutMs,
      nodeName: opts.nodeName,
      stdout: opts.json ? process.stderr : process.stdout,
      stderr: process.stderr,
    })
    if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
    process.exitCode = res.exitCode
    return
  }
  if (opts.cmd === 'remote-exec') {
    const res = await runRemoteJob({
      host: opts.host,
      cmd: opts.execCmd,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      baseRef: opts.baseRef,
      jobName: opts.jobName,
      jobKind: opts.jobKind,
      nodeName: opts.nodeName,
      sshTimeoutMs: opts.sshTimeoutMs,
      stdout: opts.json ? process.stderr : process.stdout,
      stderr: process.stderr,
      deps: { signalTarget: process }, // SIGTERM -> remote rescue grace + pull-back (C29 S1)
    })
    if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
    process.exitCode = res.exitCode
    return
  }
  if (opts.cmd === 'renew') {
    const renewed = renewPlacementLease(opts.leaseId)
    const text = opts.json ? JSON.stringify({ leaseId: opts.leaseId, renewed: !!renewed }) : renewed ? 'renewed' : 'not_found'
    process.stdout.write(`${text}\n`)
    if (!renewed) process.exitCode = WAIT_EXIT_CODE
    return
  }
  if (opts.cmd === 'release') {
    const released = releasePlacementLease(opts.leaseId)
    const text = opts.json ? JSON.stringify({ leaseId: opts.leaseId, released }) : released ? 'released' : 'not_found'
    process.stdout.write(`${text}\n`)
    return
  }
  const state = await probePool({ nodes, sshTimeoutMs: opts.sshTimeoutMs })
  if (opts.cmd === 'gc') {
    const leases = leasesDisabled() ? [] : readLeaseSnapshot().leases
    const gc = await gcPool(state, leases, { exec: sshExec, dryRun: opts.dryRun, only: opts.nodeName })
    const line = (r) => `${r.node} ${r.action} ${r.reason}${r.result ? ` ok=${r.result.ok} after=${r.result.diskAfterGb ?? '-'}G` : ''}`
    process.stdout.write(opts.json ? `${JSON.stringify({ gc })}\n` : `${gc.map(line).join('\n')}\n`)
    return
  }
  if (opts.cmd === 'status') {
    const view = readLeaseView()
    const { inflightByNode, activeLeases, lastPlacedAt } = view
    state.nodes = withContainerReservations(state.nodes, view.leases, Date.now())
    const usageQuota = readUsageQuota()
    if (opts.json) {
      const recommend = (k) => [k, selectNode(state, k, inflightByNode, { lastPlacedAt })]
      const recommendations = Object.fromEntries(Object.keys(JOB_PROFILES).map(recommend))
      const withTier = state.nodes.map((n) => ({ ...n, usageQuotaTier: usageQuota.tier }))
      const nodesOut = withTier.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n, inflightByNode[n.name]) } : n))
      const floors = { minHeadroom: STANDARD_ADMISSION_RATIO, gateMinHeadroom: GATE_PRIORITY_ADMISSION_RATIO }
      const out = { probedAt: state.probedAt, ...floors, activeLeases, usageQuota, nodes: nodesOut, recommendations }
      process.stdout.write(`${JSON.stringify(out)}\n`)
    } else {
      process.stdout.write(formatStatus(state, inflightByNode, { lastPlacedAt, activeLeases }))
      process.stdout.write(`claude usage-quota tier: ${usageQuota.tier} (weekly ${usageQuota.weeklyPct ?? '-'}%, source ${usageQuota.source})\n`)
    }
    return
  }
  const { decision: d, lease } = pickWithLeases(state, opts)
  if (opts.json) process.stdout.write(`${JSON.stringify({ job: opts.job, ...d, ...(lease ? { leaseId: lease.id } : {}) })}\n`)
  else process.stdout.write(d.action === 'place' ? `${d.node}\n` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}\n`)
  if (d.action !== 'place') process.exitCode = WAIT_EXIT_CODE
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-scheduler] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
