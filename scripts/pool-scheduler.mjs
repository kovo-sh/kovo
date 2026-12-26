#!/usr/bin/env node
// @coord-callable: inspect remote worker pool status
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
 *  - local: os.loadavg(), os.cpus().length, /proc/meminfo (MemTotal, MemAvailable), /proc/pressure/{cpu,memory,io} + /proc/stat,
 *    and heavy process trees classified by executable, grouped by ppid ancestry (+ pgid), weighted per kind with a
 *    45s launch ramp (scripts/lib/pool-heavy-procs.mjs).
 *  - remote: ONE `ssh -o ConnectTimeout=3 -o BatchMode=yes -- <host> <probe>` call. It prints `load1 load5 nproc
 *    memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [diskKb containers rssKb [standing [psiCpu psiMem [0 [bench]]]]]]`
 *    (`heavy` = a bare total from legacy probes, or the per-kind `total:counts:cores` breakdown).
 *  - capabilities (CAPS: claude, codex, docker, kvm): scripts/lib/pool-capabilities.mts. `codex` runs on attested
 *    nodes (CODEX-REMOTE-NODES): `local` or an attested remote node (`codexAttested`) advertises it when the codex CLI
 *    resolves where dispatch-codex spawns it. `kvm` = /dev/kvm R/W + qemu-system-x86_64 on PATH.
 *  - both: `diskAvailGb`, `activeContainers`, `containerRssGb`, `standingWarmContainers`, `activeEphemeralContainers`
 *    (scripts/lib/pool-disk-quota.mjs). A timeout or error marks the node `offline` and never throws.
 *  - fixed probe source (tests only): `KOVO_POOL_PROBE_FIXTURE` = JSON `{ "<node name>": "<remote probe line>" }`
 *    replaces every probe (local and remote) with its line, parsed by `parseRemoteProbe`: no ssh, no /proc read, no
 *    orphan reap, so admission never depends on the host's live load. A `null` line is an offline node
 *    (`offlineReason: 'fixture_offline'`, as an unreachable ssh probe). Unset = the live path above, unchanged. A
 *    malformed value, a node without a line, or an unparseable line throws PoolConfigError (never a live fallback).
 *
 * Placement (`selectNode`, math in scripts/lib/pool-headroom.mjs): reserves, per-kind heavy reserve, PSI ceilings,
 * in-flight ramp, `headlessOnly` tier, disk floors, the active-ephemeral container ceiling, headless-first, and
 * near-tie breaking. A node whose lifecycle `state` is not `online` is refused by pool-headroom `admissionRefusal`
 * (`not_online:<state>`, the one admission rule shared with the sharded gate), a broker node is parked first, then
 * `opts.requiredCap` (a job's backend capability, e.g. `codex`) refuses nodes without it (`requires_<cap>`). Wait
 * reasons: `no_eligible_node`, `pool_saturated` (admission backpressure), and
 * `insufficient_cores` / `insufficient_ram` (a healthy node exists but the job does not fit it right now).
 * Codex soft affinity (scripts/lib/codex-headroom-spill.mts): for a non-Codex job a remote codexAttested node ranks as
 * if it carried CODEX_SOFT_AFFINITY_LEASES more live leases, so free non-attested nodes win and a loaded one spills.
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
import { delimiter, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  createMemoryLeaseStore,
  leasesDisabled,
  isLedgerUnavailable,
  readLeaseSnapshot,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  underTestRunner,
  withContainerReservations,
} from './lib/pool-leases.mjs'
import { ensureCachedGitBundle } from './lib/git-bundle-cache.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { appendPoolEvent } from './lib/pool-events.mjs'
import { formatPlaceScores, scoreGatePlacement } from './lib/pool-coordinator-reserve.mts'
import { formatCpuPressureRank } from './lib/pool-cpu-pressure-rank.mts'
import { placeOnFloor } from './lib/pool-cpu-floor.mts'
import { formatGateRank, idlePreferredGateNodes, rankGateRemotes } from './lib/pool-gate-rank.mts'
import { CANONICAL_LAYOUT, REMOTE_PATH_PREFIX, remoteDirExpr, remotePrelude, remoteTmpExpr, resolveRemoteTarget } from './lib/kovo-paths.mts'
import { POOL_GUARDIAN_ROOT_VAR, resolveExternalMirrorDir } from './lib/pool-remote-worktree.mts'
import { REMOTE_TSC_OUT_MARKER, pullBackTscSeed, shipTscSeeds } from './lib/remote-tsc-seed.mts'
import { openRemoteGateUnit, remoteGateMemoEntries, remoteGateMemoPullLines, remoteGateMemoSeedLines, takeRemoteGateMemoLine } from './lib/remote-gate-memo.mts'
import { isGateUnitRole } from './lib/gate-unit-cache-store.mts'
import { gateCmdTypechecks } from './lib/gate-shard-balance.mts'
import { sharedSshMux, sshMuxLine, sshMuxOpts, wrapSshMux } from './lib/gate-ssh-mux.mts'
import { remoteGateCheckoutLines, remoteGateSlotKeepLines } from './lib/remote-gate-warm-slot.mts'
import { remoteJobSeedLines, remoteSeedExportLines, remoteSeedPullBackLines } from './lib/remote-tsc-seed.mts'
import { remoteInBundleFetchLine, remoteSharedBuildLinkLines, transientBundleFetchArgv } from './lib/remote-bundle-fetch.mts'
import {
  BROKER_NODE_REASON, NODE_NAME_RE, PoolConfigError, isBrokerNode, loadPoolConfig, poolConfigPath, validateRemoteRepoDir,
} from './lib/pool-registry.mts'
import { runTagEnv } from './lib/pool-run-tag.mts'
import { DEFAULT_JOB_KIND, DEFAULT_POOL, JOB_PROFILES, RESERVES, leaseTtlMs, partitionByNodeRole } from './lib/pool-profiles.mjs'
import { REMOTE_DISK_PROBE_FIELDS, REMOTE_DISK_PROBE_SH, parseRemoteDiskFields } from './lib/pool-disk-quota.mjs'
import { probeLocalContainerActivity, probeLocalDiskAndContainers, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { REMOTE_FAST_PSI_PROBE_FIELDS, REMOTE_FAST_PSI_PROBE_SH, computeHeadroom, parseRemotePressureFields } from './lib/pool-headroom.mjs'
import {
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_GATE_FLOOR,
  STANDARD_ADMISSION_RATIO,
  billedProfile,
  gateDemandRemotes,
  inflightWeight,
  leaseInflight,
} from './lib/pool-headroom.mjs'
import { CPU_SAMPLE_WINDOW_MS, readFastNodePressure, readProcStatCpuTotals } from './lib/pool-psi-probe.mts'
import { formatGateDemandStatus } from './lib/pool-gate-demand.mts'
import { formatGateCoreReserve } from './lib/pool-gate-core-reserve.mts'
import { gateReserveInflight } from './lib/pool-gate-reserve-demand.mts'
import { formatPlacementTelemetry, placementTelemetry } from './lib/pool-admission-order.mts'
import { drainUnhealthyGateNodes, recordGateHostOutcome } from './lib/gate-worker-health.mts'
import { REMOTE_BENCH_PROC_AWK, countBenchmarkProcesses, parseBenchmarkField, selectWithPlacementSpread } from './lib/pool-placement-spread.mts'
import { STALE_JOB_REF_PRUNE_CALL, staleJobRefPruneDefinition } from './lib/pool-stale-job-refs.mts'
import { REMOTE_KVM_PROBE_SH, assertNodeCapability, localClaudeAvailable, localCodexAvailable } from './lib/pool-capabilities.mts'
import { localKvmAvailable, nodeCapabilities, partitionByCapability } from './lib/pool-capabilities.mts'
import { withCodexSoftAffinity } from './lib/codex-headroom-spill.mts'
import {
  PRIORITY_YIELD_REASON, criticalPlacement, placementLane, withoutGateCoreFold, yieldToCritical,
} from './lib/pool-scheduler-priority.mts'
import { boardWaiters, postCriticalWait, priorityBoard } from './lib/pool-critical-waiter.mts'
export { dropCriticalWait } from './lib/pool-critical-waiter.mts'
import { HEAVY_PS_ARGS, PGID_PS_ARGS, REMOTE_HEAVY_PROC_AWK, countHeavyProcesses, parseHeavyField } from './lib/pool-heavy-procs.mjs'
import {
  REMOTE_CMD_PID_LINE,
  REMOTE_SIGNAL_PID_WAIT_MS,
  buildRemoteCmdSignalScript,
  createRemoteRescue,
  remoteJobExitCode,
} from './lib/kovo-dispatch-timeout-rescue.mjs'
import { REMOTE_WORKTREE_DEPS_LINES, SSH_KILL_GRACE_MS, execFileExitSettled, execFilePromise } from './lib/pool-remote-run.mts'
import { SHARD_FILES_LIST_NAME, readShardFilesList, shardFilesGateCmd } from './lib/merge-batch-shard-files.mts'
import {
  REMOTE_GATE_SLOT_RELEASE_LINES, REMOTE_WORKTREE_CLEANUP_FAILED, remoteGateCacheLines,
  remoteWorktreeCleanupLines, remoteWorktreeLifecycle,
} from './lib/pool-remote-run.mts'
import { remoteProcessGroupRunLines, removeRemoteTmp, shellQuote, spawnStreamingPromise, sshRemoteRescue } from './lib/pool-remote-run.mts'
import {
  attributePostStartExit, createStderrTail, formatRemoteLaunchFault, REMOTE_JOB_STARTED_MARKER, remoteJobBootstrap,
  remoteJobCmdLaunch, remoteLaunchVerdict,
} from './lib/remote-job-launch.mts'
import {
  BOOT_ID_SH, PREFLIGHT_OWNER_RECORD_SH, buildNodeIdentityProbeScript, parseBootId, remoteExitRecordLine, remoteOwnerRecordLine,
} from './lib/node-boot-identity.mts'
import { REMOTE_OUT_KEPT_FILE, remoteTmpGcLaunchSh } from './lib/remote-tmp-gc.mts'
import { recordStrandedBundle, recoverStrandedBundles } from './lib/remote-stranded-bundles.mts'
import { INFRA_FAULT_EXIT, RESULT_STRANDED_EXIT, conclusive, exitFault, foldInfraVerdict, inconclusive } from './lib/merge-infra-verdict.mts'
import { remoteJobEndExit } from './lib/merge-infra-verdict.mts'
import { REMOTE_GATE_SCRIPT_PID_LINE, armRemoteGateCeiling, remoteGateRunLines } from './lib/remote-gate-ceiling.mts'
import {
  REMOTE_GATE_RUN_PHASE_LINE, REMOTE_GATE_SETUP_PHASE_LINE, remoteGateSetupFault, remoteGateSetupFaultTrapLine,
} from './lib/remote-gate-setup-fault.mts'
import { ATTACH_FLAG, ATTACHMENTS_DIR_ENV, shipAttachments } from './lib/dispatch-attachments.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
export { SSH_KILL_GRACE_MS, shellQuote } from './lib/pool-remote-run.mts'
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
export const REMOTE_UNREACHABLE_EXIT_CODE = INFRA_FAULT_EXIT
export const DEFAULT_SSH_TIMEOUT_MS = 3000
export { REMOTE_PATH_PREFIX } from './lib/kovo-paths.mts'
export const DEFAULT_REMOTE_REPO_DIR = CANONICAL_LAYOUT.repo
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
const REMOTE_OUT_SHA_MARKER = '__KOVO_REMOTE_OUT_SHA__='
const REMOTE_OUT_KEPT_MARKER = '__KOVO_REMOTE_OUT_KEPT__='
/** Build stamp (one line, full commit sha the shared build/ was produced from); written by merge-stream / sync-remote-main. */
export { BUILD_SHA_STAMP } from './lib/remote-bundle-fetch.mts'
/** SSH keepalives for long remote jobs: a dead link fails within ~90s instead of hanging until the job timeout. */
export const SSH_KEEPALIVE_OPTS = Object.freeze(['-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3'])
const REMOTE_PREFLIGHT_MARKER = '__KOVO_PREFLIGHT__='
/** Remote probe hard kill = ssh timeout + this grace (ConnectTimeout only bounds the TCP connect). */
const KB_PER_GB = 1024 * 1024

const GIT_SHA_RE = /^[0-9a-f]{7,40}$/i
const GIT_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/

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

function defaultPs(psArgs) {
  return new Promise((r) => {
    const opts = { encoding: 'utf8', timeout: 2000, maxBuffer: 8 * 1024 * 1024 };
    execFile('ps', [...psArgs], opts, (err, stdout) => r(err ? null : stdout));
  })
}

/**
 * Probe this host. deps: { env, readFile, loadavg, cpuCount, ps, kvmAvailable, codexAvailable, totalmem, freemem, disk,
 * containers, dockerWritable, cpuSampleMs }. The busy-CPU window (`cpuSampleMs`, default CPU_SAMPLE_WINDOW_MS) runs
 * concurrently with the ps census; 0 skips it (cpuBusyRatio null -> load1 fallback).
 */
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
  const ps = deps.ps ?? defaultPs
  const cpuSampleMs = deps.cpuSampleMs ?? CPU_SAMPLE_WINDOW_MS
  const cpuBefore = cpuSampleMs > 0 ? readProcStatCpuTotals({ readFile }) : null // instant busy cores (POOL-INSTANT-CPU a)
  const window = cpuBefore ? new Promise((r) => setTimeout(r, cpuSampleMs)) : null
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
    heavyProcs: psText == null ? null : countHeavyProcesses(psText),
    benchmarkProcs: benchPsText == null ? null : countBenchmarkProcesses(benchPsText),
    ...(deps.disk ?? probeLocalDiskAndContainers)({ env }),
    ...(deps.containers ?? probeLocalContainerActivity)(),
    pressure: readFastNodePressure({ readFile, cpuBefore }), // PSI + run/IO queues + cpuBusyRatio; unreadable -> null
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
  `b=$(ps ${PGID_PS_ARGS.join(' ')} 2>/dev/null | awk '${REMOTE_BENCH_PROC_AWK}')`,
  ...REMOTE_DISK_PROBE_SH,
  REMOTE_FAST_PSI_PROBE_SH,
  // Fields 13-14: retired avg60 PSI (`-1`); 15: reserved `0` (CODEX-LOCAL-ONLY); fast pressure follows bench.
  `echo "$l1 $l5 $n $t $a $c $d $k $h ${REMOTE_DISK_PROBE_FIELDS} -1 -1 0 $b ${REMOTE_FAST_PSI_PROBE_FIELDS}"`,
].join('; ')

/** Parse `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [disk.. [-1 -1 [0 [bench [fast-psi..]]]]]]`. */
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
    // No `hasCodex`: CODEX-LOCAL-ONLY, a remote node never advertises codex (field 15 is a reserved `0`).
    ...(f.length > 16 ? { benchmarkProcs: parseBenchmarkField(nums[16]) } : {}), // arena-race / experiment-smoke groups
    ...(f.length > 17 ? parseRemotePressureFields(f.slice(17)) : {}), // pool-psi-probe REMOTE_FAST_PSI_FIELDS
  }
}

/** Run ssh with a hard timeout over the shared per-host mux (gate-ssh-mux.mts). Resolves { code, stdout, error }. */
export function sshExec(host, script, opts = {}) {
  const { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, sshBin = process.env.KOVO_SSH_BIN || 'ssh' } = opts
  const sshOpts = opts.sshOpts ?? sshMuxOpts(sharedSshMux())
  return new Promise((r) => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child
    try {
      const argv = [...sshOpts, '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, script]
      child = spawn(sshBin, argv, { stdio: ['ignore', 'pipe', 'ignore'] })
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
export async function probeRemote(node, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, exec = sshExec, reap = null } = {}) {
  const started = Date.now()
  const reaper = reap ? await loadOrphanReaper() : null
  const script = reaper ? reaper.withOrphanReap(REMOTE_PROBE_SCRIPT) : REMOTE_PROBE_SCRIPT // e: reaper rides the probe ssh call
  const res = await exec(node.host ?? node.name, script, { sshTimeoutMs })
  if (reaper) reaper.reportOrphanReap(node.name, res.stdout, res.error ?? null, reap.say)
  const parsed = res.code === 0 ? parseRemoteProbe(res.stdout) : null
  if (!parsed) return { ...node, online: false, offlineReason: res.error ?? (res.code === 0 ? 'unparseable_probe' : 'ssh_failed'), probeMs: Date.now() - started }
  return { ...node, online: true, ...parsed, probeMs: Date.now() - started }
}

/**
 * Probe every node in parallel. Resolves { probedAt, nodes: [state...] } in pool order.
 * deps: { local: probeLocal deps, exec: ssh executor (tests), reap: { claim, runLocal, say } orphan reaper (tests) }.
 */
export async function probePool({ nodes = loadPoolConfig(), sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, deps = {} } = {}) {
  const source = probeSource(process.env)
  if (source.kind === 'fixed') return { probedAt: Date.now(), nodes: nodes.map((n) => fixedProbe(n, source.lines)) }
  const reap = deps.reap ?? (underTestRunner() ? null : await defaultOrphanReap()) // e: rate-limited per node
  const due = reap ? reap.claim(nodes) : new Set()
  const reaper = due.size > 0 ? await loadOrphanReaper() : null
  const probeOne = (n) => {
    if (!n.local) return probeRemote(n, { sshTimeoutMs, exec: deps.exec, reap: due.has(n.name) ? reap : null })
    const local = reaper && due.has(n.name) ? reaper.reapLocalOrphans(n.name, reap.runLocal, reap.say) : null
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
function probeSource(env) {
  const raw = env[PROBE_FIXTURE_ENV]
  if (raw === undefined || raw === '') return { kind: 'live' }
  let lines
  try {
    lines = JSON.parse(raw)
  } catch (err) {
    throw new PoolConfigError(`${PROBE_FIXTURE_ENV} is not JSON: ${err.message}`)
  }
  const isMap = lines !== null && typeof lines === 'object' && !Array.isArray(lines)
  const valid = isMap && Object.values(lines).every((v) => typeof v === 'string' || v === null)
  if (!valid) throw new PoolConfigError(`${PROBE_FIXTURE_ENV} must map node name -> probe line or null (offline)`)
  return { kind: 'fixed', lines }
}

/** One node's state from its fixed probe line (fail closed: a missing or unparseable line throws). */
function fixedProbe(node, lines) {
  if (!Object.hasOwn(lines, node.name)) throw new PoolConfigError(`${PROBE_FIXTURE_ENV} has no probe line for node "${node.name}"`)
  if (lines[node.name] === null) return { ...node, online: false, offlineReason: 'fixture_offline', probeMs: 0 }
  const parsed = parseRemoteProbe(lines[node.name])
  if (!parsed) throw new PoolConfigError(`${PROBE_FIXTURE_ENV} probe line for node "${node.name}" is unparseable`)
  return { ...node, online: true, ...parsed, probeMs: 0 }
}

/**
 * The orphan reaper module, loaded at the call site: dispatcher-side housekeeping that only the reaping subcommands
 * run (its edits are graph-scoped like any helper; only the runner file itself is `gateRunnerFiles`).
 */
const loadOrphanReaper = () => import('./lib/pool-orphan-reaper.mts')

/** FIX-LOCAL-CPU-SATURATION e: the >30m `kf-*` orphan reaper (pool-orphan-reaper.mts), per-node stamp in the state dir. */
async function defaultOrphanReap() {
  const { claimOrphanReaps } = await loadOrphanReaper()
  const say = (l) => process.stderr.write(`${l}\n`)
  const stampFile = join(dirname(poolConfigPath()), 'orphan-kf-reap.json')
  return {
    say,
    claim: (nodes) => claimOrphanReaps(nodes, { stampFile, now: Date.now(), say }),
    runLocal: (script, { timeoutMs }) => execFilePromise('/bin/sh', ['-c', script], { timeoutMs }),
  }
}

/** pool-events `probe` record for one online node: PSI some max(avg10, avg60), run/IO queues + container counts. */
function probeEvent(n, ts) {
  const count = (v) => (Number.isInteger(v) && v >= 0 ? v : undefined)
  return {
    type: 'probe',
    ts,
    node: n.name,
    cores: count(n.nproc), // online capacity for scripts/lib/cluster-capacity.mts (bottleneck-radar idle check)
    psi: { cpu: n.pressure?.cpu?.peak, mem: n.pressure?.memory?.peak, io: n.pressure?.io?.peak },
    queues: { running: n.pressure?.procsRunning, blocked: n.pressure?.procsBlocked },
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

export { GATE_PRIORITY_ADMISSION_RATIO, STANDARD_ADMISSION_RATIO }
export const GATE_PRIORITY_JOB_KINDS = Object.freeze(['merge-gate', 'worker-gate', 'preflight-review'])

/** The admission floor of one job kind (a resolved profile object has no kind: standard tier). */
export function admissionFloor(jobKind) {
  return GATE_PRIORITY_JOB_KINDS.includes(jobKind) ? GATE_PRIORITY_ADMISSION_RATIO : STANDARD_ADMISSION_RATIO
}

/** Node-role split (pool-profiles `partitionByNodeRole`) of `nodes` for a job of resolved `profile`. */
function partitionByJobRole(nodes, profile) {
  return partitionByNodeRole(nodes, profile.workloadClass ?? 'worker')
}

/** Gate-class kinds see only gate-eligible hosts (gate-worker-health `drainUnhealthyGateNodes`); others see all. */
function gateHostNodes(nodes, profile, env) {
  return (profile.workloadClass ?? 'worker') === 'worker' ? nodes : drainUnhealthyGateNodes(nodes, { env })
}

/**
 * The nodes whose role admits `jobKind` (GATE-NODE a), minus quarantined / drained hosts for a gate class. Every
 * placement path that skips `selectNode` (the pre-enqueue shard floor pick, pool-headroom `selectShardFloorNode`)
 * filters its candidates through this first.
 */
export function roleAdmittedNodes(nodes, jobKind) {
  const profile = resolveProfile(jobKind)
  return gateHostNodes(partitionByJobRole(nodes, profile).admitted, profile, process.env)
}

/**
 * Pick the node for one job (pool-headroom selectNodeForProfile + pool-placement-spread rank-only spread).
 * `poolState` is probePool()'s
 * result (or its `nodes` array); `inflightByNode` maps node name -> { cores, ramGb, jobs } already scheduled there
 * (pool-headroom leaseInflight). `lastPlacedAt` maps node name -> epoch ms of its last placement.
 * `opts.minHeadroom` defaults to the job's admission tier (`admissionFloor`); an explicit value overrides it.
 * `opts.profile` replaces the kind's cost profile (pool-daemon per-request cores/ramGb) while `jobKind` stays the
 * string that drives the gate-priority tier, coordinator reserve and benchmark aversion. `opts.gateDemand` (the
 * ledger's fresh gate demand) holds `worker`-class jobs unless `opts.lightweight` and reserves merge-gate capacity
 * ahead of static checks (pool-admission-order, applied per node inside pool-headroom `selectNodeForProfile`).
 * `opts.priority` (fleet lane, default `normal`): a `critical` coding-worker / pre-enqueue-check / worker-gate pick
 * takes the P0 preemption path (lib/pool-scheduler-priority.mts `criticalPlacement`).
 * A `cpuFloor` kind (`merge-train-check`) whose whole capable set lacks only CPU headroom is placed on the least loaded
 * such node, reason `floor` (lib/pool-cpu-floor.mts), instead of waiting.
 */
export function selectNode(poolState, jobKind = DEFAULT_JOB_KIND, inflightByNode = {}, opts = {}) {
  const { requiredCap, priority = 'normal', gateDemand = null, ...p0Rest } = opts
  // P0 preemption (lib/pool-scheduler-priority.mts): live gate cores fold as plain load, gate tier floor.
  const p0 = criticalPlacement(jobKind, priority)
  const { minHeadroom: floor = admissionFloor(jobKind), profile: baseProfile = resolveProfile(jobKind), ...rest } = p0Rest
  const minHeadroom = p0 ? Math.min(floor, GATE_PRIORITY_ADMISSION_RATIO) : floor
  const profile = p0 ? { ...baseProfile, yieldsGateNodes: false } : baseProfile
  if (p0) inflightByNode = withoutGateCoreFold(inflightByNode)
  // Broker nodes never take a dispatched job; non-`online` lifecycle states are refused per node by pool-headroom
  // `admissionRefusal` (`not_online:<state>`; in-flight jobs finish undisturbed).
  const all = Array.isArray(poolState) ? poolState : poolState?.nodes ?? []
  const placeable = all.filter((n) => !isBrokerNode(n))
  const parked = all.filter(isBrokerNode).map((n) => ({ node: n.name, reason: BROKER_NODE_REASON }))
  const { capable: capableAny, rejected: incapable } = partitionByCapability(placeable, requiredCap)
  // Node roles (pool-profiles NODE_ROLES, GATE-NODE a): a merge_checks_first node refuses every non-merge class.
  const roles = partitionByJobRole(capableAny, profile)
  // Codex soft affinity (lib/codex-headroom-spill.mts): for a non-Codex job the codex-reserved nodes rank as if they
  // carried CODEX_SOFT_AFFINITY_LEASES more leases, so free non-attested nodes win and a loaded one spills (rank only).
  const capable = withCodexSoftAffinity(roles.admitted, { jobKind, requiredCap })
  const rejected = [...parked, ...incapable, ...roles.refused]
  // Every capable node refused by role is permanent (no re-probe heals it): refuse so pollers stop instead of waiting.
  if (capable.length === 0 && roles.refused.length > 0)
    return { action: 'refuse', reason: roles.refused[0].reason, rejected }
  const tiered = { ...rest, minHeadroom, gateDemand }
  const pick = (ns) => selectWithPlacementSpread(ns, profile, jobKind, inflightByNode, tiered) // rank-only spread
  const decide = (cands) => {
    const base = pick(cands)
    // Gate kinds score `local` minus its coordinator reserve (non-pool cores) against every admitted remote.
    const scored = GATE_PRIORITY_JOB_KINDS.includes(jobKind) ? scoreGatePlacement(cands, base, inflightByNode, pick) : base
    // Merge gates rank remotes by live headroom less container occupancy, spread first (lib/pool-gate-rank.mts).
    const rankOpts = { floorRatio: HEADLESS_GATE_FLOOR.ratio, lastPlacedAt: rest.lastPlacedAt }
    return jobKind === 'merge-gate' ? rankGateRemotes(cands, scored, inflightByNode, pick, rankOpts) : scored
  }
  // Merge checks try the idle (no live gate lease) merge_checks_first nodes first; the full capable set decides when
  // none admits (spill) or each already runs a gate (a concurrent sharded gate spreads, lib/pool-gate-rank.mts).
  const first = idlePreferredGateNodes(roles.preferred, inflightByNode)
  const roleFirst = first.length > 0 && first.length < capable.length ? decide(first) : null
  const d = roleFirst?.action === 'place' ? roleFirst : placeOnFloor(decide(capable), capable)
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

/** The SIGTERM rescue (kovo-dispatch-timeout-rescue.mjs) handed to pool-remote-run's typed ssh wiring. */
export const REMOTE_RESCUE_KIT = Object.freeze({
  create: createRemoteRescue,
  signalScript: buildRemoteCmdSignalScript,
  signalPidWaitMs: REMOTE_SIGNAL_PID_WAIT_MS,
  cmdPidLine: REMOTE_CMD_PID_LINE,
  exitCode: remoteJobExitCode,
})

const REMOTE_WORKTREE_LOCK = remoteWorktreeLifecycle(INFRA_FAULT_EXIT)

const REMOTE_WORKTREE_CLEANUP = remoteWorktreeCleanupLines(INFRA_FAULT_EXIT).join('\n')

// Transports keep a unique REMOTE_TMP for bundle/seed/artifact I/O. The checkout lease ends after teardown;
// its lock inode lives outside the disposable tree and the kernel releases it even if the holder dies.
// No slot count: the first unlocked slot wins, so the slot set grows to the node's peak gate concurrency (bounded by
// physical admission, pool-admission-order). flock exit 1 = held; any other status (no flock) stops the scan.
// `slots` (read by pool-remote-run `remoteGateCacheLines`) is the observed slot set: the scanned index + 1.
// remoteGateSlotLines: the leased slot's checkout is disposed at lease and at exit (pool-exec adds its own).
export function remoteGateSlotLines() {
  return gateSlotLines([`remote_worktree_dispose "$WT" 0 1 || exit ${INFRA_FAULT_EXIT}`])
}

// The remote gate's warm variant: an on-disk slot keeps its checkout across gates, re-entered ONLY through the
// verifying `remoteGateCheckoutLines` (remote-gate-warm-slot.mts); a tmpfs one is disposed as above.
function remoteWarmGateSlotLines() {
  return gateSlotLines(remoteGateSlotKeepLines(INFRA_FAULT_EXIT))
}

function gateSlotLines(leased) {
  return [
    'slot=0; SLOT_DIR=; slot_warm=0',
    'slot_root=$(cd "$KOVO_TMPDIR" && pwd -P)',
    'slot_locks="$slot_root.kovo-gate-locks"',
    'if (umask 077; mkdir -p "$slot_locks") && [ -w "$slot_locks" ]; then',
    '  while :; do',
    '    exec 9>>"$slot_locks/slot-$slot.lock"',
    '    if flock -n 9; then',
    '      SLOT_DIR="$slot_root/kovo-gate-slot-$slot"',
    `      [ ! -L "$SLOT_DIR" ] && (umask 077; mkdir -p "$SLOT_DIR") || exit ${INFRA_FAULT_EXIT}`,
    '      WT="$SLOT_DIR/wt"',
    ...leased.map((l) => `      ${l}`),
    '      break',
    '    else slot_rc=$?; fi',
    '    exec 9>&-; [ "$slot_rc" -eq 1 ] || break; slot=$((slot + 1))',
    '  done',
    'fi',
    'slots=$((slot + 1))',
    'if [ -z "$SLOT_DIR" ]; then echo "remote gate: using a temporary worktree (no slot acquired)" >&2; fi',
  ]
}

// Set the worker-gate default before the remote process runner can pick its smaller cache.
export const REMOTE_COMPILE_CACHE = [
  'case "${KOVO_FAST_TEST_COMPILE_CACHE:-}" in',
  '  0|off) ;;',
  '  *) if [ "${KOVO_NODE_COMPILE_CACHE:-}" != 0 ]; then',
  '       export NODE_COMPILE_CACHE="${KOVO_FAST_TEST_COMPILE_CACHE:-${NODE_COMPILE_CACHE:-$HOME/.cache/kovo/node-compile-cache}}"',
  '     fi ;;',
  'esac',
].join('\n')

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
    `bid=${BOOT_ID_SH}`, // node-boot-identity: the post-start re-probe compares it (a reboot under the job is node_lost)
    `kt=${remoteTmpExpr(layout)}; mkdir -p "$kt"`,
    'td=$(mktemp -d "$kt/kovo-remote-XXXXXX") && chmod 700 "$td"',
    PREFLIGHT_OWNER_RECORD_SH,
    remoteTmpGcLaunchSh(), // detached GC of provably dead kovo-remote-* dirs (remote-tmp-gc.mts)
    `echo "${REMOTE_PREFLIGHT_MARKER}OK $hs $hb $rh $td $bid"`,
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
  return { ok: true, noRepo: false, hasSha, hasBase, remoteHead, remoteTmp, bootId: parseBootId(parts[5]) }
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
  bundleSrcRef = null,
  nodeName,
  layout = {},
  tscSeedNames = [],
  gateMemoEntries = [],
  gateUnit = null,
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
    // A setup fault (bundle / git / checkout under set -eu) is no verdict: the trap names it (remote-gate-setup-fault.mts).
    REMOTE_GATE_SETUP_PHASE_LINE,
    // Pool role for worker-gate.sh (worker-memcap nodeRole): a headless node gets the headless gate slice.
    ...remotePrelude({ nodeName, jobKind: 'merge-gate', layout: { ...layout, repo: remoteRepoDir } }),
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    remoteOwnerRecordLine(),
    REMOTE_GATE_SCRIPT_PID_LINE,
    'WT="$REMOTE_TMP/wt"',
    'SLOT_DIR=',
    `SHA=${shellQuote(validSha)}`,
    `BASE_SHA=${shellQuote(validBase)}`,
    'KEEP_TMP=0; KEEP_OUT=0',
    REMOTE_WORKTREE_LOCK,
    'cleanup() {',
    '  rc=$?',
    remoteExitRecordLine(),
    remoteGateSetupFaultTrapLine(runId),
    REMOTE_WORKTREE_CLEANUP,
    ...REMOTE_GATE_SLOT_RELEASE_LINES,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(baseTransferRef)} >/dev/null 2>&1 || true`,
    // KEEP_TMP=1 (green gate, tsc buildinfo staged for the pull-back): runRemoteGate removes the dir after the scp.
    '  if [ "$KEEP_TMP" = "1" ]; then rm -f "$REMOTE_TMP/in.bundle" "$REMOTE_TMP"/seed-*.tsbuildinfo >/dev/null 2>&1 || true',
    '  else rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
    ...remoteWarmGateSlotLines(),
  ]
  if (hasBundle) {
    const refspecs = [`+${bundleSrcRef ?? transferRef}:${transferRef}`, ...(hasBaseRef ? [`+${baseTransferRef}:${baseTransferRef}`] : [])]
    lines.push(remoteInBundleFetchLine(refspecs))
  }
  lines.push(
    ...remoteGateCheckoutLines(),
    ...REMOTE_WORKTREE_DEPS_LINES,
    // BH7-11: share the remote build/ (sync-remote-main stamps + installs it) only when its stamp proves which
    // commit built it; the gate pins the resolved versioned dir (scripts/lib/remote-bundle-fetch.mts). No stamp -> rebuild.
    ...remoteSharedBuildLinkLines(),
    'cd "$WT"',
    ...(validBase ? [`export KOVO_CONTRACT_BASE=${shellQuote(validBase)}`, `export KOVO_GATE_BASE_REF=${shellQuote(validBase)}`] : []),
    `export KOVO_MERGE_STREAM_BASE=${shellQuote(baseRef)}`,
    ...(forceFullGate ? ['export KOVO_GATE_FULL=1'] : []),
    // Fresh host tsc seeds win over the remote's stale shared caches (scripts/lib/remote-tsc-seed.mts).
    ...remoteSeedExportLines(tscSeedNames),
    ...remoteGateCacheLines(),
    // Gate check memo PASSes for this tree ride in; this run's PASSes ride back on stderr (scripts/lib/remote-gate-memo.mts).
    ...remoteGateMemoSeedLines(gateMemoEntries),
    // A role-dispatched gate shadows the gate unit cache: signed PASSes ride in, this run's ride back (remote-gate-memo.mts).
    ...(gateUnit?.seedLines ?? []),
    REMOTE_GATE_RUN_PHASE_LINE,
    ...remoteGateRunLines(gateCmd),
    ...remoteGateMemoPullLines(),
    ...(gateUnit?.pullLines ?? []),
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
  extraRefCount = 0,
  bundleSrcRef = null,
  poolEnv = {},
  layout = {},
  guardianRepoDir = null,
  tscSeedNames = [],
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validBase = validateSha(baseSha, 'baseSha')
  const validBranch = branch ? validateBranchName(branch) : ''
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof cmd !== 'string' || !cmd.trim()) throw new PoolConfigError('remote job cmd must be non-empty')
  const transferRef = `refs/kovo-transfer/${runId}`
  const outRef = `refs/kovo-out/${runId}`
  const extraRefs = extraTransferRefs(runId, hasBundle ? extraRefCount : 0)
  const jobBranch = `kovo-job-${runId}`
  const job = remoteJobCmdLaunch(cmd, remoteTmp) // cmd (and its prompt) become a file, never an exec argument
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k) && !PRELUDE_POOL_ENV.has(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    // The prelude takes the placed identity and exports KOVO_POOL_REMOTE=1 before the job starts.
    ...remotePrelude({
      nodeName: poolEnv.KOVO_POOL_NODE ?? null,
      jobKind: poolEnv.KOVO_POOL_JOB_KIND ?? null,
      layout: { ...layout, repo: remoteRepoDir },
    }),
    `REMOTE_REPO=${repoExpr}`,
    ...(guardianRepoDir ? [`${POOL_GUARDIAN_ROOT_VAR}=${remotePathExpr(guardianRepoDir)}; export ${POOL_GUARDIAN_ROOT_VAR}`] : []),
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    remoteOwnerRecordLine(), // node-boot-identity: this shell owns REMOTE_TMP (remote-tmp-gc, post-start re-probe)
    'WT="$REMOTE_TMP/wt"',
    `BASE_SHA=${shellQuote(validBase)}`,
    `TARGET_BRANCH=${shellQuote(validBranch)}`,
    'KEEP_TMP=0',
    // KEEP_OUT=1 from a moved HEAD until out.bundle is written: a failed update-ref / bundle step (set -e) keeps the
    // job branch, out ref, worktree and REMOTE_TMP (the only copies of the finished commits) and says where.
    'KEEP_OUT=0',
    REMOTE_WORKTREE_LOCK,
    staleJobRefPruneDefinition(),
    'cleanup() {',
    '  rc=$?',
    remoteExitRecordLine(),
    REMOTE_WORKTREE_CLEANUP,
    '  if [ "$KEEP_OUT" != "1" ]; then',
    `  git -C "$REMOTE_REPO" branch -D ${shellQuote(jobBranch)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(outRef)} >/dev/null 2>&1 || true`,
    ...extraRefs.map((r) => `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(r)} >/dev/null 2>&1 || true`),
    `  else printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_KEPT_MARKER)} "$REMOTE_TMP" >&2`,
    '  fi',
    STALE_JOB_REF_PRUNE_CALL, // sweep kovo-job-* refs a killed / failed-cleanup job left behind
    '  rm -f "$REMOTE_TMP/in.bundle" "$REMOTE_TMP"/seed-* >/dev/null 2>&1 || true',
    '  if [ "$KEEP_TMP" != "1" ] && [ "$KEEP_OUT" != "1" ]; then rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    const srcRef = bundleSrcRef ?? transferRef // the cached per-commit bundle carries refs/kovo-bundle/<sha>
    lines.push(remoteInBundleFetchLine([`+${srcRef}:${transferRef}`, ...extraRefs.map((r) => `+${r}:${r}`)]))
  }
  lines.push(
    `remote_worktree add --quiet -B ${shellQuote(jobBranch)} "$WT" "$BASE_SHA"`,
    ...REMOTE_WORKTREE_DEPS_LINES,
    // Default base = the checkout commit, never the node's stale local `main`. An implement job's own command replaces it
    // with the commit its branch lands on (lib/landing-base.mts); $BASE_SHA stays the pull-back base.
    'export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"',
    // The same fresh host tsc seeds a gate gets, installed warm into "$WT/.kovo" (scripts/lib/remote-tsc-seed.mts).
    ...remoteJobSeedLines(tscSeedNames),
    ...envExports,
    ...(validBranch ? [`export KOVO_REMOTE_BRANCH=${shellQuote(validBranch)}`] : []),
    // BH7-08 process group; C29 S1: the local SIGTERM rescue signals the recorded CMD_PID, then pulls back a moved HEAD.
    ...job.lines,
    REMOTE_COMPILE_CACHE,
    ...remoteProcessGroupRunLines(job.launch, REMOTE_CMD_PID_LINE),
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
    '  KEEP_OUT=1',
    // The kept-result marker (remote-tmp-gc `kept` state): GC and prune_stale_job_refs keep this dir and job branch.
    `  printf '%s\\n' ${shellQuote(`refs/heads/${jobBranch}`)} > "$REMOTE_TMP/${REMOTE_OUT_KEPT_FILE}"`,
    `  git -C "$REMOTE_REPO" update-ref ${shellQuote(outRef)} "$OUT_SHA"`,
    '  if git -C "$REMOTE_REPO" merge-base --is-ancestor "$BASE_SHA" "$OUT_SHA" 2>/dev/null; then',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" "^$BASE_SHA" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  else',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  fi',
    '  KEEP_TMP=1',
    `  rm -f "$REMOTE_TMP/${REMOTE_OUT_KEPT_FILE}"`,
    '  KEEP_OUT=0', // out.bundle now carries the commits; REMOTE_TMP stays until the local pull-back confirms
    // Leading newline: a job whose last stderr write lacked a trailing \n must not glue the marker onto it.
    `  printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_SHA_MARKER)} "$OUT_SHA" >&2`,
    'fi',
    'exit "$cmd_rc"',
  )
  return lines.join('\n')
}

/** `--extra-ref` value grammar: a branch / tag / full ref / sha (no option-like, `..`, `@{`, or trailing `/` / `.lock`). */
const EXTRA_REF_RE = /^(?!-)(?!.*\.\.)(?!.*@\{)(?!.*\/\/)(?!.*(?:\/|\.lock)$)[A-Za-z0-9._/@^~-]{1,200}$/

/** Validate `--extra-ref` / DAG `"extraRef"` (one ref or a list) into a de-duplicated ref list. */
export function normalizeExtraRefs(value, ErrorClass = PoolConfigError) {
  const list = Array.isArray(value) ? value : [value]
  for (const ref of list) {
    if (typeof ref !== 'string' || !EXTRA_REF_RE.test(ref)) throw new ErrorClass(`invalid extra ref ${JSON.stringify(ref)}`)
  }
  return [...new Set(list)]
}

/** Per-run transfer refs carrying `--extra-ref` commits through in.bundle (deleted by the remote cleanup trap). */
function extraTransferRefs(runId, count) {
  return Array.from({ length: count }, (_, i) => `refs/kovo-transfer/${runId}-x${i}`)
}

/** Shipped-bundle cache telemetry line (hit / created / per_run + evicted cached bundles); empty when nothing shipped. */
function bundleCacheLine(host, shipped) {
  const c = shipped.bundleCache
  if (!c) return ''
  return `[pool-scheduler] bundle cache @${host}: status=${c.status} mode=${shipped.bundleMode} pruned=[${c.pruned.join(',')}]\n`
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
  extraShas = [],
}) {
  const needSha = !preflight.hasSha
  const needBase = Boolean(baseSha && baseSha !== sha && !preflight.hasBase)
  // --extra-ref commits always ride the bundle: the remote preflight only probes the base sha.
  if (!needSha && !needBase && !extraShas.length) return { hasBundle: false, hasBaseRef: false, bundleMode: 'none', extraRefCount: 0 }

  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const bundlePath = join(localTmp, 'in.bundle')
  const createdRefs = []
  try {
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

    // Extra commits in the checkout's history arrive with it. Those in the prerequisite are already on the node.
    const shipShas = []
    for (const x of new Set(extraShas)) {
      if ((await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', x, sha], { env })).code === 0) continue
      const onRemote = prereq && (await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', x, prereq], { env })).code === 0
      if (!onRemote) shipShas.push(x)
    }
    if (!needSha && !needBase && !shipShas.length)
      return { hasBundle: false, hasBaseRef: false, bundleMode: 'none', extraRefCount: 0 }
    const extraRefs = extraTransferRefs(runId, shipShas.length)
    for (const [i, ref] of extraRefs.entries()) {
      const ux = await execCmd('git', ['-C', repoDir, 'update-ref', ref, shipShas[i]], { env })
      if (ux.code !== 0) return { error: 'bundle_failed', detail: ux.stderr || ux.error }
      createdRefs.push(ref)
    }
    // Cache bundles keyed by checkout commit and prerequisite. Independent base or extra refs need a per-run bundle.
    let shipPath = bundlePath
    let bundleSrcRef = transferRef
    // Cache telemetry for the run result + stderr: hit/miss and the cached bundles evicted by the retention bound.
    let bundleCache = { status: 'per_run', pruned: [] }
    if (!includeBaseRef && !extraRefs.length) {
      const cached = await ensureCachedGitBundle(repoDir, sha, { prereq, exec: execCmd, env })
      if (cached.kind === 'failed') return { error: 'bundle_failed', detail: cached.detail }
      ;[shipPath, bundleSrcRef] = [cached.path, cached.ref]
      bundleCache = { status: cached.created ? 'created' : 'hit', pruned: [...cached.pruned] }
    } else {
      const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
      if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
      createdRefs.push(transferRef)
      const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
      if (prereq) bundleArgs.push(`^${prereq}`)
      bundleArgs.push(transferRef, ...extraRefs)
      if (includeBaseRef) bundleArgs.push(baseTransferRef)
      const bRes = await execCmd('git', bundleArgs, { env })
      if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }
    }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const scpRes = await execCmd(
      scpBin,
      ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', shipPath, `${host}:${preflight.remoteTmp}/in.bundle`],
      { env },
    )
    if (scpRes.code !== 0) return { error: 'scp_failed', detail: scpRes.stderr || scpRes.error }
    const bundleMode = prereq ? 'incremental' : 'full'
    return { hasBundle: true, hasBaseRef: includeBaseRef, bundleMode, bundleCache, extraRefCount: extraRefs.length, bundleSrcRef }
  } finally {
    for (const ref of createdRefs) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', ref], { env })
    }
  }
}

/**
 * Ship a candidate commit to a remote host via git bundle + scp, run worker-gate in an isolated
 * remote worktree under remoteRepoDir (default ~/guardian-lab/repo), and fail closed on a gate verdict.
 * Every outcome without one (SSH unreachable, remote repo missing, bundle / scp fault, worker-gate exit 75
 * INFRA_FAULT, a killed / unspawnable ssh run) is exitCode 75 + fallbackLocal (merge-infra-verdict gateVerdict):
 * the caller runs the gate elsewhere, never blames the branch.
 * Its short ssh / scp traffic rides the shared per-host ControlMaster (gate-ssh-mux.mts); the gate run's own long
 * session opens its own connection (MaxSessions, see gate-ssh-mux.mts).
 */
export async function runRemoteGate(args = {}) {
  const deps = withSharedSshMux(args.deps ?? {}, args.env ?? process.env, args.stderr ?? process.stderr, 'remote gate')
  return runRemoteGateOverMux({ ...args, deps })
}

/** `deps` whose execFile (scp / short ssh) and sshExec ride the shared per-host mux; streaming sessions stay off it. */
function withSharedSshMux(deps, env, stderr, what) {
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const mux = sharedSshMux(env)
  stderr?.write?.(`[pool-scheduler] ${what} ${sshMuxLine(mux)}\n`)
  const sshOpts = sshMuxOpts(mux)
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin, sshOpts }))
  // A muxed ssh / scp may start a fresh ControlPersist master that inherits its pipes: settle on exit, not on close.
  const muxed = (cmd, args, o) => (cmd === sshBin || cmd === scpBin ? execFileExitSettled : execFilePromise)(cmd, args, o)
  const execFile = wrapSshMux(mux, { sshBin, scpBin }, deps.execFile ?? muxed)
  return { ...deps, sshBin, scpBin, execFile, sshExec: sshProbe }
}

async function runRemoteGateOverMux({
  host,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  sha,
  baseSha,
  baseRef = 'main',
  gateCmd = DEFAULT_GATE_CMD,
  shardFilesFrom = null,
  forceFullGate = false,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  nodeName,
  gateRole = null,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  // A reduced gate's test list (merge-batch-shard-files.mts): checked before any ssh, shipped as a file below.
  const shardFiles = shardFilesFrom ? readShardFilesList(shardFilesFrom) : null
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
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const seedIo = { host, remoteTmp: preflight.remoteTmp, localTmp, connectSec, scpBin, execCmd, env }
    const remoteList = `${preflight.remoteTmp}/${SHARD_FILES_LIST_NAME}`
    const scpOpts = ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--']
    // Three independent uploads into the run's own remote temp dir (distinct names; the preflight created it): in
    // parallel over the shared mux. Only a typechecking shard (worker-gate --shard 0/K or 1/K without the tests role,
    // or unsharded) warms tsc: test-only shards get no seeds.
    const [shipped, seeds, listed] = await Promise.all([
      prepareAndShipBundle({ host, repoDir, sha: targetSha, baseSha, preflight, runId, localTmp, sshTimeoutMs, scpBin, execCmd, env }),
      gateCmdTypechecks(gateCmd) ? shipTscSeeds(seedIo) : { shipped: [], notes: ['test_only_shard'] },
      shardFiles ? execCmd(scpBin, [...scpOpts, shardFilesFrom, `${host}:${remoteList}`], { env }) : null,
    ])
    const noVerdict = (reason, error) => ({
      ok: false,
      exitCode: INFRA_FAULT_EXIT,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason,
      error,
      ...(shipped.bundleMode ? { bundleMode: shipped.bundleMode } : {}),
      ...(shipped.bundleCache ? { bundleCache: shipped.bundleCache } : {}),
    })
    // The gate never ran: a local bundle / scp fault is no verdict on the branch.
    if (shipped.error) return noVerdict(shipped.error, shipped.detail)
    stderr?.write?.(bundleCacheLine(host, shipped))
    stderr?.write?.(`[pool-scheduler] remote gate tsc seeds: shipped=[${seeds.shipped}] skipped=[${seeds.notes}]\n`)
    // Only the typechecking role consults / records the check memo (scripts/lib/gate-check-memo.sh).
    const memoShipped = gateCmdTypechecks(gateCmd) ? remoteGateMemoEntries(repoDir, targetSha, env) : []
    stderr?.write?.(`[pool-scheduler] remote gate check memo: shipped=${memoShipped.length}\n`)
    const say = (l) => stderr?.write?.(`[pool-scheduler] ${l}\n`)
    const gateUnit = gateRole === null ? null : openRemoteGateUnit({ role: gateRole, runId, repoDir, targetSha, env, log: say })
    if (listed) {
      const why = String(listed.stderr || listed.error || `exit ${listed.code}`).trim()
      if (listed.code !== 0) return noVerdict('shard_files_scp_failed', why)
      stderr?.write?.(`[pool-scheduler] remote gate shard files: ${shardFiles.length} tests -> ${remoteList}\n`)
    }
    const gateScript = buildRemoteGateScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      sha: targetSha,
      baseSha,
      baseRef,
      gateCmd: shardFiles ? shardFilesGateCmd(gateCmd, remoteList) : gateCmd,
      forceFullGate,
      hasBundle: shipped.hasBundle,
      hasBaseRef: shipped.hasBaseRef,
      bundleSrcRef: shipped.bundleSrcRef ?? null,
      nodeName: target.nodeName,
      layout: target.layout,
      tscSeedNames: seeds.shipped,
      gateMemoEntries: memoShipped,
      gateUnit,
    })
    let tscOut = false
    let cleanupFailed = false
    const memoPulled = { installed: 0, rejected: [] }
    let setupFault = null
    const onStderrLine = (line) => {
      if (line.startsWith(REMOTE_WORKTREE_CLEANUP_FAILED)) cleanupFailed = true
      setupFault ??= remoteGateSetupFault(line, runId, host)
      if (gateUnit?.take(line)) return true
      const memo = takeRemoteGateMemoLine(line, env)
      if (memo === 'installed') memoPulled.installed++
      else if (memo !== null) memoPulled.rejected.push(memo)
      return memo !== null || (line.startsWith(REMOTE_TSC_OUT_MARKER) && (tscOut = true))
    }
    cleanRemoteTmp = false
    const ceiling = armRemoteGateCeiling({ ...rmIo, say: (l) => stderr?.write?.(`${l}\n`) })
    const onCancel = () => ceiling.cancel()
    deps.signalTarget?.on('SIGTERM', onCancel)
    deps.signalTarget?.on('SIGINT', onCancel)
    let runRes, ceilingVerdict
    try {
      // The script rides ssh stdin (`sh -s`): its size never reaches an argv string (MAX_ARG_STRLEN / E2BIG).
      runRes = await streamCmd(
        sshBin,
        ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, 'sh -s'],
        { env, stdout, stderr, onStderrLine, input: gateScript, onSpawn: (child) => ceiling.attach(child) },
      )
    } finally {
      try {
        ceilingVerdict = await ceiling.settle()
      } finally {
        deps.signalTarget?.removeListener('SIGTERM', onCancel)
        deps.signalTarget?.removeListener('SIGINT', onCancel)
      }
    }
    const memoWhy = memoPulled.rejected.length ? ` rejected=[${memoPulled.rejected}]` : ''
    stderr?.write?.(`[pool-scheduler] remote gate check memo: pulled=${memoPulled.installed}${memoWhy}\n`)
    if (gateUnit) say(gateUnit.settle(ceilingVerdict ? null : runRes.code)) // signs pulled PASSes of an exit-0 gate only
    if (!ceilingVerdict && tscOut && runRes.code === 0 && !cleanupFailed) {
      cleanRemoteTmp = true
      const seeds = await pullBackTscSeed(seedIo, targetSha, baseRef)
      for (const [slot, seed] of Object.entries(seeds)) {
        const why = seed.reason ? ` reason=${seed.reason}` : ''
        stderr?.write?.(`[pool-scheduler] remote gate ${slot} tsc buildinfo: promoted=${seed.promoted}${why} file=${seed.file}\n`)
      }
    }
    // Only a gate that ran and exited is a verdict (fail closed on it); worker-gate exit 75 (INFRA_FAULT), a
    // killed ssh run (128 + n, 255), an unspawnable ssh or the wall-clock ceiling is no verdict -> 75, run it elsewhere.
    // A setup-phase fault (REMOTE_GATE_SETUP_FAULT) is no verdict whatever status the script exited with.
    // remote-gate transports ANY `--gate-cmd` (worker-gate, prove-flip, the pre-enqueue tree CLI): it relays the rc and
    // classifies only transport faults (exitFault); each caller reads the relayed rc through its own gate's verdict exits.
    const verdict = ceilingVerdict ?? setupFault ?? (runRes.code === null
      ? inconclusive('spawn', `remote gate @${host}: ssh spawn failed (${runRes.error ?? 'unknown'})`)
      : exitFault(runRes.code, `remote gate @${host}`) ?? conclusive(runRes.code))
    return foldInfraVerdict(verdict, {
      inconclusive: (fault, detail) => noVerdict(`gate_infra_${fault}`, detail),
      conclusive: (code) => ({
        ok: code === 0,
        exitCode: code,
        host,
        sha: targetSha,
        ...(baseSha ? { baseSha } : {}),
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: code === 0 ? 'pass' : 'gate_failed',
        bundleMode: shipped.bundleMode,
        ...(shipped.bundleCache ? { bundleCache: shipped.bundleCache } : {}),
        ...(code === 0 ? {} : { error: runRes.error }),
      }),
    })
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
/**
 * Exit of a run whose commits stayed on the node (REMOTE_JOB_KEPT / REMOTE_BUNDLE_KEPT): the job's own read-back
 * status when it named one, else `stranded` (gateVerdict: no verdict, never retried; 75 would re-run the job).
 */
const keptResultExit = (fail) =>
  remoteJobEndExit(fail && fail.exitCode !== INFRA_FAULT_EXIT ? { kind: 'status', code: fail.exitCode } : { kind: 'stranded' })

export async function runRemoteJob({
  host,
  cmd,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  baseRef = 'HEAD',
  extraRefs = [],
  attach = [],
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
  // `~/<name>` of an external `--repo` job -> the node's declared `externalRepos[<name>]` (pool-remote-worktree).
  const node = { host, nodeName: nodeName ?? null }
  const mirrorDir = resolveExternalMirrorDir(loadPool({ env, includeBrokerNodes: true }), node, remoteRepoDir)
  const target = resolveRemoteTarget({ ...node, remoteRepoDir: mirrorDir, env, loadPool })
  const targetRepoDir = target.repoDir
  // A job in another checkout (an external mirror) reaches guardian scripts through the node's own checkout.
  const guardianDir = resolveRemoteTarget({ ...node, remoteRepoDir: null, env, loadPool }).repoDir
  const guardianRepoDir = remoteRepoDir && targetRepoDir !== guardianDir ? guardianDir : null
  const destBranch = branch
    ? validateBranchName(branch)
    : validateBranchName(`kovo-remote/${String(jobName).replace(/[^A-Za-z0-9._-]/g, '_') || 'job'}`)

  const muxDeps = withSharedSshMux(deps, env, stderr, 'remote job')
  const execCmd = muxDeps.execFile
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const { sshBin, scpBin, sshExec: sshProbe } = muxDeps

  const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${baseRef}^{commit}`], { env })
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve base commit for ${baseRef} in ${repoDir}`)
  }
  const baseSha = validateSha(rev.stdout.trim(), 'baseSha')
  const extra = []
  for (const ref of normalizeExtraRefs(extraRefs)) {
    const r = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${ref}^{commit}`], { env })
    if (r.code !== 0 || !r.stdout.trim()) throw new PoolConfigError(`cannot resolve --extra-ref ${ref} in ${repoDir}`)
    extra.push({ ref, sha: validateSha(r.stdout.trim(), 'extraRef') })
  }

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
  const say = (l) => stderr?.write?.(`${l}\n`)
  const rescue = sshRemoteRescue(REMOTE_RESCUE_KIT, { host, sshTimeoutMs, sshBin, execCmd, env, say, graceMs: deps.rescueGraceMs })
  const unlisten = rescue.listen(deps.signalTarget)
  try {
    // The node answers again: collect any result an earlier run stranded on it (remote-stranded-bundles.mts).
    await recoverStrandedBundles({ host, repoDir, localTmp, sshTimeoutMs, sshBin, scpBin, execCmd, env, say })
    const seedIo = { host, remoteTmp: preflight.remoteTmp, localTmp, connectSec, scpBin, execCmd, env }
    // Bundle + tsc seeds ride in parallel over the shared mux; a missing seed is a cold typecheck, never a failed job.
    const [shipped, seeds] = await Promise.all([prepareAndShipBundle({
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
      extraShas: extra.map((x) => x.sha),
    }), shipTscSeeds(seedIo)])
    if (shipped.error) {
      return {
        ok: false,
        exitCode: REMOTE_UNREACHABLE_EXIT_CODE, // every ship error is transport: no job ran
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }
    stderr?.write?.(bundleCacheLine(host, shipped))
    say(`[pool-scheduler] remote job tsc seeds: shipped=[${seeds.shipped}] skipped=[${seeds.notes}]`)
    // --attach: read-only input files land in $REMOTE_TMP/attachments (removed with REMOTE_TMP by the cleanup trap).
    const attached = attach.length
      ? await shipAttachments({ host, remoteTmp: preflight.remoteTmp, files: attach, connectSec, sshBin, scpBin, env, execCmd })
      : null
    if (attached && !attached.ok) {
      const res = { ok: false, exitCode: REMOTE_UNREACHABLE_EXIT_CODE, host, baseSha, remoteRepoDir: targetRepoDir }
      return { ...res, fallbackLocal: true, reason: 'scp_failed', error: attached.detail }
    }

    const poolEnv = {
      KOVO_POOL_NODE: target.nodeName,
      KOVO_POOL_HOST: host,
      KOVO_POOL_JOB_KIND: jobKind,
      ...runTagEnv(env), // a babysitter's tag-scoped remote abort sweep must match this run's remote cells
      // `<ref>=<sha>` per --extra-ref: the commits are in the remote repo; the local ref names are not.
      ...(extra.length ? { KOVO_EXTRA_REFS: extra.map((x) => `${x.ref}=${x.sha}`).join(' ') } : {}),
      ...(attached ? { [ATTACHMENTS_DIR_ENV]: attached.dir } : {}), // worker-exec lists the shipped paths
    }
    const jobScript = buildRemoteJobScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      baseSha,
      branch: branch ?? undefined,
      cmd,
      hasBundle: shipped.hasBundle,
      extraRefCount: shipped.extraRefCount,
      bundleSrcRef: shipped.bundleSrcRef ?? null,
      poolEnv,
      layout: target.layout,
      guardianRepoDir,
      tscSeedNames: seeds.shipped,
    })
    let outSha = null
    let keptDir = null
    let started = false
    let cleanupFailed = false
    const tail = createStderrTail()
    const signalled = () => remoteJobExitCode(0, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE)
    if (rescue.signal) return { ok: false, exitCode: signalled(), host, baseSha, reason: 'job_failed' }
    cleanRemoteTmp = false
    const bootstrap = remoteJobBootstrap(preflight.remoteTmp, jobScript) // the script itself rides ssh stdin
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, bootstrap],
      {
        env,
        stdout,
        stderr,
        input: jobScript,
        // Own process group under a signal target: a run-batch group SIGTERM reaches only us, never the stream.
        detached: Boolean(deps.signalTarget),
        onSpawn: (child) => rescue.attach(child, preflight.remoteTmp),
        onStderrLine: (line) => {
          if (line.startsWith(REMOTE_OUT_SHA_MARKER)) {
            const cand = line.slice(REMOTE_OUT_SHA_MARKER.length).trim()
            if (GIT_SHA_RE.test(cand)) outSha = cand
            return true
          }
          if (line.startsWith(REMOTE_OUT_KEPT_MARKER)) return Boolean((keptDir = line.slice(REMOTE_OUT_KEPT_MARKER.length).trim()))
          if (line.startsWith(REMOTE_JOB_STARTED_MARKER)) return (started = true)
          if (line.startsWith(REMOTE_WORKTREE_CLEANUP_FAILED)) cleanupFailed = true
          tail.push(line)
          return false
        },
      },
    ).finally(() => rescue.settle())
    const base = { host, baseSha, remoteRepoDir: targetRepoDir, fallbackLocal: false, bundleMode: shipped.bundleMode }
    if (shipped.bundleCache) base.bundleCache = shipped.bundleCache
    // The job never launched (ssh spawn / connect / script delivery / setup fault): infra, retry elsewhere, never blame.
    const launch = remoteLaunchVerdict(runRes, started, `remote job @${host}`)
    if (launch.kind === 'inconclusive' && !rescue.signal) {
      say(formatRemoteLaunchFault(host, runRes, launch.detail, tail.text()))
      cleanRemoteTmp = !cleanupFailed
      const fault = { exitCode: remoteJobEndExit({ kind: 'not_run' }), fallbackLocal: true, reason: 'launch_failed', error: launch.detail }
      return { ...base, ok: false, ...fault }
    }
    // Post-start ssh 255 + the node fails a re-probe (preempted / unreachable): node_lost infra, never a job failure.
    const unresolved = started && !rescue.signal && !outSha && !keptDir // an announced result keeps its own recovery path
    const identityProbe = () => sshProbe(host, buildNodeIdentityProbeScript(preflight.remoteTmp), { sshTimeoutMs })
    const owner = await attributePostStartExit(runRes, unresolved, host, identityProbe, preflight.bootId)
    if (owner.kind === 'node_lost') {
      say(`[pool-scheduler] REMOTE_NODE_LOST host=${host} exit=${owner.exitCode} detail="${owner.detail}"`)
      return { ...base, ok: false, exitCode: owner.exitCode, fallbackLocal: true, reason: 'node_lost', error: owner.detail }
    }
    // C29 S1: a failed / timed-out run whose HEAD moved is still pulled back (never lose completed commits).
    const failed = runRes.code !== 0 || rescue.signal
    const fail = failed
      ? { ok: false, exitCode: remoteJobExitCode(runRes.code, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE), reason: 'job_failed' }
      : null
    if (!outSha && keptDir) { // finished commits never bundled: the remote kept them, never report a plain job failure
      say(`[pool-scheduler] REMOTE_JOB_KEPT ${host}:${keptDir} (out.bundle step failed; job branch kovo-job-${runId} kept)`)
      // `set -e`: the failed bundle step's rc replaced the job's own cmd_rc, so only a local rescue signal is a status.
      const exitCode = keptResultExit(rescue.signal ? fail : null)
      return { ...base, ok: false, exitCode, reason: 'out_bundle_failed', remoteKept: `${host}:${keptDir}` }
    }
    if (!outSha) return fail ? { ...base, ...fail, error: runRes.error ?? rescue.signal }
      : { ...base, ok: true, exitCode: 0, reason: 'pass' }

    // The remote trap already deleted the job's refs: out.bundle is the ONLY copy of its commits. Retry the
    // pull-back once; if it still fails, KEEP the remote dir and hand back its bundle path for manual recovery.
    const outBundle = join(localTmp, 'out.bundle')
    const remoteBundle = `${host}:${preflight.remoteTmp}/out.bundle`
    const outRef = `+refs/kovo-out/${runId}:refs/heads/${destBranch}`
    const scpArgs = ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', remoteBundle, outBundle]
    const fetchArgs = transientBundleFetchArgv(repoDir, outBundle, [outRef])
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
      // Collected automatically on this host's next successful preflight (remote-stranded-bundles.mts).
      recordStrandedBundle(env, { runId, host, remoteTmp: preflight.remoteTmp, branch: destBranch, repoDir, sha: outSha })
      const error = pull.res.stderr || pull.res.error
      return { ...base, ok: false, exitCode: keptResultExit(fail), reason: 'pull_bundle_failed', error, remoteBundle }
    }
    cleanRemoteTmp = !cleanupFailed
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
      [--min-headroom <ratio>] [--priority critical|high|normal|low|p0..p3]
  node scripts/pool-scheduler.mjs release --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs renew --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs gc [--node-name <name>] [--dry-run] [--json]
  node scripts/pool-scheduler.mjs remote-gate --host <host> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--sha <sha>] [--base-sha <sha>] [--base-ref <ref>] [--gate-cmd <cmd>] [--full]
      [--shard-files-from <file>] [--node-name <name>] [--gate-role pre-enqueue|speculative|merge|sweep] [--json]
      (--shard-files-from: scp the test list into the remote temp dir; the gate runs --shard 1/1 over it)
      (--gate-role: dispatch-ledger the run + the gate unit cache: KOVO_GATE_UNIT_CACHE=shadow, or enforce when this
       coordinator runs with KOVO_GATE_UNIT_CACHE=enforce; seed + pull)
  node scripts/pool-scheduler.mjs remote-exec --host <host> (--cmd <cmd> | --cmd-file <file>) [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--base-ref <ref>] [--extra-ref <ref>]... [--attach <file>]... [--job-name <name>] [--job-kind <kind>]
      [--node-name <name>] [--json]

Load-aware placement across the compute pool (KOVO_COMPUTE_POOL, else
\${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, else local + kovo-worker-1..3).
Job kinds: ${Object.keys(JOB_PROFILES).join(', ')}.
pick records a cross-process placement lease (leaseId) in \${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json
(KOVO_POOL_LEASES_PATH overrides, KOVO_POOL_LEASES_OFF=1 disables); the lease pid defaults to the caller (ppid).
Docker kinds need >= 25 GiB free disk + room under the container ceiling; status shows the Claude usage-quota tier.
gc prunes builder cache + orphan dev.kovo.lab=1 networks/volumes on idle nodes below 45 GiB free disk.
pick exit: 0 placed, ${WAIT_EXIT_CODE} wait (pool saturated / no eligible node / lease ledger unavailable), ${USAGE_EXIT_CODE} usage error.
renew (lease heartbeat for long jobs) exit: 0 renewed, ${WAIT_EXIT_CODE} lease gone (expired / released: re-place, never run lease-less).
remote-gate / remote-exec exit: 0 pass, ${REMOTE_UNREACHABLE_EXIT_CODE} transport / no job ran (retryable),
${RESULT_STRANDED_EXIT} job ran but its commits stayed on the node (never retry; recover them), else the job's own read-back status.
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
    extraRefs: [],
    attach: [],
    gateCmd: undefined,
    shardFilesFrom: undefined,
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
    priority: undefined,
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
    else if (flag === '--extra-ref') opts.extraRefs.push(...normalizeExtraRefs(take()))
    else if (flag === ATTACH_FLAG) opts.attach.push(resolve(take()))
    else if (flag === '--gate-cmd') opts.gateCmd = take()
    else if (flag === '--shard-files-from') opts.shardFilesFrom = take()
    else if (flag === '--cmd') opts.execCmd = take()
    // The command text from a local file: a large script never rides one argv string (MAX_ARG_STRLEN / E2BIG).
    else if (flag === '--cmd-file') opts.execCmd = readFileSync(take(), 'utf8')
    else if (flag === '--job-name') opts.jobName = take()
    else if (flag === '--job-kind') opts.jobKind = take()
    else if (flag === '--node-name') opts.nodeName = take()
    else if (flag === '--gate-role') {
      const v = take()
      if (!isGateUnitRole(v)) throw new PoolConfigError(`--gate-role must be pre-enqueue|speculative|merge|sweep (got "${v}")`)
      opts.gateRole = v
    }
    else if (flag === '--exclude-node') opts.excludeNode = take()
    else if (flag === '--require-cap') opts.requiredCap = assertNodeCapability(take(), PoolConfigError)
    else if (flag === '--min-headroom') {
      const v = take()
      if (!/^(?:0(?:\.\d{1,6})?|1(?:\.0{1,6})?)$/.test(v)) throw new PoolConfigError(`--min-headroom must be a ratio 0..1 (got "${v}")`)
      opts.minHeadroom = Number(v)
    }
    else if (flag === '--priority') opts.priority = pickLane(take())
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
  if (opts.priority !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--priority applies to pick only')
  if (opts.gateRole !== undefined && opts.cmd !== 'remote-gate') throw new PoolConfigError('--gate-role applies to remote-gate only')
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
    if (!opts.execCmd || !opts.execCmd.trim()) throw new PoolConfigError('remote-exec requires --cmd <shell command> or --cmd-file <file>')
    if (opts.remoteRepoDir) validateRemoteRepoDir(opts.remoteRepoDir)
    if (opts.branch) validateBranchName(opts.branch)
    if (opts.jobKind) resolveProfile(opts.jobKind)
  } else if (opts.extraRefs.length) throw new PoolConfigError('--extra-ref applies to remote-exec only')
  if (opts.attach.length && opts.cmd !== 'remote-exec') throw new PoolConfigError(`${ATTACH_FLAG} applies to remote-exec only`)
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
export function formatStatus(state, inflightByNode = {}, { lastPlacedAt = {}, activeLeases, gateDemand = null } = {}) {
  const head = ['NODE', 'STATE', 'LOAD1/5', 'CORES', 'FREE_RAM', 'HEADROOM', 'HEAVY', 'PSI', 'DISK', 'CTRS', 'CAPS']
  const rows = state.nodes.map((n) => {
    if (!n.online) return [n.name, `offline(${n.offlineReason ?? '?'})`, ...Array(head.length - 2).fill('-')]
    const h = computeHeadroom(n, inflightByNode[n.name])
    const caps = nodeCapabilities(n).join(',') || '-'
    return [
      n.name,
      n.interactive ? 'online(interactive)' : 'online(headless)',
      `${n.load1.toFixed(2)}/${n.load5.toFixed(2)}${h.cpuBusyCores == null ? '' : ` busy ${h.cpuBusyCores}c`}`,
      String(n.nproc),
      `${(n.memAvailKb / KB_PER_GB).toFixed(1)}/${(n.memTotalKb / KB_PER_GB).toFixed(1)}G`,
      `${pct(h.effectiveFreeRatio)} (cpu ${pct(h.freeCpuRatio)} ram ${pct(h.freeRamRatio)})`,
      `${n.heavyProcs ? `${n.heavyProcs.total} (${h.heavyBurstCores}c)` : '-'}${n.benchmarkProcs > 0 ? ` +${n.benchmarkProcs}bench` : ''}`,
      `cpu ${psi(n.pressure?.cpu?.peak)} mem ${psi(n.pressure?.memory?.peak)} io ${psi(n.pressure?.io?.peak)}`,
      Number.isFinite(n.diskAvailGb) ? `${Math.round(n.diskAvailGb)}G` : '-',
      ctrs(n),
      caps,
    ]
  })
  const widths = head.map((h, c) => Math.max(h.length, ...rows.map((r) => r[c].length)))
  const fmt = (r) => r.map((cell, c) => cell.padEnd(widths[c])).join('  ').trimEnd()
  const leaseLine = activeLeases == null ? [] : [`active cross-process leases: ${activeLeases}`]
  const out = [fmt(head), ...rows.map(fmt), ...leaseLine, formatGateDemandStatus(gateDemand), '', 'next placement per job kind:']
  for (const kind of Object.keys(JOB_PROFILES)) {
    const d = selectNode(state, kind, inflightByNode, { lastPlacedAt, gateDemand })
    out.push(`  ${kind.padEnd(14)} ${d.action === 'place' ? `${d.node} (headroom ${pct(d.effectiveFreeRatio)})` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}`}`)
  }
  return `${out.join('\n')}\n`
}

/** Live cross-process leases folded into inflightByNode (empty when disabled or the ledger is unreadable). */
function readLeaseView() {
  if (leasesDisabled()) return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {}, leases: [], gateDemand: null }
  try {
    const { leases, lastPlacedAt, gateDemand } = readLeaseSnapshot()
    return { inflightByNode: leaseInflight(leases, Date.now()), activeLeases: leases.length, lastPlacedAt, leases, gateDemand }
  } catch (err) {
    process.stderr.write(`[pool-scheduler] warn: pool-leases unreadable (${err?.message ?? err}); status ignores leases\n`)
    return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {}, leases: [], gateDemand: null }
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
  const env = leaseOpts.env ?? process.env
  const priority = pickLane(opts.priority, env) // fleet lane: --priority, else KOVO_JOB_PRIORITY, else normal
  const floor = { priority, ...(opts.minHeadroom === undefined ? {} : { minHeadroom: opts.minHeadroom }) }
  const prof = resolveProfile(job)
  const is = (n, x) => n.name === x || n.host === x || (x === 'local' && n.local)
  const all = Array.isArray(state) ? state : state?.nodes ?? []
  // A gate class skips quarantined and drained hosts (lib/gate-worker-health.mts), before any pin. gateDisabled nodes
  // stay visible so selectNode refuses them (`node_gate_disabled`, permanent: pollers stop) instead of waiting.
  const eligible = gateHostNodes(all, prof, env)
  const nodes = all.filter((n) => eligible.includes(n) || n.gateDisabled === true)
    .filter((n) => (!nodeName || is(n, nodeName)) && !(excludeNode && is(n, excludeNode)))
  const now = leaseOpts.now ?? Date.now()
  let seen = []
  const workloadClass = prof.workloadClass ?? 'worker'
  // The nodes that can ever take this pick: a gate class drops gateDisabled nodes, unless they are all it can reach
  // (then selectNode refuses it, permanent). One set feeds the P0 yield, selection and the critical waiter post, so a
  // yielding gate pick waits (`priority_yield`) instead of being refused by the gateDisabled node left over.
  const gateTakers = nodes.filter((n) => n.gateDisabled !== true)
  const takers = workloadClass === 'worker' ? nodes : gateTakers
  const candidates = takers.length > 0 ? takers : nodes
  // P0 yield (lib/pool-scheduler-priority.mts): a non-critical check gives up the nodes a critical waiter is posted on.
  const ownerPid = leasePid ?? process.ppid
  const board = leaseOpts.board ?? priorityBoard(env)
  const contest = yieldToCritical(job, priority, candidates.map((n) => n.name), boardWaiters(board, job), ownerPid)
  const open = contest.kind === 'yield' ? candidates.filter((n) => !contest.nodes.has(n.name)) : candidates
  const behind = contest.kind === 'yield' ? `${contest.by.job}:critical` : null
  const yielded = open.length === 0 && behind
    ? { action: 'wait', reason: PRIORITY_YIELD_REASON, behind, bestHeadroom: null, bestNode: null, rejected: [] }
    : null
  // PREENQUEUE-GATE-RESERVE a: a pre-enqueue check (`yieldsGateNodes`) borrows live gate cores only while no merge gate
  // waits; every other class keeps the reservation (lib/pool-gate-reserve-demand.mts).
  const yieldsGateNodes = prof.yieldsGateNodes === true
  let reserveDemandLine = null
  const select = ({ lastPlacedAt, leases, gateDemand }) => {
    seen = leases
    if (yielded) return yielded
    const view = gateReserveInflight(leaseInflight(leases, now), { job, workloadClass, yieldsGateNodes, gateDemand, nodes: all, env })
    reserveDemandLine = view.line
    return selectNode(withContainerReservations(open, leases, now), job, view.inflight,
      { lastPlacedAt, requiredCap, gateDemand, ...floor })
  }
  // Gate demand needs a remote this gate could drain to (pool-headroom `gateDemandRemotes`, shared with the sharded
  // gate); else the pause renews and never lifts.
  const trackGateDemand = job === 'merge-gate' && gateDemandRemotes(partitionByCapability(gateTakers, requiredCap).capable).length > 0
  const lease = dryRun || noLease
    ? null
    : () => ({
      jobKind: job, pid: leasePid ?? process.ppid, ttlMs: leaseTtlMs(job),
      cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers,
    })
  const fileOff = !leaseOpts.store && (leaseOpts.path ? false : leasesDisabled(leaseOpts.env ?? process.env))
  const store = leaseOpts.store ?? (fileOff ? (memoryLeaseStore ??= createMemoryLeaseStore()) : undefined)
  try {
    const res = transactPlacement({ select, lease, jobKind: job, journal: !dryRun, trackGateDemand, ...leaseOpts,
      ...(store ? { store } : {}), now })
    const scoreLines = [...formatPlaceScores(res.decision, job), ...formatGateRank(res.decision, job)]
    // Live CPU-pressure rank term per candidate (lib/pool-cpu-pressure-rank.mts); null on an unpressured fleet.
    const cpuRank = formatCpuPressureRank(job, open, res.decision)
    if (cpuRank) scoreLines.push(cpuRank)
    // c89 E3 counters (pool-admission-order): every gate-class pick reports static-check/merge-gate overlap.
    if (workloadClass !== 'worker') {
      const counters = placementTelemetry(res.decision, workloadClass, seen)
      scoreLines.push(formatPlacementTelemetry(job, workloadClass, counters))
    }
    // GATE-SLO-TAIL b: lower-class picks report the live merge-gate core reservation they met (pool-gate-core-reserve).
    const gateCores = formatGateCoreReserve(job, workloadClass, res.decision)
    if (gateCores) scoreLines.push(gateCores)
    if (reserveDemandLine) scoreLines.push(reserveDemandLine)
    if (yielded) scoreLines.push(`POOL_PRIORITY_YIELD job=${job} priority=${priority} behind=${yielded.behind}`)
    // A waiter is posted only on nodes that can ever take it: a gateDisabled node refuses a gate class permanently.
    if (priority === 'critical' && !dryRun) postCriticalWait(board, { job, ownerPid, decision: res.decision, nodes: takers, now })
    for (const line of scoreLines) process.stderr.write(`[pool-scheduler] ${line}\n`)
    return res
  } catch (err) {
    if (!isLedgerUnavailable(err)) throw err
    process.stderr.write(`[pool-scheduler] POOL_LEASE_UNAVAILABLE job=${job} (${err.code}: ${err.message}); not placing\n`)
    const decision = { action: 'wait', reason: 'lease_ledger_unavailable', bestHeadroom: null, bestNode: null, rejected: [] }
    if (!dryRun) appendPoolEvent({ type: 'wait', jobKind: job }, { env: leaseOpts.env ?? process.env })
    return { decision, lease: null, activeLeases: 0 }
  }
}

/** A pick's fleet lane (pool-scheduler-priority `placementLane`); an unknown value is a usage error. */
function pickLane(raw, env) {
  try {
    return placementLane(raw, env)
  } catch (err) {
    throw new PoolConfigError(`--priority / KOVO_JOB_PRIORITY: ${err.message}`)
  }
}

/** The CLI: `node scripts/pool-scheduler.mjs <argv>` resolves to this exit code; output goes to `io`. */
export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  const { stdout, stderr } = io
  let opts
  let nodes
  try {
    opts = parseCliArgs(argv)
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    if (opts.cmd === 'status' || opts.cmd === 'pick' || opts.cmd === 'gc') {
      nodes = loadPoolConfig()
    }
  } catch (err) {
    if (err instanceof PoolConfigError) {
      stderr.write(`[pool-scheduler] error: ${err.message}\n\n${USAGE}`)
      return USAGE_EXIT_CODE
    }
    throw err
  }
  if (opts.cmd === 'remote-gate') {
    // A remote-gate that throws (bad config, unresolvable commit) ran no gate: exit 75 so merge-batch runs it elsewhere.
    const res = await runRemoteGate({
      host: opts.host,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      sha: opts.sha,
      baseSha: opts.baseSha,
      baseRef: opts.baseRef,
      gateCmd: opts.gateCmd,
      shardFilesFrom: opts.shardFilesFrom ?? null,
      forceFullGate: opts.forceFullGate,
      sshTimeoutMs: opts.sshTimeoutMs,
      nodeName: opts.nodeName,
      gateRole: opts.gateRole ?? null,
      stdout: opts.json ? stderr : stdout,
      stderr,
      deps: { signalTarget: process },
    }).then((r) => {
      // Circuit breaker evidence (lib/gate-worker-health.mts): a passing verdict or a host-faulting no-verdict exit,
      // for every gate role (merge-batch, pre-enqueue, post-job); a throw is ours.
      try {
        recordGateHostOutcome(r, opts.nodeName ?? opts.host)
      } catch (err) {
        stderr.write(`[pool-scheduler] GATE_HEALTH_RECORD_FAILED host=${opts.host} (${err?.message ?? err})\n`)
      }
      return r
    }, (err) => ({
      ok: false, exitCode: INFRA_FAULT_EXIT, fallbackLocal: true, reason: 'gate_infra_setup', error: String(err?.message ?? err),
    }))
    // Every no-verdict exit names its reason + error on stderr (with or without --json): merge-batch's
    // MERGE_INFRA_FAULT detail carries this line, never a bare "exit 75".
    if (res.fallbackLocal) {
      const error = String(res.error ?? '-').split('\n').map((l) => l.trim()).filter(Boolean).join(' | ') || '-'
      const line = `no verdict @${opts.host} reason=${res.reason} error=${error} (exit ${res.exitCode})`
      stderr.write(`[pool-scheduler] remote-gate: ${line}\n`)
    }
    if (opts.json) stdout.write(`${JSON.stringify(res)}\n`)
    return res.exitCode
  }
  if (opts.cmd === 'remote-exec') {
    const res = await runRemoteJob({
      host: opts.host,
      cmd: opts.execCmd,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      baseRef: opts.baseRef,
      extraRefs: opts.extraRefs,
      attach: opts.attach,
      jobName: opts.jobName,
      jobKind: opts.jobKind,
      nodeName: opts.nodeName,
      sshTimeoutMs: opts.sshTimeoutMs,
      stdout: opts.json ? stderr : stdout,
      stderr,
      deps: { signalTarget: process }, // SIGTERM -> remote rescue grace + pull-back (C29 S1)
    })
    if (opts.json) stdout.write(`${JSON.stringify(res)}\n`)
    return res.exitCode
  }
  if (opts.cmd === 'renew') {
    const renewed = renewPlacementLease(opts.leaseId)
    const text = opts.json ? JSON.stringify({ leaseId: opts.leaseId, renewed: !!renewed }) : renewed ? 'renewed' : 'not_found'
    stdout.write(`${text}\n`)
    return renewed ? 0 : WAIT_EXIT_CODE
  }
  if (opts.cmd === 'release') {
    const released = releasePlacementLease(opts.leaseId)
    const text = opts.json ? JSON.stringify({ leaseId: opts.leaseId, released }) : released ? 'released' : 'not_found'
    stdout.write(`${text}\n`)
    return 0
  }
  const state = await probePool({ nodes, sshTimeoutMs: opts.sshTimeoutMs })
  if (opts.cmd === 'gc') {
    const leases = leasesDisabled() ? [] : readLeaseSnapshot().leases
    const { gcPool } = await import('./lib/docker-node-gc.mjs') // `gc` subcommand only: outside the gate machinery closure
    const gc = await gcPool(state, leases, { exec: sshExec, dryRun: opts.dryRun, only: opts.nodeName })
    const line = (r) => `${r.node} ${r.action} ${r.reason}${r.result ? ` ok=${r.result.ok} after=${r.result.diskAfterGb ?? '-'}G` : ''}`
    stdout.write(opts.json ? `${JSON.stringify({ gc })}\n` : `${gc.map(line).join('\n')}\n`)
    return 0
  }
  if (opts.cmd === 'status') {
    const view = readLeaseView()
    const { inflightByNode, activeLeases, lastPlacedAt, gateDemand } = view
    state.nodes = withContainerReservations(state.nodes, view.leases, Date.now())
    const usageQuota = readUsageQuota()
    if (opts.json) {
      const recommend = (k) => [k, selectNode(state, k, inflightByNode, { lastPlacedAt, gateDemand })]
      const recommendations = Object.fromEntries(Object.keys(JOB_PROFILES).map(recommend))
      const withTier = state.nodes.map((n) => ({ ...n, usageQuotaTier: usageQuota.tier }))
      const nodesOut = withTier.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n, inflightByNode[n.name]) } : n))
      const floors = { minHeadroom: STANDARD_ADMISSION_RATIO, gateMinHeadroom: GATE_PRIORITY_ADMISSION_RATIO }
      const out = { probedAt: state.probedAt, ...floors, activeLeases, gateDemand, usageQuota, nodes: nodesOut, recommendations }
      stdout.write(`${JSON.stringify(out)}\n`)
    } else {
      stdout.write(formatStatus(state, inflightByNode, { lastPlacedAt, activeLeases, gateDemand }))
      stdout.write(`claude usage-quota tier: ${usageQuota.tier} (weekly ${usageQuota.weeklyPct ?? '-'}%, source ${usageQuota.source})\n`)
    }
    return 0
  }
  const { decision: d, lease } = pickWithLeases(state, opts)
  if (opts.json) stdout.write(`${JSON.stringify({ job: opts.job, ...d, ...(lease ? { leaseId: lease.id } : {}) })}\n`)
  else {
    const best = d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''
    stdout.write(d.action === 'place' ? `${d.node}\n` : `wait ${d.reason}${best}\n`)
  }
  return d.action === 'place' ? 0 : WAIT_EXIT_CODE
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  installHangupAsTerm() // remote-exec: SIGHUP runs the SIGTERM remote rescue instead of dying mid-job
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`[pool-scheduler] fatal: ${err?.stack ?? err} (no verdict; exit ${INFRA_FAULT_EXIT})\n`)
    process.exitCode = INFRA_FAULT_EXIT
  })
}
