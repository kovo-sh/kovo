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
 *    memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavy [diskKb containers rssKb [standing [scanLocks -1 [hasPodman [bench]]]]]]`
 *    (`heavy` = a bare total from legacy probes, or the per-kind `total:counts:cores` breakdown).
 *  - capabilities (CAPS: claude, codex, docker, kvm, podman): scripts/lib/pool-capabilities.mts. `codex` runs on attested
 *    nodes (CODEX-REMOTE-NODES): `local` or an attested remote node (`codexAttested`) advertises it when the codex CLI
 *    resolves where dispatch-codex spawns it. `kvm` = /dev/kvm R/W + the CPU's qemu-system-* on PATH.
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
 *        [--lease-pid <pid>] [--node-name <name>]... [--exclude-node <name>] [--require-cap <cap>]
 *        [--job-id <id>]            (shared by all picks of one job, whatever their wait: pool-events.mjs `jobId`)
 *        [--wait-id <id> [--wait-since <ms>] [--wait-asks first|more]]   (the job's wait across its picks: pool-critical-waiter.mts `JobWait`; a
 *                                   refusal answers `waitSince`, its first one, for the next pick)
 *        [--min-headroom <ratio>]   (admission floor override, 0..1; default: the job's admissionFloor tier)
 *   node scripts/pool-scheduler.mjs release --lease-id <id>
 *   node scripts/pool-scheduler.mjs renew --lease-id <id>   (exit 0 renewed, 3 lease gone)
 *     (exit 0 = placed, 3 = wait / no eligible node, 2 = usage error)
 *
 * Modules (this file stays the CLI and the one import surface; it re-exports every public symbol of these):
 *   lib/pool-node-probe.mts (telemetry), lib/pool-node-select.mts (placement), lib/pool-remote-script.mts (remote sh
 *   scripts), lib/pool-remote-ship.mts (bundle + ssh mux), lib/pool-remote-gate.mts and lib/pool-remote-job.mts (runs).
 *
 * Zero dependencies.
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  createMemoryLeaseStore,
  leasesDisabled,
  isLedgerUnavailable,
  journalWait,
  readLeaseSnapshot,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './lib/pool-leases.mjs'
import { formatPlaceScores } from './lib/pool-coordinator-reserve.mts'
import { formatCpuPressureRank } from './lib/pool-cpu-pressure-rank.mts'
import { formatGateRank } from './lib/pool-gate-rank.mts'
import { isGateUnitRole } from './lib/gate-unit-cache-store.mts'
import { NODE_NAME_RE, PoolConfigError, loadPoolConfig, validateRemoteRepoDir } from './lib/pool-registry.mts'
import { receivedJobCost } from './lib/pool-job-cost.mts'
import { JOB_PROFILES, leaseTtlMs } from './lib/pool-profiles.mjs'
import { readUsageQuota } from './lib/pool-disk-quota.mjs'
import {
  GATE_PRIORITY_ADMISSION_RATIO, STANDARD_ADMISSION_RATIO, computeHeadroom, gateDemandRemotes, leaseInflight,
} from './lib/pool-headroom.mjs'
import { GATE_HOST_UNHEALTHY_REASON, HELD_FOR_CRITICAL_REASON, withWithheldNodes } from './lib/pool-headroom-limits.mts'
import { formatGateDemandStatus } from './lib/pool-gate-demand.mts'
import { formatGateCoreReserve } from './lib/pool-gate-core-reserve.mts'
import { gateReserveInflight } from './lib/pool-gate-reserve-demand.mts'
import { formatPlacementTelemetry, placementTelemetry } from './lib/pool-admission-order.mts'
import { recordGateHostOutcome } from './lib/gate-worker-health.mts'
import { assertNodeCapability, nodeCapabilities, partitionByCapability } from './lib/pool-capabilities.mts'
import { PRIORITY_YIELD_REASON, placementLane, yieldToCritical } from './lib/pool-scheduler-priority.mts'
import { boardWaiters, postCriticalWait, postJobWait, priorityBoard, receivedJobWait, receivedPoolJobId } from './lib/pool-critical-waiter.mts'
import { INFRA_FAULT_EXIT, RESULT_STRANDED_EXIT } from './lib/merge-infra-verdict.mts'
import { ATTACH_FLAG } from './lib/dispatch-attachments.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
import { DEFAULT_SSH_TIMEOUT_MS, probePool, sshExec } from './lib/pool-node-probe.mts'
import { gateHostNodes, resolveProfile, selectNode } from './lib/pool-node-select.mts'
import { normalizeExtraRefs, validateBranchName, validateSha } from './lib/pool-remote-script.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE } from './lib/pool-remote-ship.mts'
import { runRemoteGate } from './lib/pool-remote-gate.mts'
import { runRemoteJob } from './lib/pool-remote-job.mts'
export { openCriticalWait } from './lib/pool-critical-waiter.mts'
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
export { REMOTE_PATH_PREFIX } from './lib/kovo-paths.mts'
/** Build stamp (one line, full commit sha the shared build/ was produced from); written by merge-stream / sync-remote-main. */
export { BUILD_SHA_STAMP } from './lib/remote-bundle-fetch.mts'
export { GATE_PRIORITY_ADMISSION_RATIO, STANDARD_ADMISSION_RATIO } from './lib/pool-headroom.mjs'
export {
  DEFAULT_SSH_TIMEOUT_MS, REMOTE_PROBE_SCRIPT, dockerSocketWritable, parseMeminfo, parseRemoteProbe,
} from './lib/pool-node-probe.mts'
export { probeLocal, probePool, probeRemote, sshExec } from './lib/pool-node-probe.mts'
export {
  GATE_PRIORITY_JOB_KINDS, admissionFloor, inflightLoad, resolveProfile, roleAdmittedNodes, selectNode,
} from './lib/pool-node-select.mts'
export {
  DEFAULT_GATE_CMD, DEFAULT_REMOTE_REPO_DIR, PRELUDE_POOL_ENV, REMOTE_COMPILE_CACHE, REMOTE_RESCUE_KIT,
} from './lib/pool-remote-script.mts'
export { buildRemoteGateScript, buildRemoteJobScript, buildRemotePreflightScript, parseRemotePreflight } from './lib/pool-remote-script.mts'
export { normalizeExtraRefs, remoteGateSlotLines, remotePathExpr, validateBranchName, validateSha } from './lib/pool-remote-script.mts'
export { REMOTE_UNREACHABLE_EXIT_CODE, SSH_KEEPALIVE_OPTS } from './lib/pool-remote-ship.mts'
export { runRemoteGate } from './lib/pool-remote-gate.mts'
export { runRemoteJob } from './lib/pool-remote-job.mts'

const KB_PER_GB = 1024 * 1024

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export const USAGE = `Usage:
  node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
  node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>] [--no-lease] [--dry-run]
      [--lease-pid <pid>] [--node-name <name>]... [--exclude-node <name>] [--require-cap <cap>]
      [--min-headroom <ratio>] [--priority critical|high|normal|low|p0..p3] [--job-id <id>]
      [--cores <n> --ram-gb <n>]
      [--wait-id <id> [--wait-since <ms>] [--wait-asks first|more]]
  node scripts/pool-scheduler.mjs release --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs renew --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs gc [--node-name <name>] [--dry-run] [--json]
  node scripts/pool-scheduler.mjs remote-gate --host <host> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--sha <sha>] [--base-sha <sha>] [--base-ref <ref>] [--gate-cmd <cmd>] [--full]
      [--shard-files-from <file>] [--node-name <name>] [--gate-role pre-enqueue|speculative|merge|sweep]
      [--test-only-shard] [--json]
      (--shard-files-from: scp the test list into the remote temp dir; the gate runs --shard 1/1 over it)
      (--gate-role: dispatch-ledger the run + the gate unit cache: KOVO_GATE_UNIT_CACHE=shadow, or enforce when this
       coordinator runs with KOVO_GATE_UNIT_CACHE=enforce; seed + pull)
      (--test-only-shard: a pre-enqueue gate cmd that a testsOnly node may take: test files, the plan or the checks step)
  node scripts/pool-scheduler.mjs remote-exec --host <host> (--cmd <cmd> | --cmd-file <file>) [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--base-ref <ref>] [--extra-ref <ref>]... [--attach <file>]... [--job-name <name>] [--job-kind <kind>]
      [--node-name <name>] [--json]

Load-aware placement across the compute pool (KOVO_COMPUTE_POOL, else
\${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, else local + kovo-worker-1..3).
Job kinds: ${Object.keys(JOB_PROFILES).join(', ')}.
pick records a cross-process placement lease (leaseId) in \${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json
(KOVO_POOL_LEASES_PATH overrides, KOVO_POOL_LEASES_OFF=1 disables); the lease pid defaults to the caller (ppid).
--cores / --ram-gb state this one job's cost instead of its kind's; such picks spread evenly over the nodes with room.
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
    testOnlyShard: false,
    execCmd: undefined,
    jobName: undefined,
    jobKind: undefined,
    nodeName: undefined,
    nodeNames: [],
    excludeNode: undefined,
    noLease: false,
    dryRun: false,
    leasePid: undefined,
    leaseId: undefined,
    requiredCap: undefined,
    minHeadroom: undefined,
    cores: undefined,
    ramGb: undefined,
    cost: undefined,
    priority: undefined,
    waitId: undefined,
    waitSince: undefined,
    waitAsks: undefined,
    jobId: undefined,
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
    else if (flag === '--test-only-shard') opts.testOnlyShard = true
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
    else if (flag === '--node-name') opts.nodeNames.push((opts.nodeName = take()))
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
    else if (flag === '--cores') opts.cores = take()
    else if (flag === '--ram-gb') opts.ramGb = take()
    else if (flag === '--priority') opts.priority = pickLane(take())
    else if (flag === '--wait-id') opts.waitId = take()
    else if (flag === '--wait-since') opts.waitSince = Number(take())
    else if (flag === '--wait-asks') opts.waitAsks = take()
    else if (flag === '--job-id') opts.jobId = take()
    else if (flag === '--ssh-timeout-ms') {
      const v = take()
      if (!/^[1-9]\d{2,5}$/.test(v)) throw new PoolConfigError(`--ssh-timeout-ms must be 100..999999 (got "${v}")`)
      opts.sshTimeoutMs = Number(v)
    } else if (!flag.startsWith('-') && !opts.cmd && CLI_CMDS.has(flag)) opts.cmd = flag
    else throw new PoolConfigError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument "${flag}"`)
  }
  if (opts.help) return opts
  if (!opts.cmd) throw new PoolConfigError('expected a command: status | pick | release | renew | gc | remote-gate | remote-exec')
  for (const n of [...opts.nodeNames, opts.excludeNode]) {
    if (n !== undefined && !NODE_NAME_RE.test(n)) throw new PoolConfigError(`invalid node name ${JSON.stringify(n)}`)
  }
  if (opts.minHeadroom !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--min-headroom applies to pick only')
  try {
    opts.cost = receivedJobCost(opts.cores, opts.ramGb)
  } catch (err) {
    throw new PoolConfigError(err.message)
  }
  if (opts.cost !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--cores / --ram-gb apply to pick only')
  if (opts.priority !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--priority applies to pick only')
  if (opts.jobId !== undefined && opts.cmd !== 'pick') throw new PoolConfigError('--job-id applies to pick only')
  try {
    receivedPoolJobId(opts.jobId)
  } catch (err) {
    throw new PoolConfigError(`--job-id: ${err.message}`)
  }
  if ((opts.waitId ?? opts.waitSince ?? opts.waitAsks) !== undefined) {
    if (opts.cmd !== 'pick') throw new PoolConfigError('--wait-id / --wait-since / --wait-asks apply to pick only')
    try {
      const { waitId: id, waitSince: since, waitAsks: asks, job } = opts
      // A job that runs already has no file on the board.
      opts.wait = receivedJobWait({ id, since, asks, job, pid: opts.leasePid ?? process.ppid, stands: asks !== 'more' })
    } catch (err) {
      throw new PoolConfigError(`--wait-id / --wait-since / --wait-asks: ${err.message}`)
    }
  }
  if (opts.gateRole !== undefined && opts.cmd !== 'remote-gate') throw new PoolConfigError('--gate-role applies to remote-gate only')
  if (opts.testOnlyShard && opts.gateRole !== 'pre-enqueue') throw new PoolConfigError('--test-only-shard applies to remote-gate --gate-role pre-enqueue only')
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
    const only = n.testsOnly ? ' (tests only)' : ''
    const tier = n.placementTier === undefined ? '' : ` tier ${n.placementTier}`
    if (!n.online) return [n.name, `offline(${n.offlineReason ?? '?'})${only}${tier}`, ...Array(head.length - 2).fill('-')]
    const h = computeHeadroom(n, inflightByNode[n.name])
    const caps = nodeCapabilities(n).join(',') || '-'
    return [
      n.name,
      `${n.testsOnly ? 'online(tests only)' : n.interactive ? 'online(interactive)' : 'online(headless)'}${tier}`,
      `${n.load1.toFixed(2)}/${n.load5.toFixed(2)}${h.cpuBusyCores == null ? '' : ` busy ${h.cpuBusyCores}c`}`,
      String(n.nproc),
      `${(n.memAvailKb / KB_PER_GB).toFixed(1)}/${(n.memTotalKb / KB_PER_GB).toFixed(1)}G`,
      `${pct(h.effectiveFreeRatio)} (cpu ${pct(h.freeCpuRatio)} ram ${pct(h.freeRamRatio)})`,
      `${n.heavyProcs ? `${n.heavyProcs.total} (${h.heavyBurstCores}c)` : '-'}${n.benchmarkProcs > 0 ? ` +${n.benchmarkProcs}bench` : ''}`
        + (n.scanLocks > 0 ? ` +${n.scanLocks}scan` : ''),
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
  const placeable = state.nodes.filter((n) => n.testsOnly !== true)
  for (const kind of Object.keys(JOB_PROFILES)) {
    const d = selectNode(placeable, kind, inflightByNode, { lastPlacedAt, gateDemand })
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
 * `--dry-run` / `--no-lease` select against leases without recording; `--node-name` pins the candidates to one node (given
 * several times: to those nodes, and the first of them in the order given that admits the job takes it) and
 * `--exclude-node` drops one (name or ssh host; bisect pins / sibling retries). `--min-headroom` replaces the job's
 * admission floor inside the same transaction (a pinned pick that only has to beat a caller-measured bar, e.g. the
 * post-job saturated fallback's dispatcher headroom). A disabled file ledger falls back to a
 * process-local memory store; a ledger I/O error (a coded fs / lock-busy error) is a `lease_ledger_unavailable` wait,
 * never a lease-less placement. Any other throw (a TypeError, an unknown job kind) is a bug: it propagates, so a
 * polling caller fails instead of waiting forever. `cost`: what this job costs instead of its kind's profile, for the fit
 * check and the lease (pool-job-cost). `alone`: only a node without any lease takes it, and none is placed beside it
 * while its lease lives (pool-headroom `held_alone`). `wait`: the job's wait across its picks (null: this is the only one).
 */
export function pickWithLeases(state, opts = {}, leaseOpts = {}) {
  const { job, dryRun = false, noLease = false, leasePid, nodeName, excludeNode, requiredCap, wait = null, jobId, cost } = opts
  const { alone = false } = opts
  const pins = opts.nodeNames ?? (nodeName ? [nodeName] : [])
  const env = leaseOpts.env ?? process.env
  const priority = pickLane(opts.priority, env) // fleet lane: --priority, else KOVO_JOB_PRIORITY, else normal
  const floor = { priority, ...(opts.minHeadroom === undefined ? {} : { minHeadroom: opts.minHeadroom }) }
  const prof = cost ? { ...resolveProfile(job), ...cost } : resolveProfile(job)
  const is = (n, x) => n.name === x || n.host === x || (x === 'local' && n.local)
  const all = Array.isArray(state) ? state : state?.nodes ?? []
  const workloadClass = prof.workloadClass ?? 'worker'
  // Only the merge-gate class is barred from a gateDisabled node (pool-profiles `partitionByNodeRole`).
  const barred = (n) => workloadClass === 'merge-gate' && n.gateDisabled === true
  // A gate class skips quarantined and drained hosts (lib/gate-worker-health.mts), before any pin. Barred nodes
  // stay visible so selectNode refuses them (`node_gate_disabled`, permanent: pollers stop) instead of waiting.
  const eligible = gateHostNodes(all, prof, env)
  const asked = all.filter((n) => (pins.length === 0 || pins.some((p) => is(n, p))) && !(excludeNode && is(n, excludeNode)))
  const nodes = asked.filter((n) => eligible.includes(n) || barred(n))
  const now = leaseOpts.now ?? Date.now()
  let seen = []
  // The nodes that can ever take this pick: the merge-gate class drops gateDisabled nodes, unless they are all it can reach
  // (then selectNode refuses it, permanent). One set feeds the P0 yield, selection and the critical waiter post, so a
  // yielding gate pick waits (`priority_yield`) instead of being refused by the gateDisabled node left over.
  const takers = nodes.filter((n) => !barred(n))
  const candidates = takers.length > 0 ? takers : nodes
  // P0 yield (lib/pool-scheduler-priority.mts): a non-critical check gives up the nodes a critical waiter is posted on.
  const ownerPid = leasePid ?? process.ppid
  const board = leaseOpts.board ?? priorityBoard(env)
  const contest = yieldToCritical(job, priority, candidates.map((n) => n.name), boardWaiters(board, job), ownerPid)
  const open = contest.kind === 'yield' ? candidates.filter((n) => !contest.nodes.has(n.name)) : candidates
  // Nodes the selection below never sees, for a reason that passes: a refusal names them (pool-headroom-limits.mts).
  const withheld = [
    ...asked.filter((n) => !nodes.includes(n)).map((n) => ({ node: n.name, reason: GATE_HOST_UNHEALTHY_REASON })),
    ...candidates.filter((n) => !open.includes(n)).map((n) => ({ node: n.name, reason: HELD_FOR_CRITICAL_REASON })),
  ]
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
    const view = gateReserveInflight(leaseInflight(leases, now), { job, workloadClass, yieldsGateNodes, gateDemand, env })
    reserveDemandLine = view.line
    const unheld = (cands) => (alone ? cands.filter((n) => !leases.some((l) => l.node === n.name)) : cands)
    const among = (cands) => selectNode(withContainerReservations(unheld(cands), leases, now), job, view.inflight,
      { lastPlacedAt, requiredCap, gateDemand, profile: prof, evenly: cost !== undefined, ...floor })
    for (const p of pins.length > 1 ? pins : []) {
      const d = among(open.filter((n) => is(n, p)))
      if (d.action === 'place') return d
    }
    return withWithheldNodes(among(open), withheld)
  }
  // Gate demand needs a remote this gate could drain to (pool-headroom `gateDemandRemotes`, shared with the sharded
  // gate); else the pause renews and never lifts. A gate that yields asks for no node, so it pauses nobody.
  const trackGateDemand = !yielded && job === 'merge-gate' &&
    gateDemandRemotes(partitionByCapability(takers, requiredCap).capable).length > 0
  const lease = dryRun || noLease
    ? null
    : () => ({
      jobKind: job, pid: leasePid ?? process.ppid, ttlMs: leaseTtlMs(job),
      cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers, alone,
    })
  const fileOff = !leaseOpts.store && (leaseOpts.path ? false : leasesDisabled(leaseOpts.env ?? process.env))
  const store = leaseOpts.store ?? (fileOff ? (memoryLeaseStore ??= createMemoryLeaseStore()) : undefined)
  try {
    const res = transactPlacement({ select, lease, jobKind: job, journal: !dryRun, trackGateDemand, wait, jobId, ...leaseOpts,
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
    // A waiter is posted only on nodes that can ever take it: a gateDisabled node refuses a merge gate permanently, and
    // one without `--require-cap` (a suite that needs Podman) refuses every such pick.
    const { capable } = partitionByCapability(takers, requiredCap)
    if (priority === 'critical' && !dryRun) {
      postCriticalWait(board, { job, ownerPid, decision: res.decision, nodes: capable, since: wait?.since ?? now })
    }
    if (wait && !dryRun) postJobWait(wait, res.decision.action, { board, env, priority })
    for (const line of scoreLines) process.stderr.write(`[pool-scheduler] ${line}\n`)
    return res
  } catch (err) {
    if (!isLedgerUnavailable(err)) throw err
    process.stderr.write(`[pool-scheduler] POOL_LEASE_UNAVAILABLE job=${job} (${err.code}: ${err.message}); not placing\n`)
    const decision = { action: 'wait', reason: 'lease_ledger_unavailable', bestHeadroom: null, bestNode: null, rejected: [] }
    if (!dryRun) {
      journalWait({ jobKind: job, wait, jobId, env })
      if (wait) postJobWait(wait, 'wait', { board, env, priority })
    }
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

/**
 * The CLI: `node scripts/pool-scheduler.mjs <argv>` resolves to this exit code. Output goes to `io`, and a SIGTERM / SIGINT
 * of `io.signalTarget` cancels a remote run.
 */
export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr, signalTarget: process }) {
  const { stdout, stderr, signalTarget } = io
  let opts
  let nodes
  try {
    opts = parseCliArgs(argv)
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    if (opts.cmd === 'status' || opts.cmd === 'pick' || opts.cmd === 'gc') {
      nodes = loadPoolConfig({ includeTestsOnlyNodes: opts.cmd === 'status' })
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
      testOnlyShard: opts.testOnlyShard,
      deps: { signalTarget },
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
      deps: { signalTarget }, // SIGTERM -> remote rescue grace + pull-back (C29 S1)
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
      // `nodes` is what placement helpers read: a testsOnly node is listed apart, where none of them picks it up.
      const placeable = state.nodes.filter((n) => n.testsOnly !== true)
      const recommend = (k) => [k, selectNode(placeable, k, inflightByNode, { lastPlacedAt, gateDemand })]
      const recommendations = Object.fromEntries(Object.keys(JOB_PROFILES).map(recommend))
      const withTier = state.nodes.map((n) => ({ ...n, usageQuotaTier: usageQuota.tier }))
      const nodesOut = withTier.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n, inflightByNode[n.name]) } : n))
      const floors = { minHeadroom: STANDARD_ADMISSION_RATIO, gateMinHeadroom: GATE_PRIORITY_ADMISSION_RATIO }
      const out = {
        probedAt: state.probedAt, ...floors, activeLeases, gateDemand, usageQuota,
        nodes: nodesOut.filter((n) => n.testsOnly !== true), testsOnlyNodes: nodesOut.filter((n) => n.testsOnly === true),
        recommendations,
      }
      stdout.write(`${JSON.stringify(out)}\n`)
    } else {
      stdout.write(formatStatus(state, inflightByNode, { lastPlacedAt, activeLeases, gateDemand }))
      stdout.write(`claude usage-quota tier: ${usageQuota.tier} (weekly ${usageQuota.weeklyPct ?? '-'}%, source ${usageQuota.source})\n`)
    }
    return 0
  }
  const { decision: d, lease } = pickWithLeases(state, opts)
  // The first refusal of the job's wait: its next pick, a process of its own, carries it on.
  const refused = opts.wait && opts.wait.since !== null ? { waitSince: opts.wait.since } : {}
  if (opts.json) stdout.write(`${JSON.stringify({ job: opts.job, ...d, ...(lease ? { leaseId: lease.id } : {}), ...refused })}\n`)
  else {
    const best = d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''
    stdout.write(d.action === 'place' ? `${d.node}\n` : `wait ${d.reason}${best}\n`)
  }
  return d.action === 'place' ? 0 : WAIT_EXIT_CODE
}

if (import.meta.main) {
  installHangupAsTerm() // remote-exec: SIGHUP runs the SIGTERM remote rescue instead of dying mid-job
  // A cancelled caller often dies with its whole group, and with it the reader of this output: a broken pipe must not
  // end this process before the rescue has ended the remote job.
  for (const out of [process.stdout, process.stderr])
    out.on('error', (err) => { if (err.code !== 'EPIPE') throw err })
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`[pool-scheduler] fatal: ${err?.stack ?? err} (no verdict; exit ${INFRA_FAULT_EXIT})\n`)
    process.exitCode = INFRA_FAULT_EXIT
  })
}
