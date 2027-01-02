/**
 * Two-box fast-test sharding (`scripts/run-fast-tests.sh --pool`): pick the remote node, split the test files by live
 * headroom, and fold both shard reports into one fail-closed result.
 */
import { resolveRemoteTarget } from './kovo-paths.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { MIN_HEADROOM, computeHeadroom } from './pool-headroom.mjs'
import { byPlacementTier } from './pool-placement-tier.mts'
import { DEFAULT_SSH_TIMEOUT_MS, probePool, sshExec } from './pool-node-probe.mts'
import type { SshExec } from './pool-node-probe.mts'
import { loadPoolConfig, validateRemoteRepoDir } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { DEFAULT_REMOTE_REPO_DIR, remotePathExpr } from './pool-remote-script.mts'
import { shellQuote } from './shell-quote.mts'
import { getDaemonStatus } from '../pool-daemon.mjs'

const REMOTE_NODE_MODULES_MARKER = '__KOVO_REMOTE_NM__='

/** A node's live headroom, or an already-computed weight. */
type Headroom =
  | number
  | { readonly effectiveFreeRatio?: number; readonly usableCores?: number }
  | null
  | undefined

function headroomWeight(h: Headroom): number {
  if (typeof h === 'number') return Math.max(0.05, h)
  const ratio = Number(h?.effectiveFreeRatio ?? 0)
  const cores = Math.max(1, Number(h?.usableCores ?? 1))
  return Math.max(0.05, ratio * cores)
}

/**
 * Proportionally split test files across `local` and `remote` by live headroom using
 * weighted LPT (longest-processing-time-first) so both boxes finish concurrently.
 */
export function planPoolShards(
  files: Iterable<string>,
  {
    localHeadroom,
    remoteHeadroom,
    expectedMs = () => 1,
    minRemoteShare = 0.5,
    maxRemoteShare = 0.85,
  }: {
    readonly localHeadroom?: Headroom
    readonly remoteHeadroom?: Headroom
    readonly expectedMs?: (file: string) => number
    readonly minRemoteShare?: number
    readonly maxRemoteShare?: number
  } = {},
) {
  const list = [...files]
  if (list.length < 2) {
    return {
      localFiles: list,
      remoteFiles: [],
      localShare: 1,
      remoteShare: 0,
      localExpectedMs: list.reduce((n, f) => n + Math.max(1, Number(expectedMs(f)) || 1), 0),
      remoteExpectedMs: 0,
    }
  }
  const wLocal = headroomWeight(localHeadroom)
  const wRemote = headroomWeight(remoteHeadroom)
  const rawRemoteShare = wRemote / (wLocal + wRemote)
  const remoteShare =
    Math.round(Math.min(maxRemoteShare, Math.max(minRemoteShare, rawRemoteShare)) * 1000) / 1000
  const localShare = Math.round((1 - remoteShare) * 1000) / 1000

  const weighted = list
    .map(file => ({ file, ms: Math.max(1, Number(expectedMs(file)) || 1) }))
    .sort((a, b) => b.ms - a.ms || a.file.localeCompare(b.file))

  const localFiles: string[] = []
  const remoteFiles: string[] = []
  let localLoad = 0
  let remoteLoad = 0

  for (const item of weighted) {
    const localFinish = (localLoad + item.ms) / localShare
    const remoteFinish = (remoteLoad + item.ms) / remoteShare
    if (remoteFinish <= localFinish) {
      remoteFiles.push(item.file)
      remoteLoad += item.ms
    } else {
      localFiles.push(item.file)
      localLoad += item.ms
    }
  }

  // Ensure both boxes get at least 1 file when splitting >= 2 files.
  if (localFiles.length === 0 && remoteFiles.length > 1) {
    localFiles.push(remoteFiles.pop()!)
  } else if (remoteFiles.length === 0 && localFiles.length > 1) {
    remoteFiles.push(localFiles.pop()!)
  }

  return {
    localFiles,
    remoteFiles,
    localShare,
    remoteShare,
    localExpectedMs: localLoad,
    remoteExpectedMs: remoteLoad,
  }
}

interface RemoteProbeDeps {
  readonly sshBin?: string
  readonly sshExec?: SshExec
}

/** Check via SSH whether the remote repo checkout and its `node_modules` exist. */
export async function probeRemoteNodeModules(
  host: string,
  {
    remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
    sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
    env = process.env,
    deps = {},
  }: {
    readonly remoteRepoDir?: string
    readonly sshTimeoutMs?: number
    readonly env?: NodeJS.ProcessEnv
    readonly deps?: RemoteProbeDeps
  } = {},
) {
  const validDir = validateRemoteRepoDir(remoteRepoDir)
  const repoExpr = remotePathExpr(validDir)
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const sshProbe =
    deps.sshExec ??
    ((h: string, script: string, o?: Parameters<SshExec>[2]) =>
      sshExec(h, script, { ...o, sshBin }))
  const script = `R=${repoExpr}; if { [ -d "$R/.git" ] || [ -f "$R/.git" ]; } && [ -e "$R/node_modules" ]; then echo ${shellQuote(`${REMOTE_NODE_MODULES_MARKER}READY`)}; else echo ${shellQuote(`${REMOTE_NODE_MODULES_MARKER}MISSING`)}; fi`
  const res = await sshProbe(host, script, { sshTimeoutMs })
  if (res.code !== 0) return { ready: false, reason: res.error ?? 'ssh_failed' }
  const ready = String(res.stdout ?? '').includes(`${REMOTE_NODE_MODULES_MARKER}READY`)
  return { ready, reason: ready ? 'ready' : 'remote_node_modules_missing' }
}

type ProbedNode = PoolNodeConfig & {
  readonly online?: boolean
  readonly headroom?: { readonly effectiveFreeRatio: number; readonly usableCores?: number }
}
interface PoolTargetDeps extends RemoteProbeDeps {
  /** `null` skips the daemon and probes directly. */
  readonly getDaemonStatus?:
    | (() => Promise<{ readonly nodes?: readonly ProbedNode[] } | null>)
    | null
  readonly loadPoolConfig?: () => PoolNodeConfig[]
  readonly probePool?: (
    nodes: PoolNodeConfig[],
  ) => Promise<{ readonly nodes: readonly ProbedNode[] }>
  readonly probeDeps?: NonNullable<Parameters<typeof probePool>[0]>['deps']
}

type NodeHeadroom = NonNullable<ProbedNode['headroom']>
type FastTestsPoolTarget =
  | {
      readonly usePool: true
      readonly localNode: ProbedNode
      readonly remoteNode: ProbedNode
      readonly localHeadroom: NodeHeadroom
      readonly remoteHeadroom: NodeHeadroom
      readonly remoteRepoDir: string
    }
  | {
      readonly usePool: false
      readonly reason: string
      readonly remoteNode?: string
      readonly localHeadroom?: NodeHeadroom
      readonly remoteHeadroom?: NodeHeadroom
    }

/**
 * Decide whether 2-box pool sharding should activate for `run-fast-tests.sh --pool`.
 * Cleanly falls back to local when KOVO_POOL_OFF=1, remote offline, remote headroom <= local,
 * or remote `node_modules` unavailable.
 */
export async function selectFastTestsPoolTarget({
  env = process.env,
  remoteRepoDir,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  daemonHost,
  daemonPort,
  deps = {},
}: {
  readonly env?: NodeJS.ProcessEnv
  readonly remoteRepoDir?: string
  readonly sshTimeoutMs?: number
  readonly daemonHost?: string
  readonly daemonPort?: number
  readonly deps?: PoolTargetDeps
} = {}): Promise<FastTestsPoolTarget> {
  if (env?.KOVO_POOL_OFF === '1') {
    return { usePool: false, reason: 'pool_off' }
  }
  if (remoteRepoDir) validateRemoteRepoDir(remoteRepoDir)

  let nodesWithHeadroom: readonly ProbedNode[] | null = null
  if (deps.getDaemonStatus !== null) {
    const status = deps.getDaemonStatus
      ? await deps.getDaemonStatus()
      : await getDaemonStatus({ host: daemonHost, port: daemonPort, env, timeoutMs: 2500 }).catch(
          () => null,
        )
    if (status?.nodes?.length) {
      nodesWithHeadroom = status.nodes
    }
  }
  if (!nodesWithHeadroom) {
    const poolNodes = deps.loadPoolConfig ? deps.loadPoolConfig() : loadPoolConfig({ env })
    const probed = deps.probePool
      ? await deps.probePool(poolNodes)
      : await probePool({ nodes: poolNodes, sshTimeoutMs, deps: deps.probeDeps })
    nodesWithHeadroom = probed.nodes.map(n =>
      n.online ? { ...n, headroom: computeHeadroom(n) } : n,
    )
  }

  const localNode = nodesWithHeadroom.find(n => n.local || n.name === 'local')
  const onlineRemotes = nodesWithHeadroom
    .filter(n => !n.local && n.name !== 'local' && n.online && n.headroom)
    .sort((a, b) => b.headroom!.effectiveFreeRatio - a.headroom!.effectiveFreeRatio)
  // The machine order ranks the remotes the checks below accept; with none, the freest one names the reason.
  const localRatio = localNode?.headroom?.effectiveFreeRatio ?? 0
  const roomy = onlineRemotes.filter(n => {
    const ratio = n.headroom!.effectiveFreeRatio
    return ratio >= MIN_HEADROOM && ratio > localRatio
  })
  const remoteNode = roomy.sort(byPlacementTier)[0] ?? onlineRemotes[0]

  if (!localNode?.online || !localNode.headroom) {
    return { usePool: false, reason: 'local_probe_missing' }
  }
  if (!remoteNode?.headroom) {
    return { usePool: false, reason: 'no_online_remote' }
  }
  if (remoteNode.headroom.effectiveFreeRatio < MIN_HEADROOM) {
    return { usePool: false, reason: 'remote_saturated', remoteHeadroom: remoteNode.headroom }
  }
  if (remoteNode.headroom.effectiveFreeRatio <= localNode.headroom.effectiveFreeRatio) {
    return {
      usePool: false,
      reason: 'local_has_higher_or_equal_headroom',
      localHeadroom: localNode.headroom,
      remoteHeadroom: remoteNode.headroom,
    }
  }

  // Resolved after placement: --remote-repo > the chosen node's layout.repo > KOVO_REMOTE_REPO_DIR > canonical.
  const targetRepoDir = resolveRemoteTarget({
    host: remoteNode.host ?? remoteNode.name,
    nodeName: remoteNode.name,
    remoteRepoDir,
    env: env ?? {},
    loadPool: () => [remoteNode],
  }).repoDir
  const nm = await probeRemoteNodeModules(remoteNode.host ?? remoteNode.name, {
    remoteRepoDir: targetRepoDir,
    sshTimeoutMs,
    env,
    deps,
  })
  if (!nm.ready) {
    return { usePool: false, reason: nm.reason, remoteNode: remoteNode.name }
  }

  return {
    usePool: true,
    localNode,
    remoteNode,
    localHeadroom: localNode.headroom,
    remoteHeadroom: remoteNode.headroom,
    remoteRepoDir: targetRepoDir,
  }
}

/** The `runPoolExec` result fields that say whether the remote shard ran at all. */
interface PoolExecShardResult {
  readonly exitCode: number
  /** `'wait'`: the lease was refused, so no command was ever started. */
  readonly action?: 'wait'
  readonly fallbackLocal?: boolean
  readonly reason?: string
}
/** `not_run` files still need a run (the caller runs them locally); only `ran` carries a shard exit. */
type RemoteShardOutcome =
  | { readonly kind: 'ran'; readonly exitCode: number }
  | { readonly kind: 'not_run'; readonly detail: string }

/** Read a `runPoolExec` result as a shard outcome: a refused lease or an unreachable node is never a shard exit. */
export function remoteShardOutcome(res: PoolExecShardResult): RemoteShardOutcome {
  if (res.action === 'wait') {
    return { kind: 'not_run', detail: `lease refused (${res.reason ?? 'pool_saturated'})` }
  }
  if (res.fallbackLocal) {
    return { kind: 'not_run', detail: `unreachable (${res.reason ?? 'unknown'})` }
  }
  return { kind: 'ran', exitCode: res.exitCode }
}

interface ShardReport {
  readonly ok?: boolean
  readonly passedFiles?: number
  readonly totalTests?: number
  readonly totalPass?: number
  readonly totalFail?: number
  readonly totalQuarantinedFail?: number
  readonly totalSkip?: number
  readonly failedFiles?: readonly ShardFile[]
  readonly staleEntries?: readonly StaleEntry[]
  readonly ledgerDrift?: readonly string[]
  readonly flakyQuarantined?: readonly unknown[]
  readonly files?: readonly ShardFile[]
}
interface ShardFile {
  readonly file: string
  readonly [field: string]: unknown
}
interface StaleEntry {
  readonly file: string
  readonly testName?: string
}
interface ShardRun {
  readonly exitCode: number | null
  readonly stdout?: string
  readonly report?: ShardReport | null
}

/**
 * Parse a shard's JSON stdout cleanly (tolerant of any leading non-JSON lines).
 */
export function parseShardJsonOutput(rawStdout: unknown): ShardReport | null {
  const text = String(rawStdout ?? '').trim()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    // Try extracting the trailing top-level JSON object if stdout had a banner line.
    const idx = text.indexOf('{')
    if (idx < 0) return null
    try {
      return JSON.parse(text.slice(idx))
    } catch {
      return null
    }
  }
}

/**
 * Aggregate local + remote shard execution results fail-closed.
 * Any non-zero exit code, unparseable report, failing file, stale quarantine entry,
 * ledger drift, or missing expected file forces `ok: false`.
 */
export function aggregateFastTestShards(
  localShard: ShardRun,
  remoteShard: ShardRun,
  {
    expectedFiles = [],
    meta = {},
  }: {
    readonly expectedFiles?: readonly string[]
    readonly meta?: {
      readonly localNode?: string
      readonly remoteNode?: string
      readonly [field: string]: unknown
    }
  } = {},
) {
  const shards = [
    { label: 'local', node: meta.localNode ?? 'local', ...localShard },
    { label: 'remote', node: meta.remoteNode ?? 'remote', ...remoteShard },
  ]
  const shardErrors: string[] = []
  const failedFiles: ShardFile[] = []
  const staleEntries: StaleEntry[] = []
  const ledgerDrift: string[] = []
  const flakyQuarantined: unknown[] = []
  const files: ShardFile[] = []
  let passedFilesCount = 0
  let totalTests = 0
  let totalPass = 0
  let totalFail = 0
  let totalQuarantinedFail = 0
  let totalSkip = 0

  for (const s of shards) {
    const report = s.report ?? parseShardJsonOutput(s.stdout)
    if (!report || typeof report !== 'object') {
      shardErrors.push(
        `${s.label}(${s.node}): missing or unparseable JSON report (exit=${s.exitCode})`,
      )
      continue
    }
    if (s.exitCode !== 0 && report.ok !== false) {
      shardErrors.push(`${s.label}(${s.node}): exited with code ${s.exitCode}`)
    }
    passedFilesCount += Number(report.passedFiles ?? 0)
    totalTests += Number(report.totalTests ?? 0)
    totalPass += Number(report.totalPass ?? 0)
    totalFail += Number(report.totalFail ?? 0)
    totalQuarantinedFail += Number(report.totalQuarantinedFail ?? 0)
    totalSkip += Number(report.totalSkip ?? 0)
    if (Array.isArray(report.failedFiles)) {
      for (const ff of report.failedFiles) failedFiles.push({ ...ff, shard: s.label, node: s.node })
    }
    if (Array.isArray(report.staleEntries)) staleEntries.push(...report.staleEntries)
    if (Array.isArray(report.ledgerDrift)) {
      for (const d of report.ledgerDrift) ledgerDrift.push(`[${s.label}] ${d}`)
    }
    if (Array.isArray(report.flakyQuarantined)) flakyQuarantined.push(...report.flakyQuarantined)
    if (Array.isArray(report.files)) {
      for (const f of report.files) files.push({ ...f, shard: s.label, node: s.node })
    }
    if (
      report.ok !== true &&
      (!Array.isArray(report.failedFiles) || report.failedFiles.length === 0) &&
      (!Array.isArray(report.staleEntries) || report.staleEntries.length === 0) &&
      (!Array.isArray(report.ledgerDrift) || report.ledgerDrift.length === 0)
    ) {
      shardErrors.push(`${s.label}(${s.node}): reported ok=false without item details`)
    }
  }

  const seenFiles = new Set(files.map(f => f.file))
  const missingFiles = expectedFiles.filter(f => !seenFiles.has(f))
  if (missingFiles.length > 0) {
    shardErrors.push(
      `missing ${missingFiles.length} expected test file(s): ${missingFiles.slice(0, 5).join(', ')}`,
    )
  }

  failedFiles.sort((a, b) => String(a.file).localeCompare(String(b.file)))
  files.sort((a, b) => String(a.file).localeCompare(String(b.file)))
  staleEntries.sort((a, b) => `${a.file}\0${a.testName}`.localeCompare(`${b.file}\0${b.testName}`))

  const ok =
    shards.every(s => s.exitCode === 0) &&
    shardErrors.length === 0 &&
    failedFiles.length === 0 &&
    staleEntries.length === 0 &&
    ledgerDrift.length === 0
  // No failing item anywhere and a shard exited INFRA_FAULT_EXIT (transport / no verdict): the run has no verdict.
  const noFailingItem =
    failedFiles.length === 0 && staleEntries.length === 0 && ledgerDrift.length === 0
  const infraFault = !ok && noFailingItem && shards.some(s => s.exitCode === INFRA_FAULT_EXIT)

  return {
    ok,
    exitCode: ok ? 0 : infraFault ? INFRA_FAULT_EXIT : 1,
    passedFiles: passedFilesCount,
    failedFiles,
    staleEntries,
    ledgerDrift,
    flakyQuarantined,
    shardErrors,
    missingFiles,
    totalTests,
    totalPass,
    totalFail,
    totalQuarantinedFail,
    totalSkip,
    files,
    pool: {
      enabled: true,
      ...meta,
      localExitCode: localShard.exitCode,
      remoteExitCode: remoteShard.exitCode,
    },
  }
}
