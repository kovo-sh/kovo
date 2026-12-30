/**
 * pool-remote-gate: run one gate command for a commit on a remote pool node (`runRemoteGate`, the `remote-gate`
 * subcommand), split from scripts/pool-scheduler.mjs, which re-exports it.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { resolveRemoteTarget } from './kovo-paths.mts'
import { REMOTE_TSC_OUT_MARKER, pullBackTscSeed, shipTscSeeds } from './remote-tsc-seed.mts'
import {
  openRemoteGateUnit,
  remoteGateMemoEntries,
  takeRemoteGateMemoLine,
} from './remote-gate-memo.mts'
import type { GateUnitRole } from './gate-unit-cache-store.mts'
import { gateCmdTypechecks } from './gate-shard-balance.mts'
import { NODE_NAME_RE, PoolConfigError, loadPoolConfig } from './pool-registry.mts'
import {
  EXEC_MAX_BUFFER_BYTES,
  REMOTE_WORKTREE_CLEANUP_FAILED,
  execFilePromise,
  removeRemoteTmp,
  spawnStreamingPromise,
} from './pool-remote-run.mts'
import type { StreamResult } from './pool-remote-run.mts'
import {
  SHARD_FILES_LIST_NAME,
  readShardFilesList,
  shardFilesGateCmd,
} from './merge-batch-shard-files.mts'
import {
  INFRA_FAULT_EXIT,
  conclusive,
  exitFault,
  foldInfraVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import type { InfraVerdict } from './merge-infra-verdict.mts'
import { armRemoteGateCeiling } from './remote-gate-ceiling.mts'
import { remoteGateSetupFault } from './remote-gate-setup-fault.mts'
import { DEFAULT_SSH_TIMEOUT_MS, sshExec } from './pool-node-probe.mts'
import type { SshExec } from './pool-node-probe.mts'
import {
  DEFAULT_GATE_CMD,
  buildRemoteGateScript,
  buildRemotePreflightScript,
  parseRemotePreflight,
  validateBranchName,
  validateSha,
} from './pool-remote-script.mts'
import {
  REMOTE_UNREACHABLE_EXIT_CODE,
  SSH_KEEPALIVE_OPTS,
  bundleCacheLine,
  prepareAndShipBundle,
  withSharedSshMux,
} from './pool-remote-ship.mts'
import type { OutputSink, RemoteRunDeps } from './pool-remote-ship.mts'
import {
  CI_BUSY_GUARD_SH,
  ciRefusal,
  closedExec,
  lowestPriority,
  lowestPriorityScript,
  nodeTrust,
  sshSession,
  untrustedText,
} from './tests-only-trust.mts'

interface RemoteGateArgs {
  readonly host: string
  readonly repoDir?: string
  readonly remoteRepoDir?: string
  readonly branch?: string
  readonly sha?: string
  readonly baseSha?: string
  readonly baseRef?: string
  readonly gateCmd?: string
  readonly shardFilesFrom?: string | null
  readonly forceFullGate?: boolean
  readonly sshTimeoutMs?: number
  readonly nodeName?: string
  readonly gateRole?: GateUnitRole | null
  /** The gate command is a test-only shard: the one run a `testsOnly` node takes (kovo-paths `resolveRemoteTarget`). */
  readonly testOnlyShard?: boolean
  readonly env?: NodeJS.ProcessEnv
  readonly stdout?: OutputSink
  readonly stderr?: OutputSink
  readonly deps?: RemoteRunDeps
}
type Shipped = Awaited<ReturnType<typeof prepareAndShipBundle>>
interface RemoteGateResult {
  readonly ok: boolean
  readonly exitCode: number
  readonly host: string
  readonly sha: string
  readonly baseSha?: string
  readonly remoteRepoDir: string
  readonly fallbackLocal: boolean
  readonly reason: string
  readonly error?: string
  readonly bundleMode?: Shipped['bundleMode']
  readonly bundleCache?: Shipped['bundleCache']
}

/**
 * Ship a candidate commit to a remote host via git bundle + scp, run worker-gate in an isolated
 * remote worktree under remoteRepoDir (default ~/guardian-lab/repo), and fail closed on a gate verdict.
 * Every outcome without one (SSH unreachable, remote repo missing, bundle / scp fault, worker-gate exit 75
 * INFRA_FAULT, a killed / unspawnable ssh run) is exitCode 75 + fallbackLocal (merge-infra-verdict gateVerdict):
 * the caller runs the gate elsewhere, never blames the branch.
 * Its short ssh / scp traffic rides the shared per-host ControlMaster (gate-ssh-mux.mts); the gate run's own long
 * session opens its own connection (MaxSessions, see gate-ssh-mux.mts).
 *
 * A tests-only node (tests-only-trust.mts) gives back an exit code and text: no cache goes there or comes back, and its
 * CI is asked again before anything is set up there (`ci_busy`: exit 75, the shard runs elsewhere).
 */
export async function runRemoteGate(
  args: RemoteGateArgs = {} as RemoteGateArgs,
): Promise<RemoteGateResult> {
  const deps = withSharedSshMux(
    args.deps ?? {},
    args.env ?? process.env,
    args.stderr ?? process.stderr,
    'remote gate',
  )
  return runRemoteGateOverMux({ ...args, deps })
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
  testOnlyShard = false,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
}: RemoteGateArgs): Promise<RemoteGateResult> {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  // A reduced gate's test list (merge-batch-shard-files.mts): checked before any ssh, shipped as a file below.
  const shardFiles = shardFilesFrom ? readShardFilesList(shardFilesFrom) : null
  const loadPool = deps.loadPool ?? loadPoolConfig
  // One registry read: checkout, KOVO_POOL_NODE identity (explicit, else the node behind this ssh host), layout.
  const target = resolveRemoteTarget({
    host,
    nodeName: nodeName ?? null,
    remoteRepoDir,
    env,
    loadPool,
    allowTestsOnly: testOnlyShard,
  })
  const targetRepoDir = target.repoDir
  const trust = nodeTrust(target.testsOnlyEntry)
  const exchangesCaches = trust.kind === 'pool'
  if (branch) validateBranchName(branch)
  if (baseSha) validateSha(baseSha, 'baseSha')

  const session = sshSession(trust, env)
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const openExec = deps.execFile ?? execFilePromise
  const execCmd = exchangesCaches ? openExec : closedExec(openExec, session, { sshBin, scpBin })
  const sshProbe =
    deps.sshExec ??
    ((h: string, script: string, o?: Parameters<SshExec>[2]) =>
      sshExec(h, script, { ...o, sshBin }))

  let targetSha = sha
  if (!targetSha) {
    const rev = await execCmd(
      'git',
      ['-C', repoDir, 'rev-parse', '--verify', `${branch || 'HEAD'}^{commit}`],
      { env },
    )
    if (rev.code !== 0 || !rev.stdout.trim()) {
      throw new PoolConfigError(`cannot resolve commit for ${branch || 'HEAD'} in ${repoDir}`)
    }
    targetSha = rev.stdout.trim()
  }
  validateSha(targetSha, 'sha')

  const preflightScript = buildRemotePreflightScript({
    remoteRepoDir: targetRepoDir,
    sha: targetSha,
    baseSha,
    layout: target.layout,
  })
  const asksCi = trust.kind === 'tests-only' && trust.asksCi
  const preflightRes = exchangesCaches
    ? await sshProbe(host, preflightScript, { sshTimeoutMs })
    : await sshProbe(
        host,
        lowestPriorityScript([...(asksCi ? [CI_BUSY_GUARD_SH] : []), preflightScript].join('\n')),
        { sshTimeoutMs, session },
      )
  const busy = asksCi && preflightRes.code === 0 ? ciRefusal(preflightRes.stdout) : null
  if (busy !== null)
    return {
      ok: false,
      exitCode: INFRA_FAULT_EXIT,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: busy,
      error: 'the node was not free of CI jobs right before the shard: nothing ran',
    }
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
    const seedIo = {
      host,
      remoteTmp: preflight.remoteTmp,
      localTmp,
      connectSec,
      scpBin,
      execCmd,
      env,
    }
    const remoteList = `${preflight.remoteTmp}/${SHARD_FILES_LIST_NAME}`
    const scpOpts = ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--']
    // Three independent uploads into the run's own remote temp dir (distinct names; the preflight created it): in
    // parallel over the shared mux. Only a typechecking shard (worker-gate --shard 0/K or 1/K without the tests role,
    // or unsharded) warms tsc: test-only shards get no seeds.
    const [shipped, seeds, listed] = await Promise.all([
      prepareAndShipBundle({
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
      }),
      exchangesCaches && gateCmdTypechecks(gateCmd)
        ? shipTscSeeds(seedIo)
        : { shipped: [], notes: ['test_only_shard'] },
      shardFiles && shardFilesFrom
        ? execCmd(scpBin, [...scpOpts, shardFilesFrom, `${host}:${remoteList}`], { env })
        : null,
    ])
    const noVerdict = (reason: string, error: string | undefined) => ({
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
    stderr?.write?.(
      `[pool-scheduler] remote gate tsc seeds: shipped=[${seeds.shipped}] skipped=[${seeds.notes}]\n`,
    )
    // Only the typechecking role consults / records the check memo (scripts/lib/gate-check-memo.sh).
    const memoShipped =
      exchangesCaches && gateCmdTypechecks(gateCmd)
        ? remoteGateMemoEntries(repoDir, targetSha, env)
        : []
    stderr?.write?.(`[pool-scheduler] remote gate check memo: shipped=${memoShipped.length}\n`)
    const say = (l: string) => stderr?.write?.(`[pool-scheduler] ${l}\n`)
    const gateUnit =
      !exchangesCaches || gateRole === null
        ? null
        : openRemoteGateUnit({ role: gateRole, runId, repoDir, targetSha, env, log: say })
    if (listed && shardFiles) {
      const why = String(listed.stderr || listed.error || `exit ${listed.code}`).trim()
      if (listed.code !== 0) return noVerdict('shard_files_scp_failed', why)
      stderr?.write?.(
        `[pool-scheduler] remote gate shard files: ${shardFiles.length} tests -> ${remoteList}\n`,
      )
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
      exchangesCaches,
    })
    // Whatever a tests-only node prints is text: no line hook reads it.
    const text = exchangesCaches
      ? null
      : untrustedText(
          t => void stdout?.write?.(t),
          t => void stderr?.write?.(t),
          EXEC_MAX_BUFFER_BYTES,
        )
    let tscOut = false
    let cleanupFailed = false
    const memoPulled = { installed: 0, rejected: [] as string[] }
    let setupFault = null as InfraVerdict<never> | null
    const onStderrLine = (line: string): boolean => {
      if (line.startsWith(REMOTE_WORKTREE_CLEANUP_FAILED)) cleanupFailed = true
      setupFault ??= remoteGateSetupFault(line, runId, host)
      if (gateUnit?.take(line)) return true
      const memo = takeRemoteGateMemoLine(line, env)
      if (memo === 'installed') memoPulled.installed++
      else if (memo !== null) memoPulled.rejected.push(memo)
      return memo !== null || (line.startsWith(REMOTE_TSC_OUT_MARKER) && (tscOut = true))
    }
    cleanRemoteTmp = false
    const ceiling = armRemoteGateCeiling({ ...rmIo, say: (l: string) => stderr?.write?.(`${l}\n`) })
    const onCancel = () => ceiling.cancel()
    deps.signalTarget?.on('SIGTERM', onCancel)
    deps.signalTarget?.on('SIGINT', onCancel)
    let runRes: StreamResult
    let ceilingVerdict: InfraVerdict<never> | null
    try {
      // The script rides ssh stdin (`sh -s`): its size never reaches an argv string (MAX_ARG_STRLEN / E2BIG).
      runRes = await streamCmd(
        sshBin,
        [
          '-o',
          `ConnectTimeout=${connectSec}`,
          '-o',
          'BatchMode=yes',
          ...SSH_KEEPALIVE_OPTS,
          ...session.opts,
          '--',
          host,
          text ? lowestPriority('sh -s') : 'sh -s',
        ],
        {
          env: session.env,
          ...(text
            ? { stdout: text.stdout, stderr: text.stderr }
            : { stdout, stderr, onStderrLine }),
          input: gateScript,
          onSpawn: child => ceiling.attach(child),
        },
      )
    } finally {
      try {
        ceilingVerdict = await ceiling.settle()
      } finally {
        deps.signalTarget?.removeListener('SIGTERM', onCancel)
        deps.signalTarget?.removeListener('SIGINT', onCancel)
      }
    }
    const textFault = text?.settle() ?? null
    const memoWhy = memoPulled.rejected.length ? ` rejected=[${memoPulled.rejected}]` : ''
    stderr?.write?.(
      `[pool-scheduler] remote gate check memo: pulled=${memoPulled.installed}${memoWhy}\n`,
    )
    if (gateUnit) say(gateUnit.settle(ceilingVerdict ? null : runRes.code)) // signs pulled PASSes of an exit-0 gate only
    if (exchangesCaches && !ceilingVerdict && tscOut && runRes.code === 0 && !cleanupFailed) {
      cleanRemoteTmp = true
      const seeds = await pullBackTscSeed(seedIo, targetSha, baseRef)
      for (const [slot, seed] of Object.entries(seeds)) {
        const why = seed.reason ? ` reason=${seed.reason}` : ''
        stderr?.write?.(
          `[pool-scheduler] remote gate ${slot} tsc buildinfo: promoted=${seed.promoted}${why} file=${seed.file}\n`,
        )
      }
    }
    // Only a gate that ran and exited is a verdict (fail closed on it); worker-gate exit 75 (INFRA_FAULT), a
    // killed ssh run (128 + n, 255), an unspawnable ssh or the wall-clock ceiling is no verdict -> 75, run it elsewhere.
    // A setup-phase fault (REMOTE_GATE_SETUP_FAULT) is no verdict whatever status the script exited with.
    // remote-gate transports ANY `--gate-cmd` (worker-gate, prove-flip, the pre-enqueue tree CLI): it relays the rc and
    // classifies only transport faults (exitFault); each caller reads the relayed rc through its own gate's verdict exits.
    const verdict: InfraVerdict<number> =
      ceilingVerdict ??
      setupFault ??
      (runRes.code === null
        ? inconclusive(
            'spawn',
            `remote gate @${host}: ssh spawn failed (${runRes.error ?? 'unknown'})`,
          )
        : (exitFault(runRes.code, `remote gate @${host}`) ??
          (textFault === null
            ? conclusive(runRes.code)
            : inconclusive(
                'no_verdict',
                `remote gate @${host}: ${textFault} (exit ${runRes.code})`,
              ))))
    return foldInfraVerdict<number, RemoteGateResult>(verdict, {
      inconclusive: (fault, detail) => noVerdict(`gate_infra_${fault}`, detail),
      conclusive: code => ({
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
