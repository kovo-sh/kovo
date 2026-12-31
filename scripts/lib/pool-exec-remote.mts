/**
 * pool-exec's remote leg: ship HEAD (git bundle) and the dirty tree (patch) to the placed node, run the command there
 * in an isolated temp worktree, pull its artifacts back and clean up. Leasing and the local fallback stay in
 * scripts/pool-exec.mjs.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { remotePrelude, resolveRemoteTarget } from './kovo-paths.mts'
import type { PoolLayout } from './kovo-paths.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { MIRROR_ENV, buildMirrorHydrateScript, mirrorDirExpr } from './oss-mirror-cache.mjs'
import type { MirrorSpec } from './oss-mirror-cache.mjs'
import {
  artifactExit,
  buildArtifactStageScript,
  pullRemoteArtifacts,
} from './pool-artifact-pull.mjs'
import type { PullArtifact } from './pool-artifact-pull.mjs'
import { formatCommandForShell } from './pool-exec-args.mts'
import {
  POOL_EXEC_CMD_RC_LINE,
  classifyRemoteExecEnd,
  parseCmdRcLine,
  remoteExecEndExit,
} from './pool-exec-exit.mts'
import { GATE_JOB_KINDS } from './pool-headroom.mjs'
import { sshExec } from './pool-node-probe.mts'
import type { SshExec } from './pool-node-probe.mts'
import { PoolConfigError, loadPoolConfig } from './pool-registry.mts'
import { copyIndex } from './worktree-snapshot.mts'
import {
  REMOTE_GATE_SLOT_RELEASE_LINES,
  REMOTE_WORKTREE_CLEANUP_FAILED,
  REMOTE_WORKTREE_DEPS_LINES,
  execFilePromise,
  remoteGateCacheLines,
  remoteProcessGroupRunLines,
  remoteWorktreeCleanupLines,
  remoteWorktreeLifecycle,
  removeRemoteTmp,
  shellQuote,
  spawnStreamingPromise as spawnStreaming,
  sshConnectArgs,
  sshRemoteRescue,
} from './pool-remote-run.mts'
import type { ExecCmd, StreamOpts } from './pool-remote-run.mts'
import {
  DEFAULT_REMOTE_REPO_DIR,
  PRELUDE_POOL_ENV,
  REMOTE_COMPILE_CACHE,
  REMOTE_RESCUE_KIT,
  buildRemotePreflightScript,
  parseRemotePreflight,
  remoteGateSlotLines,
  remotePathExpr,
  validateSha,
} from './pool-remote-script.mts'
import type { ReadyPreflight } from './pool-remote-script.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE, SSH_KEEPALIVE_OPTS } from './pool-remote-ship.mts'
import { runTagEnv } from './pool-run-tag.mts'

const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/
const MAX_DIRTY_PATCH_BYTES = 25 * 1024 * 1024

type DirtyPatch =
  | {
      readonly hasPatch: true
      readonly patchPath: string
      readonly bytes: number
      readonly error?: undefined
    }
  | {
      readonly hasPatch: false
      readonly patchPath?: null
      readonly bytes?: number
      readonly error?: string
    }

/**
 * Compute a binary-safe git patch capturing staged, unstaged, and untracked non-ignored changes
 * without touching the repository's real `.git/index`.
 */
export async function computeDirtyPatch(
  repoDir: string,
  localTmp: string,
  {
    env = process.env,
    execCmd = execFilePromise,
  }: { readonly env?: NodeJS.ProcessEnv; readonly execCmd?: ExecCmd } = {},
): Promise<DirtyPatch> {
  const tmpIndex = join(localTmp, 'tmp.idx')
  const gitEnv = { ...env, GIT_INDEX_FILE: tmpIndex }
  try {
    copyIndex(repoDir, env, tmpIndex)
  } catch (err) {
    return { hasPatch: false, error: String((err as Error)?.message ?? err) }
  }
  const readTree = await execCmd('git', ['-C', repoDir, 'read-tree', '--reset', 'HEAD'], {
    env: gitEnv,
  })
  if (readTree.code !== 0) {
    return { hasPatch: false, error: readTree.stderr || readTree.error }
  }
  const addRes = await execCmd(
    'git',
    ['-C', repoDir, 'add', '-A', '--', '.', ':!node_modules', ':!worker/node_modules'],
    { env: gitEnv },
  )
  if (addRes.code !== 0) {
    return { hasPatch: false, error: addRes.stderr || addRes.error }
  }
  const diffRes = await execCmd('git', ['-C', repoDir, 'diff', '--cached', '--binary', 'HEAD'], {
    env: gitEnv,
    maxBuffer: MAX_DIRTY_PATCH_BYTES + 1024 * 1024,
  })
  if (diffRes.code !== 0) {
    return { hasPatch: false, error: diffRes.stderr || diffRes.error }
  }
  if (!diffRes.stdout) {
    return { hasPatch: false, patchPath: null, bytes: 0 }
  }
  const bytes = Buffer.byteLength(diffRes.stdout, 'utf8')
  if (bytes > MAX_DIRTY_PATCH_BYTES) {
    return { hasPatch: false, error: `dirty_patch_too_large:${bytes}` }
  }
  const patchPath = join(localTmp, 'dirty.patch')
  writeFileSync(patchPath, diffRes.stdout, 'utf8')
  return { hasPatch: true, patchPath, bytes }
}

interface RemoteExecScriptArgs {
  readonly remoteRepoDir?: string
  readonly remoteTmp: string
  readonly runId: string
  readonly sha: string
  readonly commandShell: string
  readonly hasBundle?: boolean
  readonly hasDirtyPatch?: boolean
  readonly poolEnv?: Readonly<Record<string, string | undefined>>
  readonly artifacts?: readonly PullArtifact[]
  readonly mirror?: MirrorSpec | null
  readonly layout?: PoolLayout
}

/** Build the remote POSIX sh script for executing a command in an isolated temp worktree. */
export function buildRemoteExecScript(
  {
    remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
    remoteTmp,
    runId,
    sha,
    commandShell,
    hasBundle = false,
    hasDirtyPatch = false,
    poolEnv = {},
    artifacts = [],
    mirror = null,
    layout = {},
  }: RemoteExecScriptArgs = {} as RemoteExecScriptArgs,
): string {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  if (!REMOTE_TMP_RE.test(remoteTmp))
    throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof commandShell !== 'string' || !commandShell.trim()) {
    throw new PoolConfigError('remote command must be non-empty')
  }
  const transferRef = `refs/kovo-transfer/${runId}`
  const gate = (GATE_JOB_KINDS as readonly unknown[]).includes(poolEnv.KOVO_POOL_JOB_KIND)
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k) && !PRELUDE_POOL_ENV.has(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    // Identity from poolEnv (runRemoteCommand always sets it); a bare script fails closed at run time instead.
    ...remotePrelude({
      nodeName: poolEnv.KOVO_POOL_NODE ?? null,
      jobKind: poolEnv.KOVO_POOL_JOB_KIND ?? null,
      layout: { ...layout, repo: remoteRepoDir },
    }),
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    'SLOT_DIR=',
    `SHA=${shellQuote(validSha)}`,
    'KEEP_TMP=0; KEEP_OUT=0',
    // The worktree lifecycle shares pool-scheduler's flock: an unlocked add here would race its broken-admin repair.
    remoteWorktreeLifecycle(INFRA_FAULT_EXIT),
    'cleanup() {',
    '  rc=$?',
    ...remoteWorktreeCleanupLines(INFRA_FAULT_EXIT),
    ...(gate ? REMOTE_GATE_SLOT_RELEASE_LINES : []),
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    // Staged artifacts outlive the worktree; pool-exec removes $REMOTE_TMP after verifying their SHA-256.
    ...(artifacts.length
      ? []
      : ['  if [ "$KEEP_TMP" != 1 ]; then rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi']),
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
    ...(gate ? remoteGateSlotLines() : []),
  ]
  if (hasBundle) {
    lines.push(
      `git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${shellQuote(`+${transferRef}:${transferRef}`)}`,
    )
  }
  lines.push(
    'remote_worktree add ${SLOT_DIR:+--force} --quiet --detach "$WT" "$SHA"',
    ...REMOTE_WORKTREE_DEPS_LINES,
  )
  if (hasDirtyPatch) {
    lines.push('git -C "$WT" apply --binary --whitespace=nowarn "$REMOTE_TMP/dirty.patch"')
  }
  if (mirror) {
    lines.push(
      `${buildMirrorHydrateScript(mirror)} >&2 || { rc=$?; echo "[pool-exec] oss mirror hydrate failed (exit $rc)" >&2; exit "$rc"; }`,
      `export ${MIRROR_ENV}=${mirrorDirExpr(mirror)}`,
    )
  }
  lines.push(
    'export KOVO_REMOTE_TMP="$REMOTE_TMP"',
    ...envExports,
    ...(gate ? remoteGateCacheLines() : [REMOTE_COMPILE_CACHE]),
    'cd "$WT"',
    // Own process group + CMD_PID file: a cancelled pool-exec SIGTERMs this group over ssh (REMOTE_RESCUE_KIT).
    ...remoteProcessGroupRunLines(commandShell, REMOTE_RESCUE_KIT.cmdPidLine),
    POOL_EXEC_CMD_RC_LINE, // the ssh exit is a verdict only when it matches this read-back rc (pool-exec-exit.mts)
    ...buildArtifactStageScript(artifacts),
    'exit "$cmd_rc"',
  )
  return lines.join('\n')
}

interface ShipBundleArgs {
  readonly host: string
  readonly repoDir: string
  readonly sha: string
  readonly preflight: ReadyPreflight
  readonly runId: string
  readonly localTmp: string
  readonly connectSec: string
  readonly scpBin: string
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
}
type ShippedBundle =
  | {
      readonly hasBundle: boolean
      readonly bundleMode: 'none' | 'incremental' | 'full'
      readonly error?: undefined
    }
  | { readonly error: 'bundle_failed' | 'scp_failed'; readonly detail: string | undefined }

async function shipBundleIfNeeded({
  host,
  repoDir,
  sha,
  preflight,
  runId,
  localTmp,
  connectSec,
  scpBin,
  execCmd,
  env,
}: ShipBundleArgs): Promise<ShippedBundle> {
  if (preflight.hasSha) return { hasBundle: false, bundleMode: 'none' }
  const transferRef = `refs/kovo-transfer/${runId}`
  const bundlePath = join(localTmp, 'in.bundle')
  let refCreated = false
  try {
    const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
    if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
    refCreated = true
    let prereq = null
    if (preflight.remoteHead && preflight.remoteHead !== sha) {
      const hasLocal = await execCmd(
        'git',
        ['-C', repoDir, 'cat-file', '-e', `${preflight.remoteHead}^{commit}`],
        { env },
      )
      if (hasLocal.code === 0) {
        const anc = await execCmd(
          'git',
          ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, sha],
          { env },
        )
        if (anc.code === 0) prereq = preflight.remoteHead
      }
    }
    const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
    if (prereq) bundleArgs.push(`^${prereq}`)
    bundleArgs.push(transferRef)
    const bRes = await execCmd('git', bundleArgs, { env })
    if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }
    const scpRes = await execCmd(
      scpBin,
      [
        '-q',
        '-o',
        `ConnectTimeout=${connectSec}`,
        '-o',
        'BatchMode=yes',
        '--',
        bundlePath,
        `${host}:${preflight.remoteTmp}/in.bundle`,
      ],
      { env },
    )
    if (scpRes.code !== 0) return { error: 'scp_failed', detail: scpRes.stderr || scpRes.error }
    return { hasBundle: true, bundleMode: prereq ? 'incremental' : 'full' }
  } finally {
    if (refCreated) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', transferRef], { env })
    }
  }
}

/** Process edges a caller may replace; runPoolExec passes its own `deps` through. */
interface RemoteCommandDeps {
  readonly loadPool?: typeof loadPoolConfig
  readonly execFile?: ExecCmd
  readonly spawnStreaming?: typeof spawnStreaming
  readonly sshBin?: string
  readonly scpBin?: string
  readonly sshExec?: SshExec
  readonly runId?: string
  readonly rescueGraceMs?: number
  readonly signalTarget?: unknown
}
interface RemoteCommandArgs {
  readonly host: string
  readonly nodeName?: string | null
  readonly jobKind: string
  readonly repoDir: string
  readonly remoteRepoDir?: string
  readonly commandArgs: readonly string[]
  readonly shipDirty: boolean
  readonly extraFiles?: readonly { readonly localPath: string; readonly remoteName: string }[]
  readonly extraEnv?: Readonly<Record<string, string | undefined>>
  readonly artifacts?: readonly PullArtifact[]
  readonly mirror?: MirrorSpec | null
  readonly sshTimeoutMs: number
  readonly env: NodeJS.ProcessEnv
  readonly stdout: StreamOpts['stdout']
  readonly stderr: StreamOpts['stderr']
  readonly deps?: RemoteCommandDeps
}

/** Run one command on the placed node. `fallbackLocal` = transport failed before the command could start. */
export async function runRemoteCommand({
  host,
  nodeName,
  jobKind,
  repoDir,
  remoteRepoDir,
  commandArgs,
  shipDirty,
  extraFiles = [],
  extraEnv = {},
  artifacts = [],
  mirror = null,
  sshTimeoutMs,
  env,
  stdout,
  stderr,
  deps = {},
}: RemoteCommandArgs) {
  // After placement: --remote-repo > the placed node's layout.repo > KOVO_REMOTE_REPO_DIR > canonical (one registry read).
  const target = resolveRemoteTarget({
    host,
    nodeName: nodeName ?? null,
    remoteRepoDir,
    env,
    loadPool: deps.loadPool ?? loadPoolConfig,
  })
  const targetRepoDir = target.repoDir
  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreaming
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe =
    deps.sshExec ??
    ((h: string, script: string, o?: Parameters<SshExec>[2]) =>
      sshExec(h, script, { ...o, sshBin }))

  const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', 'HEAD^{commit}'], {
    env,
  })
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve HEAD commit in ${repoDir}`)
  }
  const headSha = validateSha(rev.stdout.trim(), 'sha')

  const preflightScript = buildRemotePreflightScript({
    remoteRepoDir: targetRepoDir,
    sha: headSha,
    layout: target.layout,
  })
  const preflightRes = await sshProbe(host, preflightScript, { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error,
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(tmpdir(), 'kovo-pool-exec-'))
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  const sshIo = { host, sshTimeoutMs, sshBin, execCmd, env }
  const say = (l: string) => stderr?.write?.(`${l}\n`)
  // Cancelling pool-exec (SIGTERM / SIGINT on deps.signalTarget) SIGTERMs the remote command's process group, so the
  // remote `bash -c`, its worktree and $REMOTE_TMP never outlive the released lease.
  const rescue = sshRemoteRescue(REMOTE_RESCUE_KIT, { ...sshIo, say, graceMs: deps.rescueGraceMs })
  const unlisten = rescue.listen(deps.signalTarget)
  let cleanRemoteTmp = true // owned locally until the exec script (and its EXIT trap) launches
  // Every pre-stream exit goes through this gate: a caller's group SIGTERM / SIGINT also kills our scp / git children,
  // and that failure must fail closed as `cancelled` (130 / 143), never as a `fallbackLocal` re-run of the job.
  const preStream = <T,>(res: T) =>
    rescue.signal
      ? {
          ok: false,
          fallbackLocal: false,
          reason: 'cancelled',
          error: rescue.signal,
          exitCode: REMOTE_RESCUE_KIT.exitCode(0, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE),
        }
      : res
  const scpTo = async (localPath: string, remoteName: string) => {
    const dest = `${host}:${preflight.remoteTmp}/${remoteName}`
    const r = await execCmd(
      scpBin,
      ['-q', ...sshConnectArgs(sshTimeoutMs), '--', localPath, dest],
      { env },
    )
    if (r.code === 0) return null
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      fallbackLocal: true,
      reason: 'scp_failed',
      error: r.stderr || r.error,
    }
  }
  try {
    const shipped = await shipBundleIfNeeded({
      host,
      repoDir,
      sha: headSha,
      preflight,
      runId,
      localTmp,
      connectSec,
      scpBin,
      execCmd,
      env,
    })
    if (shipped.error) {
      return preStream({
        ok: false,
        exitCode: REMOTE_UNREACHABLE_EXIT_CODE, // every ship error is transport: the command never ran
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      })
    }

    let hasDirtyPatch = false
    if (shipDirty) {
      const dirty = await computeDirtyPatch(repoDir, localTmp, { env, execCmd })
      if (dirty.error) {
        return preStream({
          ok: false,
          exitCode: INFRA_FAULT_EXIT,
          fallbackLocal: false,
          reason: 'dirty_patch_failed',
          error: dirty.error,
        })
      }
      if (dirty.hasPatch && dirty.patchPath) {
        const failed = await scpTo(dirty.patchPath, 'dirty.patch')
        if (failed) return preStream(failed)
        hasDirtyPatch = true
      }
    }

    for (const ef of extraFiles) {
      const failed = await scpTo(ef.localPath, ef.remoteName)
      if (failed) return preStream(failed)
    }

    const commandShell = formatCommandForShell(commandArgs)
    const poolEnv = {
      ...extraEnv,
      ...runTagEnv(env), // the babysitter's tag-scoped remote abort sweep matches this env
      KOVO_POOL_NODE: target.nodeName,
      KOVO_POOL_HOST: host,
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: jobKind,
    }
    const script = buildRemoteExecScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      sha: headSha,
      commandShell,
      hasBundle: shipped.hasBundle,
      hasDirtyPatch,
      poolEnv,
      artifacts,
      mirror,
      layout: target.layout,
    })
    if (rescue.signal) return preStream(null)
    cleanRemoteTmp = false
    let cleanupFailed = false
    let cmdRc: number | null = null
    // Keepalives fail a dead node's stream (exit 75) while a quiet command on a live node runs on.
    const sshArgs = [...sshConnectArgs(sshTimeoutMs), ...SSH_KEEPALIVE_OPTS, '--', host, script]
    const runRes = await streamCmd(sshBin, sshArgs, {
      env,
      stdout,
      stderr,
      onStderrLine: line => {
        const rc = parseCmdRcLine(line)
        if (rc !== null) return ((cmdRc = rc), true)
        if (line.startsWith(REMOTE_WORKTREE_CLEANUP_FAILED)) cleanupFailed = true
        return false
      },
      // Own process group under a signal target: a caller's group SIGTERM reaches only us, never the stream.
      detached: Boolean(deps.signalTarget),
      onSpawn: child => rescue.attach(child, preflight.remoteTmp),
    }).finally(() => rescue.settle())
    const pullDeps = { sshProbe, execCmd, scpBin, sshTimeoutMs, env }
    const pulled =
      artifacts.length && !cleanupFailed
        ? await pullRemoteArtifacts(
            { host, remoteTmp: preflight.remoteTmp, artifacts, connectSec },
            pullDeps,
          )
        : null
    // A rescued (cancelled) run never reports success, even when the remote group exited 0 on SIGTERM. Otherwise
    // only a read-back command status is a verdict: ssh spawn errors, ssh's own 255 and setup faults exit 75.
    const end = classifyRemoteExecEnd(runRes.code, cmdRc)
    if (!rescue.signal && end.kind === 'transport')
      say(`[pool-exec] remote ${host}: ${end.detail} (no verdict; exit ${INFRA_FAULT_EXIT})`)
    const runCode = rescue.signal
      ? REMOTE_RESCUE_KIT.exitCode(runRes.code, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE)
      : remoteExecEndExit(end)
    const folded = artifactExit(runCode, pulled)
    const exitCode = folded.exitCode
    return {
      ...(pulled ? { artifacts: pulled } : {}),
      ...(folded.reason ? { reason: folded.reason } : {}),
      ...(rescue.signal ? { reason: 'cancelled' } : {}),
      ok: exitCode === 0,
      exitCode,
      node: nodeName ?? host,
      host,
      remote: true,
      sha: headSha,
      bundleMode: shipped.bundleMode,
      dirtyPatch: hasDirtyPatch,
      fallbackLocal: false,
      ...(exitCode === 0 ? {} : { error: runRes.error ?? rescue.signal }),
    }
  } catch (err) {
    if (cleanRemoteTmp && rescue.signal) return preStream(null) // a pre-stream throw caused by the cancel
    throw err
  } finally {
    unlisten()
    if (cleanRemoteTmp) await removeRemoteTmp({ ...sshIo, remoteTmp: preflight.remoteTmp })
    rmSync(localTmp, { recursive: true, force: true })
  }
}
