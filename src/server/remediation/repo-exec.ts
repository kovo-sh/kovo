/**
 * `kovo.repoExec` — universal remediation test-execution primitive (`REPOEXEC-NETWORK-POLICY: a+`).
 *
 * `execInPatchedRepo` runs a command against a patched repository in a throwaway COW scratch copy and never
 * silently passes:
 *   - Tier 1 (offline, pre-installed): the repo already carries the selected toolchain's own installed deps dir
 *     (`node_modules`, `.venv`; any present deps dir when no lockfile selects a toolchain) → run under
 *     `--network none --cap-drop ALL`, non-root, bounded tmpfs, zero Kovo/target secrets. Installed-dependency trees are
 *     copied verbatim (`.bin/*` and pnpm symlinks intact) from `depsSourceDir`.
 *   - Tier 2 (`registryPolicy: 'allow_public'`; `'offline_only'` skips it): Phase 1 installs deps from a staging
 *     dir holding ONLY the manifest + lockfile, `--network none` with a read-only Unix-socket mount to the host
 *     public-registry CONNECT allowlist proxy as the only exit, install scripts disabled, cached by lockfile hash
 *     → Phase 2 offline native rebuild (its own container; a failure is `dependency_rebuild_failed`, never a test
 *     failure) → the command under `--network none`.
 *   - Tier 3: opt-out, no supported lockfile, Docker/egress unavailable, a failed (e.g. private-registry) install, or
 *     a host-side scratch/copy/cache error (`host_error: ...`; never thrown, so never read as an inapplicable patch)
 *     → `{ status: 'toolchain_unavailable', reason, exitCode, stdout, stderr }`.
 * Every call emits `remediation.repo_exec.runs`.
 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { REPO_EXEC_BUDGETS } from '../core/budgets/run-safety-budgets-repo-exec.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { composeSafeCpFilter } from '../core/safe-cp-filter.ts'
import {
  dockerEnv,
  prepareSessionScratchDir,
  resolveDoodScratchConfig,
} from '../runtime/sandbox/worker-backend.ts'
import {
  startPublicEgressProxy,
  type PublicEgressEvent,
  type PublicEgressNetwork,
} from '../runtime/sandbox/public-egress-proxy.ts'
import { assertNever } from '../run-status.ts'
import { copyRepoTreeWithoutSymlinks } from './patch-workflow-git.ts'
import {
  buildDepInstallRunArgs,
  buildOfflineRunArgs,
  detectPreinstalledDeps,
  lockfileCacheKey,
  phase2RebuildCommand,
  presentDepDirs,
  REPO_EXEC_EGRESS_SOCKET_NAME,
  REPO_EXEC_PREINSTALLED_DEP_DIRS,
  REPO_EXEC_REGISTRY_HOSTS,
  selectRepoExecToolchain,
  stageLockfilesOnly,
} from './repo-exec-policy.ts'

export const REPO_EXEC_RUNS_COUNTER = 'remediation.repo_exec.runs'
/** A throwaway scratch tree could not be removed after the run (the verdict still stands). */
const REPO_EXEC_SCRATCH_CLEANUP_FAILED_COUNTER = 'remediation.repo_exec.scratch_cleanup_failed'
/** Reason recorded when cancellation landed before a container could be started. */
export const REPO_EXEC_ABORTED_REASON = 'aborted_before_spawn'

export type RepoExecTier = 'offline_preinstalled' | 'registry_deps' | 'none'

export interface RepoExecResult {
  status: 'passed' | 'failed' | 'toolchain_unavailable'
  tier: RepoExecTier
  /** Why the run did not produce a pass/fail verdict (Docker missing, container timeout/abort, failed install, ...). */
  reason?: string
  exitCode: number | null
  stdout: string
  stderr: string
  /** Inline stdout/stderr kept only the tail (`REPO_EXEC_BUDGETS.inlineOutputBytes` per stream). */
  outputTruncated: boolean
  /** Tier 2: Phase-1 deps came from the lockfile-hash cache. */
  cacheHit?: boolean
}

export interface DockerExecResult {
  exitCode: number | null
  stdout: string
  stderr: string
  outputTruncated: boolean
  /** Docker CLI could not be spawned at all (e.g. ENOENT). */
  spawnError?: string
}

export type RepoExecDocker = (
  args: readonly string[],
  signal: AbortSignal,
) => Promise<DockerExecResult>

export interface RepoExecEgressSession {
  /** Host dir holding the allowlist proxy's Unix socket (`REPO_EXEC_EGRESS_SOCKET_NAME`), mounted read-only. */
  readonly socketDir: string
  readonly denials: readonly string[]
  close(): Promise<void>
}

/** Opens the allowlist proxy in `socketDir`: a run-owned, DooD-mountable dir that `execInPatchedRepo` removes. */
export type RepoExecEgress = (socketDir: string) => Promise<RepoExecEgressSession>

/**
 * Tier-2 public-registry dependency install policy. Required at every hop so a dropped field can never silently
 * re-enable public egress; the stored per-project opt-out is converted to it once at the run entry.
 */
export type RegistryPolicy = 'allow_public' | 'offline_only'

export interface RepoExecOptions {
  /** Patched repository directory (host path). Never mutated; a COW scratch copy is executed instead. */
  repoDir: string
  /**
   * Host checkout whose installed-dependency dirs are copied verbatim (symlinks intact) into the scratch tree. Defaults
   * to `repoDir`; a caller whose patched copy was staged without dep dirs passes the original checkout here.
   */
  depsSourceDir?: string
  /** Shell command run at the repo root inside the container (`sh -c`). */
  command: string
  /** Toolchain image (pre-built, never pulled: `--pull=never`). */
  image: string
  /** Host dir holding lockfile-hash keyed Phase-1 dependency trees. */
  cacheDir: string
  /** Tier-2 public-registry install policy (`offline_only` → Tier 3 `public_registry_deps_opted_out`). */
  registryPolicy: RegistryPolicy
  signal?: AbortSignal
  docker?: RepoExecDocker
  egress?: RepoExecEgress
  /** Host env resolving DooD scratch translation (defaults to the live runtime env). */
  env?: NodeJS.ProcessEnv
  onCounter?: (name: string) => void
}

function tailBytes(chunks: Buffer[], total: number): { text: string; truncated: boolean } {
  const all = Buffer.concat(chunks)
  const limit = REPO_EXEC_BUDGETS.inlineOutputBytes
  return total > limit
    ? { text: all.subarray(all.length - limit).toString('utf8'), truncated: true }
    : { text: all.toString('utf8'), truncated: false }
}

function collector(): {
  push(chunk: Buffer): void
  finish(): { text: string; truncated: boolean }
} {
  let chunks: Buffer[] = []
  let held = 0
  let total = 0
  return {
    push(chunk) {
      chunks.push(chunk)
      held += chunk.length
      total += chunk.length
      if (held > REPO_EXEC_BUDGETS.inlineOutputBytes * 2) {
        const kept = Buffer.concat(chunks).subarray(held - REPO_EXEC_BUDGETS.inlineOutputBytes)
        chunks = [kept]
        held = kept.length
      }
    },
    finish: () => tailBytes(chunks, total),
  }
}

function abortedBeforeSpawn(): DockerExecResult {
  return {
    exitCode: null,
    stdout: '',
    stderr: REPO_EXEC_ABORTED_REASON,
    outputTruncated: false,
  }
}

function containerNameOf(args: readonly string[]): string | null {
  const at = args.indexOf('--name')
  return at >= 0 ? (args[at + 1] ?? null) : null
}

/** Spawn the Docker CLI with the sandbox's Docker env (never the host env); timeout/abort force-removes the container. */
export const defaultRepoExecDocker: RepoExecDocker = (args, signal) =>
  new Promise(resolvePromise => {
    // A pre-aborted `AbortSignal.any` never dispatches `abort`: refuse to start a container nobody would reap.
    if (signal.aborted) {
      resolvePromise(abortedBeforeSpawn())
      return
    }
    const stdout = collector()
    const stderr = collector()
    const child = spawn('docker', [...args], {
      env: dockerEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const deadline = AbortSignal.any([
      signal,
      AbortSignal.timeout(REPO_EXEC_BUDGETS.containerTimeoutMs),
    ])
    const name = containerNameOf(args)
    const onAbort = () => {
      child.kill('SIGKILL')
      if (name)
        spawn('docker', ['rm', '--force', name], { env: dockerEnv(), stdio: 'ignore' }).on(
          'error',
          () => {},
        )
    }
    deadline.addEventListener('abort', onAbort, { once: true })
    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk))
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk))
    child.once('error', err => {
      deadline.removeEventListener('abort', onAbort)
      resolvePromise({
        exitCode: null,
        stdout: '',
        stderr: err.message,
        outputTruncated: false,
        spawnError: err.message,
      })
    })
    child.once('close', code => {
      deadline.removeEventListener('abort', onAbort)
      const out = stdout.finish()
      const err = stderr.finish()
      resolvePromise({
        exitCode: deadline.aborted ? null : code,
        stdout: out.text,
        stderr: err.text,
        outputTruncated: out.truncated || err.truncated,
      })
    })
  })

/** One Tier-3 denial line (`target: reason (detail)`) per shared-proxy `egress_denied` event. */
function egressDenialLine(event: PublicEgressEvent): string | null {
  switch (event.counter) {
    case 'lab.build.egress_allowed':
      return null
    case 'lab.build.egress_denied':
      return `${event.target || `(${event.mode})`}: ${event.reason} (${event.detail})`
    default:
      return assertNever(event, 'Unhandled public egress event')
  }
}

/**
 * The shared public-IP DNS-pinning proxy (`runtime/sandbox/public-egress-proxy.ts`) on a fresh Unix socket, restricted
 * to the exact public-registry allowlist: the `--network none` Phase-1 container's only way out. Production passes the
 * host network; hermetic tests inject a scripted resolver + loopback dialer.
 */
export function createRepoExecEgress(network: PublicEgressNetwork): RepoExecEgress {
  return async socketDir => {
    chmodSync(socketDir, 0o755)
    const denials: string[] = []
    const proxy = await startPublicEgressProxy({
      listen: { kind: 'unix_socket', socketPath: join(socketDir, REPO_EXEC_EGRESS_SOCKET_NAME) },
      hostPolicy: { kind: 'allowlist', hosts: REPO_EXEC_REGISTRY_HOSTS },
      network,
      onEgress: event => {
        const line = egressDenialLine(event)
        if (line !== null) denials.push(line)
      },
    })
    return { socketDir, denials, close: () => proxy.close() }
  }
}

export const defaultRepoExecEgress: RepoExecEgress = createRepoExecEgress({ kind: 'host' })

/**
 * The per-call throwaway scratch: `work` (COW repo copy) + `egress` (proxy socket) + `phase1` all live under ONE root.
 * With DooD scratch translation it is a `repo-exec-<uuid>` session dir inside `KOVO_CONTAINER_SCRATCH_DIR`, so every
 * mount resolves to a volume-subpath / host path the sibling daemon can bind (a raw `/tmp` source exits 125).
 */
interface RepoExecScratch {
  readonly root: string
  readonly workDir: string
  readonly egressDir: string
}

function allocateRepoExecScratch(env: NodeJS.ProcessEnv): RepoExecScratch {
  if (resolveDoodScratchConfig(env)) {
    const sessionId = `repo-exec-${randomUUID()}`
    const workDir = prepareSessionScratchDir(sessionId, 'work', env)
    try {
      return {
        root: dirname(workDir),
        workDir,
        egressDir: prepareSessionScratchDir(sessionId, 'egress', env),
      }
    } catch (err) {
      rmSync(dirname(workDir), { recursive: true, force: true })
      throw err
    }
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-repo-exec-'))
  const egressDir = join(root, 'egress')
  mkdirSync(egressDir, { mode: 0o700 })
  return { root, workDir: join(root, 'work'), egressDir }
}

/** Make a throwaway scratch tree writable by the (different-uid) container user; symlinks are never followed. */
function openScratchPermissions(root: string): void {
  const stack = [root]
  while (stack.length > 0) {
    const dir = stack.pop()!
    chmodSync(dir, 0o777)
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) stack.push(full)
      else chmodSync(full, lstatSync(full).mode | 0o666)
    }
  }
}

/** Copy an installed-dependency tree verbatim (its internal `.bin` symlinks only resolve inside the container). */
function copyDepsTree(from: string, to: string): void {
  cpSync(from, to, {
    recursive: true,
    verbatimSymlinks: true,
    mode: fsConstants.COPYFILE_FICLONE,
    filter: composeSafeCpFilter(from),
  })
}

function unavailable(
  tier: RepoExecTier,
  reason: string,
  from: Partial<DockerExecResult> = {},
  cacheHit?: boolean,
): RepoExecResult {
  return {
    status: 'toolchain_unavailable',
    tier,
    reason,
    exitCode: from.exitCode ?? null,
    stdout: from.stdout ?? '',
    stderr: from.stderr ?? '',
    outputTruncated: from.outputTruncated ?? false,
    ...(cacheHit !== undefined ? { cacheHit } : {}),
  }
}

/** Docker / shell exit-code wire semantics: 125 = container never started, 127 = command not in the image. */
function verdictOf(tier: RepoExecTier, res: DockerExecResult, cacheHit?: boolean): RepoExecResult {
  if (res.spawnError)
    return unavailable(tier, `docker_unavailable: ${res.spawnError}`, res, cacheHit)
  if (res.exitCode === 125) return unavailable(tier, 'container_start_failed', res, cacheHit)
  if (res.exitCode === 127) return unavailable(tier, 'command_not_found', res, cacheHit)
  // No exit code = the container was killed (timeout / abort): the toolchain gave no verdict, so never blame the patch.
  if (res.exitCode === null) return unavailable(tier, 'container_timeout_or_aborted', res, cacheHit)
  return {
    status: res.exitCode === 0 ? 'passed' : 'failed',
    tier,
    exitCode: res.exitCode,
    stdout: res.stdout,
    stderr: res.stderr,
    outputTruncated: res.outputTruncated,
    ...(cacheHit !== undefined ? { cacheHit } : {}),
  }
}

/**
 * Publish a Phase-1 deps tree into the lockfile-hash cache atomically (first writer wins). The atomic rename is the
 * only arbiter: a concurrent writer that published the same key first surfaces as `ENOTEMPTY`/`EEXIST`, and its
 * identical-key tree is reused (never a TOCTOU `existsSync` pre-check).
 */
function publishCacheEntry(
  cacheDir: string,
  key: string,
  depsDirName: string,
  producedDeps: string,
): void {
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 })
  const pending = mkdtempSync(join(cacheDir, `.tmp-${key}-`))
  try {
    copyDepsTree(producedDeps, join(pending, depsDirName))
    try {
      renameSync(pending, join(cacheDir, key))
    } catch (err) {
      // `rename(2)` onto an existing non-empty directory: ENOTEMPTY (Linux) / EEXIST (POSIX-permitted alternative).
      const code = (err as NodeJS.ErrnoException).code
      const lostRace = code === 'ENOTEMPTY' || code === 'EEXIST'
      if (!lostRace || !existsSync(join(cacheDir, key, depsDirName))) throw err
    }
  } finally {
    rmSync(pending, { recursive: true, force: true })
  }
}

/** Where a run got to before a host-side error: the result tier (and Tier-2 cache state) it is reported under. */
interface RepoExecProgress {
  tier: RepoExecTier
  cacheHit?: boolean
}

/**
 * Host-side scratch / copy / cache I/O failed (EACCES, ENOSPC, a cache race, ...): the toolchain produced no verdict,
 * so it is `toolchain_unavailable`, never an exception the caller would read as an inapplicable patch.
 */
function hostErrorUnavailable(progress: RepoExecProgress, err: unknown): RepoExecResult {
  const message = err instanceof Error ? err.message : String(err)
  return unavailable(progress.tier, `host_error: ${message}`, {}, progress.cacheHit)
}

/** Scratch removal never overrides the verdict; a failure is surfaced as a run counter, not thrown. */
function removeScratch(root: string, onCounter: RepoExecOptions['onCounter']): void {
  try {
    rmSync(root, { recursive: true, force: true })
  } catch {
    onCounter?.(REPO_EXEC_SCRATCH_CLEANUP_FAILED_COUNTER)
  }
}

export async function execInPatchedRepo(opts: RepoExecOptions): Promise<RepoExecResult> {
  opts.onCounter?.(REPO_EXEC_RUNS_COUNTER)
  const signal = opts.signal ?? AbortSignal.timeout(REPO_EXEC_BUDGETS.containerTimeoutMs * 2)
  if (signal.aborted) return unavailable('none', REPO_EXEC_ABORTED_REASON)
  const docker = opts.docker ?? defaultRepoExecDocker
  const egress = opts.egress ?? defaultRepoExecEgress
  if (!opts.command.trim()) return unavailable('none', 'empty_command')
  if (!opts.image) return unavailable('none', 'no_toolchain_image')
  const env = opts.env ?? runtimeConfigEnv()
  const progress: RepoExecProgress = { tier: 'none' }
  let scratch: RepoExecScratch
  try {
    scratch = allocateRepoExecScratch(env)
  } catch (err) {
    return hostErrorUnavailable(progress, err)
  }
  try {
    return await runRepoExecTiers(opts, { signal, docker, egress, env, scratch, progress })
  } catch (err) {
    return hostErrorUnavailable(progress, err)
  } finally {
    removeScratch(scratch.root, opts.onCounter)
  }
}

async function runRepoExecTiers(
  opts: RepoExecOptions,
  ctx: {
    signal: AbortSignal
    docker: RepoExecDocker
    egress: RepoExecEgress
    env: NodeJS.ProcessEnv
    scratch: RepoExecScratch
    progress: RepoExecProgress
  },
): Promise<RepoExecResult> {
  const { signal, docker, egress, env, progress } = ctx
  const { root: scratch, workDir, egressDir } = ctx.scratch
  const repoDir = resolve(opts.repoDir)
  const name = (phase: string) => `kovo-repo-exec-${phase}-${randomUUID()}`
  copyRepoTreeWithoutSymlinks(repoDir, workDir, {
    excludeSensitive: true,
    skipRootDirs: REPO_EXEC_PREINSTALLED_DEP_DIRS,
  })
  const depsSource = resolve(opts.depsSourceDir ?? repoDir)
  for (const dir of presentDepDirs(depsSource)) {
    copyDepsTree(join(depsSource, dir), join(workDir, dir))
  }

  const toolchain = selectRepoExecToolchain(repoDir)
  if (detectPreinstalledDeps(depsSource, toolchain).length > 0) {
    progress.tier = 'offline_preinstalled'
    // Every container launch re-checks cancellation first: an aborted run never spawns (nor opens egress).
    if (signal.aborted) return unavailable('offline_preinstalled', REPO_EXEC_ABORTED_REASON)
    openScratchPermissions(workDir)
    const args = buildOfflineRunArgs({
      image: opts.image,
      scratchDir: workDir,
      command: opts.command,
      name: name('t1'),
      env,
    })
    return verdictOf('offline_preinstalled', await docker(args, signal))
  }

  switch (opts.registryPolicy) {
    case 'offline_only':
      return unavailable('none', 'public_registry_deps_opted_out')
    case 'allow_public':
      break
    default:
      return assertNever(opts.registryPolicy, 'Unhandled RegistryPolicy in kovo.repoExec')
  }
  if (!toolchain) return unavailable('none', 'no_supported_lockfile')
  progress.tier = 'registry_deps'

  const staging = join(scratch, 'phase1')
  mkdirSync(staging)
  const staged = stageLockfilesOnly(repoDir, toolchain, staging)
  const key = lockfileCacheKey(toolchain, opts.image, staged)
  const cachedDeps = join(opts.cacheDir, key, toolchain.depsDir)
  const cacheHit = existsSync(cachedDeps)
  progress.cacheHit = cacheHit
  if (!cacheHit) {
    if (signal.aborted) return unavailable('registry_deps', REPO_EXEC_ABORTED_REASON)
    openScratchPermissions(staging)
    let session: RepoExecEgressSession
    try {
      session = await egress(egressDir)
    } catch (err) {
      return unavailable(
        'registry_deps',
        `egress_unavailable: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    let installed: DockerExecResult
    try {
      const args = buildDepInstallRunArgs({
        image: opts.image,
        stagingDir: staging,
        egressSocketDir: session.socketDir,
        toolchain,
        name: name('p1'),
        env,
      })
      installed = await docker(args, signal)
    } finally {
      await session.close()
    }
    if (installed.spawnError || installed.exitCode !== 0) {
      const denials =
        session.denials.length > 0
          ? `\n[egress denied] ${session.denials.join('\n[egress denied] ')}`
          : ''
      return unavailable(
        'registry_deps',
        'dependency_install_failed',
        {
          ...installed,
          stderr: `${installed.stderr}${denials}`,
        },
        false,
      )
    }
    const produced = join(staging, toolchain.depsDir)
    if (!existsSync(produced))
      return unavailable('registry_deps', 'dependency_install_produced_no_deps', installed, false)
    publishCacheEntry(opts.cacheDir, key, toolchain.depsDir, produced)
  } else {
    opts.onCounter?.('remediation.repo_exec.cache_hits')
  }

  if (signal.aborted) return unavailable('registry_deps', REPO_EXEC_ABORTED_REASON, {}, cacheHit)
  copyDepsTree(cachedDeps, join(workDir, toolchain.depsDir))
  openScratchPermissions(workDir)
  const rebuild = phase2RebuildCommand(toolchain)
  if (rebuild) {
    const rebuilt = await docker(
      buildOfflineRunArgs({
        image: opts.image,
        scratchDir: workDir,
        command: rebuild,
        name: name('p2-rebuild'),
        env,
      }),
      signal,
    )
    // An environment failure (native rebuild offline), never a verdict on the patch under test.
    if (rebuilt.spawnError || rebuilt.exitCode !== 0) {
      return unavailable(
        'registry_deps',
        rebuilt.spawnError
          ? `docker_unavailable: ${rebuilt.spawnError}`
          : 'dependency_rebuild_failed',
        rebuilt,
        cacheHit,
      )
    }
  }
  if (signal.aborted) return unavailable('registry_deps', REPO_EXEC_ABORTED_REASON, {}, cacheHit)
  const args = buildOfflineRunArgs({
    image: opts.image,
    scratchDir: workDir,
    command: opts.command,
    name: name('p2'),
    env,
  })
  return verdictOf('registry_deps', await docker(args, signal), cacheHit)
}
