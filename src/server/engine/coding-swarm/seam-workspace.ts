/**
 * The coding swarm's sandbox ports over the run's worker shell pool (`seam.swarmRuntime.workerShellPool`):
 *
 *   - `sandbox`       -> `execBash` on a SHARED warm lease per call, forwarded to the worker session's `shell_exec`
 *                        (`docker-proxy EXEC=0` safe);
 *   - `openWorkspace` -> one workspace per swarm worker. With `leaseMode: 'lazy_shared_pool'` (white-box runs) its
 *                        commands multiplex over the SHARED pool (`/repos` + `/kovo-shared`, both read-only) until one
 *                        needs private state (`createLazyWorkspace`); a pure source sweep never opens a container of
 *                        its own. From then on, or from the first command with `'sticky_workspace'`, it owns ONE
 *                        dedicated (sticky) worker container: a private host scratch dir
 *                        (`prepareStickyScratchDir`: `0o700` / `0o770` + shared worker gid, live staged-scratch
 *                        registry) DooD-mounted read/write at `/kovo-scratch`, plus the ONE run-shared host-written
 *                        plane (`prepareRunSharedDir`: wire index, page bundles, `seedSharedPlane` topology docs,
 *                        the generated `kovo-sdk/` docs `KOVO_SDK_DOCS`: `kovo.d.ts` types + `oracles/*.md` + `examples/`)
 *                        read-only at `/kovo-shared` (its `kovo-sdk/` also read-only at `/kovo-sdk`), identical
 *                        for the Coordinator and every worker. The container opens lazily on the
 *                        first command that needs it; `release()` disposes it in `finally`. With a `runScratchDir` the
 *                        scratch lives under the run's persistent root (`<dataDir>/scratch/<runId>/ws-*`) and survives
 *                        release for the run-file viewer (the orphan sweep owns retention); without one (or when DooD
 *                        cannot mount it: `workspace.run_scratch_unmountable`) it is ephemeral and removed on release.
 *
 * Each sticky container also gets the builtin sandbox relay (`builtin-sandbox-relay.ts`): a `/kovo-scratch` Unix socket
 * plus `kovo-run` / `kovo-board` shims first on the container `PATH`, opened with the first lease and closed on
 * release; every (re)opened lease rotates its capability token. A relay that cannot open is counted
 * (`workspace.relay_unavailable.<code>`) and the shell runs on the image `PATH` alone. The relay serves the worker
 * session bound with `bindBuiltinRelayDispatcher` (its host builtins, under host auth custody); before that bind and
 * after its unbind every in-container builtin is refused fail-closed (`refuseInContainerBuiltin`, exit 2).
 *
 * A container that dies under a command is evicted (disposed, never pooled again) and the command runs once more in a
 * fresh one before the fault reaches the worker (`workspace.shell_replaced`); a pooled fault moves the workspace into its
 * own container for that run. Never replayed: a fault of the run's own stop, a sandbox that cannot start at all, a
 * command whose session RPC timed out (`SessionExecFault`: it may have run), and a command whose relayed host builtin
 * already ran (`workspace.shell_replay_refused`: a prove round is not repeatable).
 *
 * Every workspace still open when the bridge closes is released by `dispose()` (deterministic, idempotent); the shared
 * plane is prepared on the first `openWorkspace` and cleaned up by `dispose()` after every workspace released.
 */
import { dirname, join } from 'node:path'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type {
  RuntimeSandboxExecOutcome,
  RuntimeSandboxPort,
  RuntimeSandboxExecRequest,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import {
  prepareRunSharedDir,
  prepareStickyScratchDir,
  RUN_SHARED_SDK_DIRNAME,
  WORKER_SCRATCH_MOUNT_TARGET,
  WORKER_SHARED_MOUNT_TARGET,
} from '../../runtime/sandbox/worker-backend-mounts.ts'
import { sessionExecFaultOf } from '../../runtime/sandbox/worker-backend-exec.ts'
import { workerSandboxStartupFailureOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import {
  type BuiltinSandboxRelay,
  openBuiltinSandboxRelay,
  type RelayDispatch,
  refuseInContainerBuiltin,
} from './builtin-sandbox-relay.ts'
import { CODING_SWARM_HOST_BUILTINS } from './builtin-command-parser.ts'
import {
  renderProveSdkDocs,
  PROVE_SDK_DOCS_DIRNAME,
} from '../../verify/coding-prove/prove-sdk-docs.ts'
import { KOVO_SDK_DOCS, KOVO_SDK_DTS_FILE } from './kovo-run-render.ts'
import { renderSlimKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import { SHARED_PLANE_README_FILE, writeSharedPlaneReadme } from './shared-plane-readme.ts'
import { SWARM_COORDINATOR_CONVERSATION_ID } from './types.ts'
import { PLAIN_STEP, type Turn0Timeline } from '../../observability/turn0-timeline.ts'
import { dispatchCodingSwarmBuiltin, type RelayedToolHandlers } from './tool-surface.ts'
import type { WorkerShellLease, WorkerShellMounts } from '../worker-shell-pool.ts'
import type { RunSharedPlane, SwarmWorkspace, WorkspaceLeaseMode } from './run-artifacts.ts'

/** The lease surface the sticky workspace uses: a shell-capable session plus its release. */
export type SeamSandboxLease = WorkerShellLease

/**
 * Structural session source: the run's `WorkerShellPool`, or a hosted runner's dedicated worker sessions. With `sticky`
 * mounts it MUST open a dedicated container that `release()` disposes.
 */
export interface SeamSandboxPool {
  acquire(signal: AbortSignal, mounts?: WorkerShellMounts): Promise<SeamSandboxLease>
}

export interface SeamSandboxDeps {
  readonly pool: SeamSandboxPool
  /**
   * The mode every workspace opens in. `lazy_shared_pool` needs a `/repos` mount: without one a command's default
   * working directory is writable, so any relative path is private state.
   */
  readonly leaseMode: WorkspaceLeaseMode
  /** The run's abort signal: aborting it closes every port below. */
  readonly runSignal?: AbortSignal
  readonly bump: (name: string, delta?: number) => void
  /**
   * Host-side seeding of the run-shared plane, called once right after it is prepared (the live seam writes the `$0`
   * repo topology docs and builds the code graph here, `seam-surface.ts`); the first `openWorkspace` awaits it, so the
   * Root's turn 1 sees every seeded file. `signal` aborts with the sandbox (run abort or `dispose()`); a throw or
   * rejection fails the workspace open and releases the plane.
   */
  readonly seedSharedPlane: (sharedDir: string, signal: AbortSignal) => Promise<void> | void
  /** The run's persistent scratch root (`resolveRunScratchRoot`); absent/null => ephemeral per-workspace scratch. */
  readonly runScratchDir?: string | null
  readonly timeline: Turn0Timeline
}

export interface SeamSandbox {
  readonly port: RuntimeSandboxPort
  openWorkspace(workerId: string, signal: AbortSignal): Promise<SwarmWorkspace>
  /** The mode `workerId`'s workspace is in now: what the swarm's memory accounting charges a container for. */
  leaseModeOf(workerId: string): WorkspaceLeaseMode
  /** Whether `workerId`'s own container is open now: until then its memory has not left the host's `MemAvailable`. */
  containerOpen(workerId: string): boolean
  dispose(): Promise<void>
}

/**
 * A worker session's host builtins behind the workspace relay: the SAME builtin table a direct `bash` builtin call
 * dispatches through (role refusals, `last-run.out` staging, counters). The relay's close signal is not threaded: the
 * kernel's `runProofScript` port takes no per-call signal, so each builtin is bounded by the run signal / budget
 * exactly like a direct call. A frame still in flight when its shell call settles (exit, timeout, kill) is counted
 * (`workspace.relay.dispatch_outlived_shell`): the host builtin it serves outlives the shell that asked for it.
 */
function relayBuiltinDispatch(relayed: RelayedToolHandlers): RelayDispatch {
  return async call => {
    const { builtin, argv, stdin } = call
    const r = await relayed.serve(call, handlers =>
      dispatchCodingSwarmBuiltin(builtin, [...argv], stdin, handlers, { kind: 'relayed' }),
    )
    return { outcome: 'relay_builtin', exitCode: r.exitCode, text: r.text }
  }
}

/**
 * One `shell_exec` on a leased session: the worker's lossless result (`exec`), or the session threw (`broken`, so the
 * pool never reuses it). Never both, never neither.
 */
type LeaseExec =
  | { readonly kind: 'exec'; readonly res: RuntimeSandboxExecOutcome }
  | { readonly kind: 'broken'; readonly err: unknown }

async function execOnLease(
  lease: SeamSandboxLease,
  req: RuntimeSandboxExecRequest,
  signal: AbortSignal,
  bump: SeamSandboxDeps['bump'],
  relay: BuiltinSandboxRelay | null,
): Promise<LeaseExec> {
  let res: RuntimeSandboxExecOutcome
  try {
    res = await lease.session.shellExec(
      {
        command: req.command,
        ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
        ...(req.env !== undefined ? { env: { ...req.env } } : {}),
        ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
        ...(req.maxInlineBytes !== undefined ? { maxInlineBytes: req.maxInlineBytes } : {}),
        // Only a relay serves host builtins, so only its marker can pause the shell's clock.
        ...(req.hostWaitMs !== undefined && relay !== null
          ? { hostWait: { markerPath: relay.waitMarkerPath, maxMs: req.hostWaitMs } }
          : {}),
      },
      signal,
    )
  } catch (err) {
    return { kind: 'broken', err }
  }
  if (res.truncated) {
    bump('sandbox.shell_exec.spilled')
    if (res.spillTruncated) bump('sandbox.shell_exec.spill_truncated')
  }
  return { kind: 'exec', res }
}

/**
 * Whether a fresh container can serve what `err` interrupted: not after a stop, when no sandbox can start at all, or
 * when the session timed out on a command that may already have run (`SessionExecFault`).
 */
const replaceable = (err: unknown, signal: AbortSignal): boolean =>
  !signal.aborted && workerSandboxStartupFailureOf(err) === null && sessionExecFaultOf(err) === null

/**
 * UID-safe scratch permission flush, run inside the worker container (GNU find): only entries the container's own UID
 * owns are widened (a host-written / foreign-UID entry is never chmod-ed: that was a guaranteed EPERM), a foreign
 * directory the container cannot list is pruned instead of failing the walk, and an own directory missing owner bits
 * is fixed one at a time BEFORE find descends into it (pre-order `\;`); every other own entry is batched (`+`).
 * Symlinks are never operands (chmod would follow them out of the scratch), matching `chmod -R` traversal.
 */
const SCRATCH_HOST_FLUSH_COMMAND =
  `u="$(id -u)"; find ${WORKER_SCRATCH_MOUNT_TARGET} ` +
  '\\( -type d ! -user "$u" \\( ! -readable -o ! -executable \\) \\) -prune ' +
  '-o -type d -user "$u" ! -perm -u=rwx -exec chmod u+rwX,g+rwX {} \\; ' +
  '-o ! -type l -user "$u" -exec chmod u+rwX,g+rwX {} +'

/**
 * What only a private container serves: the relay shims of the host builtins, and every writable path of a worker
 * container (`/kovo-scratch`, `/tmp` = `HOME`, `/dev/shm`) with the names a shell reaches them by. The rest of the
 * container is read-only, so a command naming none of these leaves nothing a later command could look for.
 */
const PRIVATE_STATE_TOKENS: readonly string[] = [
  ...CODING_SWARM_HOST_BUILTINS,
  WORKER_SCRATCH_MOUNT_TARGET,
  'KOVO_SCRATCH',
  '/tmp',
  'TMPDIR',
  'mktemp',
  'HOME',
  '~',
  '/dev/shm',
]

/** Over-matching (`awk '$1 ~ /x/'`) only costs a container; the command itself runs the same in either mode. */
function needsPrivateState(req: RuntimeSandboxExecRequest): boolean {
  if (req.hostWaitMs !== undefined) return true // the relay's wait marker lives in the private scratch
  const text = `${req.cwd ?? ''}\n${req.command}`
  return PRIVATE_STATE_TOKENS.some(token => text.includes(token))
}

interface LazyWorkspacePorts {
  readonly leaseMode: WorkspaceLeaseMode
  readonly execShared: RuntimeSandboxPort['execBash']
  readonly execSticky: RuntimeSandboxPort['execBash']
  /** The workspace's lane signal: a fault after its abort is the stop itself. */
  readonly signal: AbortSignal
  readonly bump: SeamSandboxDeps['bump']
  /** The workspace moved to its own container (called once, before that container opens). */
  readonly onPromoted: () => void
}

/**
 * One worker's shell over both lease modes. A command that needs private state promotes the workspace before it runs. An
 * output too large to answer inline promotes it after: its spill is a scratch write whose path the worker must be able
 * to read later, so the command runs again in the private container (a shared one has nothing but read-only mounts and
 * no network, so the first run left no effect).
 */
function createLazyWorkspace(o: LazyWorkspacePorts): RuntimeSandboxPort {
  let mode = o.leaseMode
  const promote = (reason: 'private_state' | 'output_spill' | 'shared_fault'): void => {
    if (mode === 'sticky_workspace') return // a parallel command of this worker promoted it first
    mode = 'sticky_workspace'
    o.onPromoted()
    o.bump(`workspace.promoted.${reason}`)
  }
  return {
    async execBash(req) {
      if (mode === 'sticky_workspace') return o.execSticky(req)
      if (needsPrivateState(req)) {
        promote('private_state')
        return o.execSticky(req)
      }
      let res: RuntimeSandboxExecOutcome
      try {
        res = await o.execShared(req)
      } catch (err) {
        // The pooled container is already evicted, and another idle one may have died with it: the command runs again in
        // the workspace's own fresh container (a spill past the pooled `/tmp` size also lands here).
        promote('shared_fault')
        if (!replaceable(err, o.signal)) throw err
        o.bump('workspace.shell_replaced')
        return o.execSticky(req)
      }
      if (!res.truncated) return res
      promote('output_spill')
      return o.execSticky(req)
    },
  }
}

const shellQuote = (s: string): string => `'${s.replaceAll("'", "'\\''")}'`

/** The slim type index, the topic docs, then `README.md` (every plane file + schema + jq one-liner). */
function publishManuals(sharedDir: string, timeline: Turn0Timeline): void {
  timeline.surface.trace({
    ...PLAIN_STEP,
    atom: { kind: 'type_index_published' },
    run: () =>
      writeFileAtomic(join(sharedDir, KOVO_SDK_DTS_FILE), renderSlimKovoSdkDts(), SHARED_FILE_MODE),
    succeeded: () => ({
      kind: 'type_index_published',
      files: timeline.files(sharedDir, [KOVO_SDK_DTS_FILE]),
    }),
  })
  const docsDir = join(sharedDir, PROVE_SDK_DOCS_DIRNAME)
  timeline.surface.trace({
    ...PLAIN_STEP,
    atom: { kind: 'manual_pages_published' },
    run: () => {
      mkdirShared(docsDir)
      const docs = renderProveSdkDocs()
      for (const doc of docs)
        writeFileAtomic(join(docsDir, doc.file), doc.markdown, SHARED_FILE_MODE)
      return docs.map(doc => doc.file)
    },
    succeeded: names => ({
      kind: 'manual_pages_published',
      files: timeline.files(docsDir, names),
    }),
  })
  timeline.surface.trace({
    ...PLAIN_STEP,
    atom: { kind: 'readme_published' },
    run: () => writeSharedPlaneReadme(sharedDir),
    succeeded: () => ({
      kind: 'readme_published',
      files: timeline.files(sharedDir, [SHARED_PLANE_README_FILE]),
    }),
  })
}

export function createSeamSandbox(deps: SeamSandboxDeps): SeamSandbox {
  const { pool, runSignal, bump, timeline } = deps
  // `AbortSignal.any` is born aborted when the run signal already is, so a pre-aborted run never opens a lease or
  // scratch dir; no listener is attached, so nothing leaks past `dispose()`.
  const controller = new AbortController()
  const closed = runSignal ? AbortSignal.any([runSignal, controller.signal]) : controller.signal
  const open = new Set<SwarmWorkspace>()
  // Workers whose open workspace was promoted to its own container; an entry leaves with its workspace.
  const promoted = new Set<string>()
  // Workers whose own container is open; an entry leaves when that container is dropped.
  const containers = new Set<string>()
  // The run-shared plane: prepared once (first workspace), mounted read-only into every workspace, cleaned on dispose.
  let shared: { readonly plane: RunSharedPlane; readonly cleanup: () => void } | null = null
  // One preparation at a time: concurrent first `openWorkspace` calls share it; a failed one is retried by the next.
  let preparing: Promise<RunSharedPlane> | null = null
  const sharedPlane = (): Promise<RunSharedPlane> =>
    (preparing ??= prepareSharedPlane().catch((err: unknown) => {
      preparing = null
      throw err
    }))
  const prepareSharedPlane = async (): Promise<RunSharedPlane> => {
    if (shared) return shared.plane
    const dir = timeline.workspace.trace({
      ...PLAIN_STEP,
      atom: { kind: 'shared_folder_created' },
      run: () => prepareRunSharedDir(runtimeConfigEnv(), deps.runScratchDir ?? undefined),
      succeeded: () => ({ kind: 'shared_folder_created' }),
    })
    try {
      // Read-only proof-script SDK (`kovo.d.ts`, `oracles/*.md`, `examples/*`) at `/kovo-sdk` and
      // `/kovo-shared/kovo-sdk`; nested doc dirs (`examples/`) are created shared-mode like the SDK dir itself.
      const sdkDir = join(dir.sharedDir, RUN_SHARED_SDK_DIRNAME)
      timeline.workspace.trace({
        ...PLAIN_STEP,
        atom: { kind: 'sdk_docs_written' },
        run: () => {
          mkdirShared(sdkDir)
          for (const [file, render] of Object.entries(KOVO_SDK_DOCS)) {
            const path = join(sdkDir, file)
            mkdirShared(dirname(path))
            writeFileAtomic(path, render(), SHARED_FILE_MODE)
          }
        },
        succeeded: () => ({
          kind: 'sdk_docs_written',
          files: timeline.files(sdkDir, Object.keys(KOVO_SDK_DOCS)),
        }),
      })
      // After the static docs: the run's seeding binds `kovo-sdk/kovo.d.ts` to its own personas (`publishPlanePersonas`).
      await deps.seedSharedPlane(dir.sharedDir, closed)
      // SDK v2 entry points: `/kovo-shared/kovo.d.ts` (compact member index over `kovo-sdk/kovo.d.ts`) + the topic
      // docs `/kovo-shared/docs/*.md`.
      publishManuals(dir.sharedDir, timeline)
    } catch (err) {
      dir.cleanup()
      throw err
    }
    shared = {
      plane: { hostDir: dir.sharedDir, mountedAt: WORKER_SHARED_MOUNT_TARGET },
      cleanup: dir.cleanup,
    }
    bump('workspace.shared_plane_prepared')
    return shared.plane
  }
  const assertOpen = (signal: AbortSignal = closed): void => {
    if (!signal.aborted) return
    const reason: unknown = signal.reason
    const detail = reason instanceof Error ? reason.message : String(reason)
    throw new Error(`coding-swarm seam sandbox is closed or aborted: ${detail}`)
  }

  const port: RuntimeSandboxPort = {
    async execBash(req) {
      assertOpen()
      bump('sandbox.shell_exec.calls')
      const run = async (): Promise<LeaseExec> => {
        const lease = await pool.acquire(closed)
        const out = await execOnLease(lease, req, closed, bump, null)
        await lease.release(out.kind === 'broken')
        return out
      }
      let out = await run()
      if (out.kind === 'broken' && replaceable(out.err, closed)) {
        bump('sandbox.shell_replaced')
        out = await run()
      }
      if (out.kind === 'broken') throw out.err
      return out.res
    },
  }

  const openWorkspace = async (workerId: string, signal: AbortSignal): Promise<SwarmWorkspace> => {
    const laneSignal = AbortSignal.any([signal, closed])
    assertOpen(laneSignal)
    const runScratchDir = deps.runScratchDir ?? undefined
    const prepare = () => prepareStickyScratchDir(runtimeConfigEnv(), runScratchDir)
    const scratch =
      workerId === SWARM_COORDINATOR_CONVERSATION_ID
        ? timeline.workspace.trace({
            ...PLAIN_STEP,
            atom: { kind: 'root_folder_created' },
            run: prepare,
            succeeded: () => ({ kind: 'root_folder_created' }),
          })
        : prepare()
    if (runScratchDir !== undefined && !scratch.persistent)
      bump('workspace.run_scratch_unmountable')
    let plane: RunSharedPlane
    try {
      plane = await sharedPlane()
      assertOpen(laneSignal) // aborted / disposed while the plane was seeding: never open past it
    } catch (err) {
      scratch.cleanup()
      throw err
    }
    const mounts: WorkerShellMounts = {
      kind: 'sticky',
      scratchDir: scratch.scratchDir,
      sharedDir: plane.hostDir,
    }
    let lease: Promise<SeamSandboxLease> | null = null
    let released: Promise<void> | null = null
    let relay: Promise<BuiltinSandboxRelay | null> | null = null
    // The bound session's host builtins; fail-closed refusal while no session is bound.
    let dispatch: RelayDispatch = refuseInContainerBuiltin
    let relayInFlight = 0 // relay frames being served host-side right now
    let relayServed = 0 // relay frames ever dispatched: a command that raised it is never replayed
    // Never (re)opened once released: `closeRelay` owns the one relay this workspace ever opened.
    const relayOf = (): Promise<BuiltinSandboxRelay | null> =>
      released
        ? Promise.resolve(null)
        : (relay ??= openBuiltinSandboxRelay({
            scratchDir: scratch.scratchDir,
            mountedAt: WORKER_SCRATCH_MOUNT_TARGET,
            dispatch: async (call, signal) => {
              relayInFlight += 1
              relayServed += 1
              try {
                return await dispatch(call, signal)
              } finally {
                relayInFlight -= 1
              }
            },
            bump,
          }).catch((err: unknown) => {
            const code = (err as { code?: unknown } | null)?.code
            bump(`workspace.relay_unavailable.${typeof code === 'string' ? code : 'error'}`)
            return null
          }))
    // A (re)opened sticky container gets a fresh relay token before its first command runs.
    const openLease = async (): Promise<SeamSandboxLease> => {
      const [held, r] = await Promise.all([pool.acquire(laneSignal, mounts), relayOf()])
      containers.add(workerId)
      try {
        r?.rotateToken()
      } catch {
        // Never leaks the acquired lease: the shims then fail with an explicit token refusal (exit 126).
        bump('workspace.relay.token_rotate_failed')
      }
      return held
    }
    const closeRelay = async (): Promise<void> => {
      const held = relay
      relay = null
      await (await held)?.close()
    }
    const dropLease = async (broken: boolean): Promise<void> => {
      const held = lease
      lease = null
      if (!held) return
      const close = (l: SeamSandboxLease): Promise<void> => {
        containers.delete(workerId)
        return l.release(broken)
      }
      await held.then(close).catch(() => bump('workspace.lease_open_failed'))
    }
    // Non-root worker files (`mkdtemp` 0o700 TMPDIRs, spills) would otherwise stay unreadable / unsweepable by a
    // different-UID host: while the sticky container is still up, widen the scratch to the owner + shared group,
    // bounded by the swarm's unwind flush grace (`SWARM_DRAIN_FLUSH_GRACE_MS`).
    const openScratchForHost = async (): Promise<boolean> => {
      const held = lease
      if (!held) return false
      const leased = await held.catch(() => null) // a failed open is reported by `dropLease`
      if (!leased) return false
      const out = await execOnLease(
        leased,
        { command: SCRATCH_HOST_FLUSH_COMMAND, timeoutMs: SWARM_DRAIN_FLUSH_GRACE_MS },
        new AbortController().signal, // never the (possibly aborted) lane signal; bounded by the shell deadline
        bump,
        null,
      )
      if (out.kind === 'broken' || out.res.exitCode !== 0) bump('workspace.scratch_chmod_failed')
      return out.kind === 'broken'
    }
    const assertUsable = (): void => {
      if (released) throw new Error(`coding-swarm workspace ${workerId} is released.`)
      assertOpen(laneSignal)
    }
    const execShared: RuntimeSandboxPort['execBash'] = async req => {
      const held = await pool
        .acquire(laneSignal, { kind: 'shared_plane', sharedDir: plane.hostDir })
        .catch((err: unknown) => {
          bump('workspace.lease_open_failed')
          throw err
        })
      const out = await execOnLease(held, req, laneSignal, bump, null)
      let reusable = out.kind === 'exec'
      if (out.kind === 'exec' && out.res.truncated) {
        // The spill sits in the pooled container's memory-backed `/tmp`: drop it, or drop the container.
        const rm = { command: `rm -f -- ${shellQuote(out.res.outputPath)}` }
        const dropped = await execOnLease(held, rm, laneSignal, bump, null)
        reusable = dropped.kind === 'exec' && dropped.res.exitCode === 0
        if (!reusable) bump('workspace.shared_spill_drop_failed')
      }
      await held.release(!reusable)
      if (out.kind === 'broken') throw out.err
      bump('workspace.shared_pool_exec')
      return out.res
    }
    /** One run in the current sticky container (opened when there is none); a broken one is evicted before it returns. */
    const runSticky = async (req: RuntimeSandboxExecRequest): Promise<LeaseExec> => {
      if (!lease) {
        bump('workspace.container_opened')
        lease = openLease()
      }
      const used = lease
      let held: SeamSandboxLease
      try {
        held = await used
      } catch (err) {
        // A failed container start is surfaced to the caller and retried on the next command (never cached).
        if (lease === used) lease = null
        bump('workspace.lease_open_failed')
        throw err
      }
      const served = await relayOf()
      const shellPath = served?.shellPath
      const run =
        shellPath && req.env?.PATH === undefined
          ? { ...req, env: { ...req.env, PATH: shellPath } }
          : req
      const out = await execOnLease(held, run, laneSignal, bump, served)
      if (relayInFlight > 0) bump('workspace.relay.dispatch_outlived_shell')
      // Only the container this command ran in is evicted: a parallel command that broke with it may have replaced it.
      if (out.kind === 'broken' && lease === used) await dropLease(true)
      return out
    }
    const execSticky: RuntimeSandboxPort['execBash'] = async req => {
      assertUsable() // released or aborted while a shared run was in flight: never open a container past it
      const servedBefore = relayServed
      let out = await runSticky(req)
      if (out.kind === 'broken' && !released && replaceable(out.err, laneSignal)) {
        if (relayServed === servedBefore) {
          bump('workspace.shell_replaced') // the scratch (and its files) survive the container
          out = await runSticky(req)
        } else bump('workspace.shell_replay_refused')
      }
      if (out.kind === 'broken') throw out.err
      return out.res
    }
    const shell = createLazyWorkspace({
      leaseMode: deps.leaseMode,
      execShared,
      execSticky,
      signal: laneSignal,
      bump,
      onPromoted: () => void promoted.add(workerId),
    })
    const workspace: SwarmWorkspace = {
      scratchDir: scratch.scratchDir,
      mountedAt: WORKER_SCRATCH_MOUNT_TARGET,
      shared: plane,
      sandbox: {
        async execBash(req) {
          assertUsable()
          bump('sandbox.shell_exec.calls')
          bump('workspace.shell_exec.calls')
          return shell.execBash(req)
        },
      },
      bindBuiltinRelayDispatcher(handlers) {
        if (dispatch !== refuseInContainerBuiltin)
          throw new Error(
            `coding-swarm workspace ${workerId} relay already serves a bound session.`,
          )
        // A per-bind identity: a stale handle never unbinds a later session's binding.
        const bound = relayBuiltinDispatch(handlers)
        dispatch = bound
        bump('workspace.relay.dispatcher_bound')
        return () => {
          if (dispatch !== bound) return
          dispatch = refuseInContainerBuiltin
          bump('workspace.relay.dispatcher_unbound')
        }
      },
      release() {
        // The relay listener closes beside the container stop, never behind it: a stop that hangs past its
        // SIGTERM deadline must not keep the host-side relay socket (a live event-loop handle) open.
        released ??= openScratchForHost()
          .then(async broken => {
            const dropped = dropLease(broken)
            try {
              await closeRelay()
            } finally {
              await dropped
            }
          })
          .finally(() => {
            open.delete(workspace)
            promoted.delete(workerId)
            try {
              scratch.cleanup()
            } catch {
              // Ephemeral scratch the host cannot unlink: unregistered, so the orphan sweeper reclaims it.
              bump('workspace.scratch_cleanup_failed')
            }
          })
        return released
      },
    }
    open.add(workspace)
    bump('workspace.opened')
    return workspace
  }

  return {
    port,
    openWorkspace,
    containerOpen: workerId => containers.has(workerId),
    leaseModeOf: workerId => (promoted.has(workerId) ? 'sticky_workspace' : deps.leaseMode),
    async dispose() {
      controller.abort(new Error('coding-swarm seam sandbox closed.'))
      await Promise.allSettled([...open].map(w => w.release()))
      // Join a preparation still seeding (its waits abort with `closed`) so the plane it publishes is cleaned here.
      await Promise.allSettled([preparing])
      preparing = null
      const held = shared
      shared = null
      held?.cleanup()
    },
  }
}
