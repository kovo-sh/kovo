/**
 * The coding swarm's sandbox ports over the run's worker shell pool (`seam.swarmRuntime.workerShellPool`):
 *
 *   - `sandbox`       -> `execBash` on a SHARED warm lease per call, forwarded to the worker session's `shell_exec`
 *                        (`docker-proxy EXEC=0` safe);
 *   - `openWorkspace` -> ONE dedicated (sticky) worker container per swarm worker: a private host scratch dir
 *                        (`prepareStickyScratchDir`: `0o700` / `0o770` + shared worker gid, live staged-scratch
 *                        registry) DooD-mounted read/write at `/kovo-scratch`, plus the ONE run-shared host-written
 *                        plane (`prepareRunSharedDir`: wire index, page bundles, `seedSharedPlane` topology docs,
 *                        the generated `kovo-sdk/` docs `KOVO_SDK_DOCS`: `kovo.d.ts` types + oracle `recipes.md` + `examples/`)
 *                        read-only at `/kovo-shared` (its `kovo-sdk/` also read-only at `/kovo-sdk`), identical
 *                        for the Coordinator and every worker. The container
 *                        opens lazily on the
 *                        worker's first command; `release()` disposes it in `finally`. With a `runScratchDir` the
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
 * When the session static pass staged the entrypoint-sink index, its `$0` sibling-guard asymmetry projection
 * (`ast-guard-asymmetry.txt`, `cam-guard-asymmetry-map.ts`) is published beside it on the plane (advisory, counted).
 *
 * Every workspace still open when the bridge closes is released by `dispose()` (deterministic, idempotent); the shared
 * plane is prepared on the first `openWorkspace` and cleaned up by `dispose()` after every workspace released.
 */
import { dirname, join } from 'node:path'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type {
  RuntimeSandboxExecOutcome,
  RuntimeSandboxExecRequest,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import {
  type GuardAsymmetryPublication,
  publishGuardAsymmetryMap,
} from '../../discovery/audit/cam-guard-asymmetry-map.ts'
import { publishStagedEntrypointSinkIndex } from '../../discovery/surface-entrypoint-sink-index.ts'
import {
  prepareRunSharedDir,
  prepareStickyScratchDir,
  RUN_SHARED_SDK_DIRNAME,
  WORKER_SCRATCH_MOUNT_TARGET,
  WORKER_SHARED_MOUNT_TARGET,
} from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  type BuiltinSandboxRelay,
  openBuiltinSandboxRelay,
  type RelayDispatch,
  refuseInContainerBuiltin,
} from './builtin-sandbox-relay.ts'
import {
  renderProveSdkDocs,
  PROVE_SDK_DOCS_DIRNAME,
} from '../../verify/coding-prove/prove-sdk-docs.ts'
import { KOVO_SDK_DOCS, KOVO_SDK_DTS_FILE } from './kovo-run-render.ts'
import { writeSharedPlaneReadme } from './shared-plane-readme.ts'
import { type CodingSwarmToolHandlers, dispatchCodingSwarmBuiltin } from './tool-surface.ts'
import type { WorkerShellLease, WorkerShellMounts } from '../worker-shell-pool.ts'
import type { RunSharedPlane, SwarmSandboxPort, SwarmWorkspace } from './run-artifacts.ts'

/** The lease surface the sticky workspace uses: a shell-capable session plus its release. */
export type SeamSandboxLease = WorkerShellLease

/**
 * Structural session source: the run's `WorkerShellPool`, or a hosted runner's dedicated worker sessions. With `mounts`
 * it MUST open a dedicated container (sticky workspace) that `release()` disposes.
 */
export interface SeamSandboxPool {
  acquire(signal: AbortSignal, mounts?: WorkerShellMounts): Promise<SeamSandboxLease>
}

export interface SeamSandboxDeps {
  readonly pool: SeamSandboxPool
  /** The run's abort signal: aborting it closes every port below. */
  readonly runSignal?: AbortSignal
  readonly bump: (name: string, delta?: number) => void
  /**
   * Host-side seeding of the run-shared plane, called once right after it is prepared (the live seam writes the `$0`
   * repo topology docs here, `seam-surface.ts`); a throw fails the workspace open and releases the plane.
   */
  readonly seedSharedPlane: (sharedDir: string) => void
  /** The run's persistent scratch root (`resolveRunScratchRoot`); absent/null => ephemeral per-workspace scratch. */
  readonly runScratchDir?: string | null
}

export interface SeamSandbox {
  readonly port: SwarmSandboxPort
  openWorkspace(workerId: string, signal: AbortSignal): Promise<SwarmWorkspace>
  dispose(): Promise<void>
}

/**
 * A worker session's host builtins behind the workspace relay: the SAME builtin table a direct `bash` builtin call
 * dispatches through (role refusals, `last-run.out` staging, counters). The relay's close signal is not threaded: the
 * kernel's `runProofScript` port takes no per-call signal, so each builtin is bounded by the run signal / budget
 * exactly like a direct call. A frame still in flight when its shell call settles (exit, timeout, kill) is counted
 * (`workspace.relay.dispatch_outlived_shell`): the host builtin it serves outlives the shell that asked for it.
 */
function relayBuiltinDispatch(h: CodingSwarmToolHandlers): RelayDispatch {
  return async call => {
    const r = await dispatchCodingSwarmBuiltin(call.builtin, [...call.argv], call.stdin, h)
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
): Promise<LeaseExec> {
  let res: RuntimeSandboxExecOutcome
  try {
    res = await lease.session.shellExec(
      {
        command: req.command,
        ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
        ...(req.env !== undefined ? { env: { ...req.env } } : {}),
        ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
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
 * The Turn-0 `$0` sibling-guard asymmetry map (`ast-guard-asymmetry.txt`), projected from the just-published entrypoint
 * index. Advisory: a malformed index or failed write is counted (`workspace.ast_guard_asymmetry.failed.<code>`) and the
 * plane opens without the map, never failing the workspace.
 */
function publishAsymmetryMap(sharedDir: string, bump: SeamSandboxDeps['bump']): void {
  let out: GuardAsymmetryPublication
  try {
    out = publishGuardAsymmetryMap(sharedDir)
  } catch (err) {
    const code =
      (err as NodeJS.ErrnoException).code ?? (err instanceof Error ? err.name : 'unknown')
    bump(`workspace.ast_guard_asymmetry.failed.${code}`)
    return
  }
  bump(`workspace.ast_guard_asymmetry.${out.kind}`)
  if (out.kind === 'published' && out.omittedControllers > 0)
    bump('workspace.ast_guard_asymmetry.omitted_controllers', out.omittedControllers)
}

export function createSeamSandbox(deps: SeamSandboxDeps): SeamSandbox {
  const { pool, runSignal, bump } = deps
  // `AbortSignal.any` is born aborted when the run signal already is, so a pre-aborted run never opens a lease or
  // scratch dir; no listener is attached, so nothing leaks past `dispose()`.
  const controller = new AbortController()
  const closed = runSignal ? AbortSignal.any([runSignal, controller.signal]) : controller.signal
  const open = new Set<SwarmWorkspace>()
  // The run-shared plane: prepared once (first workspace), mounted read-only into every workspace, cleaned on dispose.
  let shared: { readonly plane: RunSharedPlane; readonly cleanup: () => void } | null = null
  const sharedPlane = (): RunSharedPlane => {
    if (shared) return shared.plane
    const dir = prepareRunSharedDir(runtimeConfigEnv(), deps.runScratchDir ?? undefined)
    try {
      deps.seedSharedPlane(dir.sharedDir)
      // Track d: the session static pass's staged `entrypoint-sink-index.jsonl` (run scratch root) onto the plane.
      if (deps.runScratchDir) {
        const published = publishStagedEntrypointSinkIndex(deps.runScratchDir, dir.sharedDir)
        bump(`workspace.entrypoint_sink_index.${published ? 'published' : 'not_staged'}`)
        if (published) publishAsymmetryMap(dir.sharedDir, bump)
      }
      // Read-only proof-script SDK (`kovo.d.ts`, oracle `recipes.md`, `examples/*`) at `/kovo-sdk` and
      // `/kovo-shared/kovo-sdk`; nested doc dirs (`examples/`) are created shared-mode like the SDK dir itself.
      const sdkDir = join(dir.sharedDir, RUN_SHARED_SDK_DIRNAME)
      mkdirShared(sdkDir)
      for (const [file, render] of Object.entries(KOVO_SDK_DOCS)) {
        const path = join(sdkDir, file)
        mkdirShared(dirname(path))
        writeFileAtomic(path, render(), SHARED_FILE_MODE)
      }
      // SDK v2 entry points: `/kovo-shared/kovo.d.ts` (the same generated d.ts) + the topic docs `/kovo-shared/docs/*.md`.
      const dts = KOVO_SDK_DOCS[KOVO_SDK_DTS_FILE]()
      writeFileAtomic(join(dir.sharedDir, KOVO_SDK_DTS_FILE), dts, SHARED_FILE_MODE)
      const docsDir = join(dir.sharedDir, PROVE_SDK_DOCS_DIRNAME)
      mkdirShared(docsDir)
      for (const doc of renderProveSdkDocs())
        writeFileAtomic(join(docsDir, doc.file), doc.markdown, SHARED_FILE_MODE)
      writeSharedPlaneReadme(dir.sharedDir) // `/kovo-shared/README.md`: every plane file + schema + jq one-liner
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

  const port: SwarmSandboxPort = {
    async execBash(req) {
      assertOpen()
      bump('sandbox.shell_exec.calls')
      const lease = await pool.acquire(closed)
      const out = await execOnLease(lease, req, closed, bump)
      await lease.release(out.kind === 'broken')
      if (out.kind === 'broken') throw out.err
      return out.res
    },
  }

  const openWorkspace = async (workerId: string, signal: AbortSignal): Promise<SwarmWorkspace> => {
    const laneSignal = AbortSignal.any([signal, closed])
    assertOpen(laneSignal)
    const runScratchDir = deps.runScratchDir ?? undefined
    const scratch = prepareStickyScratchDir(runtimeConfigEnv(), runScratchDir)
    if (runScratchDir !== undefined && !scratch.persistent)
      bump('workspace.run_scratch_unmountable')
    let plane: RunSharedPlane
    try {
      plane = sharedPlane()
    } catch (err) {
      scratch.cleanup()
      throw err
    }
    const mounts: WorkerShellMounts = { scratchDir: scratch.scratchDir, sharedDir: plane.hostDir }
    let lease: Promise<SeamSandboxLease> | null = null
    let released: Promise<void> | null = null
    let relay: Promise<BuiltinSandboxRelay | null> | null = null
    // The bound session's host builtins; fail-closed refusal while no session is bound.
    let dispatch: RelayDispatch = refuseInContainerBuiltin
    let relayInFlight = 0 // relay frames being served host-side right now
    // Never (re)opened once released: `closeRelay` owns the one relay this workspace ever opened.
    const relayOf = (): Promise<BuiltinSandboxRelay | null> =>
      released
        ? Promise.resolve(null)
        : (relay ??= openBuiltinSandboxRelay({
            scratchDir: scratch.scratchDir,
            mountedAt: WORKER_SCRATCH_MOUNT_TARGET,
            dispatch: async (call, signal) => {
              relayInFlight += 1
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
      if (held)
        await held.then(l => l.release(broken)).catch(() => bump('workspace.lease_open_failed'))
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
      )
      if (out.kind === 'broken' || out.res.exitCode !== 0) bump('workspace.scratch_chmod_failed')
      return out.kind === 'broken'
    }
    const workspace: SwarmWorkspace = {
      scratchDir: scratch.scratchDir,
      mountedAt: WORKER_SCRATCH_MOUNT_TARGET,
      shared: plane,
      sandbox: {
        async execBash(req) {
          if (released) throw new Error(`coding-swarm workspace ${workerId} is released.`)
          assertOpen(laneSignal)
          bump('sandbox.shell_exec.calls')
          bump('workspace.shell_exec.calls')
          if (!lease) {
            bump('workspace.container_opened')
            lease = openLease()
          }
          let held: SeamSandboxLease
          try {
            held = await lease
          } catch (err) {
            // A failed container start is surfaced to the caller and retried on the next command (never cached).
            lease = null
            bump('workspace.lease_open_failed')
            throw err
          }
          const shellPath = (await relayOf())?.shellPath
          const env =
            shellPath && req.env?.PATH === undefined ? { ...req.env, PATH: shellPath } : req.env
          const out = await execOnLease(held, { ...req, env }, laneSignal, bump)
          if (relayInFlight > 0) bump('workspace.relay.dispatch_outlived_shell')
          // A broken sticky container is replaced on the next command; the scratch (and its files) survive.
          if (out.kind === 'broken') {
            await dropLease(true)
            throw out.err
          }
          return out.res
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
    async dispose() {
      controller.abort(new Error('coding-swarm seam sandbox closed.'))
      await Promise.allSettled([...open].map(w => w.release()))
      const held = shared
      shared = null
      held?.cleanup()
    },
  }
}
