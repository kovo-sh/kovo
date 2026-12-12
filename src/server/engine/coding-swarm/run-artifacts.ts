/**
 * Where a coding-swarm worker's run artifacts live and how commands reach them (split from `worker-loop.ts`).
 *
 *   - Workspace: with a `SwarmWorkspace` the worker's private host scratch (spills, checkpoint, board / surface-map
 *     briefs, the untruncated explore exchange archive, `last-run.out`) is mounted read/write at `/kovo-scratch` in
 *     its own sandbox container, so EVERY command — `jq`, `rg`, `python3`, `ast-grep` over scratch files included —
 *     runs there and every path the model sees is the container path.
 *   - Without a workspace the scratch stays host-only: paths are host paths, and the read-only fallback
 *     (`ls`, `cat`, `sed -n 'A,Bp'`) serves scratch + repo reads when no sandbox can see them.
 *   - Run-shared plane: ONE host-written directory per run (`/kovo-shared` in every workspace, read-only) holding the
 *     browser wire index (`wire-index.jsonl`, appended by every worker's WireTap) and archived page bundles
 *     (`bundles/<sha12>.{js,html}`, written by `kovo.fetchPageBundles`), so any worker can `rg` every live client
 *     bundle the run fetched. Without a workspace it is host-only `<scratch>/shared` (host paths, like all scratch),
 *     and the read-only fallback also serves the same `/kovo-shared/<file>` paths (incl. the generated `README.md`).
 *   - Generated SDK (`kovo.d.ts` + oracle `recipes.md`, `KOVO_SDK_DOCS`): read-only at `/kovo-sdk` in every workspace;
 *     without one the read-only fallback serves the same `/kovo-sdk/<file>` paths from the same table (mode parity).
 *   - Builtin pipes (`kovo-run ... | jq ...`): EVERY builtin output lands in `last-run.out` and a filter reads it in the
 *     sandbox (`cat /kovo-scratch/last-run.out | <filter>`); without a mount it travels inline, bounded by the
 *     registered `MAX_SHELL_COMMAND_BYTES`.
 */
import { readdir, readFile, realpath, stat, writeFile } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { quotePosixShellArg } from '../../../shared/curl-parser.ts'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import { MAX_SHELL_COMMAND_BYTES } from '../../core/budgets/run-safety-budgets-shell.ts'
import type {
  ExploreScriptInput,
  KovoScanRuntime,
  RuntimeSandboxPort,
} from '../../core/ports/kovo-scan-runtime.ts'
import { ensureWorkerReadablePath } from '../../runtime/sandbox/worker-backend-mounts.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { KOVO_RUN_EXIT, KOVO_SDK_DIR, KOVO_SDK_DOCS } from './kovo-run-render.ts'
import { KOVO_SHARED_DIR, listSharedPlaneDir, readSharedPlaneFile } from './shared-plane-readme.ts'
import {
  renderSandboxResult,
  usageError,
  type CodingSwarmToolHandlers,
  type CodingSwarmToolOutput,
} from './tool-surface.ts'

/** The run-shared, host-written plane (read-only in every workspace): wire index + archived page bundles. */
export interface RunSharedPlane {
  /** Host directory the host appends / archives into. */
  readonly hostDir: string
  /** Path commands see it at (`/kovo-shared` when mounted, else the host dir). */
  readonly mountedAt: string
}

/** A worker's dedicated sandbox with its private scratch mounted (`rt.openWorkspace`). */
export interface SwarmWorkspace {
  /** Host path of the worker's private scratch dir (the host writes spills / archives here). */
  readonly scratchDir: string
  /** Container path the scratch dir is mounted at (`/kovo-scratch`). */
  readonly mountedAt: string
  /** The run's shared plane, mounted read-only at `/kovo-shared` (same directory for every workspace of the run). */
  readonly shared: RunSharedPlane
  /** Shell on the worker's own container (scratch mounted read/write). */
  readonly sandbox: RuntimeSandboxPort
  /**
   * Serve the workspace relay's in-container `kovo-run` / `kovo-board` calls with a worker session's host builtins (the
   * same builtin table as a direct `bash` call); until bound and after unbinding they are refused (exit 2). One session
   * at a time: a second bind throws. Returns the idempotent unbind.
   */
  bindBuiltinRelayDispatcher(handlers: CodingSwarmToolHandlers): () => void
  /** Dispose the container and remove the scratch dir (idempotent). */
  release(): Promise<void>
}

/** The mount facts a `WorkerScratch` renders paths against (the shell / relay / lifecycle members are not read). */
type SwarmWorkspaceMounts = Pick<SwarmWorkspace, 'mountedAt' | 'shared'>

/** The run-shared plane a worker scratch writes into: the workspace's mounted plane, else host-only `<scratch>/shared`. */
export function sharedPlaneOf(
  hostDir: string,
  workspace: SwarmWorkspaceMounts | undefined,
): RunSharedPlane {
  if (workspace) return workspace.shared
  const dir = join(resolve(hostDir), 'shared')
  return { hostDir: dir, mountedAt: dir }
}

/** Host path of the plane's append-only browser wire index (`<shared>/wire-index.jsonl`). */
export function sharedWireIndexFile(plane: RunSharedPlane): string {
  return join(plane.hostDir, WIRE_INDEX_FILE)
}

/** The builtin-pipe handoff file (overwritten per pipe). */
const LAST_RUN_FILE = 'last-run.out'

type ReadOnlyRepo = NonNullable<KovoScanRuntime['repo']> & {
  listFiles?(prefix?: string): Promise<readonly string[]>
}

function errorStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined
  const e = err as { status?: unknown; statusCode?: unknown; cause?: unknown }
  for (const v of [e.status, e.statusCode]) if (typeof v === 'number') return v
  return e.cause !== undefined && e.cause !== err ? errorStatus(e.cause) : undefined
}

export function errorName(err: unknown): string {
  return typeof err === 'object' && err !== null && typeof (err as Error).name === 'string'
    ? (err as Error).name
    : ''
}

export function errorSummary(err: unknown): string {
  const status = errorStatus(err)
  const msg = err instanceof Error ? err.message : String(err)
  return `${errorName(err) || 'Error'}${status !== undefined ? ` (status ${status})` : ''}: ${msg}`
}

/** A retryable host / infra failure of `kovo-run` (exit 3): `<prefix><ErrorName (status N)>: <message>`. */
export const kovoRunHostError = (prefix: string, err: unknown): CodingSwarmToolOutput => ({
  exitCode: KOVO_RUN_EXIT.hostError,
  text: `${prefix}${errorSummary(err)}`,
})

function within(root: string, p: string): boolean {
  const rel = relative(root, p)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/** One worker's scratch: host root for writes, the model-visible root for every rendered path. */
export class WorkerScratch {
  readonly root: string
  /** `/kovo-scratch` inside a workspace, else the host root. */
  readonly shownRoot: string
  /** The run-shared plane this scratch's explore rounds append the wire index / archive bundles into. */
  readonly shared: RunSharedPlane
  private readonly mounted: boolean

  constructor(hostDir: string, workspace: SwarmWorkspaceMounts | undefined) {
    this.root = resolve(hostDir)
    this.shownRoot = workspace?.mountedAt ?? this.root
    this.shared = sharedPlaneOf(this.root, workspace)
    this.mounted = workspace !== undefined
  }

  /** Make host-written scratch files / dirs readable by the workspace container's UID 10001 (no-op unmounted). */
  shareWithWorker(...hostPaths: readonly string[]): void {
    if (!this.mounted) return
    for (const p of hostPaths) ensureWorkerReadablePath(p, this.root)
  }

  /** Share one explore round's archived exchange files (each `archive.artifact` / `.meta` container path). */
  shareExploreArchive(exchanges: readonly ProveExploreExchange[]): void {
    if (!this.mounted) return
    const archiveDir = join(this.root, 'exchanges')
    const containerDir = this.shown(archiveDir)
    const files: string[] = []
    for (const ex of exchanges) {
      for (const p of ex.archive ? [ex.archive.artifact, ex.archive.meta] : []) {
        const rel = relative(containerDir, p)
        if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
          throw new Error('explore archive path outside the worker exchanges dir')
        }
        files.push(join(archiveDir, rel))
      }
    }
    if (files.length > 0) this.shareWithWorker(archiveDir, ...files)
  }

  /** Host path -> the path commands see. */
  shown(hostPath: string): string {
    const rel = relative(this.root, resolve(hostPath))
    return rel === '' ? this.shownRoot : join(this.shownRoot, rel)
  }

  /**
   * Explore archive binding for `kernel.runExploreScript`: host write dir + rendered container dir, the run-shared
   * plane (wire index + `bundles/`) the round's browser frames and fetched page bundles land in, and the script id
   * (`r<N>`) the round's exchanges are archived under (`exchanges/r<N>-e<M>.body`).
   */
  exploreArchive(runTag: string): NonNullable<ExploreScriptInput['archive']> {
    return {
      scratchDir: this.root,
      containerDir: this.shown(join(this.root, 'exchanges')),
      shared: { dir: this.shared.hostDir, containerDir: this.shared.mountedAt },
      runTag,
    }
  }

  isHostPath(p: string): boolean {
    return isAbsolute(p) && within(this.root, resolve(p))
  }

  /** Unmounted only: `/kovo-sdk` (no container mounts it), served from the same `KOVO_SDK_DOCS` table. */
  private isUnmountedSdkPath(p: string): boolean {
    return !this.mounted && isAbsolute(p) && within(KOVO_SDK_DIR, resolve(p))
  }

  /** Unmounted only: `/kovo-shared/<rel>` -> the host-only plane dir (`null` for any other path). */
  private unmountedSharedHostPath(p: string): string | null {
    if (this.mounted || !isAbsolute(p) || !within(KOVO_SHARED_DIR, resolve(p))) return null
    return join(this.shared.hostDir, relative(KOVO_SHARED_DIR, resolve(p)))
  }

  /** Paths only the host can serve (the read-only fallback): unmounted scratch, `/kovo-sdk` and `/kovo-shared`. */
  servesHostSide(p: string): boolean {
    return (
      this.isHostPath(p) || this.isUnmountedSdkPath(p) || this.unmountedSharedHostPath(p) !== null
    )
  }

  private async readLines(p: string, start: number, end: number, repo: ReadOnlyRepo | null) {
    const sharedPath = this.unmountedSharedHostPath(p)
    if (sharedPath !== null) {
      const text = await readSharedPlaneFile(this.shared.hostDir, sharedPath)
      return text
        .split('\n')
        .slice(start - 1, end)
        .join('\n')
    }
    if (this.isUnmountedSdkPath(p)) {
      const name = relative(KOVO_SDK_DIR, resolve(p))
      if (!Object.hasOwn(KOVO_SDK_DOCS, name)) throw new Error(`no such SDK doc: ${p}`)
      return KOVO_SDK_DOCS[name]!()
        .split('\n')
        .slice(start - 1, end)
        .join('\n')
    }
    if (this.isHostPath(p)) {
      const lines = (await readFile(resolve(p), 'utf8')).split('\n')
      return lines.slice(start - 1, end).join('\n')
    }
    if (!repo) throw new Error('no source checkout on this run')
    return repo.readSlice(p, start, end)
  }

  /** Read-only fallback (no sandbox can see the path) over host scratch + repo; `null` = unsupported command. */
  async readOnly(argv: string[], repo: ReadOnlyRepo | null): Promise<CodingSwarmToolOutput | null> {
    const [cmd, ...args] = argv
    try {
      if (cmd === 'cat' && args.length === 1) {
        return {
          exitCode: 0,
          text: await this.readLines(args[0]!, 1, Number.MAX_SAFE_INTEGER, repo),
        }
      }
      if (cmd === 'sed' && args.length === 3 && args[0] === '-n') {
        const m = /^(\d+),(\d+)p$/.exec(args[1]!)
        if (!m) return { exitCode: 2, text: "sed: only -n 'A,Bp' <file> is supported" }
        return {
          exitCode: 0,
          text: await this.readLines(args[2]!, Number(m[1]), Number(m[2]), repo),
        }
      }
      if (cmd === 'ls') return await this.ls(args, repo)
    } catch (err) {
      return { exitCode: 1, text: `${cmd}: ${errorSummary(err)}` }
    }
    return null
  }

  private async ls(args: string[], repo: ReadOnlyRepo | null): Promise<CodingSwarmToolOutput> {
    const paths: string[] = []
    let options = true
    // Accept common display flags while retaining the repo port's names-only output.
    for (const arg of args) {
      if (options && arg === '--') options = false
      else if (!options || !arg.startsWith('-') || arg === '-') paths.push(arg)
      else if (!/^(?:-[1aAhl]+|--all|--almost-all|--human-readable)$/.test(arg))
        return usageError(`ls: unsupported option: ${arg}`)
    }
    const listings: string[] = []
    for (const path of paths.length > 0 ? paths : ['.']) {
      const sharedPath = this.unmountedSharedHostPath(path)
      if (sharedPath !== null) {
        listings.push((await listSharedPlaneDir(this.shared.hostDir, sharedPath)).join('\n'))
        continue
      }
      if (this.isUnmountedSdkPath(path)) {
        const name = relative(KOVO_SDK_DIR, resolve(path))
        if (name === '') listings.push(Object.keys(KOVO_SDK_DOCS).sort().join('\n'))
        else if (Object.hasOwn(KOVO_SDK_DOCS, name)) listings.push(path)
        else return { exitCode: 1, text: `ls: no such SDK doc: ${path}` }
        continue
      }
      const scratch = this.isHostPath(path)
      const base = scratch ? this.root : repo?.rootDir
      if (!base) return { exitCode: 1, text: 'ls: no source listing on this run' }
      const root = resolve(base)
      const abs = resolve(root, path)
      const outside = { exitCode: 1, text: `ls: path outside the read-only root: ${path}` }
      if (!within(root, abs)) return outside
      const actual = path === '.' ? root : await realpath(abs)
      if (path !== '.' && !within(await realpath(root), actual)) return outside
      if (path !== '.' && (await stat(actual)).isFile()) listings.push(path)
      else if (scratch) listings.push((await readdir(actual)).sort().join('\n'))
      else if (repo?.listFiles)
        listings.push((await repo.listFiles(relative(root, abs) || undefined)).join('\n'))
      else return { exitCode: 1, text: 'ls: no source listing on this run' }
    }
    return { exitCode: 0, text: listings.filter(Boolean).join('\n') }
  }

  /**
   * Stage a builtin's full output (any exit: confirmations, rejections, usage and host errors alike) as `last-run.out`,
   * overwritten per call. Concurrent explore calls of one turn race last-writer-wins; a piped call runs alone
   * (`codingSwarmCallScheduling`), so its filter always reads its own output.
   */
  async stageLastRun(output: string): Promise<void> {
    const file = join(this.root, LAST_RUN_FILE)
    await writeFile(file, output)
    this.shareWithWorker(file)
  }

  /** Stage one `kovo-run` result (any exit) as `last-run.out`; an unwritable stage is a retryable host error (3). */
  async stageKovoRun(
    out: CodingSwarmToolOutput,
    counter: (name: string) => void,
  ): Promise<CodingSwarmToolOutput> {
    try {
      await this.stageLastRun(out.text)
      return out
    } catch (err) {
      counter('kovo_run.last_run_stage_error')
      return kovoRunHostError(`${out.text}\nkovo-run: host error: `, err)
    }
  }

  /**
   * Pipe a builtin's exact output (any exit; the caller applies pipefail) through one stdin-only filter in the
   * sandbox. The output is staged as `last-run.out` first (readable afterwards); a mounted workspace reads it in place,
   * otherwise it rides inline. `null` = no sandbox can run the filter.
   */
  async pipeBuiltin(
    output: string,
    filterArgv: readonly string[],
    sandbox: RuntimeSandboxPort | undefined,
    mounted: boolean,
  ): Promise<CodingSwarmToolOutput | null> {
    if (!sandbox) return null
    const file = join(this.root, LAST_RUN_FILE)
    await this.stageLastRun(output)
    const filter = filterArgv.map(quotePosixShellArg).join(' ')
    let source = `cat ${quotePosixShellArg(this.shown(file))}`
    if (!mounted) {
      // The sandbox cannot see host scratch: transport the output literally, including NUL bytes.
      const input = output.replace(/\\/g, '\\\\').replace(/\0/g, '\\0000')
      source = `printf %b ${quotePosixShellArg(input)}`
    }
    const command = `${source} | ${filter}`
    if (Buffer.byteLength(command) > MAX_SHELL_COMMAND_BYTES) {
      return { exitCode: 1, text: 'bash: builtin output exceeds the sandbox pipe limit' }
    }
    try {
      const r = await sandbox.execBash({ command, env: { KOVO_SCRATCH: this.shownRoot } })
      return { exitCode: r.exitCode, text: renderSandboxResult(r) }
    } catch (err) {
      return { exitCode: 1, text: `bash: sandbox error: ${errorSummary(err)}` }
    }
  }
}
