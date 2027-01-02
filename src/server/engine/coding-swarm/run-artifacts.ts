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
 *     bundle the run fetched. Without workspaces it is the host-only `<engine scratch root>/shared` every session of
 *     the run shares (host paths, like all scratch), and the read-only fallback serves it to all of them, at its host
 *     path and at the same `/kovo-shared/<file>` paths (incl. the generated `README.md`).
 *   - Generated SDK (`kovo.d.ts` + per-oracle `oracles/*.md`, `KOVO_SDK_DOCS`): read-only at `/kovo-sdk` in every workspace;
 *     without one the read-only fallback serves the same `/kovo-sdk/<file>` paths from the same table (mode parity).
 *   - `last-run.out`: EVERY `kovo-run` output (any exit) is staged there, so the full output of a compacted or
 *     shell-filtered call (`kovo-run ... | jq ...` runs in the workspace bash through the relay) stays readable.
 *   - Explore scripts: each `kovo-run` explore round's script is persisted BEFORE the round runs as `exchanges/r<N>.js`
 *     beside that round's `r<N>-e<M>.*` exchange archive, for the worker to read; `--prove --from` replays the run-wide
 *     `RunReplayStore` record instead (it outlives this workspace and is addressable by every worker).
 *   - Prove runs: every `kovo-run --prove` execution that reached the prove host (confirmed, rejected, refused, errored
 *     or dry run) is staged as `exchanges/p<N>.{js,out,json}` (script, stdout, structured outcome), each written
 *     atomically through `redact()` / `redactJsonValue()`, so no rejection vanishes when `last-run.out` is overwritten.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { lstatSync } from 'node:fs'
import { readdir, readFile, realpath, stat, writeFile } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type ExploreScriptInput,
  type KovoScanRuntime,
  type ProofScriptErrorClass,
  type ProofScriptOutcome,
  type ProveRejectionFactsWire,
  type RuntimeSandboxPort,
} from '../../core/ports/kovo-scan-runtime.ts'
import { ensureWorkerReadablePath } from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { KOVO_RUN_EXIT, KOVO_SDK_DIR, KOVO_SDK_DOCS } from './kovo-run-render.ts'
import { proveDiagnosticsOf, type ProveDiagnostics } from './kovo-run-prove-text.ts'
import { KOVO_SHARED_DIR, listSharedPlaneDir, readSharedPlaneFile } from './shared-plane-readme.ts'
import {
  usageError,
  type CodingSwarmToolOutput,
  type KovoRunOrigin,
  type RelayedToolHandlers,
} from './tool-surface.ts'

/** The run-shared, host-written plane (read-only in every workspace): wire index + archived page bundles. */
export interface RunSharedPlane {
  /** Host directory the host appends / archives into. */
  readonly hostDir: string
  /** Path commands see it at (`/kovo-shared` when mounted, else the host dir). */
  readonly mountedAt: string
}

/** A worker's dedicated sandbox with its private scratch mounted (`SwarmWorkspaceProvider`). */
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
  bindBuiltinRelayDispatcher(handlers: RelayedToolHandlers): () => void
  /** Dispose the container and remove the scratch dir (idempotent). */
  release(): Promise<void>
}

/**
 * Where a workspace runs its commands: over the shared pool until one needs private state, or in its own container. A
 * lazy workspace moves to `sticky_workspace` once and never back.
 */
export type WorkspaceLeaseMode = 'lazy_shared_pool' | 'sticky_workspace'

/** Whether the run provisions per-worker workspaces, or names why every worker runs on host-only scratch. */
export type SwarmWorkspaceProvider =
  | {
      readonly kind: 'provisioned'
      /** Open one worker's dedicated container + `/kovo-scratch` mount. */
      readonly open: (workerId: string, signal: AbortSignal) => Promise<SwarmWorkspace>
      /** The mode a worker's workspace is in now. */
      readonly leaseModeOf: (workerId: string) => WorkspaceLeaseMode
      /** Whether a worker's own container is open now (a sticky one opens at its first command, not at the spawn). */
      readonly containerOpen: (workerId: string) => boolean
    }
  | { readonly kind: 'host_only'; readonly reason: string }

/** One worker's workspace from the run's provider (`undefined`: the run is host-only, nothing is opened). */
export async function openSwarmWorkspace(
  provider: SwarmWorkspaceProvider,
  workerId: string,
  signal: AbortSignal,
): Promise<SwarmWorkspace | undefined> {
  switch (provider.kind) {
    case 'provisioned':
      return await provider.open(workerId, signal)
    case 'host_only':
      return undefined
    default:
      return assertNever(provider, 'SwarmWorkspaceProvider')
  }
}

/** Container leases of the running agents. */
export interface WorkerLeases {
  /** Sub-workers that own no container. */
  readonly containerless: number
  /** Agents, the Root included, charged a container that is not open yet. */
  readonly unopened: number
}

/** Leases of the run's provider. A host-only run keeps the conservative one-slot-per-agent charge: none ever opens. */
export function workerLeasesOf(
  provider: SwarmWorkspaceProvider,
  rootId: string,
  workerIds: readonly string[],
): WorkerLeases {
  switch (provider.kind) {
    case 'provisioned': {
      const isLazy = (id: string) => provider.leaseModeOf(id) === 'lazy_shared_pool'
      const unopened = [rootId, ...workerIds].filter(
        id => !isLazy(id) && !provider.containerOpen(id),
      )
      return { containerless: workerIds.filter(isLazy).length, unopened: unopened.length }
    }
    case 'host_only':
      return { containerless: 0, unopened: 1 + workerIds.length }
    default:
      return assertNever(provider, 'SwarmWorkspaceProvider')
  }
}

/** The mount facts a `WorkerScratch` renders paths against (the shell / relay / lifecycle members are not read). */
type SwarmWorkspaceMounts = Pick<SwarmWorkspace, 'mountedAt' | 'shared'>

/** The unmounted (host paths only) run-shared plane under `root`: `<root>/shared`. */
export function hostOnlyPlaneOf(root: string): RunSharedPlane {
  const dir = join(resolve(root), 'shared')
  return { hostDir: dir, mountedAt: dir }
}

/** Host path of the plane's append-only browser wire index (`<shared>/wire-index.jsonl`). */
export function sharedWireIndexFile(plane: RunSharedPlane): string {
  return join(plane.hostDir, WIRE_INDEX_FILE)
}

/** Every `kovo-run`'s full output (overwritten per call). */
const LAST_RUN_FILE = 'last-run.out'
/** The explore exchange archive dir; also holds each round's persisted script `r<N>.js`. */
const EXCHANGES_DIR = 'exchanges'
const EXPLORE_SCRIPT_EXT = '.js'
/** Sibling of `r<N>.js`: the model tool call + durable transcript session the round answers (`ExploreRoundCall`). */
const EXPLORE_CALL_EXT = '.call.json'

/**
 * `exchanges/r<N>.call.json`: joins explore round `r<N>` (and its `r<N>-e<M>` exchanges) to the transcript tool call
 * that ran it (`toolCallId`, the durable row's `toolCall.id`) in session `sessionId`; `toolCallId` is `null` for a
 * round relayed from inside a compound command (no provider call id reaches the host).
 */
interface ExploreRoundCall {
  readonly toolCallId: string | null
  readonly sessionId: string
}

function exploreRoundCallOf(origin: KovoRunOrigin, sessionId: string): ExploreRoundCall {
  switch (origin.kind) {
    case 'tool_call':
      return { toolCallId: origin.toolCallId, sessionId }
    case 'relayed':
      return { toolCallId: null, sessionId }
    default:
      return assertNever(origin, 'kovo-run origin')
  }
}

/** A staged `--prove` run's files beside the explore archive: `p<N>.js` script, `p<N>.out` stdout, `p<N>.json` facts. */
const PROVE_RUN_EXTS = ['.js', '.out', '.json'] as const

/** The closed disposition of one `kovo-run --prove` execution (`exchanges/p<N>.json`). */
type ProveRunDisposition = 'confirmed' | 'rejected' | 'preflight_refused' | 'errored' | 'dry_run'

/** `exchanges/p<N>.json` (v1): one `kovo-run --prove` execution's structured outcome (every leaf redacted on write). */
interface ProveRunRecord {
  readonly version: 1
  readonly id: string
  readonly round: 1 | 2
  readonly oracle: string
  readonly mode: string | null
  /** The proved op / path (`--op`, else the host's path template, else `--path`); `null` when none was named. */
  readonly opKey: string | null
  /** The worker-scored verdict: a kernel confirmation WITH its host receipt (receiptless confirms fail closed). */
  readonly confirmed: boolean
  readonly receiptId: string | null
  readonly reasonCode: string | null
  readonly disposition: ProveRunDisposition
  /** `rejectionFacts.witness.kind` of a settled-round rejection; `null` when the host attached no witness. */
  readonly witnessKind: string | null
  /** The host's structured rejection facts (`ProveRejectionDiff` v1 facts) of a settled round, else `null`. */
  readonly facts: ProveRejectionFactsWire | null
  /** The rejection's settlement diagnostics, the same projection the rendered verdict carries (every miss). */
  readonly diagnostics: ProveDiagnostics
  readonly errorClass: ProofScriptErrorClass | null
  readonly failedStage: string | null
  readonly exitCode: number
}

/** One `--prove` execution to stage: its script, rendered stdout and the host outcome it rendered. */
export interface ProveRunStage {
  readonly script: string
  readonly output: string
  readonly exitCode: number
  readonly outcome: ProofScriptOutcome
  /** The worker-scored verdict (`renderProveRun(...).confirmed`). */
  readonly confirmed: boolean
  readonly mode: string | null
  readonly opKey: string | null
  readonly dryRun: boolean
}

function proveDispositionOf(run: ProveRunStage): ProveRunDisposition {
  const o = run.outcome
  if (run.dryRun && o.failedStage === PROVE_DRY_RUN_STAGE) return 'dry_run'
  if (run.confirmed) return 'confirmed'
  if (o.preflightRefused === true) return 'preflight_refused'
  return o.errorClass !== undefined ? 'errored' : 'rejected'
}

/** The `p<N>.json` record of one staged `--prove` run (before redaction). */
export function proveRunRecordOf(id: string, run: ProveRunStage): ProveRunRecord {
  const o = run.outcome
  const receiptless = o.confirmed && !run.confirmed
  return {
    version: 1,
    id,
    round: o.round,
    oracle: o.oracle,
    mode: run.mode,
    opKey: run.opKey,
    confirmed: run.confirmed,
    receiptId: run.confirmed ? (o.receiptId ?? null) : null,
    reasonCode: receiptless ? 'confirmed_without_receipt' : (o.reasonCode ?? null),
    disposition: proveDispositionOf(run),
    witnessKind: o.rejectionFacts?.witness?.kind ?? null,
    facts: o.rejectionFacts ?? null,
    diagnostics: proveDiagnosticsOf(o, text => text),
    errorClass: o.errorClass ?? null,
    failedStage: o.failedStage ?? null,
    exitCode: run.exitCode,
  }
}

/** Round number of an explore script id `r<N>` (N >= 1, canonical decimal), else `null`. */
function exploreRoundOf(id: string): number | null {
  if (!id.startsWith('r')) return null
  const n = Number(id.slice(1))
  return Number.isSafeInteger(n) && n >= 1 && `r${n}` === id ? n : null
}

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

/** Sorted direct children of one `/kovo-sdk` directory (`''` = the root) in `KOVO_SDK_DOCS`, named like `ls` does. */
function sdkDocChildren(dir: string): string[] {
  const prefix = dir === '' ? '' : `${dir}/`
  const names = Object.keys(KOVO_SDK_DOCS)
    .filter(doc => doc.startsWith(prefix))
    .map(doc => doc.slice(prefix.length).split('/')[0]!)
  return [...new Set(names)].sort()
}

/** One worker's scratch: host root for writes, the model-visible root for every rendered path. */
export class WorkerScratch {
  readonly root: string
  /** `/kovo-scratch` inside a workspace, else the host root. */
  readonly shownRoot: string
  /** The run-shared plane this scratch's explore rounds append the wire index / archive bundles into. */
  readonly shared: RunSharedPlane
  private readonly mounted: boolean
  /** Host dir of the explore exchange archive and the persisted `r<N>.js` explore scripts. */
  readonly exploreDir: string

  /** `hostPlane`: the plane of an unmounted scratch (a workspace brings its own); a lone session keeps its own. */
  constructor(
    hostDir: string,
    workspace: SwarmWorkspaceMounts | undefined,
    hostPlane: RunSharedPlane = hostOnlyPlaneOf(hostDir),
  ) {
    this.root = resolve(hostDir)
    this.shownRoot = workspace?.mountedAt ?? this.root
    this.shared = workspace?.shared ?? hostPlane
    this.mounted = workspace !== undefined
    this.exploreDir = join(this.root, EXCHANGES_DIR)
  }

  /** Make host-written scratch files / dirs readable by the workspace container's UID 10001 (no-op unmounted). */
  shareWithWorker(...hostPaths: readonly string[]): void {
    if (!this.mounted) return
    for (const p of hostPaths) ensureWorkerReadablePath(p, this.root)
  }

  /** Share one explore round's archived exchange files (each `archive.artifact` / `.meta` container path). */
  shareExploreArchive(exchanges: readonly ProveExploreExchange[]): void {
    if (!this.mounted) return
    const archiveDir = this.exploreDir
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
      containerDir: this.shown(this.exploreDir),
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

  /** Unmounted only: a `/kovo-shared` or host-plane path -> its path in the host-only plane (`null`: any other). */
  private unmountedSharedHostPath(p: string): string | null {
    if (this.mounted || !isAbsolute(p)) return null
    const root = [KOVO_SHARED_DIR, this.shared.hostDir].find(dir => within(dir, resolve(p)))
    return root === undefined ? null : join(this.shared.hostDir, relative(root, resolve(p)))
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
        const children = sdkDocChildren(name)
        if (Object.hasOwn(KOVO_SDK_DOCS, name)) listings.push(path)
        else if (children.length > 0) listings.push(children.join('\n'))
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
   * overwritten per call — the one staged artifact, named in the `bash` tool surface. Every reader that needs it is
   * race-free: a compacted (`--compact` prove) or shell-filtered (relay) call runs alone (`codingSwarmCallScheduling`),
   * so it reads its own builtin's output; concurrent plain explore calls race last-writer-wins, but each one's full
   * output already reaches the model in its own result (spilled past the inline ceiling, the spill naming its path).
   */
  async stageLastRun(output: string): Promise<void> {
    const file = join(this.root, LAST_RUN_FILE)
    await writeFile(file, output)
    this.shareWithWorker(file)
  }

  /** Stage one `kovo-run` result (any exit) as `last-run.out`; an unwritable stage is one notice under the result it keeps. */
  async stageKovoRun(
    out: CodingSwarmToolOutput,
    counter: (name: string) => void,
  ): Promise<CodingSwarmToolOutput> {
    try {
      await this.stageLastRun(out.text)
      return out
    } catch (err) {
      counter('kovo_run.last_run_stage_error')
      const notice = `[host notice] ${LAST_RUN_FILE} not written (this result is complete): ${errorSummary(err)}`
      return { ...out, text: `${out.text}\n${notice}` }
    }
  }

  /**
   * Persist one explore round's script as `exchanges/r<N>.js` plus its `r<N>.call.json` tool-call join
   * (`ExploreRoundCall`; atomic writes, shared with the worker) before the round runs, counted
   * `explore_script_persisted`; returns the model-visible script path. Throws on a malformed id or a planted
   * non-directory `exchanges` (the container can write `/kovo-scratch`).
   */
  stageExploreScript(
    id: string,
    script: string,
    counter: (name: string) => void,
    origin: KovoRunOrigin,
    sessionId: string,
  ): string {
    if (exploreRoundOf(id) === null) throw new Error(`malformed explore script id: ${id}`)
    mkdirShared(this.exploreDir)
    if (!lstatSync(this.exploreDir).isDirectory())
      throw new Error(`${EXCHANGES_DIR} is not a directory in the worker scratch`)
    const file = join(this.exploreDir, `${id}${EXPLORE_SCRIPT_EXT}`)
    writeFileAtomic(file, script, SHARED_FILE_MODE)
    const callFile = join(this.exploreDir, `${id}${EXPLORE_CALL_EXT}`)
    const call = exploreRoundCallOf(origin, sessionId)
    writeFileAtomic(callFile, `${JSON.stringify(call)}\n`, SHARED_FILE_MODE)
    this.shareWithWorker(this.exploreDir, file, callFile)
    counter('explore_script_persisted')
    return this.shown(file)
  }

  /**
   * Stage one `kovo-run --prove` execution as `exchanges/p<seq>.{js,out,json}` (script, stdout, `ProveRunRecord`):
   * every file is written atomically (temp + rename) through the shared `redact()` / `redactJsonValue()` scrub and
   * shared with the worker; the JSON lands last, so a present `p<N>.json` implies its `.js` / `.out`. Counted
   * `prove_run_staged`. Throws on a non-positive seq or a planted non-directory `exchanges`.
   */
  stageProveRun(seq: number, run: ProveRunStage, counter: (name: string) => void): void {
    if (!Number.isSafeInteger(seq) || seq < 1) throw new Error(`malformed prove run seq: ${seq}`)
    mkdirShared(this.exploreDir)
    if (!lstatSync(this.exploreDir).isDirectory())
      throw new Error(`${EXCHANGES_DIR} is not a directory in the worker scratch`)
    const id = `p${seq}`
    const record = redactJsonValue(proveRunRecordOf(id, run))
    const bodies = [redact(run.script), redact(run.output), `${JSON.stringify(record, null, 2)}\n`]
    const files = PROVE_RUN_EXTS.map(ext => join(this.exploreDir, `${id}${ext}`))
    files.forEach((file, i) => writeFileAtomic(file, bodies[i]!, SHARED_FILE_MODE))
    this.shareWithWorker(this.exploreDir, ...files)
    counter('prove_run_staged')
  }
}
