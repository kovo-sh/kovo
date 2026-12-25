/**
 * Worker backend contracts (Council 15 split of `worker-backend.ts`): host <-> worker wire schemas, session /
 * container option types, container labels, and the `WorkerHost` services contract the
 * `worker-backend.ts` facade injects into the sandbox mechanism modules. Import through the facade.
 */
import { realpathSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import { z } from 'zod'
import {
  MAX_SHELL_COMMAND_BYTES,
  MAX_SHELL_ENV_VALUE_BYTES,
  MAX_SHELL_HOST_WAIT_MS,
  MAX_SHELL_INLINE_BYTES,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_INLINE_BYTES,
  MIN_SHELL_TIMEOUT_MS,
} from '../../core/budgets/run-safety-budgets-shell.ts'
import { WORKER_BRIDGE_BUDGETS } from '../../core/budgets/run-safety-budgets-worker-bridge.ts'

const pathSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){0,3}$/)
const outputNameSchema = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/)
export const workerNamespace = 'dev.kovo.workspace'
// Attribution labels: a leaked container must identify its run/assignment/session.
export const runNamespace = 'dev.kovo.run'
export const assignmentNamespace = 'dev.kovo.assignment'
export const sessionNamespace = 'dev.kovo.session'
export const createdAtNamespace = 'dev.kovo.created-at'
/** Matrix cells label every container so the cell reaper can remove exactly its own. */
export const cellNamespace = 'dev.kovo.cell'
/** Host PID that created/owns the container; stale sweep never reaps live-PID containers. */
export const WORKER_OWNER_PID_LABEL = 'kovo.owner_pid'
/** Linux PID namespace inode link (`pid:[...]`) of the owner process. */
export const WORKER_OWNER_PID_NS_LABEL = 'kovo.owner_pid_ns'
/** Process start time in clock ticks (`/proc/<pid>/stat` field 22) to defeat PID reuse. */
export const WORKER_OWNER_START_TIME_LABEL = 'kovo.owner_start_time'
/** Pool or backend instance id stamped on containers for ownership attribution. */
export const WORKER_POOL_INSTANCE_LABEL = 'kovo.pool_instance'
/** A container may legitimately sit in `created` only for the create→start instant. */
export const DEFAULT_STALE_CREATED_MS = 120_000
/** Foreign-namespace containers (e.g. host CLI vs DooD server) cannot use local `kill(pid, 0)`; spare until TTL. */
export const DEFAULT_FOREIGN_OWNER_TTL_MS = 30 * 60_000

export const jobSchema = z.object({
  assignmentId: z.uuid(),
  files: z
    .array(
      z.object({
        name: pathSchema,
        // UTF-8 bytes (the unit `worker/bridge.ts` `stageFile` enforces), never UTF-16 code units.
        content: z
          .string()
          .refine(
            c => Buffer.byteLength(c) <= WORKER_BRIDGE_BUDGETS.maxStagedFileBytes,
            'Staged file exceeds the worker limit.',
          ),
      }),
    )
    .max(128),
  command: z
    .string()
    .min(1)
    .max(16 * 1024),
  outputs: z.array(outputNameSchema).max(16),
  timeoutMs: z.number().int().min(1_000).max(120_000).optional(),
})

export const resultSchema = z.object({
  exitCode: z.number().int(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  outputs: z.record(outputNameSchema, z.string().max(256 * 1024)),
  timedOut: z.boolean().optional(),
})

/**
 * Session `shell_exec` (`worker/shell-exec.ts`): real `/bin/bash -c` on the worker rootfs. Mirrors `worker/protocol.ts`
 * `ShellExecRequest` / `ShellExecResult` exactly (`.strict()`: any envelope drift fails closed, never silently drops).
 */
export const shellExecRequestSchema = z
  .object({
    command: z
      .string()
      .min(1)
      .refine(
        c => Buffer.byteLength(c) <= MAX_SHELL_COMMAND_BYTES,
        'shell_exec command exceeds the worker limit.',
      ),
    cwd: z.string().startsWith('/').optional(),
    timeoutMs: z.number().int().min(MIN_SHELL_TIMEOUT_MS).max(MAX_SHELL_TIMEOUT_MS).optional(),
    env: z.record(z.string(), z.string().max(MAX_SHELL_ENV_VALUE_BYTES)).optional(),
    maxInlineBytes: z
      .number()
      .int()
      .min(MIN_SHELL_INLINE_BYTES)
      .max(MAX_SHELL_INLINE_BYTES)
      .optional(),
    // Host-served time (a relayed `kovo-run`, its cold fork checkout included) is paused out of `timeoutMs`.
    hostWait: z
      .object({
        markerPath: z.string().startsWith('/'),
        maxMs: z.number().int().min(0).max(MAX_SHELL_HOST_WAIT_MS),
      })
      .strict()
      .optional(),
  })
  .strict()
const shellTextSchema = z.string().max(MAX_SHELL_INLINE_BYTES)
const shellExecResultBase = {
  exitCode: z.number().int(),
  signal: z.string().nullable(),
  timedOut: z.boolean(),
  durationMs: z.number().int().min(0),
  totalBytes: z.number().int().min(0),
}
/** Inline results cannot carry spill fields; spilled results MUST carry `outputPath` + `head` + `tail` + `omitted` +
 * `spillTruncated`. */
export const shellExecResultSchema = z.discriminatedUnion('truncated', [
  z
    .object({
      ...shellExecResultBase,
      truncated: z.literal(false),
      stdout: shellTextSchema,
      stderr: shellTextSchema,
      head: z.never().optional(),
      tail: z.never().optional(),
      omitted: z.never().optional(),
      outputPath: z.never().optional(),
      spillTruncated: z.never().optional(),
    })
    .strict(),
  z
    .object({
      ...shellExecResultBase,
      truncated: z.literal(true),
      stdout: z.literal(''),
      stderr: z.literal(''),
      head: shellTextSchema,
      tail: shellTextSchema,
      omitted: z
        .object({
          firstByte: z.number().int().min(0),
          lastByte: z.number().int().min(0),
          firstLine: z.number().int().min(1),
          lastLine: z.number().int().min(1),
        })
        .strict(),
      outputPath: z.string().startsWith('/'),
      spillTruncated: z.boolean(),
    })
    .strict(),
])
export type WorkerJob = z.input<typeof jobSchema>
export type WorkerResult = z.output<typeof resultSchema>
export type ShellExecRequest = z.input<typeof shellExecRequestSchema>
export type ShellExecResult = z.output<typeof shellExecResultSchema>
export interface WorkerSessionOptions {
  reposDir?: string
  /** Optional run identifier used to share a single immutable per-run `/repos` snapshot across workers. */
  runId?: string
  memoryMb?: number
  cpus?: number
  pidsLimit?: number
  tmpfsMb?: number
}

/** Container counters for one backend (diagnostic seam; no secrets). */
export interface WorkerContainerStats {
  /** Session containers launched: every session is one cold `container create`. */
  created: number
}

export type DoodScratchConfig =
  | {
      mode: 'host_bind'
      containerScratchDir: string
      hostScratchDir: string
    }
  | {
      mode: 'volume_subpath'
      containerScratchDir: string
      volumeName: string
    }

const maxDockerStderrBytes = 8 * 1024

/** Docker CLI stderr kept up to `maxDockerStderrBytes`; `droppedBytes` counts everything past the bound. */
export class BoundedDockerStderr {
  private readonly chunks: Buffer[] = []
  private keptBytes = 0
  droppedBytes = 0

  push(chunk: Buffer): void {
    const kept = chunk.subarray(0, maxDockerStderrBytes - this.keptBytes)
    this.chunks.push(kept)
    this.keptBytes += kept.length
    this.droppedBytes += chunk.length - kept.length
  }

  text(): string {
    return Buffer.concat(this.chunks).toString('utf8')
  }
}

/**
 * Per-line cap for worker NDJSON responses (a single flood line must not exhaust memory). This is
 * the decoder's only byte ceiling: completed lines are handed off immediately, so host memory is
 * bounded by the buffered incomplete line, never by a sticky session's lifetime traffic.
 */
export const MAX_WORKER_LINE_BYTES = 64 * 1024

export class WorkerOutputStreamError extends Error {
  readonly limit: 'line'
  constructor(limit: 'line', message: string) {
    super(message)
    this.name = 'WorkerOutputStreamError'
    this.limit = limit
  }
}

/**
 * Bounded NDJSON line decoder for a worker container's stdout. Byte accounting is per line: only
 * the buffered incomplete line is retained, and it (or any completed line) exceeding
 * `maxLineBytes` terminates the session, so a hostile/flooding worker cannot grow host memory while
 * a healthy long-lived sticky session may stream any number of normal-sized lines.
 */
export class BoundedLineDecoder {
  private pending: Buffer = Buffer.alloc(0)
  private readonly maxLineBytes: number

  constructor(limits: { maxLineBytes?: number } = {}) {
    this.maxLineBytes = limits.maxLineBytes ?? MAX_WORKER_LINE_BYTES
  }

  get pendingBytes(): number {
    return this.pending.length
  }

  push(chunk: Buffer | string): string[] {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
    const combined = this.pending.length === 0 ? buf : Buffer.concat([this.pending, buf])
    const lines: string[] = []
    let start = 0
    for (let idx = combined.indexOf(10); idx !== -1; idx = combined.indexOf(10, start)) {
      const raw = combined.subarray(start, idx)
      if (raw.length > this.maxLineBytes) throw this.lineOverflow()
      const withoutCr =
        raw.length > 0 && raw[raw.length - 1] === 13 ? raw.subarray(0, raw.length - 1) : raw
      lines.push(withoutCr.toString('utf8'))
      start = idx + 1
    }
    if (combined.length - start > this.maxLineBytes) throw this.lineOverflow()
    // Copy the partial tail so the retained bytes are exactly the incomplete line, not the chunk.
    this.pending = start === 0 ? combined : Buffer.from(combined.subarray(start))
    return lines
  }

  private lineOverflow(): WorkerOutputStreamError {
    return new WorkerOutputStreamError(
      'line',
      `Worker output line exceeded the ${this.maxLineBytes}-byte line limit.`,
    )
  }
}

export type DockerRunner = (args: string[], signal: AbortSignal, input?: string) => Promise<string>

export interface ContainerArgsInput {
  image: string
  name: string
  assignmentId: string
  extraArgs?: string[]
  runLabel: string
  owner?: string
  cell?: string
  ownerPid?: number
  ownerPidNs?: string | null
  ownerStartTime?: string | null
  sessionId?: string
  poolInstanceId?: string
  options?: WorkerSessionOptions
  /** Host tmpfs (or DooD scratch) dir mounted at /kovo-ipc for spilled large-output pointers. */
  ipcDir?: string
  /** Optional environment override for sibling-container (DooD) mount resolution. */
  env?: NodeJS.ProcessEnv
}

export interface PreparedReposMount {
  /** Host directory bind-mounted read-only at `/repos`. */
  mountDir: string
  /** True when Kovo staged a clean container-readable copy instead of binding `reposDir` directly. */
  staged: boolean
  /** Remove any temporary staged directory (idempotent no-op when `staged === false`). */
  cleanup(): void
}

export interface StageReposLimits {
  maxBytes?: number
  maxFiles?: number
  maxInodes?: number
}

export function normalizeReposDirKey(reposDir?: string): string | undefined {
  if (!reposDir) return undefined
  try {
    return realpathSync(reposDir)
  } catch {
    return resolvePath(reposDir)
  }
}

export interface RunRepoSnapshotLease {
  key: string
  runKey: string
  sourceDir: string
  prepared: PreparedReposMount
  /** Active borrowers: open sessions + in-flight `run` calls. */
  activeLeases: number
  /** Marked true once retired by evictRunWarmPool / closeWarmPool; cleaned up when activeLeases hits 0. */
  retired: boolean
}

/** Process-exit hook seams for `installLiveExitHooks` (signal target, cleanup, terminal exit). */
export interface LiveExitHookTarget {
  once(event: 'exit', listener: () => void): unknown
  prependOnceListener(event: 'SIGTERM' | 'SIGINT', listener: () => void): unknown
  listenerCount(event: 'SIGTERM' | 'SIGINT'): number
  removeListener(event: 'exit' | 'SIGTERM' | 'SIGINT', listener: () => void): unknown
}

export interface LiveExitHookOptions {
  /** Container/tempdir cleanup callback (defaults to `removeLiveContainers`). */
  cleanup?: (budgetMs: number) => void
  /** Terminal exit callback used ONLY when no sibling signal listener remains (defaults to `process.exit`). */
  exit?: (code: number) => void
  /** Signal emitter target (defaults to `process`). */
  target?: LiveExitHookTarget
}

export interface InstalledLiveExitHooks {
  dispose(): void
}

/**
 * Process-scoped host services the `worker-backend.ts` facade injects into the sandbox mechanism modules.
 * The facade is the single owner of `process.env` reads, the process-exit live-resource ledger, and the
 * host-policy primitives (container create args, image identity, verify-script preparation), so the
 * mechanism modules stay config-free: `env` is the default wherever the monolith defaulted to `process.env`.
 */
export interface WorkerHost {
  /** Live host environment (`process.env`); an explicit per-call `env` override still wins. */
  readonly env: NodeJS.ProcessEnv
  /** Process-scoped label value carried by every worker container. */
  readonly processSessionId: string
  /** Containers this process created but has not removed yet (reaped on exit). */
  readonly liveContainers: Set<string>
  /** Staged host dirs (repos, IPC) reaped on exit. */
  readonly liveStagedRepoDirs: Set<string>
  trackLiveContainer(name: string): void
  trackLiveStagedRepoDir(dir: string): void
  /** The real Docker CLI executor (default `DockerRunner`). */
  readonly dockerCliRunner: DockerRunner
  /** The single container-create argument builder. */
  workerContainerCreateArgs(input: ContainerArgsInput): string[]
  /** Lazy, process-cached `docker image inspect` identity of a worker image reference. */
  inspectWorkerImageIdentity(imageRef: string): {
    imageId: string | null
    sourceHash: string | null
  }
  /** Restricted Docker CLI environment (`PATH`, validated `DOCKER_HOST`, `XDG_RUNTIME_DIR`). */
  dockerEnv(): NodeJS.ProcessEnv
  /** Opt-in bounded worker image auto-pull (`KOVO_WORKER_AUTO_PULL`). */
  ensureWorkerImageAvailable(
    image: string,
    dockerRunner: DockerRunner,
    signal: AbortSignal,
  ): Promise<void>
  /** Stage an immutable, secret-stripped `/repos` snapshot tracked in the exit ledger. */
  prepareReposMount(
    reposDir: string | undefined,
    options: { sessionId: string },
  ): PreparedReposMount | null
  /** Per-container `/kovo-ipc` host dir (tmpfs or DooD scratch) with owner/group-only modes. */
  makeOneShotIpcDir(sessionId: string | undefined): { ipcDir: string; cleanupDir: string }
  /** Worker image: explicit input, then `KOVO_WORKER_IMAGE`, then the pinned default tag. */
  resolveWorkerImage(explicitImage: string | undefined): string
}
