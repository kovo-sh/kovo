/**
 * Worker ↔ host bridge protocol (zero imports, zero runtime values).
 *
 * Single type-level source of truth for the JSON messages exchanged between the host
 * (`src/server/worker-backend.ts`, Zod-validated) and the sandboxed evidence worker
 * (`worker/bridge.ts`, one-shot stdin JSON or `--session` NDJSON).
 *
 * Naming convention:
 *  - Unprefixed types are the wire shapes the worker consumes / emits.
 *  - `Host*` types are the host's Zod-validated views where they intentionally differ from the wire
 *    (host-only request fields and worker-emitted fields the host result schema strips).
 *
 * `worker/bridge.ts` must only `import type` from this module so the worker image (which copies
 * `bridge.ts` + `shell-exec.ts` only) keeps booting under Node type stripping. Host ↔ protocol
 * parity is asserted at compile time in `src/server/worker-backend.ts` and characterized by
 * `tests/golden-worker-protocol.test.ts`.
 */

// ---------------------------------------------------------------------------
// Compile-time parity helpers
// ---------------------------------------------------------------------------

/** `true` when `A` and `B` are mutually assignable (structural parity), otherwise `false`. */
export type MutuallyAssignable<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false

/** `true` when both types expose exactly the same (required and optional) property keys. */
export type SameKeys<A, B> = [keyof A] extends [keyof B] ? ([keyof B] extends [keyof A] ? true : false) : false

/** `true` only for structurally identical object types (mutual assignability + identical key sets). */
export type ProtocolParity<A, B> = MutuallyAssignable<A, B> extends true ? SameKeys<A, B> : false

/** Compile-time assertion: every element must be `true`. */
export type AssertProtocolParity<T extends readonly true[]> = T

// ---------------------------------------------------------------------------
// Sandboxed command execution (one-shot just-bash job)
// ---------------------------------------------------------------------------

export interface WorkerJobFile {
  name: string
  content: string
}

/** One-shot assignment job written to the worker's stdin. */
export interface WorkerJob {
  assignmentId: string
  files: WorkerJobFile[]
  command: string
  outputs: string[]
  timeoutMs?: number
}

/** Sandboxed one-shot command result. */
export interface WorkerResult {
  exitCode: number
  stdout: string
  stderr: string
  outputs: Record<string, string>
  timedOut?: boolean
}

/** Tmpfs spill pointer returned instead of an oversized payload. */
export interface WorkerResultRef {
  path: string
  bytes: number
  sha256: string
}

// ---------------------------------------------------------------------------
// Native shell execution (session `shell_exec`: real `/bin/bash` on the immutable rootfs)
// ---------------------------------------------------------------------------

/** Session `shell_exec` request: `/bin/bash -c <command>` in its own process group with a sanitized env. */
export interface ShellExecRequest {
  command: string
  /** Absolute working directory (defaults to `$KOVO_REPO` when present, else `$KOVO_SCRATCH`). */
  cwd?: string
  timeoutMs?: number
  /** Overrides restricted to the shell env allowlist (`PATH`, `HOME`, `TMPDIR`, `KOVO_*` paths, `LANG`). */
  env?: Record<string, string>
  /** Inline combined stdout+stderr budget before the full output spills to `<scratch>/outputs/turn-<seq>.txt`. */
  maxInlineBytes?: number
  /** Time the command spends waiting on the host is not billed to `timeoutMs`. */
  hostWait?: ShellHostWait
}

/** The host marks the wait: while `markerPath` exists the clock of `timeoutMs` is paused, for at most `maxMs` in all. */
export interface ShellHostWait {
  markerPath: string
  maxMs: number
}

interface ShellExecResultBase {
  exitCode: number
  /** Terminating signal of `/bin/bash` itself (`null` on a normal exit). */
  signal: string | null
  timedOut: boolean
  durationMs: number
  /** Combined stdout+stderr bytes produced by the command (including bytes beyond the spill cap). */
  totalBytes: number
}

/** Inline result: the full streams fit the inline budget; spill-only fields are unrepresentable. */
export interface ShellExecInlineResult extends ShellExecResultBase {
  truncated: false
  stdout: string
  stderr: string
  head?: never
  tail?: never
  omitted?: never
  outputPath?: never
  spillTruncated?: never
}

/** The gap between a spill's `head` and `tail`: 0-based inclusive bytes, 1-based inclusive lines of the raw output. */
export interface ShellOmittedRange {
  firstByte: number
  lastByte: number
  firstLine: number
  lastLine: number
}

/** Spilled result: the combined output went to disk; the response MUST carry the spill locator + head/tail slices. */
export interface ShellExecSpilledResult extends ShellExecResultBase {
  truncated: true
  stdout: ''
  stderr: ''
  /** Leading / trailing slices of the interleaved combined output, cut at line boundaries (never inside a code point). */
  head: string
  tail: string
  omitted: ShellOmittedRange
  /** Absolute path of the full raw output inside the worker scratch dir. */
  outputPath: string
  /** `true` when the on-disk spill itself hit the worker disk ceiling. */
  spillTruncated: boolean
}

export type ShellExecResult = ShellExecInlineResult | ShellExecSpilledResult

// ---------------------------------------------------------------------------
// Message envelopes
// ---------------------------------------------------------------------------

/** One-shot stdin input (`node bridge.ts`). */
export type OneShotInput = WorkerJob

/** Session NDJSON request (`node bridge.ts --session`), one per line. */
export type SessionMessage =
  | ({ id: string; op: 'shell_exec' } & ShellExecRequest)
  | { id: string; op: 'shutdown'; resetScratch?: boolean }

export type SessionOp = SessionMessage['op']

/** Session NDJSON response line. Oversized payloads arrive as `resultRef` spill pointers. */
export type SessionResponse =
  | { id: string; ok: true; result?: unknown }
  | { id: string; ok: boolean; resultRef: WorkerResultRef }
  | { id: string; ok: false; error: string }
