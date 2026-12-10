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
 *    (host-only request fields such as `title`, host-injected wire fields such as `clientCode` /
 *    `sdkFiles`, and worker-emitted fields the host result schema strips).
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
// Shared enums
// ---------------------------------------------------------------------------

export type AstEngine = 'opengrep' | 'ast-grep'
export type ScriptRuntime = 'python' | 'node'

// ---------------------------------------------------------------------------
// Sandboxed command execution (one-shot job / session `exec`)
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

/** Sandboxed command result (one-shot stdout or session `exec` result). */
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
  outputPath?: never
  spillTruncated?: never
}

/** Spilled result: the combined output went to disk; the response MUST carry the spill locator + head/tail slices. */
export interface ShellExecSpilledResult extends ShellExecResultBase {
  truncated: true
  stdout: ''
  stderr: ''
  /** Leading / trailing slices of the interleaved combined output. */
  head: string
  tail: string
  /** Absolute path of the full raw output inside the worker scratch dir. */
  outputPath: string
  /** `true` when the on-disk spill itself hit the worker disk ceiling. */
  spillTruncated: boolean
}

export type ShellExecResult = ShellExecInlineResult | ShellExecSpilledResult

// ---------------------------------------------------------------------------
// Offline scripts
// ---------------------------------------------------------------------------

export interface OfflineScriptRequest {
  runtime: ScriptRuntime
  code: string
  timeoutMs?: number
}

/**
 * Runner stream contract (offline script / verify / PTC): `stdout` / `stderr` are secret-masked and bounded by the
 * worker's inline budget. Truncation is never silent: a cut stream ends with a
 * `[kovo: <stream> truncated — showing <n> of <total> bytes; full masked output: <outputPath>]` notice, where
 * `outputPath` is the worker-scratch spill of the full masked capture (readable via `shell_exec`).
 */
export interface OfflineScriptResult {
  runtime: ScriptRuntime
  exitCode: number
  stdout: string
  stderr: string
  durationMs: number
  timedOut: boolean
}

// ---------------------------------------------------------------------------
// kovo_verify scripts (Layer-3 SDK staged into the sandbox at call time)
// ---------------------------------------------------------------------------

/** Host-validated verify request (agent-facing; `title` is folded into the prepared script). */
export interface HostVerifyScriptRequest {
  runtime: 'ts'
  code: string
  nonce: string
  title?: string
  timeoutMs?: number
}

export interface VerifySdkFile {
  name: string
  content: string
}

/** Verify request as sent over the wire to the worker. */
export interface VerifyScriptRequest {
  runtime: 'ts'
  code: string
  nonce: string
  /** SDK source files (zero-dep TypeScript) written next to the script. */
  sdkFiles?: VerifySdkFile[]
  timeoutMs?: number
  /** Optional per-attempt RPC paths (used inside per-run warm verify containers). */
  rpcSocket?: string
  rpcTokenFile?: string
  rpcContextFile?: string
}

export interface VerifyScriptResult {
  runtime: 'ts'
  exitCode: number
  /** Parsed proof document (claims only; stdout is never evidence). */
  result: unknown
  stdout: string
  stderr: string
  durationMs: number
  timedOut: boolean
}

// ---------------------------------------------------------------------------
// Programmatic tool calling (PTC)
// ---------------------------------------------------------------------------

/** Host-validated PTC request (agent-facing). */
export interface HostPtcExecRequest {
  code: string
  timeoutMs?: number
  maxOutputBytes?: number
}

/** PTC request as sent over the wire (host injects the RPC client source). */
export interface PtcExecRequest extends HostPtcExecRequest {
  clientCode: string
}

export interface PtcExecResult {
  ok: boolean
  result: unknown
  stdout: string
  stderr: string
  exitCode: number
  durationMs: number
  timedOut?: boolean
  error?: string
}

// ---------------------------------------------------------------------------
// Static AST verification
// ---------------------------------------------------------------------------

export interface AstVerifyRequest {
  repo: string
  file: string
  startLine: number
  endLine: number
  engine: AstEngine
  ruleOrPattern: string
  timeoutMs?: number
}

export interface AstVerifyResult {
  verified: boolean
  engine: AstEngine
  repo: string
  file: string
  startLine: number
  endLine: number
  matchedLines: number[]
  codeExcerpt: string
  matchCount: number
  durationMs: number
  reason?: string
}

// ---------------------------------------------------------------------------
// Message envelopes
// ---------------------------------------------------------------------------

/** One-shot stdin input (`node bridge.ts`). */
export type OneShotInput =
  | ({ op?: 'exec' } & WorkerJob)
  | ({ op: 'ast_verify' } & AstVerifyRequest)

/** Session NDJSON request (`node bridge.ts --session`), one per line. */
export type SessionMessage =
  | { id: string; op: 'stage'; name: string; content: string }
  | { id: string; op: 'exec'; command: string; outputs: string[]; timeoutMs?: number }
  | ({ id: string; op: 'shell_exec' } & ShellExecRequest)
  | ({ id: string; op: 'script' } & OfflineScriptRequest)
  | ({ id: string; op: 'verify' } & VerifyScriptRequest)
  | ({ id: string; op: 'ptc' } & PtcExecRequest)
  | ({ id: string; op: 'ast_verify' } & AstVerifyRequest)
  | { id: string; op: 'shutdown' }

export type SessionOp = SessionMessage['op']

/** Session NDJSON response line. Oversized payloads arrive as `resultRef` spill pointers. */
export type SessionResponse =
  | { id: string; ok: true; result?: unknown; path?: string }
  | { id: string; ok: boolean; resultRef: WorkerResultRef }
  | { id: string; ok: false; error: string }
