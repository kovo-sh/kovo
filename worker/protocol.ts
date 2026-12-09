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
 * `analyzers.ts` + `bridge.ts` only) keeps booting under Node type stripping. Host ↔ protocol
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

/** Offline analyzers runnable via the session `analyze` op (mirrors `worker/analyzers.ts`). */
export type AnalyzerName =
  | 'js-harvest'
  | 'jwt-inspect'
  | 'graphql-parse'
  | 'openapi-parse'
  | 'dns-takeover'
  | 'secret-scan'
  | 'tech-fingerprint'
  | 'call-graph'

export type SastEngine = 'opengrep' | 'ast-grep' | 'gitleaks' | 'trufflehog' | 'trivy-fs' | 'bandit'
export type SastSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type AstEngine = 'opengrep' | 'ast-grep'
export type ScriptRuntime = 'python' | 'node'

/** Call-graph sink taxonomy (mirrors `worker/analyzers.ts`). */
export type CallGraphSinkKind =
  | 'api_route'
  | 'server_action'
  | 'webhook'
  | 'db_query'
  | 'outbound_fetch'
  | 'redirect'
  | 'postmessage_iframe'
  | 'upload_storage'
  | 'auth_config'
  | 'other'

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
// Offline SAST
// ---------------------------------------------------------------------------

export interface SastFinding {
  engine: SastEngine
  ruleId: string
  severity: SastSeverity
  file: string
  line: number
  endLine?: number
  message: string
  maskedPreview: string
  cwe?: string
}

export interface SastScanRequest {
  repo: string
  engines: SastEngine[]
  paths?: string[]
  ruleFilter?: string
  timeoutMs?: number
}

/**
 * Per-engine outcome of an offline SAST run. `ran` = the real engine produced the findings; `fallback` = the real engine
 * was missing/failed and a builtin substitute produced them; `skipped` = nothing in scope; `failed` = no trustworthy result.
 */
export type SastEngineOutcome =
  | { status: 'ran'; findings: SastFinding[] }
  | { status: 'fallback'; via: SastFallbackVia; reason: string; findings: SastFinding[] }
  | { status: 'skipped'; reason: string }
  | { status: 'failed'; reason: string }

export type SastFallbackVia = 'builtin-secret' | 'offline-sca'

/** Wire form of {@link SastEngineOutcome}: findings are hoisted into `SastScanResult.findings`, the status stays exact. */
export type SastEngineStatus = { count: number; durationMs: number; toolVersion?: string } & (
  | { status: 'ran' }
  | { status: 'fallback'; via: SastFallbackVia; reason: string }
  | { status: 'skipped'; reason: string }
  | { status: 'failed'; reason: string }
)

export interface SastScanResult {
  repo: string
  enginesRun: SastEngine[]
  engineStatus: Record<string, SastEngineStatus>
  findings: SastFinding[]
  totalFindings: number
  truncated: boolean
  evidencePath?: string
  durationMs: number
}

// ---------------------------------------------------------------------------
// Offline scripts
// ---------------------------------------------------------------------------

export interface OfflineScriptRequest {
  runtime: ScriptRuntime
  code: string
  timeoutMs?: number
}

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
// Offline call-graph / interprocedural data-flow index
// ---------------------------------------------------------------------------

export interface CallGraphSinkPattern {
  pattern: string
  sinkKind: CallGraphSinkKind
}

export interface CallGraphRequest {
  repo: string
  paths?: string[]
  maxDepth?: number
  customGuardPatterns?: string[]
  customSanitizerPatterns?: string[]
  customSinkPatterns?: CallGraphSinkPattern[]
  timeoutMs?: number
}

export type CallGraphNodeKind = 'entrypoint' | 'function' | 'middleware' | 'sink' | 'guard' | 'sanitizer'
export type CallGraphChainRole = 'entrypoint' | 'intermediate' | 'guard' | 'sanitizer' | 'sink'
export type CallGraphSeverity = 'critical' | 'high' | 'medium' | 'low'

export interface CallGraphNode {
  id: string
  file: string
  line: number
  endLine?: number
  symbol: string
  kind: CallGraphNodeKind
  httpMethod?: string
  routePath?: string
  sinkKind?: CallGraphSinkKind
  guards: string[]
  sanitizers: string[]
  calls: string[]
}

export interface CallGraphEdge {
  fromId: string
  toId: string
  file: string
  line: number
}

export interface CallGraphChainHop {
  file: string
  line: number
  symbol: string
  role: CallGraphChainRole
}

/** Taint path fields the host result schema validates and keeps. */
export interface HostCallGraphTaintPath {
  entrypointId: string
  entrypointSymbol: string
  entrypointFile: string
  entrypointLine: number
  routeOrAction: string
  httpMethod?: string
  sinkId: string
  sinkSymbol: string
  sinkFile: string
  sinkLine: number
  sinkKind: CallGraphSinkKind
  callChain: CallGraphChainHop[]
  dominatingGuards: string[]
  partialGuards: string[]
  dominatingSanitizers: string[]
  isUnguardedPath: boolean
  authCheck: string
  ownershipCheck: string
  severity: CallGraphSeverity
  maskedSnippet: string
}

/** Taint path as emitted by the worker (superset; the host strips the extra split flags). */
export interface CallGraphTaintPath extends HostCallGraphTaintPath {
  /** Missing authorization/tenant guard on an auth-sensitive route. */
  isAuthUnguarded: boolean
  /** Missing input sanitizer on an injection-capable sink. */
  isInjectionUnsanitized: boolean
  /** Data-layer sink lacks a tenant/org/user ownership predicate. */
  missingTenantScope?: boolean
}

/** Host-validated call-graph result. */
export interface HostCallGraphResult {
  repo: string
  filesScanned: number
  nodes: CallGraphNode[]
  edges: CallGraphEdge[]
  taintPaths: HostCallGraphTaintPath[]
  evidencePath?: string
  durationMs: number
}

/** Call-graph result as emitted by the worker. */
export interface CallGraphResult extends Omit<HostCallGraphResult, 'taintPaths'> {
  taintPaths: CallGraphTaintPath[]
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
  | { id: string; op: 'analyze'; tool: AnalyzerName; args: Record<string, unknown> }
  | ({ id: string; op: 'sast' } & SastScanRequest)
  | ({ id: string; op: 'script' } & OfflineScriptRequest)
  | ({ id: string; op: 'verify' } & VerifyScriptRequest)
  | ({ id: string; op: 'ptc' } & PtcExecRequest)
  | ({ id: string; op: 'ast_verify' } & AstVerifyRequest)
  | ({ id: string; op: 'call_graph' } & CallGraphRequest)
  | { id: string; op: 'shutdown' }

export type SessionOp = SessionMessage['op']

/** Session NDJSON response line. Oversized payloads arrive as `resultRef` spill pointers. */
export type SessionResponse =
  | { id: string; ok: true; result?: unknown; path?: string }
  | { id: string; ok: boolean; resultRef: WorkerResultRef }
  | { id: string; ok: false; error: string }
