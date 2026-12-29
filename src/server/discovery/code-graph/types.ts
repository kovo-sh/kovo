/**
 * Shared shapes for the zero-LLM Tree-sitter SQLite code graph (`kovo-graph`): per-file extraction records produced by
 * the worker-thread parser, the call-resolution tiers, and the build / query result envelopes.
 */

import type { ChildProcess } from 'node:child_process'
import type { WithheldTally } from '../../core/fs/secret-workspace-path.ts'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import type { RepoWalkSkipReason } from '../repo-walk.ts'

/** Grammar file shipped by `@vscode/tree-sitter-wasm` (`tree-sitter-<grammar>.wasm`). */
export type Grammar =
  | 'typescript'
  | 'tsx'
  | 'javascript'
  | 'python'
  | 'java'
  | 'php'
  | 'go'
  | 'ruby'
  | 'rust'
  | 'c-sharp'
  | 'cpp'

/** Universal role of a Tree-sitter grammar field name (`fieldRole`). */
export type FieldRole =
  | 'name'
  | 'body'
  | 'params'
  | 'receiver'
  | 'args'
  | 'callee'
  | 'func'
  | 'object'
  | 'member'
  | 'type'
  | 'bind'
  | 'decoration'
  | 'heritage'
  | 'import_src'
  | 'wrapped_def'
  | 'value'

/** How a call's receiver was classified: bare call, `this`/`self`, `this.field`, plain name, or any other expression. */
export type ReceiverKind = 'none' | 'self' | 'self_field' | 'name' | 'expr'

/** Resolution tier of one materialized call edge (rank 1..5 via `tierToRank`). */
export type EdgeTier =
  | 'lexical'
  | 'self'
  | 'self-super'
  | 'self-sub'
  | 'typed'
  | 'typed-super'
  | 'typed-sub'
  | 'receiver-type'
  | 'import'
  | 'name-unique'

/** `--tier` filter accepted by the query engine: the max tier followed, or `any`. */
export type TierFilter = 'lexical' | 'self' | 'typed' | 'import' | 'name-unique' | 'any'

export interface DefRecord {
  readonly localId: number
  readonly parentLocalId: number | null
  readonly name: string
  readonly nameVia: 'name' | 'binder'
  readonly qualname: string
  readonly owner: string | null
  readonly isLocal: 0 | 1
  readonly nodeType: string
  readonly callable: 0 | 1
  startLine: number
  readonly nameLine: number
  readonly endLine: number
  readonly selfParam: string | null
}

export interface CallRecord {
  readonly callerLocalId: number | null
  readonly line: number
  readonly callee: string
  readonly receiver: string | null
  readonly receiverKind: ReceiverKind
  readonly receiverName: string | null
  readonly nodeType: string
}

export interface HeaderRefRecord {
  readonly defLocalId: number
  readonly role: 'decoration' | 'heritage'
  readonly head: string
  readonly via: string
  readonly line: number
}

export interface TypedBindingRecord {
  readonly scopeLocalId: number
  readonly name: string
  readonly typeHead: string
  readonly line: number
}

export interface ImportRecord {
  readonly line: number
  readonly bound: string
  readonly specifier: string
}

/** A function written as an argument of a call (`router.get('/x', (req, res) => ...)`), as offsets into the file's text. */
export interface ArgumentFunctionRecord {
  readonly start: number
  readonly end: number
}

export interface ExtractedFile {
  readonly relPath: string
  readonly grammar: Grammar
  readonly lines: number
  readonly sha1: string
  readonly parseErrors: number
  readonly defs: readonly DefRecord[]
  readonly calls: readonly CallRecord[]
  readonly argumentFunctions: readonly ArgumentFunctionRecord[]
  readonly headerRefs: readonly HeaderRefRecord[]
  readonly typedBindings: readonly TypedBindingRecord[]
  readonly imports: readonly ImportRecord[]
}

/** One source file handed to a parser worker (text already read by the shared repo walk). */
export interface ShardItem {
  readonly rel: string
  readonly grammar: Grammar
  readonly text: string
}

/**
 * Worker -> builder stream, in shard order: `ready` once every grammar loaded, then one message per file.
 * `file_failed` ends the worker (a throw can leave the shared WASM heap inconsistent); the builder resumes the rest of
 * the shard in a fresh one. `worker_failed` is a defect of the parser itself, never of one source file.
 */
export type ShardMessage =
  | { readonly kind: 'ready' }
  | { readonly kind: 'file'; readonly file: ExtractedFile }
  | { readonly kind: 'file_failed'; readonly reason: string }
  | { readonly kind: 'worker_failed'; readonly reason: string; readonly stack: string }

/** Why a path is missing from the graph: a repo-walk gap, or a file whose parse / extraction threw. */
export type SkipReason = RepoWalkSkipReason | 'parse_failed'

/** One skipped row of the `coverage_gaps` view (`max_depth`, `walk_budget` and unreadable directories stand for whole subtrees). */
export interface SkippedPath {
  readonly path: string
  readonly reason: SkipReason
  readonly detail: string
}

export interface BuildStats {
  readonly files: number
  readonly defs: number
  readonly calls: number
  readonly headerRefs: number
  readonly callEdges: number
  readonly walkTruncated: boolean
  readonly oversizeSkipped: number
  /** Skipped paths per reason (absent reason = none). */
  readonly skipped: Readonly<Partial<Record<SkipReason, number>>>
  /** Source files path custody kept out, per cause (counts only). */
  readonly withheld: WithheldTally
  /** Parser threads whose files were all accounted for (one per shard, plus one per restart after a failed file). */
  readonly workerShards: number
  /** Indexed files holding at least one syntax-error region (the region itself is not extracted). */
  readonly parseErrorFiles: number
  readonly walkMs: number
  readonly parseMs: number
  readonly insertMs: number
  readonly totalMs: number
}

/**
 * Max walk depth for `callers` / `callees` / `path` / `subclasses`: a finite hop count, the full closure, or the
 * command's own default (1 hop for `callers` / `callees`, the full closure for `path` / `subclasses`).
 */
export type WalkDepth =
  | { readonly kind: 'hops'; readonly n: number }
  | { readonly kind: 'all' }
  | { readonly kind: 'command_default' }

/** Starts the `sql` child under `host`'s teardown: the runtime's `spawnDisposable` (discovery owns no processes). */
export type SpawnSqlChild = (
  host: TeardownHost,
  cmd: string,
  args: readonly string[],
  opts: { readonly stdio: 'pipe' },
) => { readonly child: ChildProcess }

export interface QueryOptions {
  readonly json: boolean
  readonly tier: TierFilter
  readonly depth: WalkDepth
  readonly up: boolean
  readonly without: string | null
  /** Text piped on stdin (`symbols -`), read by the CLI before dispatch. */
  readonly stdin: string
  readonly spawnChild: SpawnSqlChild
}

export interface QueryOutput {
  readonly code: 0 | 1 | 2
  readonly stdout: readonly string[]
  readonly stderr: readonly string[]
}
