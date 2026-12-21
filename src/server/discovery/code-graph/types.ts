/**
 * Shared shapes for the zero-LLM Tree-sitter SQLite code graph (`kovo-graph`): per-file extraction records produced by
 * the worker-thread parser, the call-resolution tiers, and the build / query result envelopes.
 */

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

export interface ExtractedFile {
  readonly relPath: string
  readonly grammar: Grammar
  readonly lines: number
  readonly sha1: string
  readonly parseErrors: number
  readonly defs: readonly DefRecord[]
  readonly calls: readonly CallRecord[]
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

/** Worker -> builder message: the shard's extraction or a structured failure (never a silent drop). */
export type ShardResult =
  | { readonly kind: 'ok'; readonly files: readonly ExtractedFile[] }
  | { readonly kind: 'error'; readonly message: string }

export interface BuildStats {
  readonly files: number
  readonly defs: number
  readonly calls: number
  readonly headerRefs: number
  readonly callEdges: number
  readonly walkTruncated: boolean
  readonly oversizeSkipped: number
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

export interface QueryOptions {
  readonly json: boolean
  readonly tier: TierFilter
  readonly depth: WalkDepth
  readonly up: boolean
  readonly without: string | null
  /** Text piped on stdin (`symbols -`), read by the CLI before dispatch. */
  readonly stdin: string
}

export interface QueryOutput {
  readonly code: 0 | 1 | 2
  readonly stdout: readonly string[]
  readonly stderr: readonly string[]
}
