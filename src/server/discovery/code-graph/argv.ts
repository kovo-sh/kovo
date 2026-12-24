/**
 * The ONE `kovo-graph` argv grammar, shared by the operator CLI (`scripts/kovo-graph.mts`) and the coding swarm's host
 * builtin (`engine/coding-swarm/code-graph-plane.ts`): global flags anywhere on the line, then `<cmd> args...`.
 * Pure: it never reads stdin or the filesystem; a malformed line is a `usage_error` (exit 2), never a guess.
 */
import { parseTierFilter } from './grammar-fields.ts'
import type { QueryOptions, TierFilter, WalkDepth } from './types.ts'

const CODE_GRAPH_FLAGS =
  '[--json] [--tier lexical|self|typed|import|name-unique|any] [--depth N|all] <cmd>'

/** The query commands both surfaces serve (the operator CLI adds `--db` + `build`). */
const CODE_GRAPH_QUERY_COMMANDS = `  overview                               repo topology summary + example commands
  symbols <name|Owner.name|dir/|path:line|->  defs by name, path prefix, or enclosing def ('-' reads rg -n lines)
  file <relPath>                         outline: defs, decorators, bases
  callers <def|ext.call> [--depth N|all] reverse call closure (default 1 hop)
  callees <def> [--depth N|all]          forward call closure + unresolved external calls
  subclasses <Base> [--up]               transitive subclasses (or --up supertypes)
  decorated <Name> [--without <Other>]   defs carrying decorator/annotation <Name>
  path <From> <To>                       shortest call path
  sql "<SELECT ...>"                     read-only SQL over the graph tables
`

/** Operator CLI usage (`scripts/kovo-graph.mts`): builds graphs and queries any `--db`. */
export const CODE_GRAPH_USAGE = `kovo-graph [--db PATH] ${CODE_GRAPH_FLAGS}
  build <repoDir> [dbPath]               build the SQLite code graph (prints build stats JSON)
${CODE_GRAPH_QUERY_COMMANDS}`

/**
 * Sandbox usage (the swarm's host builtin): the graph is prebuilt and fixed, so `--db` and `build` (both refused
 * there) are never advertised.
 */
export const CODE_GRAPH_SANDBOX_USAGE = `kovo-graph ${CODE_GRAPH_FLAGS}
  (the graph of this repo is prebuilt and read-only; --depth all walks every hop of callers/callees)
${CODE_GRAPH_QUERY_COMMANDS}`

/** One parsed `kovo-graph` line. `db` is the `--db` override (`null` = the caller's default graph path). */
export type CodeGraphArgv =
  | { readonly kind: 'help' }
  | { readonly kind: 'usage_error'; readonly message: string }
  | { readonly kind: 'build'; readonly repoDir: string; readonly dbPath: string | null }
  | {
      readonly kind: 'query'
      readonly db: string | null
      /** `[<cmd>, ...args]`. */
      readonly argv: readonly string[]
      readonly options: Omit<QueryOptions, 'stdin' | 'spawnChild'>
    }

function parseDepth(raw: string | undefined): WalkDepth | null {
  if (raw === 'all') return { kind: 'all' }
  const n = Number(raw)
  return Number.isInteger(n) && n >= 1 ? { kind: 'hops', n } : null
}

export function parseCodeGraphArgv(argv: readonly string[]): CodeGraphArgv {
  let db: string | null = null
  let json = false
  let tier: TierFilter = 'name-unique'
  let depth: WalkDepth = { kind: 'command_default' }
  let up = false
  let without: string | null = null
  const pos: string[] = []
  const fail = (message: string): CodeGraphArgv => ({ kind: 'usage_error', message })
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (): string | undefined => argv[++i]
    if (a === '--db') {
      const v = value()
      if (!v) return fail('--db requires a path')
      db = v
    } else if (a === '--json') json = true
    else if (a === '--up') up = true
    else if (a === '--tier') {
      const t = parseTierFilter(value() ?? '')
      if (!t) return fail('--tier must be lexical|self|typed|import|name-unique|any')
      tier = t
    } else if (a === '--depth') {
      const d = parseDepth(value())
      if (!d) return fail('--depth must be a positive integer or all')
      depth = d
    } else if (a === '--without') {
      const v = value()
      if (!v) return fail('--without requires a decorator name')
      without = v
    } else if (a === '--help' || a === '-h') return { kind: 'help' }
    else if (a.startsWith('--')) return fail(`unknown flag ${a} (try --help)`)
    else pos.push(a)
  }
  if (pos.length === 0) return fail('missing command (try --help)')
  if (pos[0] === 'build') {
    const repoDir = pos[1]
    if (!repoDir) return fail('build requires <repoDir> [dbPath]')
    return { kind: 'build', repoDir, dbPath: pos[2] ?? db }
  }
  return { kind: 'query', db, argv: pos, options: { json, tier, depth, up, without } }
}

/** `symbols -` reads `rg -n` lines from stdin; every other command ignores stdin. */
export const codeGraphReadsStdin = (argv: readonly string[]): boolean =>
  argv[0] === 'symbols' && argv[1] === '-'
