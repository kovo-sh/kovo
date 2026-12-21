#!/usr/bin/env node
/**
 * `kovo-graph`: zero-LLM Tree-sitter SQLite code graph — build it once, then query it like `rg -n`.
 *
 *   node scripts/kovo-graph.mts build <repoDir> [dbPath]
 *   node scripts/kovo-graph.mts [--db PATH] [--json] [--tier T] [--depth N|all] [--up] [--without Name] <cmd> ...
 *
 * Text output is `path:line: <verbatim source line>  # <facts>`; `--json` prints one JSON object per line.
 * The graph path defaults to `$KOVO_GRAPH_DB`, else `${KOVO_SHARED:-.}/code-graph.sqlite`.
 * Exit 0 results printed, 1 no results / db missing / SQL error, 2 usage error.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  buildCodeGraph,
  parseTierFilter,
  runCodeGraphQuery,
  type TierFilter,
  type WalkDepth,
} from '../src/server/discovery/code-graph/index.ts'

const USAGE = `kovo-graph [--db PATH] [--json] [--tier lexical|self|typed|import|name-unique|any] [--depth N|all] <cmd>
  build <repoDir> [dbPath]               build the SQLite code graph (prints build stats JSON)
  overview                               repo topology summary + example commands
  symbols <name|Owner.name|dir/|path:line|->  defs by name, path prefix, or enclosing def ('-' reads rg -n lines)
  file <relPath>                         outline: defs, decorators, bases
  callers <def|ext.call> [--depth N|all] reverse call closure (default 1 hop)
  callees <def> [--depth N|all]          forward call closure + unresolved external calls
  subclasses <Base> [--up]               transitive subclasses (or --up supertypes)
  decorated <Name> [--without <Other>]   defs carrying decorator/annotation <Name>
  path <From> <To>                       shortest call path
  sql "<SELECT ...>"                     read-only SQL over the graph tables
`

function parseDepth(raw: string | undefined): WalkDepth | null {
  if (raw === 'all') return { kind: 'all' }
  const n = Number(raw)
  return Number.isInteger(n) && n >= 1 ? { kind: 'hops', n } : null
}

async function main(argv: readonly string[]): Promise<number> {
  let dbPath =
    process.env.KOVO_GRAPH_DB ?? join(process.env.KOVO_SHARED ?? '.', 'code-graph.sqlite')
  let json = false
  let tier: TierFilter = 'name-unique'
  let depth: WalkDepth = { kind: 'command_default' }
  let up = false
  let without: string | null = null
  const pos: string[] = []
  const fail = (msg: string): number => {
    process.stderr.write(`kovo-graph: ${msg}\n`)
    return 2
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (): string | undefined => argv[++i]
    if (a === '--db') {
      const v = value()
      if (!v) return fail('--db requires a path')
      dbPath = v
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
    } else if (a === '--help' || a === '-h') {
      process.stdout.write(USAGE)
      return 0
    } else if (a.startsWith('--')) return fail(`unknown flag ${a} (try --help)`)
    else pos.push(a)
  }
  if (pos.length === 0) return fail('missing command (try --help)')
  if (pos[0] === 'build') {
    const repoDir = pos[1]
    if (!repoDir) return fail('build requires <repoDir> [dbPath]')
    const stats = await buildCodeGraph(repoDir, pos[2] ?? dbPath)
    process.stdout.write(`${JSON.stringify(stats)}\n`)
    return 0
  }
  const stdin = pos[0] === 'symbols' && pos[1] === '-' ? readFileSync(0, 'utf8') : ''
  const res = runCodeGraphQuery(dbPath, pos, { json, tier, depth, up, without, stdin })
  if (res.stdout.length > 0) process.stdout.write(`${res.stdout.join('\n')}\n`)
  if (res.stderr.length > 0) process.stderr.write(`${res.stderr.join('\n')}\n`)
  return res.code
}

process.exitCode = await main(process.argv.slice(2))
