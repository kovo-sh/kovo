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
  CODE_GRAPH_USAGE,
  codeGraphReadsStdin,
  parseCodeGraphArgv,
  runCodeGraphQuery,
} from '../src/server/discovery/code-graph/index.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

async function main(argv: readonly string[]): Promise<number> {
  const defaultDb =
    process.env.KOVO_GRAPH_DB ?? join(process.env.KOVO_SHARED ?? '.', 'code-graph.sqlite')
  const parsed = parseCodeGraphArgv(argv)
  switch (parsed.kind) {
    case 'help':
      process.stdout.write(CODE_GRAPH_USAGE)
      return 0
    case 'usage_error':
      process.stderr.write(`kovo-graph: ${parsed.message}\n`)
      return 2
    case 'build': {
      const stats = await buildCodeGraph(
        parsed.repoDir,
        parsed.dbPath ?? defaultDb,
        null,
        UNRECORDED_TURN0,
      )
      process.stdout.write(`${JSON.stringify(stats)}\n`)
      return 0
    }
    case 'query': {
      const stdin = codeGraphReadsStdin(parsed.argv) ? readFileSync(0, 'utf8') : ''
      const res = await runCodeGraphQuery(parsed.db ?? defaultDb, parsed.argv, {
        ...parsed.options,
        stdin,
        spawnChild: spawnDisposable,
      })
      if (res.stdout.length > 0) process.stdout.write(`${res.stdout.join('\n')}\n`)
      if (res.stderr.length > 0) process.stderr.write(`${res.stderr.join('\n')}\n`)
      return res.code
    }
  }
}

process.exitCode = await main(process.argv.slice(2))
