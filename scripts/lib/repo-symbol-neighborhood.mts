/**
 * Turn-0 1-hop repo symbol / caller / test neighborhood for worker briefs (THROUGHPUT-LAYER3-END2END: c).
 *
 * Workers burn their first turns on `rg`/`find` sweeps to learn who imports a leased file and which tests pin it.
 * This module answers that statically, at `$0`, before Turn 0:
 *
 *   1. symbol-facts.mts reads the per-`HEAD`-SHA import graph of every tracked source file (cached on disk, symbol-map.mts)
 *      and the outlines of the leased files; whatever needs a parser is built by symbol-map-op.mts, on a pool node when
 *      this host has none.
 *   2. `formatTurn0SymbolNeighborhood` renders `## Turn-0 Symbol & Caller Neighborhood` for the concrete leased
 *      source files: a one-line-per-declaration outline with exact line ranges (`turn0-symbol-outline.mts`,
 *      parser-only AST of the leased file; `[new file]` when absent), direct in-repo imports, direct reverse
 *      importers (callers) and direct importers under `tests/`, then the exact `node --test` command over the leased
 *      and companion `*.test.*` files. Edge lists are sorted and bounded per file; every truncation is rendered as an
 *      explicit `+N more` tail, never silently dropped.
 *
 * Errors (git failure, unreadable cache directory, no pool node answered) throw: the dispatch-side wrapper in
 * `dispatch-lease-prompt-inject.mts` turns them into a structured `unavailable` outcome so dispatch never blocks.
 *
 * CLI (prints the section, or a note when no leased source file qualifies):
 *   node scripts/lib/repo-symbol-neighborhood.mts [--repo <dir>] [--cache-dir <dir>] [--json] <leased path>...
 */
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { type Turn0Symbols, turn0Symbols } from './symbol-facts.mts'
import {
  defaultSymbolMapCacheDir,
  type RepoSymbolMap,
  SOURCE_FILE_RE,
  type SymbolMapLoad,
} from './symbol-map.mts'
import {
  formatNodeTestCommand,
  type OutlineEntry,
  renderOutlineEntry,
} from './turn0-outline-text.mts'

export const TURN0_NEIGHBORHOOD_HEADING = '## Turn-0 Symbol & Caller Neighborhood'
/** Per-list render bound so the prompt section stays compact; the overflow is rendered as `+N more`. */
// kovo-cap: render:lane=turn0-symbol-neighborhood
const RENDER_ITEMS_PER_LIST = 12
const GLOB_CHARS_RE = /[*?[\]{}]/

export type Turn0Neighborhood =
  | { readonly kind: 'empty'; readonly reason: 'no_source_files' }
  | {
      readonly kind: 'rendered'
      readonly markdown: string
      readonly files: readonly string[]
      readonly load: SymbolMapLoad
    }

function bounded(items: readonly string[], limit: number, code: boolean): string {
  const shown = items.slice(0, limit).map(item => (code ? `\`${item}\`` : item))
  const more = items.length - shown.length
  return more > 0 ? `${shown.join(', ')}, … +${more} more` : shown.join(', ')
}

const isTestPath = (file: string): boolean =>
  file.startsWith('tests/') || /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(file)

/** Concrete leased source files: no globs, no directories, sorted and de-duplicated. */
export function concreteSourceFiles(lease: readonly string[]): string[] {
  const files = lease
    .map(entry => entry.trim().replace(/^\.\//, ''))
    .filter(
      entry =>
        entry && !GLOB_CHARS_RE.test(entry) && !entry.endsWith('/') && SOURCE_FILE_RE.test(entry),
    )
  return [...new Set(files)].sort()
}

type RenderedFile = { readonly lines: string[]; readonly tests: readonly string[] }

function renderFile(
  file: string,
  outline: readonly OutlineEntry[] | null,
  map: RepoSymbolMap,
  reverse: readonly number[][],
): RenderedFile {
  const lines = [`### \`${file}\``]
  const index = map.files.indexOf(file)
  if (outline === null && index < 0) {
    lines.push(
      '- [new file]: not present at this HEAD or in the worktree; no outline or neighborhood yet',
    )
    return { lines, tests: [] }
  }
  const self = isTestPath(file) ? [file] : []
  if (outline !== null) {
    lines.push(
      outline.length
        ? `- outline (${outline.length} top-level declarations, 1-based line ranges):`
        : '- outline: no top-level declarations',
      ...outline.map(renderOutlineEntry),
    )
  } else {
    lines.push('- outline: deleted in the worktree (graph below is from HEAD)')
  }
  if (index < 0) {
    lines.push('- not tracked at this HEAD (untracked new file): no reverse importers yet')
    return { lines, tests: self }
  }
  const imports = map.imports[index]!.map(i => map.files[i]!)
  const importers = reverse[index]!.map(i => map.files[i]!)
  const callers = importers.filter(f => !isTestPath(f))
  const tests = importers.filter(f => f.startsWith('tests/'))
  const list = (label: string, items: readonly string[]) =>
    `- ${label} (${items.length})${items.length ? `: ${bounded(items, RENDER_ITEMS_PER_LIST, true)}` : ''}`
  lines.push(list('imports', imports), list('callers', callers), list('tests', tests))
  return { lines, tests: [...self, ...tests] }
}

/** Render the Turn-0 neighborhood section for the concrete leased source files (empty when none qualify). */
export function formatTurn0SymbolNeighborhood({
  lease,
  symbols,
}: {
  lease: readonly string[]
  symbols: Turn0Symbols
}): Turn0Neighborhood {
  const files = concreteSourceFiles(lease)
  if (files.length === 0) return { kind: 'empty', reason: 'no_source_files' }
  const { load, outlines } = symbols(files)
  const { map } = load
  const reverse: number[][] = map.files.map(() => [])
  map.imports.forEach((targets, from) => {
    for (const target of targets) reverse[target]!.push(from)
  })
  const rendered = files.map(file => renderFile(file, outlines.get(file) ?? null, map, reverse))
  const command = formatNodeTestCommand(rendered.flatMap(r => r.tests))
  const markdown = [
    TURN0_NEIGHBORHOOD_HEADING,
    '',
    `Static 1-hop map at HEAD \`${map.headSha.slice(0, 12)}\`: direct edges only (static/dynamic import, ` +
      'export-from, require). Use it instead of a repo-wide `rg` sweep; widen only for transitive impact.',
    '',
    ...rendered.flatMap((r, i) => [...(i ? [''] : []), ...r.lines]),
    '',
    '### Exact verification command',
    '',
    ...(command
      ? [
          'Leased `*.test.*` files plus the direct test importers of the leased files (run with `node --test`):',
          '',
          '```sh',
          command,
          '```',
        ]
      : [
          'No leased or directly importing `*.test.*` file exists yet: add a focused `tests/<name>.test.ts` and ' +
            'run it with `node --test <file>`.',
        ]),
  ].join('\n')
  return { kind: 'rendered', markdown, files, load }
}

function main(argv: readonly string[]): number {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      repo: { type: 'string' },
      'cache-dir': { type: 'string' },
      json: { type: 'boolean' },
    },
  })
  const repoDir = resolve(values.repo ?? process.cwd())
  const cacheDir = resolve(values['cache-dir'] ?? defaultSymbolMapCacheDir())
  const result = formatTurn0SymbolNeighborhood({
    lease: positionals,
    symbols: turn0Symbols({ repoDir, cacheDir }, () => []),
  })
  if (values.json) {
    const load =
      result.kind === 'rendered'
        ? {
            cache: result.load.cache,
            cachePath: result.load.cachePath,
            elapsedMs: result.load.elapsedMs,
            pruned: result.load.pruned,
          }
        : null
    const summary =
      result.kind === 'rendered' ? { kind: result.kind, files: result.files, load } : result
    process.stdout.write(`${JSON.stringify(summary)}\n`)
  } else if (result.kind === 'rendered') {
    process.stdout.write(`${result.markdown}\n`)
  } else {
    process.stderr.write(`no concrete leased source files (${result.reason})\n`)
  }
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
