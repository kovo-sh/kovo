/**
 * The dispatcher's repo views that need a parser: the HEAD import graph and the outlines of leased files. A cached graph
 * is read here; whatever is missing is one symbol-map-op.mts operation, on a pool node when this host has no packages.
 * Without an answer these throw: every caller is advisory and reports its view as unavailable.
 */
import { createRequire } from 'node:module'
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'
import {
  loadSymbolMap,
  parseSymbolMap,
  type RepoSymbolMap,
  type SymbolMapLoad,
} from './symbol-map.mts'
import type { SymbolAnswer, SymbolQuestion } from './symbol-map-op.mts'
import type { OutlineEntry } from './turn0-outline-text.mts'

const require = createRequire(import.meta.url)

interface SymbolMapAt {
  readonly repoDir: string
  readonly cacheDir: string
}
type Outline = readonly OutlineEntry[] | null

const isOutline = (v: unknown): v is Outline =>
  v === null ||
  (Array.isArray(v) &&
    v.every(e => typeof e?.signature === 'string' && e.startLine > 0 && e.endLine >= e.startLine))

function decodeAnswer(v: unknown, q: SymbolQuestion): SymbolAnswer | null {
  const { map, outlines } = (v ?? {}) as Partial<Record<keyof SymbolAnswer, unknown>>
  const rows = (outlines ?? {}) as Record<string, unknown>
  if (!q.outline.every(f => isOutline(rows[f]))) return null
  if (q.mapOf === null) return { map: null, outlines: rows as SymbolAnswer['outlines'] }
  const read = parseSymbolMap(map, q.mapOf)
  return typeof read === 'object' ? { map: read, outlines: rows as SymbolAnswer['outlines'] } : null
}

function ask(repoDir: string, q: SymbolQuestion, ports?: PoolOpPorts): SymbolAnswer {
  const r = runPoolOp<SymbolAnswer>(
    {
      label: 'symbol-map',
      script: 'scripts/lib/symbol-map-op.mts',
      input: q,
      repo: repoDir,
      tree: 'worktree',
      refs: q.mapOf === null ? [] : [q.mapOf],
      waitForCapacity: false,
      here: () =>
        (require('./symbol-map-op.mts') as typeof import('./symbol-map-op.mts')).symbolAnswer(
          repoDir,
          q,
        ),
      decode: v => decodeAnswer(v, q),
    },
    ports,
  )
  if (r.kind === 'no_verdict') throw new Error(`no symbol map (infrastructure): ${r.reason}`)
  return r.value
}

const built = (map: RepoSymbolMap | null): RepoSymbolMap => {
  if (map === null) throw new Error('symbol map missing from its own answer')
  return map
}

/** The import graph of `repoDir`'s HEAD, from the cache or built. */
export const headSymbolMap = (at: SymbolMapAt, ports?: PoolOpPorts): SymbolMapLoad =>
  loadSymbolMap(at, mapOf => built(ask(at.repoDir, { mapOf, outline: [] }, ports).map))

/** The graph and the outlines of `files` (null: no such file in the working tree). */
export type Turn0Symbols = (files: readonly string[]) => {
  readonly load: SymbolMapLoad
  readonly outlines: ReadonlyMap<string, Outline>
}

/**
 * One dispatch's symbols: the first call asks for the graph (unless cached), its files and the files of `ahead()` (the
 * other jobs' leases) together, so a DAG costs one operation; a later call asks only for a file nobody named before.
 */
export function turn0Symbols(
  at: SymbolMapAt,
  ahead: () => readonly string[],
  ports?: PoolOpPorts,
): Turn0Symbols {
  const outlines = new Map<string, Outline>()
  let load: SymbolMapLoad | null = null
  return files => {
    const wanted = [...new Set([...files, ...(load ? [] : ahead())])]
    const outline = wanted.filter(f => !outlines.has(f))
    const asked = (mapOf: string | null) => {
      const answer = ask(at.repoDir, { mapOf, outline }, ports)
      for (const [f, entries] of Object.entries(answer.outlines)) outlines.set(f, entries)
      return answer.map
    }
    load ??= loadSymbolMap(at, mapOf => built(asked(mapOf)))
    if (outline.some(f => !outlines.has(f))) asked(null)
    return { load, outlines }
  }
}
