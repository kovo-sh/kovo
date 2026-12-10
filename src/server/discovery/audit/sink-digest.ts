/**
 * Coverage-loop funnel-ledger keys: deterministic, secret-free SHA-256 digests of the run's static surface (Stage 0).
 *
 * `sinkKey(relFile, enclosingFn)` names a sink by its repo-relative file and enclosing function / method symbol, so a
 * ground-truth harness keyed by `(file, function)` joins it across line drift; `lineKey(relFile, line)` pins the exact
 * site. Both are domain-separated SHA-256 hex digests over normalized POSIX paths: no source text, code slice, request
 * body, or secret ever enters a key. `projectStaticSurfaceIndex` projects the session's route IR into
 * `static_surface_rows` (structural metadata only) plus a counts-and-digest summary for telemetry.
 */
import { createHash } from 'node:crypto'
import type { StaticSurfaceIndex, StaticSurfaceRow } from '../../storage/repos/run-funnel-ledger.ts'
import type { RouteIRResult } from '../route-ir/types.ts'
import {
  enclosingSymbolAt,
  type RepoSourceIndex,
  type SymbolStyle,
} from './data-access-obligations.ts'

/** Domain-separated SHA-256 hex digest of NUL-joined structural parts (never raw source or secrets). */
export function structuralDigest(domain: string, parts: readonly (string | number)[]): string {
  const h = createHash('sha256').update(domain)
  for (const p of parts) h.update('\u0000').update(String(p))
  return h.digest('hex')
}

const normalizeRel = (relFile: string): string => {
  const posix = relFile.split('\\').join('/')
  return posix.startsWith('./') ? posix.substring(2) : posix
}

/** Stable sink identity: repo-relative file + enclosing function / method symbol (line-drift tolerant). */
export function sinkKey(relFile: string, enclosingFn: string): string {
  return structuralDigest('kovo.sink', [normalizeRel(relFile), enclosingFn])
}

/** Exact sink site identity: repo-relative file + 1-based line. */
export function lineKey(relFile: string, line: number): string {
  return structuralDigest('kovo.line', [normalizeRel(relFile), Math.trunc(line)])
}

/** Source-index extension -> enclosing-symbol grammar (`enclosingSymbolAt`); other files are whole-file units. */
const SYMBOL_STYLE_BY_EXT: Readonly<Record<string, SymbolStyle>> = {
  '.ts': 'js',
  '.tsx': 'js',
  '.mts': 'js',
  '.cts': 'js',
  '.js': 'js',
  '.jsx': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.py': 'py',
  '.rb': 'rb',
  '.go': 'go',
  '.java': 'java',
  '.kt': 'java',
  '.php': 'php',
}
const MODULE_SYMBOL = '(module)'

/** Enclosing symbol resolver over the session's bounded source index (each file split once). */
function enclosingResolver(source: RepoSourceIndex | null) {
  const byRel = new Map((source?.files ?? []).map(f => [f.rel, f] as const))
  const lines = new Map<string, readonly string[]>()
  return (
    relFile: string,
    line: number,
  ): { readonly symbol: string; readonly indexed: boolean } => {
    const rel = normalizeRel(relFile)
    const dot = rel.lastIndexOf('.')
    const style = SYMBOL_STYLE_BY_EXT[dot > 0 ? rel.substring(dot).toLowerCase() : '']
    if (!style) return { symbol: MODULE_SYMBOL, indexed: true } // template / document sinks: the file is the unit
    const file = byRel.get(rel)
    if (!file) return { symbol: MODULE_SYMBOL, indexed: false }
    let split = lines.get(rel)
    if (!split) {
      split = file.text.split('\n')
      lines.set(rel, split)
    }
    return { symbol: enclosingSymbolAt(split, line, style).name, indexed: true }
  }
}

/**
 * Project the session route IR into secret-free `static_surface_rows`: one `route` row per route IR record (sink site =
 * its handler body). A row is flagged `truncated` when route IR extraction hit a ceiling, or its enclosing symbol is
 * unresolved because the source index was clipped.
 */
export function projectStaticSurfaceIndex(
  routeIr: Pick<RouteIRResult, 'records' | 'truncated'> | null,
  source: RepoSourceIndex | null,
): StaticSurfaceIndex {
  const enclosing = enclosingResolver(source)
  const routeTruncated = (routeIr?.truncated.length ?? 0) > 0
  const rows: StaticSurfaceRow[] = []
  for (const r of routeIr?.records ?? []) {
    const file = r.handler?.file ?? r.sourceFile
    const line = r.handler?.line ?? r.line
    const at = enclosing(file, line)
    rows.push({
      sinkKey: sinkKey(file, at.symbol),
      lineKey: lineKey(file, line),
      rowKind: 'route',
      family: r.protocol,
      method: r.method,
      pathTemplate: r.pathTemplate,
      opId: r.opKey,
      operationKey: r.opKey,
      sinkFile: normalizeRel(file),
      sinkLine: line,
      truncated: routeTruncated || !at.indexed,
    })
  }
  return { rows, digest: summarizeRows(rows) }
}

/** Counts + one order-independent digest over the sink keys (hashed keys only: no paths, routes, or source). */
function summarizeRows(rows: readonly StaticSurfaceRow[]): StaticSurfaceIndex['digest'] {
  const sinkRows = rows.filter(r => r.rowKind === 'sink_hypothesis')
  const sinkKeys = [...new Set(sinkRows.map(r => r.sinkKey))].sort()
  const byFamily: Record<string, number> = {}
  for (const r of sinkRows) byFamily[r.family ?? ''] = (byFamily[r.family ?? ''] ?? 0) + 1
  return {
    routeRows: rows.length - sinkRows.length,
    sinkRows: sinkRows.length,
    distinctSinkKeys: sinkKeys.length,
    distinctLineKeys: new Set(sinkRows.map(r => r.lineKey)).size,
    sinkKeySetDigest: structuralDigest('kovo.sink_set', sinkKeys),
    byFamily,
    stageTruncatedRows: rows.filter(r => r.truncated).length,
  }
}
