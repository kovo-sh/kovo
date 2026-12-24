/**
 * Per-invocation state of the read-only `kovo-graph` query engine: the open graph handle, options, buffered
 * stdout / stderr lines, verbatim source-line reads (cached per file), and def-target resolution
 * (`path:line` -> enclosing def, `dir/` prefix, `Owner.name` / qualname, plain name).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { DatabaseSync, SQLOutputValue } from 'node:sqlite'
import { rowOf, rowsOf } from './schema.ts'
import type { QueryOptions, QueryOutput, WalkDepth } from './types.ts'

export interface DefRow {
  readonly id: number
  readonly path: string
  readonly name_line: number
  readonly qualname: string
}

export const DEF_COLS = 'd.id, d.path, d.line AS name_line, d.qualname'
export const DEF = { id: 'int', path: 'str', name_line: 'int', qualname: 'str' } as const

/** A row a query's own key guarantees (meta root, a def id taken from an edge). */
function must(row: Record<string, SQLOutputValue> | undefined, what: string) {
  if (!row) throw new Error(`code-graph: missing ${what}`)
  return row
}

export const maxHops = (depth: WalkDepth, commandDefault: number): number => {
  switch (depth.kind) {
    case 'hops':
      return depth.n
    case 'all':
      return Number.POSITIVE_INFINITY
    case 'command_default':
      return commandDefault
  }
}

/** Parse one `rg -n` / `grep -n` line (`path:line:text`) into its path and line. */
export function parseGrepLine(
  raw: string,
): { readonly path: string; readonly line: number } | null {
  const a = raw.indexOf(':')
  if (a <= 0) return null
  const b = raw.indexOf(':', a + 1)
  const line = Number(raw.slice(a + 1, b === -1 ? raw.length : b))
  return Number.isInteger(line) && line >= 1 ? { path: raw.slice(0, a), line } : null
}

/** Strip every leading `./` and `/` from a path. */
function stripLeading(raw: string): string {
  let p = raw
  while (p.startsWith('/') || p.startsWith('./')) p = p.slice(p.startsWith('/') ? 1 : 2)
  return p
}

/**
 * A path as a caller writes it (`/repos/a.ts` from the container mount, `repos/a.ts`, `./a.ts`, `/a.ts`) -> the
 * repo-relative form the graph stores. A repository with its own top-level `repos/` directory (`ownsReposDir`) keeps a
 * relative `repos/...` path as written; an absolute `/repos/...` path always names the mount (`/repos` itself is `''`,
 * the whole repository).
 */
function normalizeGraphPath(raw: string, ownsReposDir: boolean): string {
  const p = stripLeading(raw)
  const mounted = `${p}/`.startsWith('repos/') && (raw.startsWith('/') || !ownsReposDir)
  return mounted ? stripLeading(p.slice('repos/'.length)) : p
}

export class QuerySession {
  readonly out: string[] = []
  readonly err: string[] = []
  private readonly root: string
  /** Looked up on the first path argument (`null` = not yet). */
  private ownsReposDir: boolean | null = null
  private readonly sourceCache = new Map<string, readonly string[]>()

  readonly db: DatabaseSync
  readonly opts: QueryOptions

  constructor(db: DatabaseSync, opts: QueryOptions) {
    this.db = db
    this.opts = opts
    const row = db.prepare("SELECT value FROM meta WHERE key = 'root'").get()
    this.root = rowOf(must(row, 'meta root'), { value: 'str' }).value
  }

  /** {@link normalizeGraphPath} against this graph's repository. */
  graphPath(raw: string): string {
    this.ownsReposDir ??=
      this.db.prepare("SELECT 1 FROM files WHERE path LIKE 'repos/%' LIMIT 1").get() !== undefined
    return normalizeGraphPath(raw, this.ownsReposDir)
  }

  emit(json: object, text: string): void {
    this.out.push(this.opts.json ? JSON.stringify(json) : text)
  }

  src(path: string, line: number): string {
    let lines = this.sourceCache.get(path)
    if (!lines) {
      const abs = join(this.root, path)
      lines = existsSync(abs) ? readFileSync(abs, 'utf8').split('\n') : []
      this.sourceCache.set(path, lines)
    }
    return (lines[line - 1] ?? '').trim()
  }

  enclosing(path: string, line: number): DefRow[] {
    const stmt = this.db.prepare(
      `SELECT ${DEF_COLS} FROM defs d WHERE d.path = ? AND ? BETWEEN d.start_line AND d.end_line
       ORDER BY d.start_line DESC, d.end_line ASC LIMIT 1`,
    )
    return rowsOf(stmt.all(this.graphPath(path), line), DEF)
  }

  /**
   * `path:line` -> enclosing def; `dir/` or `file` path prefix; `Owner.name` / qualname; `\` / `::`
   * namespace-qualified (separators -> `.`, then exact, last two segments, leaf name); plain name.
   */
  resolveTarget(target: string): DefRow[] {
    const loc = parseGrepLine(target)
    if (loc && loc.path.length + 1 + String(loc.line).length === target.length) {
      return this.enclosing(loc.path, loc.line)
    }
    const q = (where: string, ...args: string[]): DefRow[] =>
      rowsOf(
        this.db
          .prepare(`SELECT ${DEF_COLS} FROM defs d WHERE ${where} ORDER BY d.path, d.line`)
          .all(...args),
        DEF,
      )
    if (target.includes('/')) {
      let clean = this.graphPath(target)
      while (clean.endsWith('/')) clean = clean.slice(0, -1)
      const rows =
        clean === '' ? q('TRUE') : q(`d.path = ? OR d.path LIKE (? || '/%')`, clean, clean)
      if (rows.length > 0) return rows
    }
    if (target.includes('.')) {
      const rows = q(`d.qualname = ? OR (d.owner || '.' || d.name) = ?`, target, target)
      if (rows.length > 0) return rows
    }
    if (target.includes('\\') || target.includes('::')) {
      const segs = target
        .split('::')
        .flatMap(p => p.split('\\'))
        .filter(p => p.length > 0)
      const dotted = segs.join('.')
      const tail2 = segs.slice(-2).join('.')
      for (const form of segs.length > 2 ? [dotted, tail2] : [dotted]) {
        const rows = q(`d.qualname = ? OR (d.owner || '.' || d.name) = ?`, form, form)
        if (rows.length > 0) return rows
      }
      const leaf = segs.at(-1)
      if (leaf !== undefined) return q('d.name = ?', leaf)
    }
    return q('d.name = ?', target)
  }

  defLine(r: DefRow, facts: string): string {
    return `${r.path}:${r.name_line}: ${this.src(r.path, r.name_line)}  # ${facts}`
  }

  defById(id: number): DefRow {
    const row = this.db.prepare(`SELECT ${DEF_COLS} FROM defs d WHERE d.id = ?`).get(id)
    return rowOf(must(row, `def ${id}`), DEF)
  }
}

/** One subcommand: its exit code, awaited only by `sql` (a child process). */
export type Cmd = (
  s: QuerySession,
  args: readonly string[],
) => QueryOutput['code'] | Promise<QueryOutput['code']>

export const usage = (s: QuerySession, msg: string): 2 => {
  s.err.push(`kovo-graph: ${msg}`)
  return 2
}
