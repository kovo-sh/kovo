/**
 * Read-only query engine behind the `kovo-graph` CLI. Opens the graph `{ readOnly: true }` + `PRAGMA query_only=1`
 * and answers the nine POSIX subcommands with `path:line: <verbatim source line>  # <facts>` text (or JSONL):
 *   overview · symbols · file · callers · callees · subclasses · decorated · path · sql
 * Closures (`--depth all`, `path`, `subclasses`) are breadth-first walks with a visited set, so they terminate on
 * cycles without any hop ceiling. Ambiguous (unresolved) call names are reported on stderr as a frontier.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync, type SQLOutputValue } from 'node:sqlite'
import { tierToRank } from './grammar-fields.ts'
import { renderOverview } from './overview.ts'
import { CODE_GRAPH_SCHEMA_HINT, rowOf, rowsOf } from './schema.ts'
import type { QueryOptions, QueryOutput, WalkDepth } from './types.ts'

interface DefRow {
  readonly id: number
  readonly path: string
  readonly name_line: number
  readonly qualname: string
}

const DEF_COLS = 'd.id, d.path, d.line AS name_line, d.qualname'
const DEF = { id: 'int', path: 'str', name_line: 'int', qualname: 'str' } as const

/** A row a query's own key guarantees (meta root, a def id taken from an edge). */
function must(row: Record<string, SQLOutputValue> | undefined, what: string) {
  if (!row) throw new Error(`code-graph: missing ${what}`)
  return row
}

const maxHops = (depth: WalkDepth, commandDefault: number): number => {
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
function parseGrepLine(raw: string): { readonly path: string; readonly line: number } | null {
  const a = raw.indexOf(':')
  if (a <= 0) return null
  const b = raw.indexOf(':', a + 1)
  const line = Number(raw.slice(a + 1, b === -1 ? raw.length : b))
  return Number.isInteger(line) && line >= 1 ? { path: raw.slice(0, a), line } : null
}

class QuerySession {
  readonly out: string[] = []
  readonly err: string[] = []
  private readonly root: string
  private readonly sourceCache = new Map<string, readonly string[]>()

  readonly db: DatabaseSync
  readonly opts: QueryOptions

  constructor(db: DatabaseSync, opts: QueryOptions) {
    this.db = db
    this.opts = opts
    const row = db.prepare("SELECT value FROM meta WHERE key = 'root'").get()
    this.root = rowOf(must(row, 'meta root'), { value: 'str' }).value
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
    return rowsOf(stmt.all(path, line), DEF)
  }

  /** `path:line` -> enclosing def; `dir/` or `file` path prefix; `Owner.name` / qualname; plain name. */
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
      let clean = target.startsWith('./') ? target.slice(2) : target
      while (clean.startsWith('/')) clean = clean.slice(1)
      while (clean.endsWith('/')) clean = clean.slice(0, -1)
      const rows = q(`d.path = ? OR d.path LIKE (? || '/%')`, clean, clean)
      if (rows.length > 0) return rows
    }
    if (target.includes('.')) {
      const rows = q(`d.qualname = ? OR (d.owner || '.' || d.name) = ?`, target, target)
      if (rows.length > 0) return rows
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

type Cmd = (s: QuerySession, args: readonly string[]) => 0 | 1 | 2

const usage = (s: QuerySession, msg: string): 2 => {
  s.err.push(`kovo-graph: ${msg}`)
  return 2
}

const symbols: Cmd = (s, [target]) => {
  if (!target) return usage(s, 'symbols requires <name|Owner.name|dir/prefix|path:line|->')
  if (target === '-') {
    const seen = new Set<number>()
    for (const raw of s.opts.stdin.split('\n')) {
      const loc = parseGrepLine(raw)
      if (!loc) continue
      for (const r of s.enclosing(loc.path, loc.line)) {
        if (seen.has(r.id)) continue
        seen.add(r.id)
        s.emit(
          { ...r, from: `${loc.path}:${loc.line}` },
          s.defLine(r, `${r.qualname} (from ${loc.path}:${loc.line})`),
        )
      }
    }
    if (seen.size > 0) return 0
    s.err.push('kovo-graph: no enclosing defs for the path:line lines on stdin')
    return 1
  }
  const rows = s.resolveTarget(target)
  for (const r of rows) s.emit(r, s.defLine(r, r.qualname))
  if (rows.length > 0) return 0
  const hrefStmt = s.db.prepare(
    `SELECT ${DEF_COLS}, h.role FROM header_refs h JOIN defs d ON d.id = h.def_id WHERE h.head = ?
     ORDER BY d.path, d.line`,
  )
  const hrefs = rowsOf(hrefStmt.all(target), { ...DEF, role: 'str' })
  for (const r of hrefs) s.emit(r, s.defLine(r, `${r.qualname} (via ${r.role} ${target})`))
  if (hrefs.length > 0) return 0
  s.err.push(`kovo-graph: no symbols matching ${target}`)
  return 1
}

const file: Cmd = (s, [rel]) => {
  if (!rel) return usage(s, 'file requires <relPath>')
  const fRow = s.db.prepare('SELECT id, path FROM files WHERE path = ?').get(rel)
  if (!fRow) {
    s.err.push(`kovo-graph: file not indexed: ${rel}`)
    return 1
  }
  const f = rowOf(fRow, { id: 'int', path: 'str' })
  const defStmt = s.db.prepare(
    `SELECT id, qualname, kind, callable, start_line, line AS name_line, end_line FROM defs
     WHERE file_id = ? ORDER BY start_line, id`,
  )
  const defs = rowsOf(defStmt.all(f.id), {
    id: 'int',
    qualname: 'str',
    kind: 'str',
    callable: 'int',
    start_line: 'int',
    name_line: 'int',
    end_line: 'int',
  })
  const hrefs = s.db.prepare(
    'SELECT role, head FROM header_refs WHERE def_id = ? ORDER BY line, id',
  )
  for (const d of defs) {
    const hs = rowsOf(hrefs.all(d.id), { role: 'str', head: 'str' })
    const decorators = hs.filter(x => x.role === 'decoration').map(x => `@${x.head}`)
    const bases = hs.filter(x => x.role === 'heritage').map(x => x.head)
    const tags = [...decorators, ...(bases.length > 0 ? [`extends ${bases.join(',')}`] : [])].join(
      ' ',
    )
    s.emit(
      { ...d, path: f.path, decorators, bases },
      `${f.path}:${d.name_line}-${d.end_line} ${d.qualname} (${d.kind})${tags ? `  ${tags}` : ''}`,
    )
  }
  return 0
}

const decorated: Cmd = (s, [name]) => {
  if (!name) return usage(s, 'decorated requires <Name>')
  const stmt = s.db.prepare(
    `SELECT DISTINCT ${DEF_COLS}, d.parent_id FROM header_refs h JOIN defs d ON d.id = h.def_id
     WHERE h.role = 'decoration' AND h.head = ? ORDER BY d.path, d.line`,
  )
  const rows = rowsOf(stmt.all(name), { ...DEF, parent_id: 'int?' })
  if (rows.length === 0) {
    s.err.push(`kovo-graph: no defs decorated with ${name}`)
    return 1
  }
  const decStmt = s.db.prepare(
    "SELECT head, line FROM header_refs WHERE def_id = ? AND role = 'decoration' ORDER BY line, id",
  )
  const decsOf = (id: number | null) =>
    id === null ? [] : rowsOf(decStmt.all(id), { head: 'str', line: 'int' })
  let printed = 0
  for (const r of rows) {
    const own = decsOf(r.id)
    const parent = decsOf(r.parent_id)
    const w = s.opts.without
    if (w !== null && (own.some(x => x.head === w) || parent.some(x => x.head === w))) continue
    printed++
    const verbatim = (ds: { line: number }[]) => ds.map(x => s.src(r.path, x.line)).join(' ')
    const cls = parent.length > 0 ? ` class=[${verbatim(parent)}]` : ''
    s.emit(
      { ...r, decorators: own.map(x => x.head), parentDecorators: parent.map(x => x.head) },
      s.defLine(r, `${r.qualname} [${verbatim(own)}]${cls}`),
    )
  }
  if (printed > 0) return 0
  s.err.push(`kovo-graph: every def decorated with ${name} also carries ${s.opts.without}`)
  return 1
}

const subclasses: Cmd = (s, [name]) => {
  if (!name) return usage(s, 'subclasses requires <BaseName>')
  const up = s.opts.up
  const next = up
    ? s.db.prepare('SELECT DISTINCT super AS n FROM heritage WHERE type = ?')
    : s.db.prepare('SELECT DISTINCT type AS n FROM heritage WHERE super = ?')
  const limit = maxHops(s.opts.depth, Number.POSITIVE_INFINITY)
  const depthOf = new Map<string, number>([[name, 0]])
  for (let frontier = [name], d = 1; frontier.length > 0 && d <= limit; d++) {
    const nextFrontier: string[] = []
    for (const t of frontier) {
      for (const { n } of rowsOf(next.all(t), { n: 'str' })) {
        if (depthOf.has(n)) continue
        depthOf.set(n, d)
        nextFrontier.push(n)
      }
    }
    frontier = nextFrontier
  }
  const defsOf = s.db.prepare(
    `SELECT ${DEF_COLS} FROM defs d WHERE d.name = ? AND d.callable = 0 ORDER BY d.path, d.line`,
  )
  const methodsOf = s.db.prepare(
    'SELECT name FROM defs WHERE parent_id = ? AND callable = 1 ORDER BY name',
  )
  type Row = { name: string; depth: number; def: DefRow | null; methods: string[] }
  const rows: Row[] = []
  for (const [n, depth] of depthOf) {
    if (depth === 0) continue
    const defs = rowsOf(defsOf.all(n), DEF)
    if (defs.length === 0 && up) rows.push({ name: n, depth, def: null, methods: [] })
    for (const def of defs) {
      const methods = rowsOf(methodsOf.all(def.id), { name: 'str' }).map(x => x.name)
      rows.push({ name: n, depth, def, methods })
    }
  }
  if (rows.length === 0) {
    s.err.push(`kovo-graph: no ${up ? 'supertypes' : 'subclasses'} for ${name}`)
    return 1
  }
  // Indexed defs before external names, then by path.
  const byPath = (a: Row, b: Row) =>
    a.def && b.def
      ? a.def.path.localeCompare(b.def.path)
      : a.def
        ? -1
        : b.def
          ? 1
          : a.name.localeCompare(b.name)
  rows.sort((a, b) =>
    up
      ? a.depth - b.depth || byPath(a, b)
      : b.methods.length - a.methods.length || a.depth - b.depth || byPath(a, b),
  )
  for (const r of rows) {
    const loc = r.def ? `${r.def.path}:${r.def.name_line}` : '(external)'
    const methods = r.methods.length > 0 ? `  methods=[${r.methods.join(',')}]` : ''
    s.emit(
      { name: r.name, depth: r.depth, ...r.def, method_count: r.methods.length, methods },
      `${loc}  d=${r.depth} ${r.def?.qualname ?? r.name}${methods}`,
    )
  }
  return 0
}

function externalCallSites(s: QuerySession, target: string): DefRow[] {
  const where = target.includes('.')
    ? `(c.receiver || '.' || c.callee) = ?1 OR (c.receiver || '.' || c.callee) LIKE ('%.' || ?1)`
    : 'c.callee = ?1'
  const stmt = s.db.prepare(
    `SELECT DISTINCT c.caller_id AS id, c.line AS name_line, f.path, d.qualname
     FROM calls c JOIN files f ON f.id = c.file_id JOIN defs d ON d.id = c.caller_id
     WHERE (${where}) ORDER BY f.path, c.line`,
  )
  return rowsOf(stmt.all(target), DEF)
}

function reportFrontier(s: QuerySession, up: boolean, seedJson: string): void {
  const stmt = up
    ? s.db.prepare(
        `SELECT d.name AS callee, u.cnt AS n, count(*) AS cnt
           FROM defs d JOIN name_counts u ON u.name = d.name
             AND u.owned = CASE WHEN d.owner IS NULL THEN 0 ELSE 1 END AND u.cnt > 1
           JOIN calls c ON c.callee = d.name AND c.receiver_kind <> 'expr'
           WHERE d.id IN (SELECT value FROM json_each(?))
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           GROUP BY d.name, u.cnt`,
      )
    : s.db.prepare(
        `SELECT c.callee, u.cnt AS n, count(*) AS cnt
           FROM calls c JOIN name_counts u ON u.name = c.callee
             AND u.owned = CASE WHEN c.receiver_kind = 'none' THEN 0 ELSE 1 END AND u.cnt > 1
           WHERE c.caller_id IN (SELECT value FROM json_each(?)) AND c.receiver_kind <> 'expr'
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           GROUP BY c.callee, u.cnt`,
      )
  const skipped = rowsOf(stmt.all(seedJson), { callee: 'str', n: 'int', cnt: 'int' })
  for (const x of skipped) {
    s.err.push(
      `kovo-graph: not followed: ${x.cnt} unresolved ambiguous call(s) to '${x.callee}' (${x.n} defs)`,
    )
  }
}

const closure =
  (up: boolean): Cmd =>
  (s, [target]) => {
    const cmd = up ? 'callers' : 'callees'
    if (!target) return usage(s, `${cmd} requires <target>`)
    let seeds = s.resolveTarget(target)
    const external = seeds.length === 0 && up
    if (external) seeds = externalCallSites(s, target)
    if (seeds.length === 0) {
      s.err.push(`kovo-graph: unknown target ${target}`)
      return 1
    }
    if (!external && seeds.length > 1) {
      s.err.push(
        `kovo-graph: '${target}' matched ${seeds.length} defs — narrow with path:line or Owner.name`,
      )
    }
    const step = up
      ? s.db.prepare(
          `SELECT caller_id AS id, tier FROM call_edges
           WHERE target_id = ? AND rank <= ? AND caller_id IS NOT NULL`,
        )
      : s.db.prepare(
          'SELECT target_id AS id, tier FROM call_edges WHERE caller_id = ? AND rank <= ?',
        )
    const rank = tierToRank(s.opts.tier)
    const limit = maxHops(s.opts.depth, 1)
    const reached = new Map<number, { depth: number; tier: string }>()
    const start = external ? 1 : 0
    for (const r of seeds)
      reached.set(r.id, { depth: start, tier: external ? 'external-site' : 'seed' })
    for (
      let frontier = [...reached.keys()], d = start + 1;
      frontier.length > 0 && d <= limit;
      d++
    ) {
      const nextFrontier: number[] = []
      for (const id of frontier) {
        for (const e of rowsOf(step.all(id, rank), { id: 'int', tier: 'str' })) {
          if (reached.has(e.id)) continue
          reached.set(e.id, { depth: d, tier: e.tier })
          nextFrontier.push(e.id)
        }
      }
      frontier = nextFrontier
    }
    const rows = [...reached]
      .filter(([, v]) => v.depth > 0)
      .map(([id, v]) => ({ ...s.defById(id), ...v }))
      .sort(
        (a, b) => a.depth - b.depth || a.path.localeCompare(b.path) || a.name_line - b.name_line,
      )
    for (const r of rows) s.emit(r, s.defLine(r, `d=${r.depth} tier=${r.tier} def=${r.qualname}`))
    const seedJson = JSON.stringify(seeds.map(x => x.id))
    if (!up) {
      const extStmt = s.db.prepare(
        `SELECT f.path, c.line, coalesce(c.receiver || '.', '') || c.callee AS callee
           FROM calls c JOIN files f ON f.id = c.file_id
           WHERE c.caller_id IN (SELECT value FROM json_each(?))
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           ORDER BY f.path, c.line, c.id`,
      )
      const ext = rowsOf(extStmt.all(seedJson), { path: 'str', line: 'int', callee: 'str' })
      for (const e of ext)
        s.emit({ ...e, external: true }, `${e.path}:${e.line}: ${e.callee}  # external`)
    }
    reportFrontier(s, up, seedJson)
    return rows.length > 0 ? 0 : 1
  }

const path: Cmd = (s, [fromT, toT]) => {
  if (!fromT || !toT) return usage(s, 'path requires <From> <To>')
  const from = s.resolveTarget(fromT)
  const to = new Set(s.resolveTarget(toT).map(r => r.id))
  if (from.length === 0 || to.size === 0) {
    s.err.push(`kovo-graph: unknown target(s): from=${from.length} to=${to.size}`)
    return 1
  }
  const step = s.db.prepare(
    'SELECT target_id AS id FROM call_edges WHERE caller_id = ? AND rank <= ?',
  )
  const rank = tierToRank(s.opts.tier)
  const limit = maxHops(s.opts.depth, Number.POSITIVE_INFINITY)
  const prev = new Map<number, number | null>(from.map(r => [r.id, null]))
  let hit = from.find(r => to.has(r.id))?.id ?? null
  for (
    let frontier = [...prev.keys()], d = 1;
    hit === null && frontier.length > 0 && d <= limit;
    d++
  ) {
    const nextFrontier: number[] = []
    for (const id of frontier) {
      for (const e of rowsOf(step.all(id, rank), { id: 'int' })) {
        if (prev.has(e.id)) continue
        prev.set(e.id, id)
        nextFrontier.push(e.id)
        if (hit === null && to.has(e.id)) hit = e.id
      }
    }
    frontier = nextFrontier
  }
  if (hit === null) {
    s.err.push(`kovo-graph: no call path from ${fromT} to ${toT} at tier ${s.opts.tier}`)
    return 1
  }
  const trail: number[] = []
  for (let cur: number | null = hit; cur !== null; cur = prev.get(cur) ?? null) trail.unshift(cur)
  trail.forEach((id, hop) => {
    const r = s.defById(id)
    s.emit({ hop, ...r }, `[${hop}] ${s.defLine(r, r.qualname)}`)
  })
  return 0
}

const sql: Cmd = (s, [q]) => {
  if (!q) return usage(s, 'sql requires "<SELECT...>"')
  let rows: Record<string, SQLOutputValue>[]
  try {
    rows = s.db.prepare(q).all()
  } catch (err) {
    s.err.push(`kovo-graph sql error: ${err instanceof Error ? err.message : String(err)}`)
    s.err.push(CODE_GRAPH_SCHEMA_HINT)
    return 1
  }
  for (const r of rows) s.emit(r, Object.values(r).map(String).join('\t'))
  return 0
}

const overview: Cmd = s => {
  s.out.push(renderOverview(s.db).trimEnd())
  return 0
}

function commandFor(name: string): Cmd | null {
  switch (name) {
    case 'overview':
      return overview
    case 'symbols':
      return symbols
    case 'file':
      return file
    case 'callers':
      return closure(true)
    case 'callees':
      return closure(false)
    case 'subclasses':
      return subclasses
    case 'decorated':
      return decorated
    case 'path':
      return path
    case 'sql':
      return sql
    default:
      return null
  }
}

/** Run one read-only `kovo-graph` subcommand (`argv[0]`) against the graph at `dbPath`. */
export function runCodeGraphQuery(
  dbPath: string,
  argv: readonly string[],
  opts: QueryOptions,
): QueryOutput {
  const [name = '', ...args] = argv
  const cmd = commandFor(name)
  if (!cmd)
    return { code: 2, stdout: [], stderr: [`kovo-graph: unknown command '${name}' (try --help)`] }
  if (!existsSync(dbPath))
    return { code: 1, stdout: [], stderr: [`kovo-graph: db not found: ${dbPath}`] }
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    db.exec('PRAGMA query_only = 1')
    const s = new QuerySession(db, opts)
    const code = cmd(s, args)
    return { code, stdout: s.out, stderr: s.err }
  } finally {
    db.close()
  }
}
