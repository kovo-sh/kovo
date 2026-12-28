/**
 * Read-only query engine behind the `kovo-graph` CLI. Opens the graph `{ readOnly: true }` + `PRAGMA query_only=1`
 * and answers the nine POSIX subcommands with `path:line: <verbatim source line>  # <facts>` text (or JSONL):
 *   overview · symbols · file · callers · callees · subclasses · decorated · path · sql
 * Closures (`--depth all`, `path`, `subclasses`) are breadth-first walks with a visited set, so they terminate on
 * cycles without any hop ceiling. Ambiguous (unresolved) call names are reported on stderr as a frontier, and an empty
 * or `--without` answer from a partial graph names the graph's gaps (`coverage.ts`).
 */
import { existsSync } from 'node:fs'
import { constants, DatabaseSync } from 'node:sqlite'
import {
  type CodeGraphSqlBudgets,
  resolveCodeGraphSqlBudgets,
} from '../../core/budgets/run-safety-budgets-code-graph.ts'
import { resolveAppAsset } from '../../runtime/app-paths.ts'
import { codeGraphGaps, codeGraphSkipOf } from './coverage.ts'
import { tierToRank } from './grammar-fields.ts'
import { renderOverview } from './overview.ts'
import {
  DEF,
  DEF_COLS,
  maxHops,
  parseGrepLine,
  QuerySession,
  usage,
  type Cmd,
  type DefRow,
} from './query-session.ts'
import { CODE_GRAPH_SCHEMA_HINT, rowOf, rowsOf } from './schema.ts'
import type { QueryOptions, QueryOutput, SpawnSqlChild } from './types.ts'

const symbols: Cmd = (s, [target]) => {
  if (!target) return usage(s, 'symbols requires <name|Owner.name|dir/prefix|path:line|->')
  if (target === '-') {
    const seen = new Set<number>()
    const unmapped = new Set<string>()
    for (const raw of s.opts.stdin.split('\n')) {
      const loc = parseGrepLine(raw)
      if (!loc) continue
      const enclosing = s.enclosing(loc.path, loc.line)
      if (enclosing.length === 0) unmapped.add(`${loc.path}:${loc.line}`)
      for (const r of enclosing) {
        if (seen.has(r.id)) continue
        seen.add(r.id)
        s.emit(
          { ...r, from: `${loc.path}:${loc.line}` },
          s.defLine(r, `${r.qualname} (from ${loc.path}:${loc.line})`),
        )
      }
    }
    if (unmapped.size > 0) {
      s.err.push(
        `kovo-graph: no enclosing def (module scope or not indexed) for ${unmapped.size} stdin hit(s): ` +
          [...unmapped].join(', '),
      )
    } else if (seen.size === 0) s.err.push('kovo-graph: no path:line lines on stdin')
    return seen.size > 0 ? 0 : 1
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

const file: Cmd = (s, [target]) => {
  if (!target) return usage(s, 'file requires <relPath>')
  const rel = s.graphPath(target)
  const fRow = s.db.prepare('SELECT id, path, parse_errors FROM files WHERE path = ?').get(rel)
  if (!fRow) {
    const skip = codeGraphSkipOf(s.db, rel)
    s.err.push(`kovo-graph: file not indexed: ${target}${skip === null ? '' : ` (${skip})`}`)
    return 1
  }
  const f = rowOf(fRow, { id: 'int', path: 'str', parse_errors: 'int' })
  if (f.parse_errors > 0) {
    s.err.push(
      `kovo-graph: ${f.parse_errors} syntax-error region(s) in ${rel} were not extracted; the outline may miss defs`,
    )
  }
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

/** A call made at module scope (`calls.caller_id` NULL): top-level route registrations, bootstrap calls. */
interface ModuleSite {
  readonly path: string
  readonly line: number
  readonly callee: string
}
const MODULE_SITE = { path: 'str', line: 'int', callee: 'str' } as const

/** Unresolved call sites of an external target: enclosing defs seed the closure, module-scope sites are leaves. */
function externalCallSites(
  s: QuerySession,
  target: string,
): { readonly defs: DefRow[]; readonly moduleSites: ModuleSite[] } {
  const where = target.includes('.')
    ? `(c.receiver || '.' || c.callee) = ?1 OR (c.receiver || '.' || c.callee) LIKE ('%.' || ?1)`
    : 'c.callee = ?1'
  const stmt = s.db.prepare(
    `SELECT DISTINCT c.caller_id AS id, c.line AS name_line, f.path, d.qualname
     FROM calls c JOIN files f ON f.id = c.file_id JOIN defs d ON d.id = c.caller_id
     WHERE (${where}) ORDER BY f.path, c.line`,
  )
  const modStmt = s.db.prepare(
    `SELECT f.path, c.line, coalesce(c.receiver || '.', '') || c.callee AS callee
     FROM calls c JOIN files f ON f.id = c.file_id
     WHERE c.caller_id IS NULL AND (${where}) ORDER BY f.path, c.line, c.id`,
  )
  return {
    defs: rowsOf(stmt.all(target), DEF),
    moduleSites: rowsOf(modStmt.all(target), MODULE_SITE),
  }
}

/** Module-scope call sites with a resolved edge (rank-filtered) into any def id of the `targetJson` array. */
function moduleScopeCallers(s: QuerySession, targetJson: string, rank: number) {
  const stmt = s.db.prepare(
    `SELECT DISTINCT e.target_id AS target, e.tier, f.path, c.line,
            coalesce(c.receiver || '.', '') || c.callee AS callee
       FROM call_edges e JOIN calls c ON c.id = e.call_id JOIN files f ON f.id = c.file_id
       WHERE e.caller_id IS NULL AND e.rank <= ? AND e.target_id IN (SELECT value FROM json_each(?))
       ORDER BY f.path, c.line, c.id`,
  )
  return rowsOf(stmt.all(rank, targetJson), {
    target: 'int',
    tier: 'str',
    ...MODULE_SITE,
  })
}

/**
 * Name every same-name call site the walk could not follow from the defs it expanded (`expandedJson`): ambiguous names
 * (several defs), and unique names whose receiver or import did not resolve. The latter carry one sample site, since
 * stdout may hold nothing else.
 */
function reportFrontier(s: QuerySession, up: boolean, expandedJson: string): void {
  const stmt = up
    ? s.db.prepare(
        `SELECT d.name AS callee, u.cnt AS n, count(*) AS cnt, min(f.path || ':' || c.line) AS site
           FROM defs d JOIN name_counts u ON u.name = d.name
             AND u.owned = CASE WHEN d.owner IS NULL THEN 0 ELSE 1 END
             AND (u.cnt > 1 OR u.target_id = d.id)
           JOIN calls c ON c.callee = d.name AND (c.receiver_kind <> 'expr' OR u.cnt = 1)
           JOIN files f ON f.id = c.file_id
           WHERE d.id IN (SELECT value FROM json_each(?))
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           GROUP BY d.name, u.cnt`,
      )
    : s.db.prepare(
        `SELECT c.callee, u.cnt AS n, count(*) AS cnt, min(f.path || ':' || c.line) AS site
           FROM calls c JOIN name_counts u ON u.name = c.callee
             AND u.owned = CASE WHEN c.receiver_kind = 'none' THEN 0 ELSE 1 END
           JOIN files f ON f.id = c.file_id
           WHERE c.caller_id IN (SELECT value FROM json_each(?)) AND c.receiver_kind <> 'expr'
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           GROUP BY c.callee, u.cnt`,
      )
  const skipped = rowsOf(stmt.all(expandedJson), {
    callee: 'str',
    n: 'int',
    cnt: 'int',
    site: 'str',
  })
  for (const x of skipped) {
    s.err.push(
      x.n === 1
        ? `kovo-graph: not followed: ${x.cnt} unresolved unique-name call(s) to '${x.callee}' (1 def; e.g. ${x.site})`
        : `kovo-graph: not followed: ${x.cnt} unresolved ambiguous call(s) to '${x.callee}' (${x.n} defs)`,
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
    let externalModuleSites: ModuleSite[] = []
    if (external) ({ defs: seeds, moduleSites: externalModuleSites } = externalCallSites(s, target))
    if (seeds.length === 0 && externalModuleSites.length === 0) {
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
    // Every def whose edges the walk followed. Defs at the hop limit are printed but not expanded, so neither their
    // resolved nor their unresolved calls are part of this answer.
    const expandedJson = JSON.stringify(
      [...reached].filter(([, v]) => v.depth < limit).map(([id]) => id),
    )
    const rows = [...reached]
      .filter(([, v]) => v.depth > 0)
      .map(([id, v]) => ({ ...s.defById(id), ...v }))
      .sort(
        (a, b) => a.depth - b.depth || a.path.localeCompare(b.path) || a.name_line - b.name_line,
      )
    for (const r of rows) s.emit(r, s.defLine(r, `d=${r.depth} tier=${r.tier} def=${r.qualname}`))
    let siteCount = 0
    if (up) {
      // Module-scope sites have no enclosing def, so they are closure leaves reported at their call line.
      const sites = [
        ...externalModuleSites.map(m => ({ ...m, depth: 1, tier: 'external-site' })),
        ...moduleScopeCallers(s, expandedJson, rank).flatMap(m => {
          const from = reached.get(m.target)
          return from ? [{ ...m, depth: from.depth + 1 }] : []
        }),
      ]
      for (const m of sites) {
        const facts = `d=${m.depth} tier=${m.tier} def=<module> call=${m.callee}`
        s.emit(
          { ...m, module_scope: true },
          `${m.path}:${m.line}: ${s.src(m.path, m.line)}  # ${facts}`,
        )
      }
      siteCount = sites.length
    } else {
      const extStmt = s.db.prepare(
        `SELECT c.caller_id, f.path, c.line, coalesce(c.receiver || '.', '') || c.callee AS callee
           FROM calls c JOIN files f ON f.id = c.file_id
           WHERE c.caller_id IN (SELECT value FROM json_each(?))
             AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
           ORDER BY f.path, c.line, c.id`,
      )
      const ext = rowsOf(extStmt.all(expandedJson), { caller_id: 'int', ...MODULE_SITE })
        .flatMap(({ caller_id, ...e }) => {
          const from = reached.get(caller_id)
          return from ? [{ ...e, depth: from.depth + 1 }] : []
        })
        .sort((a, b) => a.depth - b.depth)
      for (const e of ext) {
        const hop = e.depth > 1 ? ` d=${e.depth}` : ''
        s.emit({ ...e, external: true }, `${e.path}:${e.line}: ${e.callee}  # external${hop}`)
      }
      siteCount = ext.length
    }
    reportFrontier(s, up, expandedJson)
    return rows.length + siteCount > 0 ? 0 : 1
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
  const expanded: number[] = []
  let frontier = [...prev.keys()]
  for (let d = 1; hit === null && frontier.length > 0 && d <= limit; d++) {
    const nextFrontier: number[] = []
    for (const id of frontier) {
      expanded.push(id)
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
    if (frontier.length > 0) {
      s.err.push(
        `kovo-graph: --depth ${limit} stopped the walk with ${frontier.length} def(s) not expanded`,
      )
    }
    reportFrontier(s, false, JSON.stringify(expanded))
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

const SQL_CHILD = 'src/server/discovery/code-graph/sql-child.ts'

type SqlChildEnd =
  | { readonly kind: 'time_ceiling' | 'output_ceiling' }
  | {
      readonly kind: 'exited'
      readonly status: number | null
      readonly signal: NodeJS.Signals | null
      readonly stdout: string
      readonly stderr: string
    }

/** Run one `sql-child.ts` query to its end or to the first ceiling it crosses (SIGKILL); rejects if it cannot run. */
async function runSqlChild(
  spawnChild: SpawnSqlChild,
  input: string,
  budgets: CodeGraphSqlBudgets,
): Promise<SqlChildEnd> {
  await using teardown = new AsyncDisposableStack()
  const entry = resolveAppAsset(SQL_CHILD, import.meta.url)
  const { child } = spawnChild(teardown, process.execPath, [entry], { stdio: 'pipe' })
  let crossed: 'time_ceiling' | 'output_ceiling' | null = null
  const kill = (ceiling: 'time_ceiling' | 'output_ceiling'): void => {
    crossed ??= ceiling
    child.kill('SIGKILL')
  }
  const timer = setTimeout(() => kill('time_ceiling'), budgets.timeoutMs)
  teardown.defer(() => clearTimeout(timer))
  const collect = (stream: NodeJS.ReadableStream | null): Buffer[] => {
    const chunks: Buffer[] = []
    let bytes = 0
    stream?.on('data', (chunk: Buffer) => {
      if (crossed) return
      bytes += chunk.length
      if (bytes > budgets.maxOutputBytes) return kill('output_ceiling')
      chunks.push(chunk)
    })
    return chunks
  }
  const stdout = collect(child.stdout)
  const stderr = collect(child.stderr)
  return await new Promise<SqlChildEnd>((resolve, reject) => {
    child.once('error', reject)
    // EPIPE: the child ended before it read the request; its exit status and stderr say why.
    child.stdin?.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code !== 'EPIPE') reject(err)
    })
    child.once('close', (status, signal) => {
      if (crossed) return resolve({ kind: crossed })
      const text = (chunks: Buffer[]): string => Buffer.concat(chunks).toString('utf8')
      resolve({ kind: 'exited', status, signal, stdout: text(stdout), stderr: text(stderr) })
    })
    child.stdin?.end(input)
  })
}

/**
 * `sql` is a raw passthrough a sandboxed worker can steer, so it never runs on (or blocks) the host event loop: one
 * child process per query, awaited, SIGKILLed past the registered time / byte ceilings
 * (`run-safety-budgets-code-graph.ts`), fails closed.
 */
const sqlAt =
  (dbPath: string): Cmd =>
  async (s, [q]) => {
    if (!q) return usage(s, 'sql requires "<SELECT...>"')
    const budgets = resolveCodeGraphSqlBudgets()
    const { json, spawnChild } = s.opts
    const r = await runSqlChild(spawnChild, JSON.stringify({ dbPath, query: q, json }), budgets)
    if (r.kind !== 'exited') {
      const ceiling =
        r.kind === 'time_ceiling'
          ? `time ceiling ${budgets.timeoutMs} ms`
          : `output ceiling ${budgets.maxOutputBytes} bytes`
      s.err.push(
        `kovo-graph sql aborted: query exceeded the ${ceiling}; add LIMIT or narrow the query`,
      )
      return 1
    }
    if (r.status !== 0) {
      const detail = r.stderr.trimEnd() || `kovo-graph sql child exit ${r.status ?? r.signal}`
      s.err.push(detail, CODE_GRAPH_SCHEMA_HINT)
      return 1
    }
    if (r.stdout === '') return 0
    for (const line of r.stdout.slice(0, -1).split('\n')) s.out.push(line)
    return 0
  }

const overview: Cmd = s => {
  s.out.push(renderOverview(s.db).trimEnd())
  return 0
}

function commandFor(name: string, dbPath: string): Cmd | null {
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
      return sqlAt(dbPath)
    default:
      return null
  }
}

/**
 * Whether the answer rests on absence: nothing printed, or a `--without` complement. A usage error or a failed `sql`
 * says nothing about the repository.
 */
function restsOnAbsence(name: string, s: QuerySession, code: QueryOutput['code']): boolean {
  if (code === 2 || (name === 'sql' && code !== 0)) return false
  return s.out.length === 0 || (name === 'decorated' && s.opts.without !== null)
}

function reportGaps(s: QuerySession): void {
  const gaps = codeGraphGaps(s.db)
  if (gaps === null) return
  s.err.push(
    `kovo-graph: PARTIAL graph, so this is not proof of absence: ${gaps}. Confirm with rg; list the gaps: ` +
      'kovo-graph sql "SELECT path, reason, detail FROM coverage_gaps"',
  )
}

/** Run one read-only `kovo-graph` subcommand (`argv[0]`) against the graph at `dbPath`. */
export async function runCodeGraphQuery(
  dbPath: string,
  argv: readonly string[],
  opts: QueryOptions,
): Promise<QueryOutput> {
  const [name = '', ...args] = argv
  const cmd = commandFor(name, dbPath)
  if (!cmd)
    return { code: 2, stdout: [], stderr: [`kovo-graph: unknown command '${name}' (try --help)`] }
  if (!existsSync(dbPath))
    return { code: 1, stdout: [], stderr: [`kovo-graph: db not found: ${dbPath}`] }
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    db.exec('PRAGMA query_only = 1')
    // ATTACH would read any other SQLite file the host process can open (the host builtin serves this engine to
    // sandboxed workers), so it is denied at the SQLite authorizer, never by parsing the text (`sql-child.ts` too).
    db.setAuthorizer(action =>
      action === constants.SQLITE_ATTACH ? constants.SQLITE_DENY : constants.SQLITE_OK,
    )
    const s = new QuerySession(db, opts)
    const code = await cmd(s, args)
    if (restsOnAbsence(name, s, code)) reportGaps(s)
    return { code, stdout: s.out, stderr: s.err }
  } finally {
    db.close()
  }
}
