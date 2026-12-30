/**
 * `kovo-graph overview`: a frequency-derived (~200-300 token) topology summary of the indexed repo — languages,
 * leaf-directory buckets, most frequent decorators and base types (each with its first `file:line`), fan-in hubs, ambiguous call names — plus
 * ready-to-run example commands built from those frequencies. Pure counting over the graph; no heuristics.
 */
import { DatabaseSync, type SQLOutputValue } from 'node:sqlite'
import type { RepoWalkSkipReason, SourceFileCoverage } from '../repo-walk.ts'
import { codeGraphGaps } from './coverage.ts'
import { tierToRank } from './grammar-fields.ts'
import { rowOf, rowsOf } from './schema.ts'

const PATH = { path: 'str' } as const
const COUNT = { head: 'str', c: 'int' } as const
const HEAD = { role: 'str', head: 'str', c: 'int', path: 'str', line: 'int' } as const

/** Aggregate queries always return exactly one row. */
const aggregateRow = (row: Record<string, SQLOutputValue> | undefined) => {
  if (!row) throw new Error('code-graph: aggregate query returned no row')
  return row
}

/** Every distinct decorator / base-type head with its count and first `path` + `line`, most frequent first per role. */
const headerHeads = (db: DatabaseSync) =>
  rowsOf(
    db
      .prepare(
        `SELECT role, head, c, path, line FROM (
           SELECT h.role, h.head, d.path, h.line,
                  count(*) OVER (PARTITION BY h.role, h.head) AS c,
                  row_number() OVER (PARTITION BY h.role, h.head ORDER BY d.path, h.line, h.id) AS n
           FROM header_refs h JOIN defs d ON d.id = h.def_id)
         WHERE n = 1 ORDER BY role, c DESC, head`,
      )
      .all(),
    HEAD,
  )

type HeaderHead = ReturnType<typeof headerHeads>[number]

/**
 * The complete head list of the graph file at `dbPath` as `role<TAB>head<TAB>count<TAB>file:line` lines (the overview
 * shows only the top ones).
 */
export function renderHeaderHeads(dbPath: string): string {
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    return headerHeads(db)
      .map(h => `${h.role}\t${h.head}\t${h.c}\t${h.path}:${h.line}\n`)
      .join('')
  } finally {
    db.close()
  }
}

/** One repo-relative source path of the graph; for `max_depth` it is the directory the walk did not enter. */
export interface GraphSource {
  readonly path: string
  readonly coverage: SourceFileCoverage
}

/**
 * The gaps that name first-party source the checkout still holds in readable form. A `walk_budget` row names whichever
 * path came next, unclassified, so it is no source fact.
 */
const LISTED_ONLY_REASONS = [
  'max_depth',
  'no_grammar',
  'oversize',
] as const satisfies readonly RepoWalkSkipReason[]

/** Every source path of the graph at `dbPath`: the indexed files, then the ones it only lists, per reason. */
export function readGraphSourceFiles(dbPath: string): GraphSource[] {
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    const indexed = rowsOf(db.prepare('SELECT path FROM files ORDER BY path').all(), PATH)
    const gapsOf = db.prepare('SELECT path FROM coverage_gaps WHERE reason = ? ORDER BY path')
    return [
      ...indexed.map(({ path }): GraphSource => ({ path, coverage: { kind: 'indexed' } })),
      ...LISTED_ONLY_REASONS.flatMap(reason =>
        rowsOf(gapsOf.all(reason), PATH).map(({ path }): GraphSource => ({
          path,
          coverage: { kind: 'listed_only', reason },
        })),
      ),
    ]
  } finally {
    db.close()
  }
}

/** `head count (first file:line)` of the shown heads, then how many more distinct heads the graph holds. */
const headsLine = (shown: readonly HeaderHead[], total: number): string =>
  shown.map(x => `${x.head} ${x.c} (${x.path}:${x.line})`).join(' · ') +
  (total > shown.length ? ` (+${total - shown.length} more)` : '')

/** Top fan-in targets counting only call edges at or below `maxRank` (distinct callers per target). */
const fanInHubs = (db: DatabaseSync, maxRank: number) =>
  rowsOf(
    db
      .prepare(
        `SELECT d.qualname, count(DISTINCT e.caller_id) AS c
       FROM call_edges e JOIN defs d ON d.id = e.target_id
       WHERE e.rank <= ?
       GROUP BY d.id ORDER BY c DESC, d.qualname LIMIT 8`,
      )
      .all(maxRank),
    { qualname: 'str', c: 'int' },
  )

/**
 * The base type whose direct subclasses declare the most callable members in total (bases whose subclasses declare
 * none — empty marker / migration subclasses — never qualify), or `undefined` when no base has one.
 */
const richestBase = (db: DatabaseSync) =>
  rowsOf(
    db
      .prepare(
        `SELECT h.head, count(DISTINCT m.id) AS c
       FROM header_refs h JOIN defs m ON m.parent_id = h.def_id AND m.callable = 1
       WHERE h.role = 'heritage'
       GROUP BY h.head ORDER BY c DESC, h.head LIMIT 1`,
      )
      .all(),
    COUNT,
  )[0]

export function renderOverview(db: DatabaseSync): string {
  const totalsRow = db
    .prepare(
      'SELECT count(*) AS c, coalesce(sum(parse_errors > 0), 0) AS e, (SELECT count(*) FROM defs) AS d FROM files',
    )
    .get()
  const totals = rowOf(aggregateRow(totalsRow), { c: 'int', e: 'int', d: 'int' })
  const langs = rowsOf(
    db
      .prepare(
        'SELECT grammar, count(*) AS c, sum(lines) AS l FROM files GROUP BY grammar ORDER BY l DESC',
      )
      .all(),
    { grammar: 'str', c: 'int', l: 'int' },
  )
  // Leaf directory = path up to its last `/` (works for deep package trees and flat repos alike); `total` = every
  // leaf directory before the LIMIT, so the line states how many it leaves out.
  const dirs = rowsOf(
    db
      .prepare(
        `SELECT CASE WHEN instr(f.path, '/') = 0 THEN '.'
                   ELSE rtrim(rtrim(f.path, replace(f.path, '/', '')), '/') END AS dir,
              count(DISTINCT f.id) AS files, count(d.id) AS defs, count(*) OVER () AS total
       FROM files f LEFT JOIN defs d ON d.file_id = f.id
       GROUP BY dir ORDER BY defs DESC, dir LIMIT 8`,
      )
      .all(),
    { dir: 'str', files: 'int', defs: 'int', total: 'int' },
  )
  const dirsCut = (dirs[0]?.total ?? 0) - dirs.length
  const heads = headerHeads(db)
  const allDecs = heads.filter(h => h.role === 'decoration')
  const allBases = heads.filter(h => h.role === 'heritage')
  // kovo-cap: render:overview head line; the omitted count is printed and code-graph-heads.tsv holds every head
  const decs = allDecs.slice(0, 12)
  // kovo-cap: render:overview head line; the omitted count is printed and code-graph-heads.tsv holds every head
  const bases = allBases.slice(0, 10)
  // Fan-in over resolved edges (rank <= import) first; name-unique guesses only when no resolved edge exists.
  const hubs = fanInHubs(db, tierToRank('import'))
  const hubsShown = hubs.length > 0 ? hubs : fanInHubs(db, tierToRank('name-unique'))
  const subclassBase = richestBase(db)
  const ambig = rowsOf(
    db
      .prepare(
        `SELECT c.callee, count(*) AS calls, u.cnt AS defs
       FROM calls c JOIN name_counts u ON u.name = c.callee
         AND u.owned = CASE WHEN c.receiver_kind = 'none' THEN 0 ELSE 1 END AND u.cnt > 1
       WHERE c.receiver_kind <> 'expr' AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
       GROUP BY c.callee, u.cnt ORDER BY calls DESC, c.callee LIMIT 5`,
      )
      .all(),
    { callee: 'str', calls: 'int', defs: 'int' },
  )

  const kl = (l: number): number => Math.max(1, Math.round(l / 1000))
  const gaps = codeGraphGaps(db)
  const lines = [
    `# code graph · ${totals.c} files · ${totals.d} defs · ${totals.e} parse-error files`,
    ...(gaps === null ? [] : [`coverage    PARTIAL: ${gaps}; no match is not proof of absence`]),
    `languages   ${langs.map(x => `${x.grammar} ${x.c} (${kl(x.l)}kL)`).join(' · ')}`,
    `top dirs    ${dirs.map(x => `${x.dir} (${x.files}f/${x.defs}d)`).join(' · ')}${dirsCut > 0 ? ` (+${dirsCut} more)` : ''}`,
  ]
  if (decs.length > 0) lines.push(`decorators  ${headsLine(decs, allDecs.length)}`)
  if (bases.length > 0) lines.push(`bases       ${headsLine(bases, allBases.length)}`)
  if (hubsShown.length > 0)
    lines.push(`fan-in      ${hubsShown.map(x => `${x.qualname} (${x.c})`).join(' · ')}`)
  if (ambig.length > 0) {
    lines.push(`ambiguous   ${ambig.map(x => `${x.callee} ${x.calls}->${x.defs}defs`).join(' · ')}`)
  }
  lines.push(
    'commands    symbols <name|Owner.name|dir/|path:line|-> | file <path> | callers <def|ext.call> ' +
      '[--depth N|all] | callees <T> | subclasses <Base> [--up] | decorated <Name> [--without <Other>] | ' +
      'path <From> <To> | sql "<SELECT>"',
  )
  const ex: string[] = []
  const [d0, d1] = decs
  if (d0 && d1) ex.push(`kovo-graph decorated ${d0.head} --without ${d1.head}`)
  else if (d0) ex.push(`kovo-graph decorated ${d0.head}`)
  if (subclassBase) ex.push(`kovo-graph subclasses ${subclassBase.head}`)
  if (hubsShown[0]) ex.push(`kovo-graph callers ${hubsShown[0].qualname} --depth 3`)
  if (ambig[0]) ex.push(`kovo-graph symbols ${ambig[0].callee}`)
  if (ex.length > 0) lines.push(`examples    ${ex.join(' · ')}`)
  return `${lines.join('\n')}\n`
}
