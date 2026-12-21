/**
 * `kovo-graph overview`: a frequency-derived (~200-300 token) topology summary of the indexed repo — languages,
 * leaf-directory buckets, most frequent decorators and base types, fan-in hubs, ambiguous call names — plus
 * ready-to-run example commands built from those frequencies. Pure counting over the graph; no heuristics.
 */
import type { DatabaseSync } from 'node:sqlite'

interface Count {
  readonly head: string
  readonly c: number
}

const topHeads = (db: DatabaseSync, role: string, limit: number): Count[] =>
  db
    .prepare(
      'SELECT head, count(*) AS c FROM header_refs WHERE role = ? GROUP BY head ORDER BY c DESC, head LIMIT ?',
    )
    .all(role, limit) as unknown as Count[]

const distinctHeads = (db: DatabaseSync, role: string): number =>
  Number(
    (db.prepare('SELECT count(DISTINCT head) AS c FROM header_refs WHERE role = ?').get(role) as Count).c,
  )

const moreSuffix = (total: number, shown: number): string =>
  total > shown ? ` (+${total - shown} more)` : ''

export function renderOverview(db: DatabaseSync): string {
  const totals = db
    .prepare(
      'SELECT count(*) AS c, coalesce(sum(parse_errors > 0), 0) AS e, (SELECT count(*) FROM defs) AS d FROM files',
    )
    .get() as { c: number; e: number; d: number }
  const langs = db
    .prepare('SELECT grammar, count(*) AS c, sum(lines) AS l FROM files GROUP BY grammar ORDER BY l DESC')
    .all() as { grammar: string; c: number; l: number }[]
  // Leaf directory = path up to its last `/` (works for deep package trees and flat repos alike).
  const dirs = db
    .prepare(
      `SELECT CASE WHEN instr(f.path, '/') = 0 THEN '.'
                   ELSE rtrim(rtrim(f.path, replace(f.path, '/', '')), '/') END AS dir,
              count(DISTINCT f.id) AS files, count(d.id) AS defs
       FROM files f LEFT JOIN defs d ON d.file_id = f.id
       GROUP BY dir ORDER BY defs DESC, dir LIMIT 8`,
    )
    .all() as { dir: string; files: number; defs: number }[]
  const decs = topHeads(db, 'decoration', 12)
  const bases = topHeads(db, 'heritage', 10)
  const hubs = db
    .prepare(
      `SELECT d.qualname, count(DISTINCT e.caller_id) AS c
       FROM call_edges e JOIN defs d ON d.id = e.target_id
       GROUP BY d.id ORDER BY c DESC, d.qualname LIMIT 8`,
    )
    .all() as { qualname: string; c: number }[]
  const ambig = db
    .prepare(
      `SELECT c.callee, count(*) AS calls, u.cnt AS defs
       FROM calls c JOIN name_counts u ON u.name = c.callee
         AND u.owned = CASE WHEN c.receiver_kind = 'none' THEN 0 ELSE 1 END AND u.cnt > 1
       WHERE c.receiver_kind <> 'expr' AND NOT EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)
       GROUP BY c.callee, u.cnt ORDER BY calls DESC, c.callee LIMIT 5`,
    )
    .all() as { callee: string; calls: number; defs: number }[]

  const kl = (l: number): number => Math.max(1, Math.round(l / 1000))
  const lines = [
    `# code graph · ${totals.c} files · ${totals.d} defs · ${totals.e} parse-error files`,
    `languages   ${langs.map(x => `${x.grammar} ${x.c} (${kl(x.l)}kL)`).join(' · ')}`,
    `top dirs    ${dirs.map(x => `${x.dir} (${x.files}f/${x.defs}d)`).join(' · ')}`,
  ]
  if (decs.length > 0) {
    const more = moreSuffix(distinctHeads(db, 'decoration'), decs.length)
    lines.push(`decorators  ${decs.map(x => `${x.head} ${x.c}`).join(' · ')}${more}`)
  }
  if (bases.length > 0) {
    const more = moreSuffix(distinctHeads(db, 'heritage'), bases.length)
    lines.push(`bases       ${bases.map(x => `${x.head} ${x.c}`).join(' · ')}${more}`)
  }
  if (hubs.length > 0) lines.push(`fan-in      ${hubs.map(x => `${x.qualname} (${x.c})`).join(' · ')}`)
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
  if (bases[0]) ex.push(`kovo-graph subclasses ${bases[0].head}`)
  if (hubs[0]) ex.push(`kovo-graph callers ${hubs[0].qualname} --depth 3`)
  if (ex.length > 0) lines.push(`examples    ${ex.join(' · ')}`)
  return `${lines.join('\n')}\n`
}
