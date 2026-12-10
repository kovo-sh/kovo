/**
 * Polyglot dynamic-SQL sink grammar for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * One authoritative line-level classifier for string-built SQL / HQL / JPQL text reaching a query API across the six
 * stacks (TS/JS, Python, Go, Ruby, Java/Kotlin, PHP): Prisma `$queryRawUnsafe`, Knex / Drizzle / Laravel `raw`,
 * Sequelize `literal`, TypeORM / Knex / Laravel fragment builders (`where` / `orderBy` / `whereRaw` / `orderByRaw`),
 * Django `.raw` / `.extra`, SQLAlchemy `text()`, `database/sql` + GORM `.Raw` / `.Order`, ActiveRecord fragments and
 * `Arel.sql`, JPA / Hibernate `createNativeQuery` / `createQuery`, PDO / mysqli. Every table is API grammar, never an
 * application noun; a parameterized call (`?` / `$1` / `:name` binds) carries no interpolation and stays clean.
 */
import * as dao from './data-access-obligations.ts'

export type SinkLang = 'ts' | 'python' | 'go' | 'ruby' | 'java' | 'php' | 'other'

const LANG_OF_EXT: Readonly<Record<string, SinkLang>> = {
  '.ts': 'ts',
  '.tsx': 'ts',
  '.mts': 'ts',
  '.cts': 'ts',
  '.js': 'ts',
  '.jsx': 'ts',
  '.mjs': 'ts',
  '.cjs': 'ts',
  '.py': 'python',
  '.go': 'go',
  '.rb': 'ruby',
  '.java': 'java',
  '.kt': 'java',
  '.groovy': 'java',
  '.php': 'php',
}
/** Source extension (`.py`, or a `file.py` path) -> stack. */
export const sinkLangOf = (relOrExt: string): SinkLang =>
  LANG_OF_EXT[relOrExt.slice(relOrExt.lastIndexOf('.')).toLowerCase()] ?? 'other'

/** PHP double-quoted interpolation (`"... $id"`, `"{$x}"`) and `.` concatenation onto a `$var`. */
const PHP_INTERPOLATION: readonly RegExp[] = [
  /"[^"]*\$(?:\{|[A-Za-z_])/,
  /["']\s*\.\s*\$\w/,
  /\$\w+(?:\[[^\]]*\])?\s*\.\s*["']/,
]
/** The argument text carries string interpolation / concatenation / formatting (never a constant literal). */
export function hasInterpolation(args: string, lang: SinkLang = 'other'): boolean {
  return (
    /`[^`]*\$\{/.test(args) ||
    /#\{/.test(args) ||
    /\bf["']/.test(args) ||
    /["']\s*%\s*[\w(]/.test(args) ||
    /\.format\s*\(/.test(args) ||
    /["']\s*\+\s*\w/.test(args) ||
    /\w\s*\+\s*["']/.test(args) ||
    /\bString\.format\s*\(|\bsprintf\s*\(|\bfmt\.Sprintf\s*\(/.test(args) ||
    (lang === 'php' && PHP_INTERPOLATION.some(re => re.test(args)))
  )
}

const SQL_KEYWORD = /\b(select|insert|update|delete|where|order\s+by|group\s+by)\b/i

/** Always-unsafe raw SQL entrypoints (dynamic string by contract). */
const SQL_UNSAFE_ALWAYS: readonly RegExp[] = [
  /\$(queryRawUnsafe|executeRawUnsafe)\s*\(/,
  /\bfind_by_sql\s*\(\s*["'][^"']*#\{/,
]
/** Raw-fragment helpers: unsafe only when the argument is interpolated (Arel / Knex / Drizzle / GORM / Sequelize). */
const SQL_UNSAFE_WHEN_INTERPOLATED: readonly RegExp[] = [
  /\bArel\.sql\s*\(/,
  /(^|[^\w])raw\s*\(/,
  /\b(extra|RawSQL)\s*\(/,
  /\.Raw\s*\(/,
  /(^|[^\w])literal\s*\(/,
  /\bDB::(select|statement|unprepared)\s*\(/,
]
/** ORM fragment builders whose first argument is SQL text (a leading string literal / format call). */
const ORM_FRAGMENT_METHODS: ReadonlySet<string> = new Set(
  'where order group having joins reorder pluck select andWhere orWhere orderBy addOrderBy groupBy'
    .split(' ')
    .concat('whereRaw orWhereRaw orderByRaw havingRaw selectRaw groupByRaw joinRaw'.split(' '))
    .concat('Where Order Group Having Select Joins'.split(' ')),
)
/** Executors: unsafe only with an interpolated argument that is visibly SQL. */
const SQL_EXECUTOR_METHODS: ReadonlySet<string> = new Set(
  'execute executeQuery executeUpdate query exec rawQuery createNativeQuery createQuery'
    .split(' ')
    .concat('createSQLQuery prepareStatement executemany executescript execute_sql text'.split(' '))
    .concat('Query QueryRow QueryContext QueryRowContext Exec ExecContext'.split(' '))
    .concat('mysqli_query pg_query prepare'.split(' ')),
)
/** A fragment argument that IS caller input (`order(params[:sort])`, `orderByRaw($request->input(..))`). */
const RAW_REQUEST_ARG = /^\s*(?:params\[|params\.|\$_(?:GET|POST|REQUEST)\b|\$request->)/

/** `.name(` / `->name(` / `::name(` / bare `name(` calls on the line, with the index of the argument start. */
function methodCalls(line: string): Array<{ readonly name: string; readonly argStart: number }> {
  const out: Array<{ readonly name: string; readonly argStart: number }> = []
  for (const m of line.matchAll(/(?:^|[\s.(=!,>:])([A-Za-z_]\w*)\s*\(/g))
    out.push({ name: m[1]!, argStart: m.index + m[0].length })
  return out
}

/** One source line builds SQL text from non-constant data and hands it to a query API. */
export function isSqlSinkLine(line: string, lang: SinkLang): boolean {
  if (SQL_UNSAFE_ALWAYS.some(re => re.test(line))) return true
  for (const re of SQL_UNSAFE_WHEN_INTERPOLATED) {
    const m = re.exec(line)
    if (m && hasInterpolation(line.slice(m.index), lang)) return true
  }
  for (const call of methodCalls(line)) {
    const args = line.slice(call.argStart)
    if (ORM_FRAGMENT_METHODS.has(call.name)) {
      const textArg = /^\s*(?:["'`]|fmt\.Sprintf\s*\()/.test(args)
      if (textArg && hasInterpolation(args, lang)) return true
      if ((lang === 'ruby' || lang === 'php') && RAW_REQUEST_ARG.test(args)) return true
    }
    if (
      SQL_EXECUTOR_METHODS.has(call.name) &&
      hasInterpolation(args, lang) &&
      SQL_KEYWORD.test(line)
    )
      return true
  }
  return false
}

/** Raw-text query entrypoints beyond the fragment / executor sets (ActiveRecord, Arel, Django, GORM, Laravel, JDBC). */
const RAW_QUERY_METHODS: ReadonlySet<string> = new Set(
  'raw Raw extra literal sql find_by_sql count_by_sql exec_query select_all select_rows update_all delete_all from'
    .split(' ')
    .concat('statement unprepared queryForList queryForObject queryForMap addBatch'.split(' ')),
)
/** Query names callable bare (free functions); every other query name must be a `.` / `->` / `::` method call. */
const FREE_QUERY_CALLS: ReadonlySet<string> = new Set(
  'text raw literal mysqli_query pg_query'.split(' '),
)
const QUERY_CALL = /(\.|->|::|(?:^|[^\w$]))([A-Za-z_]\w*)(\s*\(|\s+(?=["'@:A-Za-z_]))/g
/**
 * The first query-API call on a line and its argument text, over the SAME fragment / executor / raw-text sets as
 * {@link isSqlSinkLine} (one table for every stack; Ruby fragment calls may omit their parentheses).
 */
export function sqlQueryCall(
  line: string,
  lang: SinkLang,
): { readonly name: string; readonly arg: string } | undefined {
  for (const m of line.matchAll(QUERY_CALL)) {
    const recv = m[1]!,
      name = m[2]!,
      open = m[3]!
    const known =
      ORM_FRAGMENT_METHODS.has(name) ||
      SQL_EXECUTOR_METHODS.has(name) ||
      RAW_QUERY_METHODS.has(name)
    const method = recv === '.' || recv === '->' || recv === '::'
    if (!known || (!method && !FREE_QUERY_CALLS.has(name))) continue
    const paren = open.trimStart() === '('
    if (!paren && lang !== 'ruby') continue
    const at = m.index + m[0].length
    const arg = paren ? dao.balancedSlice(line, at - 1) || line.slice(at) : line.slice(at)
    return { name, arg }
  }
  return undefined
}
/**
 * Identifiers a Go / PHP line splices into string text: Go `"..." + x` / `fmt.Sprintf(fmt, x)`, PHP `"... $x"` /
 * `"{$x}"` interpolation and `"..." . $x` concatenation (`$`-prefixed, matching `dao.identifiersIn`).
 */
export function splicedIdents(text: string, lang: 'go' | 'php'): string[] {
  const out: string[] = []
  if (lang === 'go') {
    for (const m of text.matchAll(/["`]\s*\+\s*([A-Za-z_]\w*)/g)) out.push(m[1]!)
    for (const m of text.matchAll(/([A-Za-z_]\w*)(?:\([^)]*\))?\s*\+\s*["`]/g)) out.push(m[1]!)
    const at = text.indexOf('fmt.Sprintf(')
    // Every argument after the format string (`fmt.Sprintf("... %s", col)` -> `col`).
    if (at >= 0) out.push(...fmtArgs(text.slice(at + 'fmt.Sprintf('.length)))
    return out.filter(id => !/^[A-Z][A-Z0-9_]*$/.test(id))
  }
  for (const m of text.matchAll(/"[^"]*"/g))
    for (const v of m[0].matchAll(/\$(\w+)/g)) out.push(`$${v[1]!}`)
  for (const m of text.matchAll(/["']\s*\.\s*(\$\w+)/g)) out.push(m[1]!)
  for (const m of text.matchAll(/(\$\w+)(?:\[[^\]]*\])?\s*\.\s*["']/g)) out.push(m[1]!)
  return out.filter(id => id !== '$this')
}

/** Identifiers of the arguments after a call's first (format string) argument. */
function fmtArgs(rest: string): string[] {
  const close = rest.search(/"\s*,/)
  if (close < 0) return []
  const tail = rest.slice(close + 1)
  const end = tail.indexOf(')')
  return [...(end < 0 ? tail : tail.slice(0, end)).matchAll(/[A-Za-z_]\w*/g)].map(m => m[0])
}
