/**
 * Component-exact Postgres env rewriting for lab fork universes (`layer: runtime`, `lab-fork-router.ts` sibling):
 * postgres / JDBC URLs, libpq conninfo strings, and spec-exact env slots ({@link POSTGRES_ENV_SLOTS}) are redirected
 * from one live database to its fork, and a value still carrying the live name anywhere is refused (fail closed).
 */
import type { DbConnection } from './db-plant.ts'
import { POSTGRES_ENV_SLOTS } from './lab-fork-pg-env-slots.ts'

/** One libpq conninfo `keyword=value` pair; `[start, end)` is the raw (possibly quoted) value span. */
interface LibpqPair {
  readonly key: string
  readonly value: string
  readonly start: number
  readonly end: number
}

const isConninfoSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v'

/**
 * A libpq key-value conninfo (`host=db dbname='app' user=app`: whitespace-separated, single-quoted values with `\`
 * escapes), or null when `text` is not one or names neither the libpq `dbname` nor `user` keyword.
 */
function parseLibpqConninfo(text: string): LibpqPair[] | null {
  const pairs: LibpqPair[] = []
  let i = 0
  for (;;) {
    while (isConninfoSpace(text[i])) i++
    if (i >= text.length) break
    let key = ''
    while (i < text.length && text[i] !== '=' && !isConninfoSpace(text[i])) key += text[i++]
    while (isConninfoSpace(text[i])) i++
    if (key === '' || text[i] !== '=') return null
    i++
    while (isConninfoSpace(text[i])) i++
    const start = i
    let value = ''
    const quoted = text[i] === "'"
    if (quoted) i++
    for (;;) {
      const c = text[i]
      if (c === undefined) {
        if (quoted) return null
        break
      }
      if (quoted ? c === "'" : isConninfoSpace(c)) {
        if (quoted) i++
        break
      }
      if (c === '\\') {
        const escaped = text[i + 1]
        if (escaped === undefined) return null
        value += escaped
        i += 2
      } else {
        value += c
        i++
      }
    }
    pairs.push({ key, value, start, end: i })
  }
  return pairs.some(p => p.key === 'dbname' || p.key === 'user') ? pairs : null
}

const quoteConninfo = (value: string): string =>
  value !== '' && ![...value].some(c => c === "'" || c === '\\' || isConninfoSpace(c))
    ? value
    : `'${value.replaceAll('\\', '\\\\').replaceAll("'", "\\'")}'`

const decodeOrNull = (text: string): string | null => {
  try {
    return decodeURIComponent(text)
  } catch {
    return null // a malformed `%` escape: the component cannot be attested, so it fails closed below
  }
}

/** A `postgres:` / `postgresql:` URL, optionally JDBC-prefixed (`jdbc:postgresql://db:5432/app`). */
function parsePostgresUrl(value: string): { readonly prefix: string; readonly url: URL } | null {
  const prefix = value.startsWith('jdbc:') ? 'jdbc:' : ''
  const rest = value.slice(prefix.length)
  if (!URL.canParse(rest)) return null
  const url = new URL(rest)
  return url.protocol === 'postgres:' || url.protocol === 'postgresql:' ? { prefix, url } : null
}

/**
 * Every database a postgres URL can select: the path (hierarchical `/app` or JDBC opaque `app`), the libpq `dbname`
 * query parameter, and, when both are absent, the libpq default: the user name, from the authority or a libpq `user`
 * query parameter (either may win, so both are candidates). `null` = undecodable.
 */
function postgresUrlDatabases(url: URL): readonly (string | null)[] {
  const path = decodeOrNull(url.pathname.startsWith('/') ? url.pathname.slice(1) : url.pathname)
  const params = url.searchParams.getAll('dbname')
  if (path !== '' || params.length > 0) return [path, ...params]
  return [decodeOrNull(url.username), ...url.searchParams.getAll('user')]
}

/** The libpq conninfo's selected databases: every `dbname`, or the libpq default (`user`) without one. */
function conninfoDatabases(pairs: readonly LibpqPair[]): readonly string[] {
  const named = pairs.filter(p => p.key === 'dbname').map(p => p.value)
  return named.length > 0 ? named : pairs.filter(p => p.key === 'user').map(p => p.value)
}

/** Separators of URL / DSN syntax: a token between two of them is one connection component. */
const DSN_SEPARATORS = '/;=&?:@,\'" \t\n\r'

/** Whether an un-decoded value carries `name` as one whole URL / DSN component (fails closed: any position counts). */
export function carriesComponent(value: string, name: string): boolean {
  let token = ''
  for (const c of `${value} `) {
    if (!DSN_SEPARATORS.includes(c)) {
      token += c
      continue
    }
    if (token === name || decodeOrNull(token) === name) return true
    token = ''
  }
  return false
}

export type PostgresEnvValue =
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'rewritten'; readonly value: string }
  | { readonly kind: 'refused' }

/**
 * One env value against the live postgres database: postgres / JDBC URLs and libpq conninfo strings are rewritten
 * component-exactly (credentials untouched); a bare value equal to the live name is rewritten only when it cannot
 * also be the live user / password (spec-exact env slots disambiguate: see {@link POSTGRES_ENV_SLOTS}), else refused;
 * any other value still carrying the live name as a URL / DSN component (an unrecognized DSN scheme) is refused.
 */
export function rewritePostgresEnvValue(
  key: string,
  value: string,
  live: Pick<Extract<DbConnection, { readonly user: string }>, 'database' | 'user' | 'auth'>,
  target: string,
): PostgresEnvValue {
  const db = live.database
  const parsedUrl = parsePostgresUrl(value)
  if (parsedUrl !== null) {
    const { prefix, url } = parsedUrl
    const databases = postgresUrlDatabases(url)
    if (databases.includes(null)) return { kind: 'refused' }
    if (!databases.includes(db)) return { kind: 'unchanged' }
    const params = url.searchParams.getAll('dbname')
    if (params.includes(db)) {
      url.searchParams.delete('dbname')
      for (const param of params) url.searchParams.append('dbname', param === db ? target : param)
    }
    // JDBC's opaque `jdbc:postgresql:app` has no settable path: it is rebuilt around the fork name.
    const base =
      url.host !== '' || url.pathname.startsWith('/')
        ? ((url.pathname = `/${encodeURIComponent(target)}`), url.toString())
        : `${url.protocol}${encodeURIComponent(target)}${url.search}${url.hash}`
    const next = `${prefix}${base}`
    const reparsed = parsePostgresUrl(next)
    return reparsed !== null && !postgresUrlDatabases(reparsed.url).includes(db)
      ? { kind: 'rewritten', value: next }
      : { kind: 'refused' }
  }
  const pairs = parseLibpqConninfo(value)
  if (pairs !== null) {
    if (!conninfoDatabases(pairs).includes(db)) return { kind: 'unchanged' }
    const named = pairs.filter(p => p.key === 'dbname')
    let next = value
    if (named.length === 0) next = `${value.trimEnd()} dbname=${quoteConninfo(target)}`
    for (const pair of named.toReversed())
      if (pair.value === db)
        next = `${next.slice(0, pair.start)}${quoteConninfo(target)}${next.slice(pair.end)}`
    const reparsed = parseLibpqConninfo(next)
    return reparsed !== null && !conninfoDatabases(reparsed).includes(db)
      ? { kind: 'rewritten', value: next }
      : { kind: 'refused' }
  }
  if (value === db) {
    switch (POSTGRES_ENV_SLOTS.get(key)) {
      case 'database':
        return { kind: 'rewritten', value: target }
      case 'user':
      case 'password':
        return { kind: 'unchanged' }
      case undefined:
        break
    }
    const credential = live.auth.kind === 'password_env' ? live.auth.password : null
    return db === live.user || db === credential
      ? { kind: 'refused' }
      : { kind: 'rewritten', value: target }
  }
  return carriesComponent(value, db) ? { kind: 'refused' } : { kind: 'unchanged' }
}

/**
 * The database `initdb` creates on every Postgres server for clients and utilities to connect to (Postgres docs,
 * "Creating a Database" / `initdb`): sibling discovery always lists it, whether or not the app uses it.
 */
const POSTGRES_MAINTENANCE_DATABASE = 'postgres'

/**
 * Whether `key=value` names its database by spec syntax: a postgres / JDBC URL, a libpq conninfo, or a spec database
 * slot ({@link POSTGRES_ENV_SLOTS}); a bare value or a token of an unrecognized DSN does not.
 */
const namesDatabaseBySpec = (key: string, value: string): boolean =>
  parsePostgresUrl(value) !== null ||
  parseLibpqConninfo(value) !== null ||
  POSTGRES_ENV_SLOTS.get(key) === 'database'

/** How an env map reaches one live Postgres database (see {@link envReachesPostgres}). */
export type PostgresEnvReach = 'reached' | 'unreached' | 'ambiguous'

/**
 * How `env` reaches `conn`: `reached` when a value the rewrite would touch (or refuse) names that live DB by spec
 * syntax. The server's maintenance database shares its name with the engine / driver / dialect and the conventional
 * compose host, so a value touching it only outside spec syntax ({@link namesDatabaseBySpec}: a bare `postgres` under
 * a non-slot key, `postgres:5432`, a driver-suffixed `postgresql+driver://` URL) cannot be attested either way: it is
 * `ambiguous`, never `unreached` (fail closed: callers refuse rather than leave a possibly-used live DB unforked).
 * Any other database is `reached` by any touched value.
 */
export function envReachesPostgres(
  env: Readonly<Record<string, string>>,
  conn: Exclude<DbConnection, { readonly engine: 'sqlite' }>,
): PostgresEnvReach {
  // A synthetic target no env value can carry: only whether a value is touched matters, never the rewritten text.
  const target = `${conn.database}_kovo_fork_dry_run`
  const specOnly = conn.database === POSTGRES_MAINTENANCE_DATABASE
  let reach: PostgresEnvReach = 'unreached'
  for (const [key, value] of Object.entries(env)) {
    if (rewritePostgresEnvValue(key, value, conn, target).kind === 'unchanged') continue
    if (specOnly && !namesDatabaseBySpec(key, value)) return 'ambiguous'
    reach = 'reached'
  }
  return reach
}

type PostgresConnection = Extract<DbConnection, { readonly user: string }>

/** One live Postgres database and the fork database it is redirected to. */
export interface PostgresForkPair {
  readonly live: PostgresConnection
  readonly fork: string
}

/**
 * One env value folded across every `(live_i -> fork_i)` pair (each rewritten component-exactly by
 * {@link rewritePostgresEnvValue}); refused when any pair refuses, or when the folded value still reaches any live
 * database (dry-run residual check), so a multi-DB fork never keeps one live DB reachable.
 */
export function rewritePostgresEnvValueAcross(
  key: string,
  value: string,
  pairs: readonly PostgresForkPair[],
): PostgresEnvValue {
  let next = value
  let touched = false
  for (const { live, fork } of pairs) {
    const step = rewritePostgresEnvValue(key, next, live, fork)
    if (step.kind === 'refused') return step
    if (step.kind === 'rewritten') {
      next = step.value
      touched = true
    }
  }
  if (!touched) return { kind: 'unchanged' }
  const residual = pairs.some(
    ({ live }) =>
      rewritePostgresEnvValue(key, next, live, `${live.database}_kovo_fork_dry_run`).kind !==
      'unchanged',
  )
  return residual ? { kind: 'refused' } : { kind: 'rewritten', value: next }
}
