// Why an app's migration or schema file failed in the lab's Supabase, from Postgres's own error line and the SQL of the migrations the lab
// skips: a skipped one that creates what the error misses, a part of Supabase the lab does not run, or the app's own SQL.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/**
 * @typedef {import('./lab-supabase-config.mjs').SupabaseOn} SupabaseOn
 * @typedef {{ file: string, sql: string }} SkippedMigration
 * @typedef {{ skipped: SkippedMigration[], realtime: string[] }} MigrationFacts `realtime`: the files of the migrations still to run
 *   that the lab stops at, because they use Supabase Realtime
 * @typedef {{ kind: 'relation' | 'column' | 'function' | 'object' | 'schema', schema: string | null, name: string,
 *   relation: string | null }} MissingObject `relation`: the table a missing column was looked for in, null when not told
 */

/** The SQL of every migration `supabase.skipMigrations` leaves out. @param {string} repo @param {SupabaseOn} supabase */
export function skippedMigrations(repo, supabase) {
  const { folder, skipped } = supabase
  if (folder.kind === 'none') return []
  return skipped.map(({ file }) => ({ file, sql: readFileSync(join(repo, folder.dir, 'migrations', file), 'utf8') }))
}

/** What Realtime keeps in its schema, named with it: the lab has the schema, and nothing in it. */
const IN_REALTIME = /(?<![\w$."])"?realtime"?\s*\.\s*["\w]/i
/** The same word as a table or an alias of the app's own. */
const OWN_REALTIME = /(?<![\w$.])"?realtime"?(?!\s*\.|["\w$])/i

/**
 * Whether Postgres stops at one of these statements in a lab without Realtime. Only what is sure: Postgres looks into the body of
 * an SQL function when it creates it, and into one of another language, or a `do` block, only when that runs and gets there.
 * @param {string} sql
 */
function stopsWithoutRealtime(sql) {
  /** @type {string[]} */
  const bodies = []
  const plain = sql
    .replaceAll(/\/\*[^]*?\*\/|--[^\n]*/g, ' ')
    .replaceAll(/\$(\w*)\$([^]*?)\$\1\$/g, (_, tag, body) => ` $${bodies.push(body) - 1}$ `)
    .replaceAll(/'[^']*'/g, "''")
  return plain.split(';').some(statement => {
    const isSql = /\blanguage\s+sql\b/i.test(statement)
    const seen = statement.replaceAll(/\$(\d+)\$/g, (_, i) => (isSql ? bodies[Number(i)] : ''))
    return IN_REALTIME.test(seen) && !OWN_REALTIME.test(seen) && !/\bif\s+exists\b/i.test(seen)
  })
}

/** A table whose changes Realtime sends: the publication itself is in the dump of every project. */
const PUBLISHES = /\b(?:alter\s+publication\s+"?supabase_realtime"?\s+(?:add|set)|create\s+publication\s+"?supabase_realtime"?\s+for)\b/i

/** Whether SQL of the app sets up Supabase Realtime: it publishes a table, or names what Realtime keeps. @param {string} sql */
export const setsUpRealtime = sql =>
  statements(sql).some(statement => PUBLISHES.test(statement) || (IN_REALTIME.test(statement) && !OWN_REALTIME.test(statement)))

/**
 * What the advice for a failed migration needs of the others. @param {string} repo
 * @param {Exclude<import('./lab-supabase-config.mjs').LabSupabase, { kind: 'invalid' }>} supabase @returns {MigrationFacts}
 */
export function migrationFacts(repo, supabase) {
  if (supabase.kind !== 'on') return { skipped: [], realtime: [] }
  const { folder, migrations } = supabase
  const sqlOf = (/** @type {string} */ file) => readFileSync(join(repo, folder.dir, 'migrations', file), 'utf8')
  const realtime = migrations.map(({ file }) => file).filter(file => stopsWithoutRealtime(sqlOf(file)))
  return { skipped: skippedMigrations(repo, supabase), realtime }
}

/**
 * The versions a mistyped one may stand for: those with the same number (`002` for `2`), else its neighbours by number and in
 * the order migrations run, which is by text.
 * @param {string} version digits @param {string[]} versions in the order they run @returns {string[]}
 */
export function nearestVersions(version, versions) {
  const number = BigInt(version)
  const same = versions.filter(v => BigInt(v) === number)
  const byNumber = [...versions].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1))
  const around = [
    byNumber.findLast(v => BigInt(v) < number), byNumber.find(v => BigInt(v) > number),
    versions.findLast(v => v < version), versions.find(v => v > version),
  ].filter(v => v !== undefined)
  return [...new Set(same.length > 0 ? same : around)]
}

/** `ERROR:  42P01: relation "public.a" does not exist`, as psql prints it with VERBOSITY=verbose. */
const ERROR_LINE = /ERROR:\s+([0-9A-Z]{5}):\s+(.*)$/
/** What each SQLSTATE says is not there (PostgreSQL appendix A). */
const UNDEFINED = Object.freeze({
  '42P01': 'relation', 42703: 'column', 42883: 'function', 42704: 'object', '3F000': 'schema',
})
const IDENTIFIER = '(?:"(?:[^"]|"")+"|[A-Za-z_][\\w$]*)'
const QUALIFIED = `${IDENTIFIER}(?:\\.${IDENTIFIER})*`

/** The parts of a dotted name, as Postgres stores them. @param {string} text */
const partsOf = text =>
  (text.match(new RegExp(IDENTIFIER, 'g')) ?? []).map(p => (p.startsWith('"') ? p.slice(1, -1).replaceAll('""', '"') : p.toLowerCase()))

const MISSING = new RegExp(`^(?:\\w+ )*?(?:"([^"]+)"|(${QUALIFIED}))(?:\\(.*\\))?(?: (?:of|for) \\w+ "([^"]+)")? does not exist`)

/** What the last error of a psql log says is missing, or null. @param {string[]} tail @returns {MissingObject | null} */
export function missingObject(tail) {
  const [, code, message] = tail.findLast(line => ERROR_LINE.test(line))?.match(ERROR_LINE) ?? []
  const kind = code === undefined ? undefined : UNDEFINED[code]
  if (kind === undefined) return null
  // Postgres quotes a whole dotted name as one (`relation "public.a"`), and leaves a function's or an alias's bare.
  const named = MISSING.exec(message)
  if (named === null) return null
  const [, quoted, bare, table] = named
  const parts = quoted === undefined ? partsOf(bare) : quoted.split('.')
  const name = parts.at(-1)
  if (name === undefined) return null
  const of = table?.split('.').at(-1) ?? null
  // `column b.plan`: what stands before the dot is a table or its alias, no schema.
  return { kind, schema: kind === 'column' ? null : parts.at(-2) ?? null, name, relation: of }
}

const CREATES = Object.freeze({
  relation: 'table|view|sequence',
  function: 'function|procedure|aggregate',
  schema: 'schema',
  object: 'type|domain|role|policy|trigger|index|publication|extension|collation|operator class',
})

/** Whether one SQL statement creates `missing`. @param {string} statement @param {MissingObject} missing */
function creates(statement, missing) {
  const escaped = missing.name.replaceAll(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const own = `(?:"${escaped}"|${escaped})(?![\\w$"])`
  const has = pattern => new RegExp(pattern, 'i').test(statement)
  if (missing.kind === 'column') {
    const table = /\b(?:create|alter)\s+(?:\w+\s+)*?table\s+(?:if\s+(?:not\s+)?exists\s+)?(?:only\s+)?([\w$".]+)/i.exec(statement)
    if (table === null || (missing.relation !== null && partsOf(table[1]).at(-1) !== missing.relation)) return false
    return has(`\\bcreate\\b[^(]*\\((?:[^]*,)?\\s*${own}\\s+\\w`) ||
      has(`\\badd\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?${own}\\s+\\w`) || has(`\\brename\\s+(?:column\\s+)?[\\w$"]+\\s+to\\s+${own}`)
  }
  const what = `(?:or\\s+replace\\s+)?(?:(?:unlogged|materialized|foreign|recursive|unique|constraint)\\s+)*(?:${CREATES[missing.kind]})`
  return has(`\\bcreate\\s+${what}\\s+(?:concurrently\\s+)?(?:if\\s+not\\s+exists\\s+)?(?:${IDENTIFIER}\\.)?${own}`)
}

/** Statements without their comments. One in a `do` block's body counts too: it runs. */
const statements = sql =>
  sql.replaceAll(/\/\*[^]*?\*\/|--[^\n]*/g, ' ').split(';').map(s => s.trim())

/** psql's own words for a failing statement of a schema file, which the migrate service has at `/repo/<its path in the repo>`. */
const SCHEMA_ERROR = /psql:\/repo\/.*:(\d+): ERROR:\s+(?:[0-9A-Z]{5}: )?(.*)$/

/**
 * The advice for a failed file of `supabase.schemaFiles`, or null when it was a migration. @param {string} what the one-shot's
 * own words, such as "schema file supabase/baseline.sql failed" @param {string[]} tail its log @returns {string | null}
 */
export function schemaFileFailureHint(what, tail) {
  if (!what.startsWith('schema file ')) return null
  const [, line, error] = tail.findLast(l => SCHEMA_ERROR.test(l))?.match(SCHEMA_ERROR) ?? []
  const where = line === undefined ? '. The log tail has the error' : ` at line ${line}: ${error}`
  return `The lab's Supabase could not make the app's schema: ${what}${where}. Do not edit the app's SQL. Find what the file needs ` +
    'in the repo (another SQL file, to list before it in `supabase.schemaFiles`, or a setting of `config.toml` left out of ' +
    '.kovo/lab.json). If the statement is for a part of Supabase the lab does not run, such as Realtime, copy the file to .kovo/, ' +
    'leave that statement out of the copy, name the copy in `supabase.schemaFiles` and list what you left out in ' +
    '`supabase.unmapped`. Then run `kovo lab boot --json` again.'
}

/** Schemas of Supabase's own services, and what the lab does with each. */
const SERVICE_SCHEMAS = Object.freeze(['realtime', 'storage'])
/** The publication Realtime reads, which no app creates. */
const REALTIME_PUBLICATION = 'supabase_realtime'
/** Postgres on a change of the schema itself: it belongs to the database's own superuser. */
const NOT_REALTIME_OWNER = /ERROR:\s+42501: .*\bschema "?realtime\b/

/**
 * The advice for a failed migration. @param {string} what the one-shot's own words, such as "migration 055_b.sql failed"
 * @param {string[]} tail its log @param {MigrationFacts} facts @returns {string}
 */
export function migrationFailureHint(what, tail, { skipped, realtime }) {
  const boundary = what.endsWith(' after the schema files')
    ? ' `supabase.migrationsAfter` must be the last version they hold: an older one runs a migration twice, a newer one leaves some out.'
    : ''
  const lead = `The lab's Supabase could not apply the app's migrations: ${what}. The log tail has the SQL error.${boundary} ` +
    "Do not edit the app's SQL."
  const missing = missingObject(tail)
  const failed = /migration (\S+\.sql) failed/.exec(what)?.[1]
  const maker = missing === null ? undefined : skipped.find(({ sql }) => statements(sql).some(s => creates(s, missing)))
  if (missing !== null && maker !== undefined && failed !== undefined) {
    return `${lead} ${failed} depends on skipped migration ${maker.file}, which creates the missing ${missing.kind} "${missing.name}". ` +
      `Take that version out of \`supabase.skipMigrations\` in .kovo/lab.json if you can: the lab runs Supabase Storage, so a migration ` +
      'that creates buckets or file policies needs no skipping. Otherwise skip this one too: Kovo then reports both as ' +
      'untested. Run `kovo lab boot --json` again.'
  }
  const service = missing === null
    ? tail.some(line => NOT_REALTIME_OWNER.test(line)) && 'realtime'
    : missing.name === REALTIME_PUBLICATION
      ? 'realtime'
      : SERVICE_SCHEMAS.find(s => s === (missing.kind === 'schema' ? missing.name : missing.schema))
  if (service) {
    const alike = service === 'realtime' ? realtime.filter(file => file !== failed) : []
    const why = service === 'realtime' ? 'The lab has no Supabase Realtime service yet.' : "The lab's Supabase Storage does not have what it needs."
    const more = alike.length === 0 ? '' : ` It would stop at ${alike.join(', ')} too, for the same reason.`
    const versions = [...new Set([...skipped.map(({ file }) => file), ...(failed === undefined ? [] : [failed]), ...alike])]
      .map(file => file.split('_')[0]).sort()
    return `${lead} ${why}${more} To go on without ${alike.length === 0 ? 'that migration' : 'them'}, set \`supabase.skipMigrations\` in ` +
      `.kovo/lab.json to ${JSON.stringify(versions)}: Kovo then reports what it skipped as untested. Then retry.`
  }
  return `${lead} The error is not about a part of Supabase the lab lacks, so skipping the migration would only hide it, with any ` +
    'access rules it adds. Find what it needs in the repo (a migration in another folder, `supabase/roles.sql`, a setting of ' +
    '`config.toml` left out of .kovo/lab.json) and add it to the lab, then retry.'
}
