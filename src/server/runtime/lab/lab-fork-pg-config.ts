/**
 * The settings of a live PostgreSQL server's config files as server arguments (`layer: runtime`,
 * `lab-fork-pg-server.ts` sibling, read into the live snapshot of `lab-fork-live-primary.ts`). Two views answer them:
 *   - `pg_file_settings`: every line of `config_file` (its includes too) and `postgresql.auto.conf`, superusers only,
 *     joined to `pg_settings` for the value the server runs (a line may still wait for a reload or a restart);
 *   - `pg_settings`: what each line made the server run, for an identity that may not read the first view. It omits
 *     custom placeholders (`app.x`) and answers this login's own `ALTER ROLE ... SET` over the file's value, so every
 *     setting the files assign and this view does not carry is named in a warning.
 */
import { posix } from 'node:path'
import { POSTGRES_DRIVER } from './db-engine/postgres.ts'
import {
  decodeStreamQuery,
  type StreamQuery,
  streamQuery,
  type StreamRecord,
  textOf,
} from './db-engine/stream.ts'
import type { SqlRun } from './db-plant-read-session.ts'

/**
 * Every setting the config files assign (in file order), then every one the server still runs from a line since removed:
 * `f` the file's value, `v` / `s` the value `pg_settings` runs and its source (all `null` where a view has no row).
 * `pg_file_settings` reads the files now, so its `applied` line may still wait for a reload.
 */
const FILE_SETTINGS = streamQuery(
  POSTGRES_DRIVER.sql.streamRows,
  { n: 'COALESCE(s.name, f.name)', f: 'f.setting', v: 's.setting', s: 's.source' },
  '(SELECT DISTINCT ON (lower(name)) * FROM pg_catalog.pg_file_settings ' +
    'WHERE name IS NOT NULL AND setting IS NOT NULL ORDER BY lower(name), seqno DESC) f ' +
    'FULL JOIN pg_catalog.pg_settings s ON lower(s.name) = lower(f.name) ' +
    "WHERE f.name IS NOT NULL OR s.source = 'configuration file' ORDER BY f.seqno NULLS LAST, s.name",
)

/** `pg_settings` sources of a value the whole server runs; any other is this login's or session's own. */
// @syntactic-regex: wire-grammar PostgreSQL `GucSource` names
const SERVER_SOURCES: ReadonlySet<string> = new Set([
  'default',
  'environment variable',
  'configuration file',
  'command line',
  'override',
])

/** Every setting the server runs from a config file (`f`: which one), and those that beat the files at its start. */
const RUNNING_SETTINGS = streamQuery(
  POSTGRES_DRIVER.sql.streamRows,
  { n: 'name', v: 'setting', s: 'source', f: 'sourcefile' },
  'pg_catalog.pg_settings ' +
    "WHERE source IN ('configuration file', 'command line', 'environment variable', 'override') ORDER BY name",
)

type SettingRow = StreamRecord<'n' | 'f' | 'v' | 's'>

/** The include directive (whole) or the setting name a config file line starts with. */
const CONFIG_LINE =
  // @syntactic-regex: wire-grammar PostgreSQL config file line (guc-file.l `ID` / `QUALIFIED_ID`)
  /^\s*(?:(include(?:_if_exists|_dir)?(?=[\s='])[^#]*)|([a-z_\u0080-\uffff][\w\u0080-\uffff]*(?:\.[\w\u0080-\uffff]+)*))/i

/** What `text` assigns: each setting's name as the server folds it, each include directive whole. */
const assignedIn = (text: string): string[] =>
  text.split('\n').flatMap(line => {
    const [, include, name] = CONFIG_LINE.exec(line) ?? []
    return [
      ...(include === undefined ? [] : [include.trim()]),
      ...(name === undefined ? [] : [name.toLowerCase()]),
    ]
  })

const settingArgs = (row: SettingRow, view: string): string[] => [
  '-c',
  `${textOf(row, 'n', view)}=${textOf(row, 'v', view)}`,
]

/**
 * `FILE_SETTINGS`' rows as the running server holds them, never as a pending line spells them. The file's value
 * stands only for a setting `pg_settings` does not carry (a custom `app.x` placeholder). A setting this login overrides
 * for itself hides the server's own value, so it is named in a warning.
 */
function liveFileSettingArgs(
  rows: readonly SettingRow[],
  { container, user }: { readonly container: string; readonly user: string },
): string[] {
  const view = 'pg_file_settings'
  const hidden: string[] = []
  const args = rows.flatMap(row => {
    const source = row.s
    if (source === null) return ['-c', `${textOf(row, 'n', view)}=${textOf(row, 'f', view)}`]
    if (SERVER_SOURCES.has(source)) return settingArgs(row, view)
    hidden.push(textOf(row, 'n', view))
    return []
  })
  if (hidden.length > 0)
    console.warn(
      `[lab] fork of ${container}: ${user} overrides these config file settings for itself, so its clone starts ` +
        `without them: ${hidden.join(', ')}`,
    )
  return args
}

/** `container`'s config file settings as server arguments, read as `user`; any odd answer throws. */
export async function pgConfigArgs(input: {
  readonly container: string
  readonly user: string
  readonly run: (argv: string[]) => Promise<string>
  readonly sql: SqlRun
  readonly signal: AbortSignal
}): Promise<string[]> {
  const { container, user, sql, signal } = input
  const rowsOfView = async <K extends string>(query: StreamQuery<K>, view: string) =>
    decodeStreamQuery(query, await sql(query.sql, 'read', signal), view)
  const readable = "SELECT has_table_privilege('pg_catalog.pg_file_settings', 'SELECT')"
  const privilege = (await sql(readable, 'read', signal)).trim()
  if (privilege === 't')
    return liveFileSettingArgs(await rowsOfView(FILE_SETTINGS, 'pg_file_settings'), input)
  if (privilege !== 'f')
    throw new Error(`lab fork pg: pg_file_settings privilege answered ${JSON.stringify(privilege)}`)

  const rows = await rowsOfView(RUNNING_SETTINGS, 'pg_settings')
  const fromFiles = rows.filter(row => textOf(row, 's', 'pg_settings') === 'configuration file')
  const show = async (setting: string): Promise<string> =>
    (await sql(`SHOW ${setting}`, 'read', signal)).trim()
  const files = new Set([
    await show('config_file'),
    posix.join(await show('data_directory'), 'postgresql.auto.conf'),
    ...fromFiles.map(row => textOf(row, 'f', 'pg_settings')),
  ])
  const answered = new Set(rows.map(row => textOf(row, 'n', 'pg_settings').toLowerCase()))
  const lost = new Set<string>()
  for (const file of files) {
    if (!posix.isAbsolute(file))
      throw new Error(`lab fork pg: config file path answered ${JSON.stringify(file)}`)
    for (const name of assignedIn(await input.run(['exec', container, 'cat', '--', file])))
      if (!answered.has(name)) lost.add(name)
  }
  if (lost.size > 0)
    console.warn(
      `[lab] fork of ${container}: ${user} may not read pg_file_settings, so its clone starts without ` +
        `these config file settings: ${[...lost].join(', ')}`,
    )
  return fromFiles.flatMap(row => settingArgs(row, 'pg_settings'))
}
