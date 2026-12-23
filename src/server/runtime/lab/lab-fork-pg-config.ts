/**
 * The settings of a live PostgreSQL server's config files as server arguments (`layer: runtime`,
 * `lab-fork-pg-server.ts` sibling, read into the live snapshot of `lab-fork-live-primary.ts`). Two views answer them:
 *   - `pg_file_settings`: every line of `config_file` (its includes too) and `postgresql.auto.conf`, superusers only;
 *   - `pg_settings`: what each line made the server run, for an identity that may not read the first view. It omits
 *     custom placeholders (`app.x`) and answers this login's own `ALTER ROLE ... SET` over the file's value, so every
 *     setting the files assign and this view does not carry is named in a warning.
 */
import { posix } from 'node:path'
import type { SqlRun } from './db-plant-read-session.ts'
import { rowsOf, str } from './db-plant-reads.ts'

/**
 * Every config file setting, in file order. A line the server does not run (an edit pending a restart) yields the value
 * it does run. Raw file values otherwise: a custom `app.x` placeholder appears in no other view.
 */
const FILE_SETTINGS_SQL =
  "SELECT COALESCE(json_agg(json_build_object('n', f.name, 'v', " +
  "CASE WHEN f.applied OR s.name IS NULL THEN f.setting ELSE s.setting END) ORDER BY f.seqno), '[]'::json) " +
  'FROM (SELECT DISTINCT ON (lower(name)) * FROM pg_catalog.pg_file_settings ' +
  'WHERE name IS NOT NULL AND setting IS NOT NULL ORDER BY lower(name), seqno DESC) f ' +
  'LEFT JOIN pg_catalog.pg_settings s ON lower(s.name) = lower(f.name)'

/** Every setting the server runs from a config file (`f`: which one), and those that beat the files at its start. */
const RUNNING_SETTINGS_SQL =
  "SELECT COALESCE(json_agg(json_build_object('n', name, 'v', setting, 's', source, 'f', sourcefile) " +
  "ORDER BY name), '[]'::json) FROM pg_catalog.pg_settings " +
  "WHERE source IN ('configuration file', 'command line', 'environment variable', 'override')"

/** The setting (or include directive) a config file line assigns. */
// @syntactic-regex: wire-grammar PostgreSQL config file line (guc-file.l `ID` / `QUALIFIED_ID`), never a semantic classification
const ASSIGNED_NAME = /^\s*([A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*(?:\.[\w\u0080-\uffff]+)*)/

const INCLUDES: readonly string[] = ['include', 'include_if_exists', 'include_dir']

/** What `text` assigns: each setting's name as the server folds it, each include directive whole. */
const assignedIn = (text: string): string[] =>
  text.split('\n').flatMap(line => {
    const name = ASSIGNED_NAME.exec(line)?.[1]?.toLowerCase()
    if (name === undefined) return []
    return [INCLUDES.includes(name) ? line.trim() : name]
  })

const settingArgs = (row: Record<string, unknown>, view: string): string[] => [
  '-c',
  `${str(row, 'n', view)}=${str(row, 'v', view)}`,
]

/** `container`'s config file settings as server arguments, read as `user`; any odd answer throws. */
export async function pgConfigArgs(input: {
  readonly container: string
  readonly user: string
  readonly run: (argv: string[]) => Promise<string>
  readonly sql: SqlRun
  readonly signal: AbortSignal
}): Promise<string[]> {
  const { container, user, sql, signal } = input
  const readable = "SELECT has_table_privilege('pg_catalog.pg_file_settings', 'SELECT')"
  const privilege = (await sql(readable, 'read', signal)).trim()
  if (privilege === 't')
    return rowsOf(await sql(FILE_SETTINGS_SQL, 'read', signal), 'pg_file_settings').flatMap(row =>
      settingArgs(row, 'pg_file_settings'),
    )
  if (privilege !== 'f')
    throw new Error(`lab fork pg: pg_file_settings privilege answered ${JSON.stringify(privilege)}`)

  const rows = rowsOf(await sql(RUNNING_SETTINGS_SQL, 'read', signal), 'pg_settings')
  const fromFiles = rows.filter(row => str(row, 's', 'pg_settings') === 'configuration file')
  const show = async (setting: string): Promise<string> =>
    (await sql(`SHOW ${setting}`, 'read', signal)).trim()
  const files = new Set([
    await show('config_file'),
    posix.join(await show('data_directory'), 'postgresql.auto.conf'),
    ...fromFiles.map(row => str(row, 'f', 'pg_settings')),
  ])
  const answered = new Set(rows.map(row => str(row, 'n', 'pg_settings').toLowerCase()))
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
