/**
 * A live DB server whose state outlives the process that armed it (test helper, no Docker): one JSON file holds what
 * the server persists, and the container engine boundary applies every `ALTER SYSTEM` / `SET GLOBAL` / `TRUNCATE` to it.
 */
import { readFileSync, writeFileSync } from 'node:fs'

export interface DbServerState {
  /** PostgreSQL's `postgresql.auto.conf` `log_statement` (`null`: no such line), and what the server runs. */
  system: string | null
  running: string | null
  generalLog: string
  logOutput: string
  /** Rows of `mysql.general_log`. */
  rows: number
}

export type FileBackedEngine = 'postgres' | 'mysql'
export const FILE_BACKED_DB_ID = 'e'.repeat(64)

/** The one container running the server: its id, and the volume its data directory is mounted from (`null`: none). */
export interface FileBackedContainer {
  readonly id: string
  readonly volume: string | null
}
export const FILE_BACKED_CONTAINER: FileBackedContainer = {
  id: FILE_BACKED_DB_ID,
  volume: 'app-a-db-data',
}
const DATA_DIR = '/var/lib/db/data'

export const readDbServer = (file: string): DbServerState =>
  JSON.parse(readFileSync(file, 'utf8')) as DbServerState
export const writeDbServer = (file: string, state: DbServerState): void =>
  writeFileSync(file, JSON.stringify(state))

function sqlAnswer(state: DbServerState, command: string): string {
  if (command === 'SHOW data_directory' || command === 'SELECT @@GLOBAL.datadir')
    return `${DATA_DIR}\n`
  if (command === 'SHOW logging_collector') return 'off\n'
  if (command.includes('FROM pg_file_settings')) return `${state.system ?? ''}\n`
  if (command === 'SELECT pg_reload_conf()') state.running = state.system
  if (command === 'ALTER SYSTEM RESET log_statement') state.system = null
  const system = command.split('ALTER SYSTEM SET log_statement = ')[1]
  if (system !== undefined) state.system = system.replaceAll("'", '')
  if (command.includes('@@GLOBAL.general_log')) return `${state.generalLog}\t${state.logOutput}\n`
  for (const statement of command.split('; ')) {
    const [name = '', value = ''] = statement.replace('SET GLOBAL ', '').split(' = ')
    if (name === 'general_log') state.generalLog = value === "'ON'" ? '1' : value
    if (name === 'log_output') state.logOutput = value.replaceAll("'", '')
    if (statement === 'TRUNCATE TABLE mysql.general_log') state.rows = 0
  }
  return ''
}

/** The engine's answer to `argv` for the server kept in `file`, run by `container`. */
export function dbServerAnswer(
  file: string,
  engine: FileBackedEngine,
  argv: readonly string[],
  container: FileBackedContainer = FILE_BACKED_CONTAINER,
): string {
  const last = argv.at(-1) ?? ''
  const { id, volume } = container
  if (argv[0] === 'ps')
    return argv.includes('--filter') && last !== `volume=${volume}` ? '' : `${id}\n`
  if (argv[0] === 'volume') return volume === null ? '' : `${volume}\n`
  if (argv.includes('{{.Id}}')) return `${id}\n`
  if (argv.includes('{{json .Mounts}}'))
    return JSON.stringify(
      volume === null ? [] : [{ Type: 'volume', Name: volume, Destination: '/var/lib/db' }],
    )
  if (argv.includes('{{.HostConfig.LogConfig.Type}}')) return 'json-file\n'
  if (argv[0] === 'inspect') {
    const env =
      engine === 'postgres'
        ? ['POSTGRES_USER=app', 'POSTGRES_PASSWORD=pw']
        : ['MYSQL_DATABASE=app', 'MYSQL_ROOT_PASSWORD=pw']
    return JSON.stringify(['/app-a-db-1', env, '/', [], {}])
  }
  const prefix = ['--command=', '--execute=SET SESSION sql_log_off = 1; '].find(p =>
    last.startsWith(p),
  )
  if (prefix === undefined) return ''
  const state = readDbServer(file)
  const out = sqlAnswer(state, last.slice(prefix.length))
  writeDbServer(file, state)
  return out
}
