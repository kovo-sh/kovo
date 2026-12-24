/**
 * The MySQL / MariaDB warm reset (`layer: runtime`; `ClonedServerAdapter.warmReset` of `lab-fork-mysql-server.ts`): a
 * running clone's user databases are dumped into its own data directory, and a reset replays that dump under the live
 * app. The dump is the same one `S_0` freezes ({@link mysqlDumpArgs}): it drops and recreates every table, view,
 * routine, trigger and event it holds, rows and `AUTO_INCREMENT` included. What the dump does not hold (a table a round
 * created) stays, and the caller's re-read digest then discards the fork.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { authEnv } from './db-plant-read-session.ts'
import type { MysqlFlavor, MysqlLiveConnection } from './lab-fork-mysql-auth.ts'
import type { ForkStatementSource } from './lab-fork-statement-journal.ts'
import type { ClonedServerCheckpoint } from './lab-fork-warm-reset.ts'

/** What the dump and its replay need from the attested server. */
interface MysqlDumpFacts {
  readonly flavor: MysqlFlavor
  readonly login: MysqlLiveConnection
  readonly dataDirectory: string
  readonly clientBin: string
  readonly dumpBin: string
}

/** The one consistent dump argv (after the container) of `databases` through the admin login. */
export const mysqlDumpArgs = (
  { flavor, login, dumpBin }: Pick<MysqlDumpFacts, 'flavor' | 'login' | 'dumpBin'>,
  databases: readonly string[],
): string[] => [
  ...[dumpBin, `--user=${login.user}`, '--single-transaction', '--routines', '--triggers'],
  ...['--events', '--hex-blob', '--no-tablespaces'],
  ...(flavor === 'mysql' ? ['--set-gtid-purged=OFF'] : []),
  ...['--databases', ...databases],
]

/** The checkpoint's name in the clone's data directory (a plain file there is no database to the server). */
const CHECKPOINT_FILE = 'kovo-warm-checkpoint.sql'

/**
 * The replay session: kept out of the statement journal (it is the host's, not the app's), and refused after the
 * shortest wait every flavor accepts when an app transaction still holds a table, instead of queueing behind it.
 */
const REPLAY_SESSION = 'SET SESSION sql_log_off=1, SESSION lock_wait_timeout=1'

/** Dump `databases` of the running clone `container` into its data volume; the checkpoint replays that file. */
export async function saveMysqlCheckpoint(input: {
  readonly exec: DbPlantExecutor
  readonly facts: MysqlDumpFacts
  readonly container: string
  readonly databases: readonly string[]
  readonly signal: AbortSignal
}): Promise<ClonedServerCheckpoint> {
  const { exec, facts, container, databases } = input
  if (databases.length === 0)
    throw new Error(`lab fork mysql: ${container} has no database to save`)
  const file = `${facts.dataDirectory}/${CHECKPOINT_FILE}`
  /** The file is `$0` and the client argv `$@`: nothing is spliced into the script. */
  const sh = (script: string, argv: readonly string[]): string[] => [
    ...['exec', ...authEnv(facts.login.auth, 'MYSQL_PWD'), container],
    ...['sh', '-c', script, file, ...argv],
  ]
  await exec.run(sh('exec "$@" > "$0"', mysqlDumpArgs(facts, databases)), input.signal)
  const client = [
    ...[facts.clientBin, `--user=${facts.login.user}`, '--batch'],
    `--init-command=${REPLAY_SESSION}`,
  ]
  return {
    restore: async signal => void (await exec.run(sh('exec "$@" < "$0"', client), signal)),
  }
}

/** The clone's `general_log` table, read through its admin login. */
export function mysqlJournalOf(
  { login, clientBin }: Pick<MysqlDumpFacts, 'login' | 'clientBin'>,
  container: string,
): ForkStatementSource {
  // `ForkStatementSource.client` runs after the container name, so the password rides the in-container environment.
  const env = authEnv(login.auth, 'MYSQL_PWD').filter(arg => arg !== '--env')
  return {
    engine: login.engine,
    container,
    client: [...(env.length > 0 ? ['env', ...env] : []), clientBin, `--user=${login.user}`],
  }
}
