/**
 * The explore-only warm reset of a cloned PostgreSQL server (`layer: runtime`, `lab-fork-pg-server.ts` sibling): every
 * database's rows and sequences go back to `S_0` under the running server, so the app's connections, its prepared
 * statements and every table's OID survive.
 *
 *   - Staged offline: the `S_0` init container, its restore server still up, writes per connectable database a
 *     `TRUNCATE ... RESTART IDENTITY CASCADE`, its `pg_dump --data-only` (`COPY`, `setval` with `is_called`) and a
 *     refresh of its materialized views into `<data directory>/kovo-s0-reset/`. `S_0` itself gains no role, schema,
 *     function or `pg_hba.conf` line: a proof fork's server is the live one's copy. A database that cannot be staged
 *     leaves no staging at all, and every reset of such a clone is refused.
 *   - Replayed through the server's own attested login ({@link replayPgS0}), one transaction per database. An app
 *     transaction holding a table refuses it after the lock timeout, and a login that may not set
 *     `session_replication_role` (triggers and foreign keys stay quiet during the copy) refuses it at once.
 *   - What only DDL changes (a new table, policy or database) is not undone: the caller's digest sees it and the fork
 *     goes cold.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { passwordEnv } from './db-engine/stream.ts'
import type { ClonedServerLive, ClonedServerSpec } from './lab-fork-cloned-server.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The staged replays, under the data directory: `<n>.sql`, and `<n>.db` holding its database as a `dbname=` string. */
const RESET_DIR = 'kovo-s0-reset'

/** A non-system namespace `n` whose relation `c` no extension owns (an extension's rows are never in a data dump). */
const APP_RELATION =
  "n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_%' " +
  "AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend AS d WHERE d.classid = 'pg_catalog.pg_class'::regclass " +
  "AND d.objid = c.oid AND d.deptype = 'e')"

const RELATIONS =
  'pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace'

/** A lock another session holds refuses the replay instead of queueing it (`pg_dump` turns the timeout off again). */
const LOCK_TIMEOUT = "SET LOCAL lock_timeout = '1s';"

/** Every connectable database as a libpq connection string, so no name is ever read as one. */
const DATABASES_SQL =
  "SELECT 'dbname=''' || replace(replace(datname, '\\', '\\\\'), '''', '\\''') || '''' " +
  'FROM pg_catalog.pg_database WHERE datallowconn AND NOT datistemplate ORDER BY datname'

const TRUNCATE_SQL =
  "SELECT 'TRUNCATE TABLE ' || string_agg(format('%I.%I', n.nspname, c.relname), ', ' ORDER BY c.oid) || " +
  `' RESTART IDENTITY CASCADE;' FROM ${RELATIONS} WHERE c.relkind IN ('r', 'p') AND ${APP_RELATION} ` +
  'HAVING count(*) > 0'

const REFRESH_SQL =
  "SELECT format('REFRESH MATERIALIZED VIEW %I.%I;', n.nspname, c.relname) " +
  `FROM ${RELATIONS} WHERE c.relkind = 'm' AND c.relispopulated AND ${APP_RELATION} ORDER BY c.oid`

const PREAMBLE = [
  'SET TRANSACTION READ WRITE;',
  LOCK_TIMEOUT,
  "SET LOCAL session_replication_role = 'replica';",
  'SET LOCAL synchronous_commit = off;',
].join('\n')

/** A shell word holding `text` verbatim. */
const quoted = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`

/** Run by `sh -eu -c`: stages every database's replay from the offline restore server's `/tmp` socket. */
export const PG_STAGE_RESET_SCRIPT = [
  'umask 077',
  `dir="$KOVO_PGDATA/${RESET_DIR}"`,
  'mkdir "$dir"',
  'sql() { psql --no-psqlrc --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 --host=/tmp ' +
    '--port="$KOVO_PGPORT" --username="$KOVO_PGSU" --dbname="$1" --command="$2"; }',
  `sql postgres ${quoted(DATABASES_SQL)} > "$dir/databases"`,
  'n=0',
  'while IFS= read -r db; do',
  '  n=$((n + 1))',
  '  printf "%s\\n" "$db" > "$dir/$n.db"',
  '  {',
  `    printf "%s\\n" ${quoted(PREAMBLE)}`,
  `    sql "$db" ${quoted(TRUNCATE_SQL)}`,
  '    pg_dump --data-only --no-blobs --host=/tmp --port="$KOVO_PGPORT" --username="$KOVO_PGSU" --dbname="$db"',
  `    printf "%s\\n" ${quoted(LOCK_TIMEOUT)}`,
  `    sql "$db" ${quoted(REFRESH_SQL)}`,
  '  } > "$dir/$n.sql"',
  'done < "$dir/databases"',
  '[ "$n" -gt 0 ]',
  'rm "$dir/databases"',
].join('\n')

/** The restore script's line running it: a failed staging leaves nothing to replay and never fails the freeze. */
export const PG_STAGE_RESET_STEP = `sh -eu -c "$KOVO_PGRESET" || rm -rf "$KOVO_PGDATA/${RESET_DIR}"`

/** `$0` the staged dir, `$@` the client: nothing is spliced in. A clone without staging is refused. */
const REPLAY_SCRIPT = [
  'set -eu',
  '[ -s "$0/1.sql" ] || { echo "S_0 staged no database to replay" >&2; exit 65; }',
  'for replay in "$0"/*.sql; do',
  '  IFS= read -r db < "${replay%.sql}.db"',
  '  "$@" --dbname="$db" --file="$replay" >/dev/null',
  'done',
].join('\n')

/** Replay the staged `S_0` rows of every database into the running clone `container`. */
export async function replayPgS0(input: {
  readonly exec: DbPlantExecutor
  readonly spec: Pick<
    ClonedServerSpec<ClonedServerLive & { readonly engine: 'postgres' }>,
    'live' | 'dataDirectory' | 'port'
  >
  readonly container: string
  readonly signal: AbortSignal
}): Promise<void> {
  const { exec, spec, container, signal } = input
  const { live } = spec
  const argv = [
    ...['exec', ...passwordEnv(live.auth, 'PGPASSWORD'), container],
    ...['sh', '-c', REPLAY_SCRIPT, `${spec.dataDirectory}/${RESET_DIR}`],
    ...['psql', '--no-psqlrc', '--quiet', '--no-password', '--set=ON_ERROR_STOP=1'],
    ...['--single-transaction', `--port=${spec.port}`, `--username=${live.user}`],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await exec.run(argv, signal)
}
