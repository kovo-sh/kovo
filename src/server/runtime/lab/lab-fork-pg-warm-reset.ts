/**
 * The explore-only warm reset of a cloned PostgreSQL server (`layer: runtime`, `lab-fork-pg-server.ts` sibling): every
 * database's rows and sequences go back to what the healthy app left before its first round, under the running server, so
 * the app's connections, its prepared statements and every table's OID survive.
 *
 *   - Captured once from the running clone ({@link capturePgBaseline}): per connectable database a
 *     `TRUNCATE ... RESTART IDENTITY CASCADE`, its `pg_dump --data-only` (`COPY`, `setval` with `is_called`) and a
 *     refresh of its materialized views, in `<data directory>/kovo-post-boot-reset/` on the clone's own volume. `S_0`
 *     holds nothing of it, and no role, schema, function or `pg_hba.conf` line is added to either. The directory gets
 *     that name only once every database is in it, so a capture cut short leaves nothing to replay.
 *   - Captured and replayed ({@link replayPgBaseline}) through the server's own attested login, one transaction per
 *     replayed database. An app transaction holding a table refuses the replay after the lock timeout, and a login that
 *     may not set `session_replication_role` (triggers and foreign keys stay quiet during the copy) refuses it at once.
 *   - What only DDL changes (a new table, policy or database) is not undone: the caller's digest sees it and the fork
 *     goes cold.
 */
import { passwordEnv } from './db-engine/stream.ts'
import type { ClonedServerLive, ClonedServerSpec } from './lab-fork-cloned-server.ts'
import type { ClonedServerResetInput } from './lab-fork-warm-reset.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The captured replays, under the data directory: `<n>.sql`, and `<n>.db` holding its database as a `dbname=` string. */
const RESET_DIR = 'kovo-post-boot-reset'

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

/** `$0` the baseline dir, `$@` the login's client flags: captures every database's replay from the running server. */
const CAPTURE_SCRIPT = [
  'set -eu',
  'umask 077',
  '[ ! -e "$0" ] || { echo "a post-boot baseline is already there" >&2; exit 65; }',
  'part="$0.part"',
  'mkdir "$part"',
  'sql() { db=$1; text=$2; shift 2; psql --no-psqlrc --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 "$@" ' +
    '--dbname="$db" --command="$text"; }',
  `sql "$KOVO_PGDB" ${quoted(DATABASES_SQL)} "$@" > "$part/databases"`,
  'n=0',
  'while IFS= read -r name; do',
  '  n=$((n + 1))',
  '  printf "%s\\n" "$name" > "$part/$n.db"',
  '  {',
  `    printf "%s\\n" ${quoted(PREAMBLE)}`,
  `    sql "$name" ${quoted(TRUNCATE_SQL)} "$@"`,
  '    pg_dump --data-only --no-blobs "$@" --dbname="$name"',
  `    printf "%s\\n" ${quoted(LOCK_TIMEOUT)}`,
  `    sql "$name" ${quoted(REFRESH_SQL)} "$@"`,
  '  } > "$part/$n.sql"',
  'done < "$part/databases"',
  '[ "$n" -gt 0 ]',
  'rm "$part/databases"',
  'mv "$part" "$0"',
].join('\n')

/** `$0` the baseline dir, `$@` the client: nothing is spliced in. A clone without a baseline is refused. */
const REPLAY_SCRIPT = [
  'set -eu',
  '[ -s "$0/1.sql" ] || { echo "no post-boot baseline to replay" >&2; exit 65; }',
  'for replay in "$0"/*.sql; do',
  '  IFS= read -r db < "${replay%.sql}.db"',
  '  "$@" --dbname="$db" --file="$replay" >/dev/null',
  'done',
].join('\n')

type PgResetInput = Pick<
  ClonedServerResetInput<ClonedServerLive & { readonly engine: 'postgres' }, object>,
  'exec' | 'container' | 'signal'
> & {
  readonly spec: Pick<
    ClonedServerSpec<ClonedServerLive & { readonly engine: 'postgres' }>,
    'live' | 'dataDirectory' | 'port'
  >
}

/** Run `script` over the baseline dir in the running clone, `$@` being `client` and the attested login's flags. */
async function runInClone(
  { exec, spec, container, signal }: PgResetInput,
  script: string,
  client: readonly string[],
): Promise<void> {
  const { live } = spec
  const argv = [
    ...['exec', ...passwordEnv(live.auth, 'PGPASSWORD'), '--env', `KOVO_PGDB=${live.database}`],
    ...[container, 'sh', '-c', script, `${spec.dataDirectory}/${RESET_DIR}`, ...client],
    ...['--no-password', `--port=${spec.port}`, `--username=${live.user}`],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  await exec.run(argv, signal)
}

/** Capture the rows of every database of the running clone `container` into its own data directory. */
export const capturePgBaseline = (input: PgResetInput): Promise<void> =>
  runInClone(input, CAPTURE_SCRIPT, [])

/** Replay the captured rows of every database into the running clone `container`. */
export const replayPgBaseline = (input: PgResetInput): Promise<void> =>
  runInClone(input, REPLAY_SCRIPT, [
    ...['psql', '--no-psqlrc', '--quiet', '--set=ON_ERROR_STOP=1', '--single-transaction'],
  ])
