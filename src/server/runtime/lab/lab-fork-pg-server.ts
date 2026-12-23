/**
 * The PostgreSQL {@link ClonedServerAdapter} of per-fork cloned servers (`layer: runtime`; the engine-agnostic
 * choreography lives in `lab-fork-cloned-server.ts`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts` through
 * `lab-fork-pg-route.ts`):
 *
 *   - `inspectEngine`: the live server's own `SHOW port`, `SHOW data_directory`,
 *     `SHOW unix_socket_directories`, its live `pg_hba.conf` (`SHOW hba_file`, network-independent), its bootstrap role
 *     and whether its identity reads `pg_authid`, and its own settings (`lab-fork-live-primary.ts`: `config_file` with
 *     its includes, `postgresql.auto.conf`, PID 1's flags; `lab-fork-pg-flags.ts` drops what a clone must not run),
 *     beside the engine-attested container facts.
 *   - `stageS0`: `pg_dumpall` (roles, every sibling database) restored into the labelled `S_0` volume by
 *     the init container on the server's own image, which then installs the live `pg_hba.conf` (`lab-fork-pg-hba.ts`):
 *     the clone admits exactly whom the live server admits. Role password hashes ride the dump when the live identity
 *     reads `pg_authid`; otherwise each attested identity's own password is set on its role (every other role keeps
 *     none, so no password method admits it). The clone's `initdb` runs as the live bootstrap role (its grants restore
 *     as live), local `trust` only offline.
 *   - Each clone serves `postgres <live settings> -D <data_directory> -p <port> -c listen_addresses=*`, ready once `pg_isready` says so.
 *   - A fork whose primary shares a socket dir or mount source with a live server is refused by the caller
 *     (`lab-fork-pg-mounts.ts`).
 */
import { chmodSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { sqlRunner } from './db-plant-sql-client.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { authEnv, type SqlRun } from './db-plant-read-session.ts'
import { rowsOf, str } from './db-plant-reads.ts'
import { snapshotLivePrimary } from './lab-fork-live-primary.ts'
import { clonePgServerArgs, pgCtlOptions, restorePgServerArgs } from './lab-fork-pg-flags.ts'
import { assertNetworkIndependentHba } from './lab-fork-pg-hba.ts'
import { PACKAGED_PG_SOCKET_DIRS } from './lab-fork-pg-mounts.ts'
import {
  assertPlainPath,
  startForkIngressRelay,
  startForkIsolation,
  stopForkIsolation,
} from './lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIo,
  ForkIsolation,
  ForkLedger,
  ForkSupervisor,
} from './lab-fork-cloned-server.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export type { LabForkRelayImage, ForkIngressExposure } from './lab-fork-cloned-server.ts'
export { startForkIngressRelay }

/** A live PostgreSQL connection (the server's admitted client identity). */
export type PgLiveConnection = ClonedServerLive & { readonly engine: 'postgres' }
/** What the cloned-server choreography needs from the run's supervisor. */
export type PgForkSupervisor = ForkSupervisor
/** The engine and run handles every step runs through. */
export type PgForkIo = ForkIo
/** A fork's isolation ledger ({@link stopForkPgIsolation} reaps it). */
export type ForkPgLedger = ForkLedger
/** A started fork isolation (bridge, clones, resolver). */
export type ForkPgIsolation = ForkIsolation

/** The dump's own role password hashes (the live identity reads `pg_authid`), or each attested identity's password. */
type PgRolePasswords = { readonly kind: 'dumped_hashes' } | { readonly kind: 'attested_identities' }

/** What only PostgreSQL attests about a live server (the clone's restore needs each). */
interface PgEngineFacts {
  /** The live bootstrap superuser's name (`pg_roles` oid 10): the clone's own bootstrap role, as on the live server. */
  readonly bootstrapRole: string
  /** Where the clone's role passwords come from (the live identity's `pg_authid` read privilege decides). */
  readonly rolePasswords: PgRolePasswords
  /** The live `pg_hba.conf` (`SHOW hba_file`), verbatim and network-independent: the clone installs it. */
  readonly hba: string
  /** The live server binary (PID 1's `argv[0]`). */
  readonly serverBin: string
  /** The live settings each clone starts with, and the ones the offline `S_0` restore server starts with. */
  readonly passthroughArgs: readonly string[]
  readonly restoreArgs: readonly string[]
}

/** One live PostgreSQL server as the engine and the server itself attest it. */
export type PgServerSpec = ClonedServerSpec<PgLiveConnection, PgEngineFacts>
/** A live server's frozen `S_0` data volume. */
export type PgServerS0 = ClonedServerS0<PgLiveConnection, PgEngineFacts>

/** Where the restore init container reads the dump and the live client authentication file. */
const S0_DUMP_TARGET = '/kovo-pg-s0.sql'
const S0_HBA_TARGET = '/kovo-pg-hba.conf'

/**
 * The init container's script (paths, port, the live flags and the bootstrap role ride `--env`, never spliced into the script):
 * `initdb` as the live bootstrap role (so the dump's `GRANTED BY` grantors hold the same implicit ADMIN they hold live)
 * with local `trust` on a `/tmp` socket only and no TCP listener, restore, then install the live `pg_hba.conf`.
 */
const S0_RESTORE_SCRIPT = [
  'set -eu',
  'initdb --username="$KOVO_PGSU" --auth-local=trust --auth-host=scram-sha-256 ' +
    '--pgdata="$KOVO_PGDATA" >/dev/null',
  'pg_ctl --pgdata="$KOVO_PGDATA" --wait --silent ' +
    '--options="$KOVO_PGOPTIONS -c listen_addresses=\'\' -c unix_socket_directories=/tmp -p $KOVO_PGPORT" start',
  'psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --host=/tmp --port="$KOVO_PGPORT" ' +
    `--username="$KOVO_PGSU" --dbname=postgres --file=${S0_DUMP_TARGET} >/dev/null`,
  `cp ${S0_HBA_TARGET} "$KOVO_PGDATA/pg_hba.conf"`,
  'pg_ctl --pgdata="$KOVO_PGDATA" --wait --silent --mode=fast stop',
].join('\n')

const sqlIdent = (name: string): string => `"${name.replaceAll('"', '""')}"`
const sqlLiteral = (value: string): string => `'${value.replaceAll("'", "''")}'`

/**
 * The dump without its one `CREATE ROLE <bootstrap>;` (pg_dumpall emits every role's; the clone's `initdb` already
 * made the bootstrap role, whose `ALTER ROLE` still applies): it must sit in the roles section, before the first
 * `\connect`, else the dump is not one this restore understands and it throws.
 */
function withoutBootstrapCreate(dump: string, bootstrapRole: string): string {
  const lines = dump.split('\n')
  const connect = lines.findIndex(line => line.startsWith('\\connect '))
  const forms = new Set([
    `CREATE ROLE ${bootstrapRole};`,
    `CREATE ROLE ${sqlIdent(bootstrapRole)};`,
  ])
  const at = lines.findIndex((line, i) => (connect < 0 || i < connect) && forms.has(line))
  if (at < 0) throw new Error(`lab fork pg: the dump never creates bootstrap role ${bootstrapRole}`)
  return [...lines.slice(0, at), ...lines.slice(at + 1)].join('\n')
}

/**
 * The SQL the restore runs after the dump: each attested identity's password on its role (`attested_identities`:
 * the dump carries none). Two identities of one role with different passwords cannot both be the live one: it throws.
 */
function s0EpilogueSql(spec: PgServerSpec, identities: readonly PgLiveConnection[]): string {
  const passwords = new Map<string, string>()
  for (const identity of identities) {
    if (identity.container !== spec.live.container)
      throw new Error(`lab fork pg: identity ${identity.user} is not on ${spec.live.container}`)
    switch (identity.auth.kind) {
      case 'container_local':
        continue
      case 'password_env': {
        const { password } = identity.auth
        const prior = passwords.get(identity.user)
        if (password.includes('\u0000') || (prior !== undefined && prior !== password))
          throw new Error(`lab fork pg: role ${identity.user} has no single attested password`)
        passwords.set(identity.user, password)
        continue
      }
      default:
        assertNever(identity.auth)
    }
  }
  const statements = ['SET standard_conforming_strings = on;']
  switch (spec.rolePasswords.kind) {
    case 'dumped_hashes':
      break
    case 'attested_identities':
      for (const [role, password] of passwords)
        statements.push(`ALTER ROLE ${sqlIdent(role)} PASSWORD ${sqlLiteral(password)};`)
      break
    default:
      assertNever(spec.rolePasswords)
  }
  return `\n${statements.join('\n')}\n`
}

/**
 * Every setting of the live `config_file` (its includes too) and `postgresql.auto.conf`, in file order. A line the
 * server does not run (an edit pending a restart) yields the value it does run. Raw file values otherwise: a custom
 * `app.x` placeholder appears in no other view.
 */
const PG_CONFIG_SETTINGS_SQL =
  "SELECT COALESCE(json_agg(json_build_object('n', f.name, 'v', " +
  "CASE WHEN f.applied OR s.name IS NULL THEN f.setting ELSE s.setting END) ORDER BY f.seqno), '[]'::json) " +
  'FROM (SELECT DISTINCT ON (lower(name)) * FROM pg_catalog.pg_file_settings ' +
  'WHERE name IS NOT NULL AND setting IS NOT NULL ORDER BY lower(name), seqno DESC) f ' +
  'LEFT JOIN pg_catalog.pg_settings s ON lower(s.name) = lower(f.name)'

/** The live config files' settings as server arguments; an identity that may not read them is named, never silent. */
async function pgConfigArgs(
  live: PgLiveConnection,
  sql: SqlRun,
  signal: AbortSignal,
): Promise<string[]> {
  const readable = "SELECT has_table_privilege('pg_catalog.pg_file_settings', 'SELECT')"
  const privilege = (await sql(readable, 'read', signal)).trim()
  if (privilege === 'f') {
    console.warn(
      `[lab] fork of ${live.container}: ${live.user} may not read pg_file_settings, ` +
        'so its clone starts without the live config file settings',
    )
    return []
  }
  if (privilege !== 't')
    throw new Error(`lab fork pg: pg_file_settings privilege answered ${JSON.stringify(privilege)}`)
  const rows = rowsOf(await sql(PG_CONFIG_SETTINGS_SQL, 'read', signal), 'pg_file_settings')
  return rows.flatMap(row => [
    '-c',
    `${str(row, 'n', 'pg_file_settings')}=${str(row, 'v', 'pg_file_settings')}`,
  ])
}

/** The server's own settings, its `pg_hba.conf`, bootstrap role and `pg_authid` privilege; any odd answer throws. */
async function inspectPgEngine(input: {
  readonly exec: DbPlantExecutor
  readonly live: PgLiveConnection
  readonly run: (argv: string[]) => Promise<string>
  readonly signal: AbortSignal
}) {
  const { live, signal } = input
  const sql = sqlRunner(live, input.exec)
  const show = async (setting: string): Promise<string> =>
    (await sql(`SHOW ${setting}`, 'read', signal)).trim()
  const portText = await show('port')
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65535 || String(port) !== portText)
    throw new Error(`lab fork pg: SHOW port answered ${JSON.stringify(portText)}`)
  const dataDirectory = await show('data_directory')
  const socketDirs = (await show('unix_socket_directories'))
    .split(',')
    .map(dir => dir.trim())
    .filter(dir => dir.startsWith('/'))
  const hbaFile = assertPlainPath(await show('hba_file'), 'hba_file')
  const hbaText = await input.run(['exec', live.container, 'cat', '--', hbaFile])
  const hba = assertNetworkIndependentHba(hbaText, `${live.container}:${hbaFile}`)
  const authidSql = "SELECT has_table_privilege('pg_catalog.pg_authid', 'SELECT')"
  const authid = (await sql(authidSql, 'read', signal)).trim()
  if (authid !== 't' && authid !== 'f')
    throw new Error(`lab fork pg: pg_authid privilege answered ${JSON.stringify(authid)}`)
  const bootstrapRole = (
    await sql('SELECT rolname FROM pg_roles WHERE oid = 10', 'read', signal)
  ).trim()
  if (bootstrapRole === '' || bootstrapRole.includes('\n') || bootstrapRole.includes('\0'))
    throw new Error(`lab fork pg: bootstrap role answered ${JSON.stringify(bootstrapRole)}`)
  const rolePasswords: PgRolePasswords =
    authid === 't' ? { kind: 'dumped_hashes' } : { kind: 'attested_identities' }
  const { serverBin, args } = await snapshotLivePrimary({
    run: input.run,
    container: live.container,
    serverBins: ['postgres', 'postmaster'],
    configArgs: await pgConfigArgs(live, sql, signal),
  })
  const facts: PgEngineFacts = {
    ...{ bootstrapRole, rolePasswords, hba, serverBin },
    passthroughArgs: clonePgServerArgs(args),
    restoreArgs: restorePgServerArgs(args),
  }
  return { port, dataDirectory, socketDirs, facts }
}

/**
 * Stage `pg_dumpall` (through the live identity, with role password hashes when it reads `pg_authid`, else with each
 * of `identities`' attested passwords) and the live `pg_hba.conf`; an ambiguous identity set throws before any dump.
 */
async function stagePgS0(
  io: ForkIo,
  input: {
    readonly spec: PgServerSpec
    readonly identities: readonly PgLiveConnection[]
    readonly stagingDir: string
    readonly signal: AbortSignal
  },
) {
  const { spec, stagingDir } = input
  const { live } = spec
  const epilogue = s0EpilogueSql(spec, input.identities)
  const noRolePasswords = spec.rolePasswords.kind === 'attested_identities'
  const argv = [
    ...['exec', ...authEnv(live.auth, 'PGPASSWORD'), live.container, 'pg_dumpall'],
    ...(noRolePasswords ? ['--no-role-passwords'] : []),
    ...['--no-password', `--username=${live.user}`, `--database=${live.database}`],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  const dump = await io.exec.run(argv, input.signal)
  const dumpFile = assertPlainPath(join(stagingDir, 'dump.sql'), 'S_0 dump file')
  const hbaFile = assertPlainPath(join(stagingDir, 'pg_hba.conf'), 'S_0 hba file')
  // Readable by the init container's non-root uid whatever the host umask (its `0700` staging dir stays private).
  writeFileSync(dumpFile, `${withoutBootstrapCreate(dump, spec.bootstrapRole)}${epilogue}`)
  writeFileSync(hbaFile, spec.hba)
  chmodSync(dumpFile, 0o644)
  chmodSync(hbaFile, 0o644)
  return {
    env: [
      `KOVO_PGDATA=${spec.dataDirectory}`,
      `KOVO_PGPORT=${spec.port}`,
      `KOVO_PGSU=${spec.bootstrapRole}`,
      `KOVO_PGOPTIONS=${pgCtlOptions(spec.restoreArgs)}`,
    ],
    files: [
      { source: dumpFile, target: S0_DUMP_TARGET },
      { source: hbaFile, target: S0_HBA_TARGET },
    ],
    script: S0_RESTORE_SCRIPT,
  }
}

/** The PostgreSQL cloned-server adapter (every name, label and argv byte-stable). */
export const PG_ADAPTER: ClonedServerAdapter<PgLiveConnection, PgEngineFacts> = {
  engine: 'postgres',
  packagedSocketDirs: PACKAGED_PG_SOCKET_DIRS,
  names: {
    s0Volume: 'kovo-lab-pgs0-',
    s0Init: 'kovo-lab-pgs0init-',
    s0Staging: 'pg-fork-s0-',
    s0Role: 'pg-s0',
    cloneVolume: 'kovo-lab-forkpgvol-',
    clone: 'kovo-lab-forkpg-',
    cloneRole: 'fork-pg',
  },
  liveOf: conn => ({ ...conn, engine: 'postgres' }),
  inspectEngine: inspectPgEngine,
  stageS0: stagePgS0,
  serverCommand: spec => ({
    entrypoint: spec.serverBin,
    args: [
      ...spec.passthroughArgs,
      ...['-D', spec.dataDirectory, '-p', String(spec.port), '-c', 'listen_addresses=*'],
    ],
  }),
  readinessProbe: (container, spec) => [
    ...['exec', container, 'pg_isready', '--host=127.0.0.1', `--port=${spec.port}`, '--quiet'],
  ],
}

/** Start a fork's isolation over frozen servers (`startForkIsolation`). */
export const startForkPgIsolation = startForkIsolation
/** Reap a fork's isolation ledger (`stopForkIsolation`). */
export const stopForkPgIsolation = stopForkIsolation
