/**
 * A live PostgreSQL server's own settings as its per-fork clone's arguments (`layer: runtime`, `lab-fork-pg-server.ts`
 * sibling): the live snapshot's arguments (`lab-fork-live-primary.ts`) read by `postgres`'s own `getopt` grammar, minus
 * every setting the clone owns, with every WAL archive / replication setting neutralised (a disposable server never
 * writes the live one's archive). The two disposable servers differ in two settings, `shared_preload_libraries` and
 * `default_transaction_read_only`:
 *   - the clone ({@link clonePgServerArgs}) never preloads a library whose worker runs jobs or sends requests by itself;
 *   - the `S_0` restore server ({@link restorePgServerArgs}) preloads them all, for a dump's `CREATE EXTENSION` of one
 *     fails without its library; it has no network, and `pg_cron` starts no job there. It takes writes whatever the
 *     live server's default is ({@link S0_WRITABLE_ARGS}); the clone keeps the live default.
 * Only the clone keeps a statement journal ({@link pgStatementJournalArgs}): the server's own `csvlog` with source
 * locations (`lab-fork-statement-journal.ts`), every logging setting clone-owned so the live arguments never reach it,
 * and {@link pgJournalRoleFenceSql} (the `S_0` restore epilogue) clears every per-role / per-database override of a
 * session-settable journal setting, so the clone's own argv value is the one every session of every role runs under.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'

/** `postgres` short options that take a value (`-c name=value`, `--name=value` included); every other one is a flag. */
const VALUE_OPTIONS = 'ABCDNSWcdfhkoprt-'
/** Short spellings of settings the clone owns: `-D` data dir, `-p` port, `-h` / `-i` TCP listeners, `-l` TLS. */
const CLONE_OWNED_OPTIONS = 'Dphil'

/**
 * Settings the clone sets itself, or that only hold beside the live server: its config, TLS and log files (never
 * mounted into the clone), its OS group and its standbys (a commit would wait on one forever).
 */
// @syntactic-regex: wire-grammar PostgreSQL server setting names — argv grammar, never a semantic classification
const CLONE_OWNED_SETTINGS = new Set([
  'port',
  'listen_addresses',
  'data_directory',
  'config_file',
  'hba_file',
  'ident_file',
  'external_pid_file',
  'unix_socket_group',
  'ssl',
  'ssl_cert_file',
  'ssl_key_file',
  'ssl_ca_file',
  'ssl_crl_file',
  'ssl_crl_dir',
  'ssl_dh_params_file',
  'logging_collector',
  'log_directory',
  'synchronous_standby_names',
  // The clone's statement journal (`STATEMENT_JOURNAL_SETTINGS`): never the live server's logging.
  'log_destination',
  'log_filename',
  'log_rotation_age',
  'log_rotation_size',
  'log_truncate_on_rotation',
  'log_statement',
  'log_error_verbosity',
  'log_min_messages',
  'log_min_error_statement',
  'log_parameter_max_length',
  'log_parameter_max_length_on_error',
  'log_connections',
  'log_disconnections',
  'lc_messages',
])

/** The clone's journal directory, inside its data directory. */
const STATEMENT_JOURNAL_DIR = 'kovo-journal'

/** The clone's statement `csvlog`: the server swaps the `.log` of `log_filename` for `.csv`. */
export const pgStatementCsvlogPath = (dataDir: string): string =>
  posix.join(dataDir, STATEMENT_JOURNAL_DIR, 'kovo-statements.csv')

/**
 * The clone's statement journal: `csvlog` under its data directory (`kovo-journal/kovo-statements.csv`, one file, never
 * rotated) with every statement logged and the server's own source location on each row.
 */
const STATEMENT_JOURNAL_SETTINGS = [
  'logging_collector=on',
  'log_destination=csvlog',
  `log_directory=${STATEMENT_JOURNAL_DIR}`,
  'log_filename=kovo-statements.log',
  'log_rotation_age=0',
  'log_rotation_size=0',
  'log_truncate_on_rotation=off',
  'log_statement=all',
  'log_error_verbosity=verbose',
  'log_min_messages=warning',
  // A statement the server rejects (a syntax error never reaches `log_statement`) is journaled only as its `ERROR`
  // row's `query` column, and only while `log_min_error_statement` is `error` or lower.
  'log_min_error_statement=error',
  // Every session leaves a row naming its role, whatever it then does to its own logging. Defense in depth only: the
  // setting is `PGC_SU_BACKEND`, so a superuser may still start a session with it off.
  'log_connections=on',
  // And one when it ends, so a superuser session that is over no longer weakens what a later window proves.
  'log_disconnections=on',
  // The server translates a row's severity and its `statement: ` prefix into this language; the journal reader knows the
  // untranslated ones. `C` is a locale every server has. The clone's errors reach the app untranslated too.
  'lc_messages=C',
] as const

/**
 * Journal settings only some servers have, set to `-1` where the live one lists them: bound values ride an execute row's
 * `detail` (`parameters: $1 = '...'`) and a failed Bind's `context` unmasked. A server without them (PostgreSQL 12) never
 * cuts a bound value, and refuses to start on a name it does not know.
 */
// @syntactic-regex: wire-grammar PostgreSQL server setting names — argv grammar, never a semantic classification
const PARAMETER_JOURNAL_SETTINGS = [
  'log_parameter_max_length',
  'log_parameter_max_length_on_error',
] as const

/**
 * Which {@link PARAMETER_JOURNAL_SETTINGS} the live server has, one name per line. Only these are asked: `pg_settings`
 * hides superuser-only ones (`log_directory`, `log_filename`) from any other login, though every server has them.
 */
export const PG_PARAMETER_JOURNAL_SQL =
  'SELECT name FROM pg_catalog.pg_settings WHERE name IN ' +
  `(${PARAMETER_JOURNAL_SETTINGS.map(name => `'${name}'`).join(', ')})`

/**
 * Journal settings a superuser may override per role or per database (`ALTER ROLE ... SET`): the fence clears them.
 * Every one but `log_parameter_max_length_on_error` is superuser-only at session level too, so a non-superuser session
 * runs under the clone's argv value; a superuser session can `SET log_statement = 'none'`, so the journal reader refuses
 * any record a superuser role wrote (`lab-fork-statement-journal.ts`). `log_parameter_max_length_on_error` any session
 * may lower: it masks only a failed Bind's `context` values, never a statement's text.
 */
// @syntactic-regex: wire-grammar PostgreSQL server setting names — `pg_db_role_setting.setconfig` entry names
const JOURNAL_SESSION_SETTINGS = [
  'log_statement',
  'log_error_verbosity',
  'log_min_messages',
  'log_min_error_statement',
  'lc_messages',
  ...PARAMETER_JOURNAL_SETTINGS,
] as const

/**
 * WAL archive and replication settings, each with the value that turns it off. An override, never an omission: the
 * image's own `postgresql.conf.sample` may set it on the clone's fresh data directory too.
 */
// @syntactic-regex: wire-grammar PostgreSQL server setting names — argv grammar, never a semantic classification
const NEUTRALISED_SETTINGS: ReadonlyMap<string, string> = new Map([
  ['archive_mode', 'off'],
  ['archive_command', ''],
  ['archive_library', ''],
  ['archive_cleanup_command', ''],
  ['restore_command', ''],
  ['recovery_end_command', ''],
  ['primary_conninfo', ''],
  ['primary_slot_name', ''],
])

/** Preload libraries whose background worker runs scheduled SQL (`pg_cron`) or sends HTTP requests (`pg_net`). */
// @syntactic-regex: wire-grammar PostgreSQL extension library names — `shared_preload_libraries` list members
const SELF_ACTING_LIBRARIES = new Set(['pg_cron', 'pg_net'])

/**
 * `pg_cron` settings under which its launcher runs no job: none is active, and a version without that switch would
 * connect over TCP, where the restore server does not listen.
 */
const IDLE_CRON_ARGS = [
  ...['-c', 'cron.launch_active_jobs=off'],
  ...['-c', 'cron.use_background_workers=off', '-c', 'cron.host=localhost'],
]

/**
 * The `S_0` restore server's sessions write by default: `pg_dumpall` turns a read-only default off for its first session
 * only, not for the ones after a `\connect`. These follow the live arguments (the last `-c` of a setting wins).
 */
const S0_WRITABLE_ARGS = ['-c', 'default_transaction_read_only=off'] as const

/** A `shared_preload_libraries` member's library name (`"$libdir/pg_cron.so"` is `pg_cron`). */
const libraryName = (member: string): string =>
  posix.basename(member.trim().replaceAll('"', ''), '.so')

/** `name=value`'s setting name as the server folds it (case-insensitive, `-` spells `_`). */
const settingName = (assignment: string): string =>
  (assignment.split('=', 1)[0] ?? '').trim().toLowerCase().replaceAll('-', '_')

/** One server option: a flag (`-F`), a valued option (`-N 50`), or a setting (`-c name=value`, `--name=value`). */
type PgServerOption =
  | { readonly kind: 'flag'; readonly option: string }
  | { readonly kind: 'valued'; readonly option: string; readonly value: string }
  | { readonly kind: 'setting'; readonly name: string; readonly assignment: string }

function parsePgServerArgs(args: readonly string[]): PgServerOption[] {
  const parsed: PgServerOption[] = []
  for (let at = 0; at < args.length; at += 1) {
    const arg = args[at] ?? ''
    if (!arg.startsWith('-') || arg.length < 2)
      throw new Error(`lab fork pg: live server argument ${JSON.stringify(arg)} is not an option`)
    // One argv entry may bundle flags (`-Fi`); the first option taking a value ends it (`-p5432`, `-c x=y`).
    for (let i = 1; i < arg.length; i += 1) {
      const option = arg[i] ?? ''
      if (!VALUE_OPTIONS.includes(option)) {
        parsed.push({ kind: 'flag', option })
        continue
      }
      const inline = arg.slice(i + 1)
      const value = inline === '' ? args[(at += 1)] : inline
      if (value === undefined)
        throw new Error(`lab fork pg: live server option -${option} has no value`)
      if (option === 'c' || option === '-')
        parsed.push({ kind: 'setting', name: settingName(value), assignment: value })
      else parsed.push({ kind: 'valued', option, value })
      break
    }
  }
  return parsed
}

/** The members of a `shared_preload_libraries=<list>` assignment. */
const preloadMembers = (assignment: string): string[] =>
  assignment
    .slice(assignment.indexOf('=') + 1)
    .split(',')
    .map(member => member.trim())
    .filter(member => member !== '')

/** `args` a disposable server keeps, its `shared_preload_libraries` assignment as `preload` spells it. */
function disposableArgs(
  args: readonly string[],
  preload: (assignment: string) => readonly string[],
): string[] {
  return parsePgServerArgs(args).flatMap((opt): readonly string[] => {
    switch (opt.kind) {
      case 'flag':
        return CLONE_OWNED_OPTIONS.includes(opt.option) ? [] : [`-${opt.option}`]
      case 'valued':
        return CLONE_OWNED_OPTIONS.includes(opt.option) ? [] : [`-${opt.option}`, opt.value]
      case 'setting': {
        if (CLONE_OWNED_SETTINGS.has(opt.name)) return []
        const off = NEUTRALISED_SETTINGS.get(opt.name)
        if (off !== undefined) return ['-c', `${opt.name}=${off}`]
        return opt.name === 'shared_preload_libraries'
          ? preload(opt.assignment)
          : ['-c', opt.assignment]
      }
      default:
        return assertNever(opt)
    }
  })
}

/** The live server's arguments its per-fork clone starts with (module doc), each option its own argv entries. */
export const clonePgServerArgs = (args: readonly string[]): readonly string[] =>
  disposableArgs(args, assignment => {
    const members = preloadMembers(assignment)
    const kept = members.filter(member => !SELF_ACTING_LIBRARIES.has(libraryName(member)))
    return kept.length === members.length
      ? ['-c', assignment]
      : ['-c', `shared_preload_libraries=${kept.join(',')}`]
  })

/** The live server's arguments the offline `S_0` restore server starts with (module doc). */
export function restorePgServerArgs(args: readonly string[]): readonly string[] {
  let cron = false
  const kept = disposableArgs(args, assignment => {
    cron ||= preloadMembers(assignment).some(member => libraryName(member) === 'pg_cron')
    return ['-c', assignment]
  })
  return [...kept, ...(cron ? IDLE_CRON_ARGS : []), ...S0_WRITABLE_ARGS]
}

/** `args` as one `pg_ctl --options` string: `pg_ctl` hands it to a shell, so every argument is single-quoted. */
export const pgCtlOptions = (args: readonly string[]): string =>
  args.map(arg => `'${arg.replaceAll("'", "'\\''")}'`).join(' ')

/**
 * The clone's statement-journal arguments, after the live passthrough (the last `-c` of a setting wins), over the live
 * server's answer to {@link PG_PARAMETER_JOURNAL_SQL}.
 */
export function pgStatementJournalArgs(parameterAnswer: string): readonly string[] {
  const listed = new Set(parameterAnswer.split('\n').map(name => name.trim()))
  const parameters = PARAMETER_JOURNAL_SETTINGS.filter(name => listed.has(name))
  return [...STATEMENT_JOURNAL_SETTINGS, ...parameters.map(name => `${name}=-1`)].flatMap(
    setting => ['-c', setting],
  )
}

/**
 * The role-override fence the `S_0` restore runs after the dump: every `pg_db_role_setting` override of a journal
 * session setting (per role, per database, or both) is reset, then any one left aborts the restore (`ON_ERROR_STOP`).
 * Static SQL: every name it executes is quoted by `format('%I')` from the catalog itself.
 */
export function pgJournalRoleFenceSql(): string {
  const names = `ARRAY[${JOURNAL_SESSION_SETTINGS.map(name => `'${name}'`).join(', ')}]`
  const overrides = [
    "SELECT d.datname, a.rolname, split_part(c, '=', 1) AS setting",
    'FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) AS c',
    'LEFT JOIN pg_database d ON d.oid = s.setdatabase LEFT JOIN pg_roles a ON a.oid = s.setrole',
    `WHERE split_part(c, '=', 1) = ANY (${names})`,
  ].join(' ')
  return [
    'DO $kovo_journal_fence$ DECLARE r record; BEGIN',
    `  FOR r IN ${overrides} LOOP`,
    '    IF r.rolname IS NULL AND r.datname IS NULL THEN',
    "      EXECUTE format('ALTER ROLE ALL RESET %I', r.setting);",
    '    ELSIF r.rolname IS NULL THEN',
    "      EXECUTE format('ALTER DATABASE %I RESET %I', r.datname, r.setting);",
    '    ELSIF r.datname IS NULL THEN',
    "      EXECUTE format('ALTER ROLE %I RESET %I', r.rolname, r.setting);",
    '    ELSE',
    "      EXECUTE format('ALTER ROLE %I IN DATABASE %I RESET %I', r.rolname, r.datname, r.setting);",
    '    END IF;',
    '  END LOOP;',
    `  IF EXISTS (${overrides}) THEN`,
    "    RAISE EXCEPTION 'kovo statement journal: a role override of a journal setting survived the fence';",
    '  END IF;',
    'END $kovo_journal_fence$;',
  ].join('\n')
}
