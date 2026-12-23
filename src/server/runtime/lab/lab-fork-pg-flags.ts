/**
 * A live PostgreSQL server's own settings as its per-fork clone's arguments (`layer: runtime`, `lab-fork-pg-server.ts`
 * sibling): the live snapshot's arguments (`lab-fork-live-primary.ts`) read by `postgres`'s own `getopt` grammar, minus
 * every setting the clone owns, with every WAL archive / replication setting neutralised (a disposable server never
 * writes the live one's archive). The two disposable servers differ in one setting, `shared_preload_libraries`:
 *   - the clone ({@link clonePgServerArgs}) never preloads a library whose worker runs jobs or sends requests by itself;
 *   - the `S_0` restore server ({@link restorePgServerArgs}) preloads them all, for a dump's `CREATE EXTENSION` of one
 *     fails without its library; it has no network, and `pg_cron` starts no job there.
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
])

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
  return cron ? [...kept, ...IDLE_CRON_ARGS] : kept
}

/** `args` as one `pg_ctl --options` string: `pg_ctl` hands it to a shell, so every argument is single-quoted. */
export const pgCtlOptions = (args: readonly string[]): string =>
  args.map(arg => `'${arg.replaceAll("'", "'\\''")}'`).join(' ')
