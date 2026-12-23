/**
 * A live PostgreSQL server's own command-line settings (`layer: runtime`, `lab-fork-pg-server.ts` sibling), parsed from
 * its PID 1 argv by `postgres`'s own `getopt` grammar, minus every setting its per-fork clone owns. The clone and the
 * `S_0` restore server both start with them (`shared_preload_libraries` decides whether a dump restores at all).
 */
import { posix } from 'node:path'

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

/** `name=value`'s setting name as the server folds it (case-insensitive, `-` spells `_`). */
const settingName = (assignment: string): string =>
  (assignment.split('=', 1)[0] ?? '').trim().toLowerCase().replaceAll('-', '_')

/**
 * The server flags of a `/proc/1/cmdline` a clone keeps, each option its own argv entries (`-c`, `name=value`); none
 * when PID 1 is not the server itself (a supervisor or init wrapper: its argv is not `postgres` grammar).
 */
export function clonePgServerArgs(cmdline: string): readonly string[] {
  const argv = cmdline.split('\u0000')
  if (argv.at(-1) === '') argv.pop()
  const [argv0 = '', ...args] = argv
  const bin = posix.basename(argv0)
  if (bin !== 'postgres' && bin !== 'postmaster') return []
  const kept: string[] = []
  for (let at = 0; at < args.length; at += 1) {
    const arg = args[at] ?? ''
    if (!arg.startsWith('-') || arg.length < 2)
      throw new Error(`lab fork pg: live server argument ${JSON.stringify(arg)} is not an option`)
    // One argv entry may bundle flags (`-Fi`); the first option taking a value ends it (`-p5432`, `-c x=y`).
    for (let i = 1; i < arg.length; i += 1) {
      const option = arg[i] ?? ''
      const owned = CLONE_OWNED_OPTIONS.includes(option)
      if (!VALUE_OPTIONS.includes(option)) {
        if (!owned) kept.push(`-${option}`)
        continue
      }
      const inline = arg.slice(i + 1)
      const value = inline === '' ? args[(at += 1)] : inline
      if (value === undefined)
        throw new Error(`lab fork pg: live server option -${option} has no value`)
      if (option === 'c' || option === '-') {
        if (!CLONE_OWNED_SETTINGS.has(settingName(value))) kept.push('-c', value)
      } else if (!owned) kept.push(`-${option}`, value)
      break
    }
  }
  return kept
}

/** `args` as one `pg_ctl --options` string: `pg_ctl` hands it to a shell, so every argument is single-quoted. */
export const pgCtlOptions = (args: readonly string[]): string =>
  args.map(arg => `'${arg.replaceAll("'", "'\\''")}'`).join(' ')
