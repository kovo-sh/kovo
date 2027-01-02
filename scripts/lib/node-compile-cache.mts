/**
 * Where Node's on-disk V8 compile cache (`NODE_COMPILE_CACHE`) lives. Entries are keyed by absolute path, so there are
 * two kinds of folder:
 *   - each command in a checkout that a remote job or merge gate makes on a pool machine has its own in `/dev/shm`
 *     ({@link checkoutCompileCacheShellLines}), removed by the script's EXIT trap. On disk, processes that end together
 *     queue for the lock of the one folder they all rename into: up to a minute at their exit (2027-01-02, btrfs);
 *   - everything else (sessions, local gates, fast tests) shares `$HOME/.cache/kovo/node-compile-cache`, the same path
 *     worker-gate.sh and run-fast-tests.sh default to ({@link ensureNodeCompileCacheEnv}).
 * `KOVO_NODE_COMPILE_CACHE=0` opts out; an explicitly set `NODE_COMPILE_CACHE` is respected. Fail-open: an unwritable
 * folder means Node compiles cold, and one line says why.
 *
 * The spawn path never walks a cache. Size eviction (node-compile-cache-prune.sh) has one caller: run-fast-tests.sh, at
 * most once per 30 minutes per folder.
 */
import { accessSync, constants as fsConstants, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** `$HOME`-relative shared folder (shell callers spell it `$HOME/.cache/kovo/node-compile-cache`). */
const NODE_COMPILE_CACHE_HOME_SUBDIR = join('.cache', 'kovo', 'node-compile-cache')

/** Name of a checkout's folder beside its `wt`, used where `/dev/shm` is missing or refuses (macOS). */
export const CHECKOUT_COMPILE_CACHE_DIR = 'node-compile-cache'

export type NodeCompileCacheStatus =
  | { readonly kind: 'enabled'; readonly dir: string }
  | { readonly kind: 'explicit'; readonly dir: string }
  | { readonly kind: 'disabled' }
  | { readonly kind: 'unwritable'; readonly dir: string; readonly error: string }

export interface NodeCompileCacheResult {
  readonly env: NodeJS.ProcessEnv
  readonly status: NodeCompileCacheStatus
}

/** Return `env` with `NODE_COMPILE_CACHE` pointing at the shared folder, plus what happened (for telemetry). */
export function ensureNodeCompileCacheEnv(env: NodeJS.ProcessEnv): NodeCompileCacheResult {
  if (env.KOVO_NODE_COMPILE_CACHE === '0') return { env, status: { kind: 'disabled' } }
  const explicit = env.NODE_COMPILE_CACHE
  if (explicit) return { env, status: { kind: 'explicit', dir: explicit } }
  const dir = join(env.HOME || homedir(), NODE_COMPILE_CACHE_HOME_SUBDIR)
  try {
    mkdirSync(dir, { recursive: true })
    accessSync(dir, fsConstants.W_OK)
    return { env: { ...env, NODE_COMPILE_CACHE: dir }, status: { kind: 'enabled', dir } }
  } catch (err) {
    return {
      env,
      status: { kind: 'unwritable', dir, error: err instanceof Error ? err.message : String(err) },
    }
  }
}

/** One stderr-worthy telemetry line for a fail-open; `null` when there is nothing to report. */
export function nodeCompileCacheNotice(status: NodeCompileCacheStatus): string | null {
  if (status.kind === 'unwritable') {
    return `node-compile-cache: disabled, ${status.dir} unwritable (${status.error})`
  }
  return null
}

/**
 * POSIX sh lines, run on the pool machine with `$WT` set and before the command starts: a folder in memory for this
 * command, unless the caller set one. Its name records the script's shell as owner, so dead-shm-dirs.mts removes what a
 * killed script left; `$ncc_own` tells the EXIT trap what to remove ({@link COMPILE_CACHE_REMOVE_LINE}). Both opt-outs turn
 * the cache off for everything in the checkout.
 */
export function checkoutCompileCacheShellLines(): string[] {
  return [
    'ncc_dir="${KOVO_FAST_TEST_COMPILE_CACHE:-${NODE_COMPILE_CACHE:-}}"',
    'if [ -z "$ncc_dir" ] && [ "${KOVO_NODE_COMPILE_CACHE:-}" != 0 ]; then',
    // Field 22 of the stat line, counted after the command name, which may hold spaces.
    `  if ncc_start=$(awk '{ sub(/.*\\) /, ""); print $20 }' "/proc/$$/stat" 2>/dev/null) &&`,
    '    ncc_own=$(mktemp -d "/dev/shm/kovo-ncc-$$-$ncc_start-XXXXXX" 2>/dev/null); then ncc_dir=$ncc_own',
    `  else ncc_own=; ncc_dir="\${WT%/*}/${CHECKOUT_COMPILE_CACHE_DIR}"; fi`,
    'fi',
    'if [ "${KOVO_NODE_COMPILE_CACHE:-}" = 0 ] || [ "$ncc_dir" = 0 ] || [ "$ncc_dir" = off ]; then',
    '  ncc_dir=',
    'elif ! mkdir -p "$ncc_dir" 2>/dev/null || [ ! -w "$ncc_dir" ]; then',
    '  echo "node-compile-cache: disabled, $ncc_dir unwritable" >&2',
    '  ncc_dir=',
    'fi',
    'if [ -n "$ncc_dir" ]; then export NODE_COMPILE_CACHE="$ncc_dir"',
    // worker-gate.sh and run-fast-tests.sh would fall back to the shared folder: tell Node and them that it is off.
    'else unset NODE_COMPILE_CACHE; export NODE_DISABLE_COMPILE_CACHE=1 KOVO_FAST_TEST_COMPILE_CACHE=0; fi',
  ]
}

/** EXIT-trap line, once no process is left in the checkout; the trap may run before the folder exists. */
export const COMPILE_CACHE_REMOVE_LINE =
  '  if [ -n "${ncc_own:-}" ]; then rm -rf -- "$ncc_own" || true; fi'
