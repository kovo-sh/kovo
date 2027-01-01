/**
 * Where Node's on-disk V8 compile cache (`NODE_COMPILE_CACHE`) lives. Entries are keyed by absolute path, so there are
 * two kinds of folder:
 *   - a checkout `<dir>/wt` that a remote job or merge gate makes on a pool machine owns `<dir>/node-compile-cache`
 *     ({@link checkoutCompileCacheShellLines}). `<dir>` is the gate slot, which keeps the folder for the next gate, or
 *     the one-time `$REMOTE_TMP`, which takes it along;
 *   - everything else (sessions, local gates, fast tests) shares `$HOME/.cache/kovo/node-compile-cache`, the same path
 *     worker-gate.sh and run-fast-tests.sh default to ({@link ensureNodeCompileCacheEnv}).
 * `KOVO_NODE_COMPILE_CACHE=0` opts out; an explicitly set `NODE_COMPILE_CACHE` is respected. Fail-open: an unwritable
 * folder means Node compiles cold, and one line says why.
 *
 * The spawn path never walks a cache. Size eviction (node-compile-cache-prune.sh) has two callers: run-fast-tests.sh, at
 * most once per 30 minutes per folder and never for a slot's folder, and the release of a gate slot (pool-remote-run.mts).
 */
import { accessSync, constants as fsConstants, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** `$HOME`-relative shared folder (shell callers spell it `$HOME/.cache/kovo/node-compile-cache`). */
const NODE_COMPILE_CACHE_HOME_SUBDIR = join('.cache', 'kovo', 'node-compile-cache')

/** Name of a checkout's own folder, beside its `wt`. run-fast-tests.sh knows a slot's folder by this name. */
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
 * POSIX sh lines, run on the pool machine with `$WT` set and before the command starts: the folder of this checkout,
 * unless the caller set one. Both opt-outs turn the cache off for everything in the checkout.
 */
export function checkoutCompileCacheShellLines(): string[] {
  return [
    'ncc_dir="${KOVO_FAST_TEST_COMPILE_CACHE:-${NODE_COMPILE_CACHE:-${WT%/*}/' +
      `${CHECKOUT_COMPILE_CACHE_DIR}}}"`,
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
