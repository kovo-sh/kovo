/**
 * Persistent, disk-backed V8 compile cache (Node 26 `NODE_COMPILE_CACHE`) shared by every worker / gate / fast-test /
 * remote spawn. ONE directory everywhere: `$HOME/.cache/kovo/node-compile-cache` (never the RAM-backed `/tmp`) — the
 * same path worker-gate.sh, run-fast-tests.sh and the remote gate / job scripts export, so they all reuse one
 * another's bytecode. `KOVO_NODE_COMPILE_CACHE=0` opts out; an explicitly set `NODE_COMPILE_CACHE` is always respected.
 * Fail-open: an unwritable cache dir leaves the env untouched (Node then just compiles cold) and reports why.
 *
 * The hot spawn path never walks the cache (no recursive `statSync` / `du`): size eviction has ONE owner,
 * run-fast-tests.sh's least-recently-accessed prune, which walks the cache at most once per 30 minutes per cache dir
 * (the `.kovo-prune.stamp` sentinel's mtime), never on every spawn.
 */
import { accessSync, constants as fsConstants, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** `$HOME`-relative location every caller shares (shell callers spell it `$HOME/.cache/kovo/node-compile-cache`). */
const NODE_COMPILE_CACHE_HOME_SUBDIR = join('.cache', 'kovo', 'node-compile-cache')

export type NodeCompileCacheStatus =
  | { readonly kind: 'enabled'; readonly dir: string }
  | { readonly kind: 'explicit'; readonly dir: string }
  | { readonly kind: 'disabled' }
  | { readonly kind: 'unwritable'; readonly dir: string; readonly error: string }

export interface NodeCompileCacheResult {
  readonly env: NodeJS.ProcessEnv
  readonly status: NodeCompileCacheStatus
}

/** Return `env` with `NODE_COMPILE_CACHE` pointing at the persistent cache, plus what happened (for telemetry). */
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
 * The remote-shell (POSIX sh) twin of {@link ensureNodeCompileCacheEnv}: evaluated on the pool node, so `$HOME` is
 * the remote home. Same dir, opt-out, explicit-respect and fail-open semantics; no size walk on the spawn path.
 */
export function nodeCompileCacheShellLines(): string[] {
  return [
    'if [ "${KOVO_NODE_COMPILE_CACHE:-}" != 0 ] && [ -z "${NODE_COMPILE_CACHE:-}" ] && [ -n "${HOME:-}" ]; then',
    '  ncc_dir="$HOME/.cache/kovo/node-compile-cache"',
    '  if mkdir -p "$ncc_dir" 2>/dev/null && [ -w "$ncc_dir" ]; then',
    '    export NODE_COMPILE_CACHE="$ncc_dir"',
    '  else',
    '    echo "node-compile-cache: disabled, $ncc_dir unwritable" >&2',
    '  fi',
    'fi',
  ]
}
