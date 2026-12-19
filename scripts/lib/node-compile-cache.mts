/**
 * Persistent, disk-backed V8 compile cache (Node 26 `NODE_COMPILE_CACHE`) shared by every worker / gate / remote
 * spawn. The cache lives on disk under `$HOME/.cache/kovo-node-compile-cache` (never the RAM-backed `/tmp`).
 * `KOVO_NODE_COMPILE_CACHE=0` opts out; an explicitly set `NODE_COMPILE_CACHE` is always respected. Fail-open: an
 * unwritable cache dir leaves the env untouched (Node then just compiles cold) and reports why.
 */
import {
  accessSync,
  constants as fsConstants,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const NODE_COMPILE_CACHE_DIRNAME = 'kovo-node-compile-cache'
/** Physical disk ceiling: above this the whole cache is dropped and rebuilt (it is pure derived bytecode). */
const NODE_COMPILE_CACHE_MAX_BYTES = 512 * 1024 * 1024

export type NodeCompileCacheStatus =
  | { readonly kind: 'enabled'; readonly dir: string; readonly prunedBytes: number }
  | { readonly kind: 'explicit'; readonly dir: string }
  | { readonly kind: 'disabled' }
  | { readonly kind: 'unwritable'; readonly dir: string; readonly error: string }

export interface NodeCompileCacheResult {
  readonly env: NodeJS.ProcessEnv
  readonly status: NodeCompileCacheStatus
}

function dirBytes(dir: string): number {
  let total = 0
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) total += dirBytes(path)
    else if (entry.isFile()) total += statSync(path).size
  }
  return total
}

/** Return `env` with `NODE_COMPILE_CACHE` pointing at the persistent cache, plus what happened (for telemetry). */
export function ensureNodeCompileCacheEnv(
  env: NodeJS.ProcessEnv,
  { maxBytes = NODE_COMPILE_CACHE_MAX_BYTES }: { readonly maxBytes?: number } = {},
): NodeCompileCacheResult {
  if (env.KOVO_NODE_COMPILE_CACHE === '0') return { env, status: { kind: 'disabled' } }
  const explicit = env.NODE_COMPILE_CACHE
  if (explicit) return { env, status: { kind: 'explicit', dir: explicit } }
  const dir = join(env.HOME || homedir(), '.cache', NODE_COMPILE_CACHE_DIRNAME)
  try {
    mkdirSync(dir, { recursive: true })
    accessSync(dir, fsConstants.W_OK)
    const size = dirBytes(dir)
    let prunedBytes = 0
    if (size > maxBytes) {
      rmSync(dir, { recursive: true, force: true })
      mkdirSync(dir, { recursive: true })
      prunedBytes = size
    }
    return {
      env: { ...env, NODE_COMPILE_CACHE: dir },
      status: { kind: 'enabled', dir, prunedBytes },
    }
  } catch (err) {
    return {
      env,
      status: { kind: 'unwritable', dir, error: err instanceof Error ? err.message : String(err) },
    }
  }
}

/** One stderr-worthy telemetry line for a prune or a fail-open; `null` when there is nothing to report. */
export function nodeCompileCacheNotice(status: NodeCompileCacheStatus): string | null {
  if (status.kind === 'unwritable') {
    return `node-compile-cache: disabled, ${status.dir} unwritable (${status.error})`
  }
  if (status.kind === 'enabled' && status.prunedBytes > 0) {
    return `node-compile-cache: pruned ${status.prunedBytes} bytes over ${NODE_COMPILE_CACHE_MAX_BYTES}-byte cap at ${status.dir}`
  }
  return null
}

/**
 * The remote-shell (POSIX sh) twin of {@link ensureNodeCompileCacheEnv}: evaluated on the pool node, so `$HOME` is
 * the remote home. Same opt-out / explicit-respect / cap-prune / fail-open semantics; prunes report on stderr.
 */
export function nodeCompileCacheShellLines(
  maxBytes: number = NODE_COMPILE_CACHE_MAX_BYTES,
): string[] {
  const capKb = Math.floor(maxBytes / 1024)
  return [
    'if [ "${KOVO_NODE_COMPILE_CACHE:-}" != 0 ] && [ -z "${NODE_COMPILE_CACHE:-}" ] && [ -n "${HOME:-}" ]; then',
    `  ncc_dir="$HOME/.cache/${NODE_COMPILE_CACHE_DIRNAME}"`,
    '  if mkdir -p "$ncc_dir" 2>/dev/null && [ -w "$ncc_dir" ]; then',
    '    ncc_kb=$(du -sk "$ncc_dir" 2>/dev/null | cut -f1)',
    `    if [ "\${ncc_kb:-0}" -gt ${capKb} ]; then`,
    `      echo "node-compile-cache: pruned \${ncc_kb} KiB over ${capKb}-KiB cap at $ncc_dir" >&2`,
    '      rm -rf "$ncc_dir" && mkdir -p "$ncc_dir"',
    '    fi',
    '    export NODE_COMPILE_CACHE="$ncc_dir"',
    '  else',
    '    echo "node-compile-cache: disabled, $ncc_dir unwritable" >&2',
    '  fi',
    'fi',
  ]
}
