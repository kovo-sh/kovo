/**
 * Pool-node state files: one atomic, digest-verified mirror primitive shared by kovo-pool-sync.mjs (its STATE_FILES
 * and each node's own registry) and pool-join.sh step 6 (via lib/pool-node-registry.mts). Bytes travel base64 on
 * stdin, are checked against the coordinator digest, chmod 600, then `mv -fT` over the canonical
 * `~/.config/kovo/<name>` on the node; one `<MARKER>=<sha256> <mode>` (or `<MARKER>=missing`) probe line reports it.
 */
import { createHash } from 'node:crypto'
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs'
import { PoolSyncError } from './pool-sync-creds.mts'
import { CANONICAL_LAYOUT } from './pool-registry.mts'
import { remoteDirExpr } from './kovo-paths.mts'
import { shellQuote } from './pool-remote-run.mts'

// Dispatch, lab admission and nodeRole() read canonical paths on workers.
const REMOTE_STATE_DIR = remoteDirExpr(CANONICAL_LAYOUT.state)

export function readManifestBytes(path) {
  const fd = openSync(path, constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDONLY)
  try {
    if (!fstatSync(fd).isFile()) throw new PoolSyncError('not_regular_file')
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}

export function readLocalStateFile(path, marker, readFile) {
  try {
    const bytes = readFile(path)
    if (!bytes.length) return null
    return {
      b64: bytes.toString('base64'),
      digest: createHash('sha256').update(bytes).digest('hex'),
    }
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw new PoolSyncError(
      `${marker.toLowerCase()}_unreadable`,
      `cannot read ${path} (${err?.code ?? 'error'})`,
    )
  }
}

/** Probe digest and mode, or verify the incoming bytes and atomically replace the file before probing. */
export function buildStateFileScript(name, marker, mode, digest) {
  if (mode !== 'check' && mode !== 'apply') throw new PoolSyncError('invalid_state_file_mode')
  const write = [
    'mkdir -p -m 700 "$d"',
    `t=$(mktemp "$d/.${name}.XXXXXX")`,
    `trap 'rm -f -- "$t"' EXIT`,
    `trap 'exit 1' HUP INT TERM`,
    'base64 -d >"$t"',
    ...(digest ? [`[ "$(sha256sum <"$t" | cut -d' ' -f1)" = ${shellQuote(digest)} ]`] : []),
    'chmod 600 "$t"',
    'mv -fT -- "$t" "$f"',
  ]
  return [
    'set -e; umask 077',
    `d=${REMOTE_STATE_DIR}; f="$d/${name}"`,
    ...(mode === 'apply' ? write : []),
    `if [ -f "$f" ] && [ ! -L "$f" ]; then`,
    '  digest=$(sha256sum <"$f"); mode=$(stat -c %a "$f")',
    `  printf '${marker}=%s %s\\n' "\${digest%% *}" "$mode"; else echo ${marker}=missing; fi`,
  ].join('\n')
}

export function parseStateFileProbe(stdout, marker) {
  const m = new RegExp(`^${marker}=(?:missing|([0-9a-f]{64}) ([0-7]{3,4}))$`, 'm').exec(
    String(stdout ?? ''),
  )
  if (!m) return { digest: null, mode: null, error: 'no_probe_line' }
  return { digest: m[1] ?? null, mode: m[2] ?? null, error: null }
}

export async function syncNodeStateFile(node, ctx, [key, name, marker], local = ctx.local.stateFiles[key]) {
  if (!local) return { state: 'skip', detail: 'not_provisioned' }
  const probe = async (mode, input) => {
    const r = await ctx.ssh(node, buildStateFileScript(name, marker, mode, local.digest), { input })
    return r.code === 0 && !r.stdinError
      ? parseStateFileProbe(r.stdout, marker)
      : { error: `${mode}_${r.stdinError ?? `exit_${r.code}`}` }
  }
  const first = await probe('check')
  if (first.error) return { state: 'error', detail: first.error }
  const synced = st => st.digest === local.digest && st.mode === '600'
  if (synced(first)) return { state: 'ok', detail: null }
  const why = !first.digest ? 'missing' : first.digest === local.digest ? 'mode' : 'digest'
  if (ctx.check) return { state: why === 'missing' ? 'missing' : 'drift', detail: why }
  // The file bytes travel only on drift, over SSH stdin.
  const after = await probe('apply', local.b64)
  return synced(after)
    ? { state: 'synced', detail: why }
    : { state: 'error', detail: after.error ?? 'apply_unverified' }
}
