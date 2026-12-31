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

/** A coordinator state file as it travels: base64 bytes plus their SHA-256. */
export interface LocalStateFile {
  readonly b64: string
  readonly digest: string
}
/**
 * A file whose every write carries a new time stamp, so it is written on every sync. It is compared without the line that
 * `stampLine` (a `sed -E` pattern without `/`) matches: a new stamp alone is never drift.
 */
export interface StampedStateFile extends LocalStateFile {
  readonly stampLine: string
  readonly unstampedDigest: string
}
/** `[result key, file name in ~/.config/kovo, probe marker]`. */
export type StateFileSpec = readonly [key: string, name: string, marker: string]
export type StateFileMode = 'check' | 'apply'
type Probe =
  | { readonly error: null; readonly digest: string | null; readonly mode: string | null }
  | { readonly error: string }
export type StateFileCell =
  | { readonly state: 'skip' | 'missing' | 'drift' | 'synced' | 'error'; readonly detail: string }
  | { readonly state: 'ok'; readonly detail: null }
type SshResult = {
  readonly code: number | null
  readonly stdout: string
  readonly stdinError?: string | null
}
export interface StateFileSyncCtx<N> {
  readonly check: boolean
  readonly local: { readonly stateFiles: Readonly<Record<string, LocalStateFile | null>> }
  readonly ssh: (node: N, script: string, opts: { input?: string }) => Promise<SshResult>
}

export function readManifestBytes(path: string): Buffer {
  const fd = openSync(path, constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDONLY)
  try {
    if (!fstatSync(fd).isFile()) throw new PoolSyncError('not_regular_file')
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}

export function readLocalStateFile(
  path: string,
  marker: string,
  readFile: (path: string) => Buffer,
): LocalStateFile | null {
  try {
    const bytes = readFile(path)
    if (!bytes.length) return null
    return {
      b64: bytes.toString('base64'),
      digest: createHash('sha256').update(bytes).digest('hex'),
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    if (code === 'ENOENT') return null
    throw new PoolSyncError(
      `${marker.toLowerCase()}_unreadable`,
      `cannot read ${path} (${code ?? 'error'})`,
    )
  }
}

/** Probe digest and mode, or verify the incoming bytes and atomically replace the file before probing. */
export function buildStateFileScript(
  name: string,
  marker: string,
  mode: StateFileMode,
  digest?: string,
  stampLine?: string,
): string {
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
  const read = stampLine
    ? `sed -E ${shellQuote(`/${stampLine}/d`)} "$f" | sha256sum`
    : 'sha256sum <"$f"'
  return [
    'set -e; umask 077',
    `d=${REMOTE_STATE_DIR}; f="$d/${name}"`,
    ...(mode === 'apply' ? write : []),
    `if [ -f "$f" ] && [ ! -L "$f" ]; then`,
    `  digest=$(${read}); mode=$(stat -c %a "$f")`,
    `  printf '${marker}=%s %s\\n' "\${digest%% *}" "$mode"; else echo ${marker}=missing; fi`,
  ].join('\n')
}

export function parseStateFileProbe(stdout: unknown, marker: string): Probe {
  const m = new RegExp(`^${marker}=(?:missing|([0-9a-f]{64}) ([0-7]{3,4}))$`, 'm').exec(
    String(stdout ?? ''),
  )
  if (!m) return { error: 'no_probe_line' }
  return { digest: m[1] ?? null, mode: m[2] ?? null, error: null }
}

export async function syncNodeStateFile<N>(
  node: N,
  ctx: StateFileSyncCtx<N>,
  [key, name, marker]: StateFileSpec,
  local: LocalStateFile | StampedStateFile | null | undefined = ctx.local.stateFiles[key],
): Promise<StateFileCell> {
  if (!local) return { state: 'skip', detail: 'not_provisioned' }
  const stamped = 'stampLine' in local ? local : null
  const expected = stamped ? stamped.unstampedDigest : local.digest
  const probe = async (mode: StateFileMode, input?: string): Promise<Probe> => {
    const script = buildStateFileScript(name, marker, mode, local.digest, stamped?.stampLine)
    const r = await ctx.ssh(node, script, { input })
    return r.code === 0 && !r.stdinError
      ? parseStateFileProbe(r.stdout, marker)
      : { error: `${mode}_${r.stdinError ?? `exit_${r.code}`}` }
  }
  const first = await probe('check')
  if (first.error !== null) return { state: 'error', detail: first.error }
  const synced = (st: Probe) => st.error === null && st.digest === expected && st.mode === '600'
  const current = synced(first)
  if (current && (ctx.check || !stamped)) return { state: 'ok', detail: null }
  const why = !first.digest ? 'missing' : first.digest === expected ? 'mode' : 'digest'
  if (ctx.check) return { state: why === 'missing' ? 'missing' : 'drift', detail: why }
  // The file bytes travel only on drift (a stamped file's on every sync), over SSH stdin.
  const after = await probe('apply', local.b64)
  if (synced(after))
    return current ? { state: 'ok', detail: null } : { state: 'synced', detail: why }
  return { state: 'error', detail: after.error ?? 'apply_unverified' }
}
