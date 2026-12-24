/**
 * `REDIS_ADAPTER`: how a Persistent Warm Fork Pod clones and resets a Redis sidecar (`layer: runtime`, read by
 * `lab-fork-warm-pod.ts`). **Residual Heuristic (Debt):** an engine-specific clone adapter, justified only because every
 * Redis-backed stack is unforkable today (`fork_peers_unreachable`); delete it once a generic sidecar snapshot replaces
 * per-engine adapters.
 *
 *   - `S_0`: the live server's own `SAVE` writes its RDB; the clone serves that RDB from a READ-ONLY mount
 *     (`--dir` on it, `--save ""`, `--appendonly no`), so nothing the fork's app sends (`SAVE`, `BGSAVE`, `BGREWRITEAOF`)
 *     can ever rewrite `S_0`, and `dir` / `dbfilename` stay protected configs (`--enable-protected-configs no`).
 *   - Reset (`<100ms`): `DEBUG RELOAD NOSAVE` empties the dataset and reloads the immutable `S_0` RDB without saving
 *     first (Redis `>= 7`, `--enable-debug-command local`: only the host's in-container `redis-cli` may call it).
 *   - Fail closed: an older server (no `NOSAVE`), a password-guarded live server (its clone would refuse the app's
 *     `AUTH`), an unreadable `INFO` / `CONFIG GET` answer or a reset answering anything but `OK` is `unresettable`: the
 *     pod falls back to a full cold fork.
 */
import { posix } from 'node:path'

/** Where the clone reads its immutable `S_0` RDB (a read-only mount of the frozen snapshot volume). */
const S0_DIR = '/kovo-redis-s0'
const S0_FILE = 'dump.rdb'
const NOSAVE_MAJOR = 7

/** A Redis live server as the adapter attests it through `INFO server` and `CONFIG GET requirepass`. */
export type RedisLiveAttestation =
  | { readonly kind: 'cloneable'; readonly version: string; readonly port: number }
  | { readonly kind: 'unresettable'; readonly reason: string }

/** The `key:value` fields of one `INFO` section answer (CRLF-separated, `#` section headers skipped). */
function infoFields(info: string): Map<string, string> {
  const fields = new Map<string, string>()
  for (const raw of info.split('\n')) {
    const line = raw.trim()
    const colon = line.indexOf(':')
    if (line === '' || line.startsWith('#') || colon < 1) continue
    fields.set(line.slice(0, colon), line.slice(colon + 1))
  }
  return fields
}

/** `CONFIG GET <key>` raw `redis-cli` answer (`key\nvalue`) -> its value, or null when unreadable. */
function configValue(answer: string, key: string): string | null {
  const [name, value, ...extra] = answer.replace(/\r/g, '').split('\n')
  const rest = extra.filter(l => l !== '')
  return name === key && value !== undefined && rest.length === 0 ? value : null
}

/** Attest a live Redis server from its own `INFO server` and `CONFIG GET requirepass` answers. */
function attestRedisLive(info: string, requirepass: string): RedisLiveAttestation {
  const fields = infoFields(info)
  const version = fields.get('redis_version') ?? ''
  const major = Number(version.split('.')[0])
  const port = Number(fields.get('tcp_port'))
  if (!Number.isInteger(major) || version === '')
    return { kind: 'unresettable', reason: 'redis_version_unreadable' }
  if (major < NOSAVE_MAJOR) return { kind: 'unresettable', reason: 'redis_reload_nosave_absent' }
  if (!Number.isInteger(port) || port <= 0 || port > 65_535)
    return { kind: 'unresettable', reason: 'redis_port_unreadable' }
  const pass = configValue(requirepass, 'requirepass')
  if (pass === null) return { kind: 'unresettable', reason: 'redis_requirepass_unreadable' }
  if (pass !== '') return { kind: 'unresettable', reason: 'redis_auth_unsupported' }
  return { kind: 'cloneable', version, port }
}

/** Whether a host `redis-cli` answer is the bare `OK` reply. */
const isOk = (answer: string): boolean => answer.trim() === 'OK'

export const REDIS_ADAPTER = {
  engine: 'redis',
  debt: 'residual_heuristic',
  /** The clone's read-only `S_0` RDB mount target. */
  s0Dir: S0_DIR,
  /** `docker exec` argv of the live server's attestation reads (`INFO server`, `CONFIG GET requirepass`). */
  attestArgv(container: string): { readonly info: string[]; readonly requirepass: string[] } {
    const cli = ['exec', container, 'redis-cli']
    return {
      info: [...cli, 'INFO', 'server'],
      requirepass: [...cli, 'CONFIG', 'GET', 'requirepass'],
    }
  },
  attest: attestRedisLive,
  /** `docker exec` argv of the live server's synchronous `S_0` snapshot (`SAVE`), and its `CONFIG GET dir`. */
  snapshotArgv(container: string): { readonly save: string[]; readonly dir: string[] } {
    const cli = ['exec', container, 'redis-cli']
    return { save: [...cli, 'SAVE'], dir: [...cli, 'CONFIG', 'GET', 'dir'] }
  },
  /** The live RDB path a `SAVE` wrote, from its `CONFIG GET dir` answer (null: unreadable). */
  savedRdbOf(dirAnswer: string, saveAnswer: string): string | null {
    const dir = configValue(dirAnswer, 'dir')
    if (!isOk(saveAnswer) || dir === null || !posix.isAbsolute(dir)) return null
    return posix.join(posix.normalize(dir), S0_FILE)
  },
  /** The clone's entrypoint and arguments: serve the read-only `S_0` RDB on every address of the fork bridge. */
  serverCommand(live: Extract<RedisLiveAttestation, { kind: 'cloneable' }>): {
    readonly entrypoint: string
    readonly args: string[]
  } {
    const args = ['--port', String(live.port), '--bind', '0.0.0.0', '--protected-mode', 'no']
    args.push('--dir', S0_DIR, '--dbfilename', S0_FILE, '--save', '', '--appendonly', 'no')
    args.push('--enable-debug-command', 'local', '--enable-protected-configs', 'no')
    return { entrypoint: 'redis-server', args }
  },
  readinessProbe: (container: string): string[] => ['exec', container, 'redis-cli', 'PING'],
  /** `docker exec` argv of the `<100ms` reset back to `S_0`. */
  resetArgv: (container: string): string[] => [
    'exec',
    container,
    'redis-cli',
    'DEBUG',
    'RELOAD',
    'NOSAVE',
  ],
  /** Whether a reset answer proves the clone reloaded `S_0`. */
  resetDone: isOk,
} as const
