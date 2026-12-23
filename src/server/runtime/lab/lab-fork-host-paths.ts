/**
 * Host-filesystem facts of a fork's isolation (`layer: runtime`, read by `lab-fork-pg-mounts.ts` and
 * `lab-fork-pg-route.ts`): the engine reports bind sources as paths on ITS host, so this process may only resolve or
 * scan them once it proved it runs on that same host.
 *
 *   - {@link attestEngineLocality}: `local` only when the engine's own `info` names this host, its data root exists
 *     here and no Docker-out-of-Docker scratch translation is configured. A remote, VM-backed or unreadable engine is
 *     `remote`: every host path it names is then unattestable (the caller fails closed).
 *   - {@link attestSocketFree}: whether a bind source holds no unix socket, FIFO or device node. A read-only mount
 *     never stops `connect(2)` (nor opening a FIFO for write), so `readonly` alone does not isolate a shared bind.
 *   - {@link unixSocketEnvPaths}: the in-container paths an env's unix-socket URLs dial.
 */
import { lstatSync, realpathSync } from 'node:fs'
import { lstat, opendir } from 'node:fs/promises'
import { hostname } from 'node:os'
import { join, posix } from 'node:path'
import { z } from 'zod'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { resolveDoodScratchConfig } from '../sandbox/worker-backend-docker.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Whether the paths the engine reports are this process's own host paths. */
export type EngineLocality =
  | { readonly kind: 'local' }
  | { readonly kind: 'remote'; readonly detail: string }

/** The engine's host name and data root: the Docker API's `info` (Podman's compat API too), or Podman's native one. */
const engineInfoSchema = z.union([
  z
    .object({ Name: z.string(), DockerRootDir: z.string() })
    .transform(info => ({ host: info.Name, root: info.DockerRootDir })),
  z
    .object({
      host: z.object({ hostname: z.string() }),
      store: z.object({ graphRoot: z.string() }),
    })
    .transform(info => ({ host: info.host.hostname, root: info.store.graphRoot })),
])

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Whether the engine runs on this very host; anything unproven is `remote` (an abort still rejects). */
export async function attestEngineLocality(
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<EngineLocality> {
  if (resolveDoodScratchConfig(runtimeConfigEnv()) !== null)
    return { kind: 'remote', detail: 'the engine is a sibling daemon (DooD scratch translation)' }
  const argv = ['info', '--format', '{{json .}}']
  assertSandboxRuleArgv(argv, 'lab')
  try {
    const { host, root } = engineInfoSchema.parse(JSON.parse((await exec.run(argv, signal)).trim()))
    if (host !== hostname())
      return { kind: 'remote', detail: `the engine runs on ${host}, not ${hostname()}` }
    return lstatSync(root).isDirectory()
      ? { kind: 'local' }
      : { kind: 'remote', detail: `engine root ${root} is not a directory here` }
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'remote', detail: `engine locality is unattested: ${errDetail(err)}` }
  }
}

/**
 * A local engine host's canonical spelling of an absolute path: the `realpath` of its longest existing prefix, then
 * the rest. Only meaningful after {@link attestEngineLocality} answered `local`.
 */
export function canonicalHostPath(path: string): string {
  if (!posix.isAbsolute(path)) return '/'
  const rest: string[] = []
  let at = posix.normalize(path)
  while (at.length > 1 && at.endsWith('/')) at = at.slice(0, -1)
  for (;;) {
    try {
      const real = realpathSync(at)
      return rest.length === 0 ? real : posix.join(real, ...rest.reverse())
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'EACCES' && code !== 'ENOTDIR') throw err
      if (at === '/') return posix.join('/', ...rest.reverse())
      rest.push(posix.basename(at))
      at = posix.dirname(at)
    }
  }
}

export type SocketFreeAttestation =
  | { readonly kind: 'socket_free' }
  | { readonly kind: 'refused'; readonly detail: string }

type InodeKind = Pick<
  Awaited<ReturnType<typeof lstat>>,
  'isSocket' | 'isFIFO' | 'isBlockDevice' | 'isCharacterDevice'
>

/** An inode another process answers behind: connecting to or opening it reaches its live peer through any mount. */
const isLiveEndpoint = (node: InodeKind): boolean =>
  node.isSocket() || node.isFIFO() || node.isBlockDevice() || node.isCharacterDevice()

/**
 * Walks `source` (never following a symlink: it resolves inside the container, not here) until `signal` aborts. The
 * first socket / FIFO / device, a missing source, or any directory this process cannot read refuses; an entry that
 * vanished mid-walk is skipped.
 */
export async function attestSocketFree(
  source: string,
  signal: AbortSignal,
): Promise<SocketFreeAttestation> {
  const root = canonicalHostPath(source)
  try {
    const top = await lstat(root)
    if (isLiveEndpoint(top))
      return { kind: 'refused', detail: `${source} is a socket, FIFO or device` }
    if (!top.isDirectory()) return { kind: 'socket_free' }
  } catch (err) {
    return { kind: 'refused', detail: `${source} is unattestable: ${errDetail(err)}` }
  }
  const pending = [root]
  for (let dir = pending.pop(); dir !== undefined; dir = pending.pop()) {
    signal.throwIfAborted()
    try {
      for await (const entry of await opendir(dir)) {
        if (isLiveEndpoint(entry))
          return { kind: 'refused', detail: `${join(dir, entry.name)} is a socket, FIFO or device` }
        if (entry.isDirectory()) pending.push(join(dir, entry.name))
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT' && dir !== root) continue
      return { kind: 'refused', detail: `${dir} is unattestable: ${errDetail(err)}` }
    }
  }
  return { kind: 'socket_free' }
}

/**
 * Every absolute in-container path a unix-socket URL in `env` dials. The scheme is URI grammar: `unix:`, or a compound
 * `<app>+unix:` / `<app>+socket:` transport suffix.
 */
export function unixSocketEnvPaths(
  env: Readonly<Record<string, string>>,
): { readonly key: string; readonly path: string }[] {
  return Object.entries(env).flatMap(([key, value]) => {
    const url = URL.parse(value.trim())
    if (url === null) return []
    const [scheme = '', transport] = url.protocol.slice(0, -1).split('+')
    if (scheme !== 'unix' && transport !== 'unix' && transport !== 'socket') return []
    // `http+unix://%2Frun%2Fapp.sock/path` carries the socket path percent-encoded in its authority.
    return [url.pathname, url.host].flatMap(raw => {
      let path: string
      try {
        path = decodeURIComponent(raw)
      } catch {
        path = raw // a malformed escape: compared as spelled
      }
      return posix.isAbsolute(path) ? [{ key, path: posix.normalize(path) }] : []
    })
  })
}
