/**
 * Host-filesystem facts of a fork's isolation (`layer: runtime`, read by `lab-fork-pg-mounts.ts`): the engine reports
 * bind sources as paths on ITS host, so this process may only resolve them once it proved it runs on that same host.
 *
 *   - {@link attestEngineLocality}: `local` only when the engine's own `info` names this host, its data root exists
 *     here and no Docker-out-of-Docker scratch translation is configured. A remote, VM-backed or unreadable engine is
 *     `remote`: every host path it names is then unattestable (the caller fails closed).
 *   - {@link canonicalHostPath}: how that host stores a path the engine names (symlinks resolved).
 */
import { lstatSync, realpathSync } from 'node:fs'
import { hostname } from 'node:os'
import { posix } from 'node:path'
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
