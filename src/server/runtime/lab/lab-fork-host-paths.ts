/**
 * Host-filesystem facts of a fork's isolation (`layer: runtime`, read by `lab-fork-pg-mounts.ts`): the engine reports
 * bind sources as paths on ITS host, so this process may only resolve them once it proved it runs on that same host.
 *
 *   - {@link attestEngineLocality}: `local` only when the engine's own `info` names this host, its data root exists
 *     here and no Docker-out-of-Docker scratch translation is configured. An engine that answers it runs elsewhere (a
 *     remote or VM-backed one) is `remote`: a standing fact, every host path it names is unattestable. An engine that did
 *     not answer is `unsettled`: a fault of this moment, which says nothing about the target.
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
  | {
      readonly kind: 'unsettled'
      readonly fault: 'fork_engine_locality_unattested'
      readonly detail: string
    }

/**
 * The engine's host name and data root: the Docker API's `info` (Podman's compat API too), or Podman's native one. The
 * CLI prints empty fields when its daemon is unreachable, so an empty one is no answer.
 */
const engineInfoSchema = z.union([
  z
    .object({ Name: z.string().min(1), DockerRootDir: z.string().min(1) })
    .transform(info => ({ host: info.Name, root: info.DockerRootDir })),
  z
    .object({
      host: z.object({ hostname: z.string().min(1) }),
      store: z.object({ graphRoot: z.string().min(1) }),
    })
    .transform(info => ({ host: info.host.hostname, root: info.store.graphRoot })),
])

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Whether the engine runs on this very host (an abort still rejects). */
export async function attestEngineLocality(
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<EngineLocality> {
  if (resolveDoodScratchConfig(runtimeConfigEnv()) !== null)
    return { kind: 'remote', detail: 'the engine is a sibling daemon (DooD scratch translation)' }
  const argv = ['info', '--format', '{{json .}}']
  assertSandboxRuleArgv(argv, 'lab')
  const unsettled = (err: unknown): EngineLocality => {
    signal.throwIfAborted()
    const detail = `engine locality is unattested: ${errDetail(err)}`
    return { kind: 'unsettled', fault: 'fork_engine_locality_unattested', detail }
  }
  let info: z.infer<typeof engineInfoSchema>
  try {
    info = engineInfoSchema.parse(JSON.parse((await exec.run(argv, signal)).trim()))
  } catch (err) {
    return unsettled(err)
  }
  const { host, root } = info
  if (host !== hostname())
    return { kind: 'remote', detail: `the engine runs on ${host}, not ${hostname()}` }
  try {
    if (lstatSync(root).isDirectory()) return { kind: 'local' }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOENT' && code !== 'ENOTDIR') return unsettled(err)
  }
  return { kind: 'remote', detail: `engine root ${root} is not a directory here` }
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
