/**
 * Docker socket-proxy denial classification for lab recovery (SL2-07 F3).
 *
 * The compose `docker-proxy` answers Docker API verbs outside its allowlist with HTTP `403 Forbidden`.
 * Recovery must report those refusals distinctly: folding them into "removed 0" hides that lab
 * networks/volumes were left behind because the endpoint cannot serve the lab at all.
 */
import type { DockerRunner } from '../../lab-proxy.ts'
import type { DockerRemovalOutcome } from './container-supervisor-contract.ts'

/** True when a Docker CLI failure is an HTTP 403 from an API-filtering socket proxy (not a missing object). */
export function isDockerProxyDeniedError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /\b403 Forbidden\b/i.test(msg)
}

/**
 * Run a Docker removal verb. A missing object is `absent` (cleanup complete); any other failure is
 * `retained`, and a proxy 403 additionally records `<verb> <subverb>` in `denied`.
 */
export async function removeDockerArtifact(
  docker: DockerRunner,
  args: string[],
  denied: Set<string>,
): Promise<DockerRemovalOutcome> {
  try {
    await docker(args, AbortSignal.timeout(10_000))
    return 'removed'
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    if (/no such (container|object|network|volume)|not found/i.test(msg)) return 'absent'
    if (isDockerProxyDeniedError(err)) denied.add(`${args[0]} ${args[1]}`)
    return 'retained'
  }
}
