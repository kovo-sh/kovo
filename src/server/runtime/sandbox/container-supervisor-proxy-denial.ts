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

/** True when an engine failure says the named object does not exist (Docker and Podman wordings). */
export function isMissingDockerObjectError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /no such (container|object|network|volume)|not found/i.test(msg)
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
    if (isMissingDockerObjectError(err)) return 'absent'
    if (isDockerProxyDeniedError(err)) denied.add(`${args[0]} ${args[1]}`)
    return 'retained'
  }
}

/**
 * Detach every endpoint still on a run-owned network before its `network rm`: a container the run does not own (an
 * attached stack's compose sibling dual-homed onto a fork bridge) survives the run's container sweep and would both
 * pin the bridge and stay attached to it. Each detach is a removal verb (a gone endpoint is `absent`); the following
 * `network rm` reports whatever the engine still holds (`retained`: the run record keeps the network for a later
 * sweep), so an unreadable member list only leaves that remove to fail visibly.
 */
export async function detachRunNetworkEndpoints(
  docker: DockerRunner,
  network: string,
  denied: Set<string>,
): Promise<void> {
  const inspect = ['network', 'inspect', '--format', '{{json .Containers}}', network]
  let members: unknown = null
  try {
    members = JSON.parse((await docker(inspect, AbortSignal.timeout(10_000))).trim() || 'null')
  } catch (err) {
    if (isDockerProxyDeniedError(err)) denied.add('network inspect')
    return // the `network rm` that follows reports the network's real state
  }
  const ids = members !== null && typeof members === 'object' ? Object.keys(members) : []
  for (const id of ids)
    await removeDockerArtifact(docker, ['network', 'disconnect', '--force', network, id], denied)
}
