/**
 * One private copy of a lab whose containers run (`layer: runtime`): which run it belongs to, its id, its app container
 * and the containers that stand in for the app's siblings. Only {@link LaunchedCopy.read} makes one, from what the engine
 * says of the app container, so a run id never travels beside containers of another copy.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import type { EngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import { independentBootOf } from '../../core/ports/fork-entropy.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const LAUNCHED_FORK_FORMAT = '[{{json .ID}},{{json .State.StartedAt}}]'

/** What a launch knows of its copy before it asks the engine. */
interface StartedContainers {
  /** A lab's id or a scan's: the coordinator's runs are text. */
  readonly runId: string
  readonly forkId: LabForkId
  readonly containerName: string
  /** The containers that stand in for the live app's siblings. */
  readonly siblings: readonly string[]
}

export class LaunchedCopy {
  readonly runId: string
  readonly forkId: LabForkId
  readonly app: { readonly id: string; readonly name: string }
  readonly #siblings: readonly string[]

  private constructor({ runId, forkId, containerName, siblings }: StartedContainers, id: string) {
    this.runId = runId
    this.forkId = forkId
    this.app = { id, name: containerName }
    this.#siblings = [...siblings]
  }

  /** Its containers, as the engine finds them: the app by its full id, then its siblings. */
  get containers(): readonly [string, ...string[]] {
    return [this.app.id, ...this.#siblings]
  }

  /** The copy whose app container the host's engine reports, and the boot of that container. */
  static async read(
    { endpoint, docker }: { readonly endpoint: EngineEndpoint; readonly docker: DockerRunner },
    started: StartedContainers,
    signal: AbortSignal,
  ) {
    const { containerName } = started
    if (endpoint.kind !== 'host')
      throw new Error(
        `lab fork: ${containerName} runs on a guest's engine, so its boot is no independent one`,
      )
    const look = ['inspect', '--type', 'container', '--format', LAUNCHED_FORK_FORMAT, containerName]
    assertSandboxRuleArgv(look, 'lab')
    const [containerId, startedAt] = JSON.parse(await docker(look, signal)) as unknown[]
    if (!isFullContainerId(containerId))
      throw new Error(`lab fork: the engine named no full container ID for ${containerName}`)
    const entropy = independentBootOf(
      { engine: endpoint, containerId, startedAt },
      'restartable_container',
    )
    return { copy: new LaunchedCopy(started, containerId), entropy }
  }
}
