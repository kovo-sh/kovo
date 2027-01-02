/**
 * What the container engine never changes about a container while its id exists (`layer: runtime`, read by
 * `lab-fork-pg-mounts.ts`): its labels, mounts and network mode, fixed when it is
 * created, plus whether the engine runs on this host and how many CPUs it has. Every fork admission asks for them again, so one
 * {@link LabForkMountCache} per coordinator answers all but the first.
 *
 *   - Kept: `containerId -> { name, labels, rawMounts, networkMode }`, the last two as the engine spelled them. A name can change
 *     (`docker rename`), so it only ever labels a diagnostic. A settled {@link EngineLocality} is kept too; one that did
 *     not settle is a fault of the moment and is asked again.
 *   - Never kept: a container's state, its network endpoints, volume documents, canonical host paths and any verdict
 *     drawn from them (a closed stack, a mount share). Callers read those from the engine or the host each time.
 *   - Never trusted for existence: the caller lists the engine's containers first (`ps --all`) and hands that listing to
 *     {@link LabForkMountCache.retainListed}, which forgets every container that left. The map is so bounded by what the
 *     engine holds.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { engineCpusOf, readEngineCpus } from './lab-engine-cpus.ts'
import type { EngineCpus } from './lab-engine-cpus.ts'
import { attestEngineLocality } from './lab-fork-host-paths.ts'
import type { EngineLocality } from './lab-fork-host-paths.ts'

/** The facts of one container that hold for as long as its id does. */
export interface ImmutableContainerFacts {
  /** Without Docker's leading slash; for diagnostics only. */
  readonly name: string
  readonly labels: Readonly<Record<string, unknown>>
  /** The inspect document's `Mounts`, undecoded. */
  readonly rawMounts: readonly unknown[]
  /** `HostConfig.NetworkMode`, undecoded. */
  readonly networkMode: unknown
}

/** Immutable container facts of ONE engine; its owner uses it with that engine's executors only. */
export class LabForkMountCache {
  readonly #containers = new Map<string, ImmutableContainerFacts>()
  #locality: Exclude<EngineLocality, { readonly kind: 'unsettled' }> | null = null
  #cpus: EngineCpus | null = null

  /** The facts of container `id` (full engine id), or undefined when it was never inspected. */
  get(id: string): ImmutableContainerFacts | undefined {
    return this.#containers.get(id)
  }

  /** Keep exactly the facts above of container `id`, whose inspect document answered that very id. */
  remember(id: string, { name, labels, rawMounts, networkMode }: ImmutableContainerFacts): void {
    this.#containers.set(id, { name, labels, rawMounts, networkMode })
  }

  /** Forget every container a fresh `ps --all` no longer lists. */
  retainListed(listedIds: readonly string[]): void {
    const listed = new Set(listedIds)
    for (const id of this.#containers.keys()) if (!listed.has(id)) this.#containers.delete(id)
  }

  /** {@link attestEngineLocality}, asked until it settles once. */
  async locality(exec: DbPlantExecutor, signal: AbortSignal): Promise<EngineLocality> {
    if (this.#locality !== null) return this.#locality
    let info: string | null = null
    const run: DbPlantExecutor['run'] = async (argv, s) => (info = await exec.run(argv, s))
    const answered = await attestEngineLocality({ run }, signal)
    if (answered.kind === 'unsettled') return answered
    this.#locality = answered
    // The same `info` names its CPUs (none was read of a sibling daemon).
    if (info !== null) this.#cpus = engineCpusOf(info)
    return answered
  }

  /** The engine's CPU count, from the `info` its locality was settled by, else asked once. */
  async engineCpus(exec: DbPlantExecutor, signal: AbortSignal): Promise<EngineCpus> {
    this.#cpus ??= await readEngineCpus((argv, s) => exec.run(argv, s ?? signal), signal)
    return this.#cpus
  }
}
