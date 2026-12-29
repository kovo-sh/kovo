/**
 * Everything the gate makes and removes in the engine, and the pauses it causes (`layer: runtime`). Each thing gets a
 * name the gate drew itself and is in the journal before it exists, and only things in the journal are ever removed.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { CopyId, FrozenId, LabName } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { makeClosedNetwork } from './closed-network.ts'
import { isMissing } from './engine.ts'
import type { Engine } from './engine.ts'
import type { Journal, Made } from './journal.ts'
import { stateOf } from './original.ts'

/** The frozen data or the copy a thing is made for. */
export interface Owner {
  readonly lab: LabName
  readonly id: FrozenId | CopyId
}

/**
 * On everything the gate makes, with the lab as its value: `kovo down` finds by it what a gate left that lost its journal
 * (`LAB_COPY_LABEL` in `packages/cli/src/lab-copy-leftovers.mjs`, which the server image does not have).
 */
const labelsOf = ({ lab }: Owner): Readonly<Record<string, string>> => ({
  'sh.kovo.lab-copy': lab,
})

export type Log = (event: string, err: unknown) => void

/** How long the gate waits before it asks the engine the same thing again. No number of tries ends a wait. */
export const ASK_AGAIN_MS = 100

/**
 * The results of steps that run side by side, once every one of them settled. A pause, a copy or an image that is still
 * under way when another one fails would otherwise take effect after the gate has cleaned up.
 */
export async function settled<T>(steps: readonly Promise<T>[]): Promise<T[]> {
  await Promise.allSettled(steps)
  return Promise.all(steps)
}

/** Where a keeper mounts its volumes, each under its number. */
const KEPT = '/kovo-data'
export const keptFolder = (at: number): string => `${KEPT}/${at}`

const PATHS = {
  ...{ container: 'containers', network: 'networks', volume: 'volumes', image: 'images' },
} as const

export class Workshop {
  readonly engine: Engine
  readonly helperImage: string
  readonly log: Log
  readonly #journal: Journal

  constructor(engine: Engine, journal: Journal, helperImage: string, log: Log) {
    this.engine = engine
    this.helperImage = helperImage
    this.log = log
    this.#journal = journal
  }

  #claim(kind: Made['kind'], { lab, id }: Owner, suffix: string): string {
    const name = `kovo-copy-${id}-${suffix}`
    this.#journal.making({ kind, name, lab, owner: id })
    return name
  }

  async volume(owner: Owner, suffix: string): Promise<string> {
    const Name = this.#claim('volume', owner, suffix)
    await this.engine.post(['volumes', 'create'], { Name, Labels: labelsOf(owner) })
    return Name
  }

  async closedNetwork(owner: Owner): Promise<string> {
    const Name = this.#claim('network', owner, 'net')
    await makeClosedNetwork(this.engine, Name, labelsOf(owner))
    return Name
  }

  /** The files of a paused container as an image. */
  async imageOf(owner: Owner, suffix: string, container: string): Promise<string> {
    const repo = this.#claim('image', owner, suffix)
    // The engine adds the rest of the container's own settings to these.
    const Labels = labelsOf(owner)
    await this.engine.post(['commit'], { Labels }, { container, repo, tag: 'latest', pause: '0' })
    return repo
  }

  /** A container that is made, not started. */
  async container(owner: Owner, suffix: string, body: Record<string, unknown>): Promise<string> {
    const name = this.#claim('container', owner, suffix)
    const Labels = { ...(body.Labels as Record<string, string> | undefined), ...labelsOf(owner) }
    await this.engine.post(['containers', 'create'], { ...body, Labels }, { name })
    return name
  }

  start(container: string): Promise<unknown> {
    return this.engine.post(['containers', container, 'start'])
  }

  /** A container of the gate's own image: no network, no rights. */
  helper(owner: Owner, suffix: string, body: Record<string, unknown>): Promise<string> {
    const { HostConfig, ...config } = body
    const closed = {
      NetworkMode: 'none',
      CapDrop: ['ALL'],
      SecurityOpt: ['no-new-privileges:true'],
    }
    return this.container(owner, suffix, {
      ...{ Image: this.helperImage, User: 'node', ...config },
      HostConfig: { ...closed, ...(HostConfig as Record<string, unknown> | undefined) },
    })
  }

  /** A container that never runs and only holds volumes, so the engine can fill and read them ({@link keptFolder}). */
  keeper(owner: Owner, volumes: readonly string[]): Promise<string> {
    const Mounts = volumes.map((Source, at) => ({
      ...{ Type: 'volume', Source, Target: keptFolder(at), VolumeOptions: { NoCopy: true } },
    }))
    return this.helper(owner, 'keeper', { HostConfig: { Mounts } })
  }

  async #remove(made: Made): Promise<void> {
    const path = [PATHS[made.kind], made.name]
    switch (made.kind) {
      case 'container':
        await this.engine.remove(path, { force: '1', v: '1' })
        break
      case 'image':
        // Its parent is the lab's own image: that one stays.
        await this.engine.remove(path, { force: '1', noprune: '1' })
        break
      case 'network':
      case 'volume':
        await this.engine.remove(path)
        break
      default:
        assertNever(made.kind)
    }
    this.#journal.removed(made)
  }

  /** Removes what `is` names, containers first: they hold the rest. A failure leaves its entry, and is thrown at the end. */
  async remove(is: (made: Made) => boolean): Promise<void> {
    const failures: unknown[] = []
    for (const kind of ['container', 'network', 'volume', 'image'] as const)
      for (const made of this.#journal.made.filter(one => one.kind === kind && is(one)))
        try {
          await this.#remove(made)
        } catch (err) {
          failures.push(err)
        }
    if (failures.length > 0) throw new AggregateError(failures, 'the gate could not remove it all')
  }

  async state(container: string): Promise<ReturnType<typeof stateOf>> {
    return stateOf(await this.engine.get(['containers', container, 'json']))
  }

  /**
   * Runs `body`, which pauses any of `containers` when it wants. All of them run again when this settles, whatever happened,
   * and no signal cuts that short.
   */
  async whilePaused<T>(
    containers: readonly string[],
    body: (pause: (some: readonly string[]) => Promise<unknown>) => Promise<T>,
  ): Promise<T> {
    this.#journal.pausing(containers)
    try {
      return await body(some =>
        settled(some.map(id => this.engine.post(['containers', id, 'pause']))),
      )
    } finally {
      await this.resume(containers)
    }
  }

  /** Lets every one of `containers` go on. It gives up on none: a lab left standing is the worst the gate can do. */
  async resume(containers: readonly string[]): Promise<void> {
    await Promise.all(
      containers.map(async container => {
        const log = this.changes('lab_not_running_yet')
        while (!(await this.#runsAgain(container, log))) await delay(ASK_AGAIN_MS)
        this.#journal.resumed(container)
      }),
    )
  }

  /** Logs why a wait goes on, once for each new reason: it asks many times a second. */
  changes(event: string): (reason: unknown) => void {
    let last = ''
    return reason => {
      if (String(reason) === last) return
      last = String(reason)
      this.log(event, reason)
    }
  }

  async #runsAgain(container: string, log: (reason: unknown) => void): Promise<boolean> {
    try {
      if (!(await this.state(container)).paused) return true
      await this.engine.post(['containers', container, 'unpause'])
      return true
    } catch (err) {
      if (isMissing(err)) return true
      // Anything the engine answers is looked at again; so is an engine that does not answer.
      log(err)
      return false
    }
  }
}
