/**
 * Everything the gate makes and removes in the engine, and the pauses it causes (`layer: runtime`). Each thing gets a
 * name the gate drew itself and is in the journal before it exists. It also carries two labels, so that it is found when
 * the journal is lost. Only what the journal names is ever removed, or what has both the labels and such a name.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { CopyId, FrozenId, LabName } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { makeClosedNetwork, proveClosed } from './closed-network.ts'
import { isMissing } from './engine.ts'
import type { Engine } from './engine.ts'
import { isGateName, nameOf } from './journal.ts'
import type { Journal, Made, Thing } from './journal.ts'
import { stateOf } from './original.ts'
import { asList, asRecord, asText } from './refusal.ts'

/** The frozen data or the copy a thing is made for. */
export interface Owner {
  readonly lab: LabName
  readonly id: FrozenId | CopyId
}

export type Log = (event: string, err: unknown) => void

/**
 * On everything a gate makes, with the lab as its value: `kovo down` finds by it what a gate left that lost its journal
 * (`LAB_COPY_LABEL` in `packages/cli/src/lab-copy-leftovers.mjs`, which the server image does not have).
 */
export const COPY_LABEL = 'sh.kovo.lab-copy'
/** Beside it, which gate made it: several may share one engine, and none may take away what another still uses. */
export const GATE_LABEL = 'sh.kovo.lab-copy-gate'

/** What a gate is, to the engine and to the programs around it. */
export interface GateIdentity {
  /** A name no other gate of the engine has. */
  readonly gate: string
  /** An image with `node`, for the gate's own containers. */
  readonly helperImage: string
  readonly log: Log
  /** Fires when the gate is told to stop. */
  readonly stopping: AbortSignal
}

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

type Entry = Readonly<Record<string, unknown>>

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
  readonly #gate: string
  readonly #stopping: AbortSignal

  constructor(
    engine: Engine,
    journal: Journal,
    { gate, helperImage, log, stopping }: GateIdentity,
  ) {
    this.engine = engine
    this.helperImage = helperImage
    this.log = log
    this.#journal = journal
    this.#gate = gate
    this.#stopping = stopping
  }

  #claim(kind: Made['kind'], { lab, id }: Owner, suffix: string): string {
    const name = nameOf(id, suffix)
    this.#journal.making({ kind, name, lab, owner: id })
    return name
  }

  #labels({ lab }: Owner): Readonly<Record<string, string>> {
    return { [COPY_LABEL]: lab, [GATE_LABEL]: this.#gate }
  }

  async volume(owner: Owner, suffix: string): Promise<string> {
    const Name = this.#claim('volume', owner, suffix)
    await this.engine.post(['volumes', 'create'], { Name, Labels: this.#labels(owner) })
    return Name
  }

  /** A network with no way out, by the engine's own word. */
  async closedNetwork(owner: Owner): Promise<string> {
    const name = this.#claim('network', owner, 'net')
    await makeClosedNetwork(this.engine, name, this.#labels(owner))
    await proveClosed(this.engine, name)
    return name
  }

  /** The files of a paused container as an image. */
  async imageOf(owner: Owner, suffix: string, container: string): Promise<string> {
    const repo = this.#claim('image', owner, suffix)
    await this.engine.commit(container, repo, this.#labels(owner), this.#stopping)
    return repo
  }

  /** A container that is made, not started. */
  async container(owner: Owner, suffix: string, body: Record<string, unknown>): Promise<string> {
    const name = this.#claim('container', owner, suffix)
    const Labels = { ...asRecord(body.Labels), ...this.#labels(owner) }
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

  /** A {@link helper} that runs and does nothing, for commands of the gate's own. */
  async idleHelper(owner: Owner, suffix: string, body: Record<string, unknown>): Promise<string> {
    const Entrypoint = ['node', '-e', 'setInterval(() => {}, 1 << 30)']
    const name = await this.helper(owner, suffix, { ...body, Entrypoint })
    try {
      await this.start(name)
      return name
    } catch (err) {
      await this.remove(made => made.name === name)
      throw err
    }
  }

  /** A container that never runs and only holds volumes, so the engine can fill and read them ({@link keptFolder}). */
  keeper(owner: Owner, volumes: readonly string[]): Promise<string> {
    const Mounts = volumes.map((Source, at) => ({
      ...{ Type: 'volume', Source, Target: keptFolder(at), VolumeOptions: { NoCopy: true } },
    }))
    return this.helper(owner, 'keeper', { HostConfig: { Mounts } })
  }

  async #remove(thing: Thing): Promise<void> {
    const path = [PATHS[thing.kind], thing.name]
    switch (thing.kind) {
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
        assertNever(thing.kind)
    }
    this.#journal.removed(thing)
  }

  /** Removes `things`, containers first: they hold the rest. A failure leaves its entry, and is thrown at the end. */
  async #removeAll(things: readonly Thing[]): Promise<void> {
    const failures: unknown[] = []
    for (const kind of ['container', 'network', 'volume', 'image'] as const)
      for (const thing of things.filter(one => one.kind === kind))
        try {
          await this.#remove(thing)
        } catch (err) {
          failures.push(err)
        }
    if (failures.length > 0) throw new AggregateError(failures, 'the gate could not remove it all')
  }

  /** Removes what `is` names of the journal. */
  remove(is: (made: Made) => boolean): Promise<void> {
    return this.#removeAll(this.#journal.made.filter(is))
  }

  /** Removes everything this gate ever made, whether a journal still names it or not. */
  async removeEverything(): Promise<void> {
    const byJournal = this.remove(() => true)
    await Promise.allSettled([byJournal])
    await this.#removeAll(await this.#labelled())
    await byJournal
  }

  /** What the engine holds with both labels of this gate and a name only a gate gives. */
  async #labelled(): Promise<Thing[]> {
    const filters = JSON.stringify({ label: [COPY_LABEL, `${GATE_LABEL}=${this.#gate}`] })
    const ofKind = (kind: Thing['kind'], list: unknown, namesOf: (one: Entry) => unknown[]) =>
      asList(list).flatMap(raw => {
        const names = namesOf(asRecord(raw)).map(asText)
        return names.filter(isGateName).map(name => ({ kind, name }))
      })
    const list = (path: readonly string[], query: Readonly<Record<string, string>> = {}) =>
      this.engine.get(path, { ...query, filters })
    return [
      // The engine puts a `/` before a container's name, and the tag after an image's.
      ...ofKind('container', await list(['containers', 'json'], { all: '1' }), ({ Names }) =>
        asList(Names).map(name => asText(name).slice(1)),
      ),
      ...ofKind('network', await list(['networks']), ({ Name }) => [Name]),
      ...ofKind('volume', asRecord(await list(['volumes'])).Volumes, ({ Name }) => [Name]),
      ...ofKind('image', await list(['images', 'json']), ({ RepoTags }) =>
        asList(RepoTags).map(tag => asText(tag).split(':')[0]),
      ),
    ]
  }

  async state(container: string): Promise<ReturnType<typeof stateOf>> {
    return stateOf(await this.engine.get(['containers', container, 'json']))
  }

  /**
   * Runs `body`, which pauses any of `containers` when it wants. All of them run again when this settles, whatever happened.
   * When `signal` fires they go on at once, before anything else: `body` may still wait for the engine then, and what it
   * copies from there on is of no use to anyone.
   */
  async whilePaused<T>(
    containers: readonly string[],
    signal: AbortSignal,
    body: (pause: (some: readonly string[]) => Promise<unknown>) => Promise<T>,
  ): Promise<T> {
    this.#journal.pausing(containers)
    const pauses: Promise<unknown>[] = []
    const work = body(async some => {
      signal.throwIfAborted()
      const now = some.map(id => this.engine.post(['containers', id, 'pause']))
      pauses.push(...now)
      await settled(now)
    })
    const cut = Promise.withResolvers<void>()
    const cutOff = (): void => cut.resolve()
    signal.addEventListener('abort', cutOff)
    if (signal.aborted) cutOff()
    await Promise.race([Promise.allSettled([work]), cut.promise])
    signal.removeEventListener('abort', cutOff)
    // A pause that is still under way would land after its container went on.
    await Promise.allSettled(pauses)
    await this.resume(containers)
    return work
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
