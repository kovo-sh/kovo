/**
 * Everything the gate makes and removes in the engine, and the pauses it causes (`layer: runtime`). Each thing gets a
 * name the gate drew itself and is in the journal before it exists. It also carries two labels, so that it is found when
 * the journal is lost. Only what the journal names is ever removed, or what has both the labels and such a name.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { CopyId, FrozenId, LabName } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { makeClosedNetwork, proveClosed } from './closed-network.ts'
import { isErr, mapResult, ok, unwrapOrThrow } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { engineError, ifThere } from './engine.ts'
import type { Engine, EngineFault } from './engine.ts'
import { isGateName, nameOf } from './journal.ts'
import type { Journal, Made, Thing } from './journal.ts'
import { stateOf } from './original.ts'
import { asList, asRecord, asText } from './refusal.ts'
import type { Undone } from './refusal.ts'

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
 * The results of steps that run side by side, or the first fault, once every one of them settled. A pause, a copy or an image that is still
 * under way when another one fails would otherwise take effect after the gate has cleaned up.
 */
export async function settled<T, E>(
  steps: readonly Promise<Result<T, E>>[],
): Promise<Result<T[], E>> {
  await Promise.allSettled(steps)
  const values: T[] = []
  for (const end of await Promise.all(steps)) {
    if (isErr(end)) return end
    values.push(end.value)
  }
  return ok(values)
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

  /** So many volumes, by number. */
  async volumes(owner: Owner, count: number): Promise<Result<string[], EngineFault>> {
    const names: string[] = []
    for (let at = 0; at < count; at += 1) {
      const Name = this.#claim('volume', owner, `data${at}`)
      const body = { Name, Labels: this.#labels(owner) }
      const made = await this.engine.post(['volumes', 'create'], body)
      if (isErr(made)) return made
      names.push(Name)
    }
    return ok(names)
  }

  /** A network with no way out, by the engine's own word. */
  async closedNetwork(owner: Owner): Promise<Result<string, Undone>> {
    const name = this.#claim('network', owner, 'net')
    const made = await makeClosedNetwork(this.engine, name, this.#labels(owner))
    if (isErr(made)) return made
    const closed = await proveClosed(this.engine, name)
    return isErr(closed) ? closed : ok(name)
  }

  /** The files of a paused container as an image. */
  async imageOf(
    owner: Owner,
    suffix: string,
    container: string,
  ): Promise<Result<string, EngineFault>> {
    const repo = this.#claim('image', owner, suffix)
    const made = await this.engine.commit(container, repo, this.#labels(owner), this.#stopping)
    return isErr(made) ? made : ok(repo)
  }

  /** A container that is made, not started. */
  async container(
    owner: Owner,
    suffix: string,
    body: Record<string, unknown>,
  ): Promise<Result<string, EngineFault>> {
    const name = this.#claim('container', owner, suffix)
    const Labels = { ...asRecord(body.Labels), ...this.#labels(owner) }
    const made = await this.engine.post(['containers', 'create'], { ...body, Labels }, { name })
    return isErr(made) ? made : ok(name)
  }

  start(container: string): Promise<Result<unknown, EngineFault>> {
    return this.engine.post(['containers', container, 'start'])
  }

  /** A container of the gate's own image: no network, no rights. */
  helper(
    owner: Owner,
    suffix: string,
    body: Record<string, unknown>,
  ): Promise<Result<string, EngineFault>> {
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
  async idleHelper(
    owner: Owner,
    suffix: string,
    body: Record<string, unknown>,
  ): Promise<Result<string, EngineFault>> {
    const Entrypoint = ['node', '-e', 'setInterval(() => {}, 1 << 30)']
    const name = await this.helper(owner, suffix, { ...body, Entrypoint })
    if (isErr(name)) return name
    const started = await this.start(name.value)
    if (!isErr(started)) return name
    await this.remove(made => made.name === name.value)
    return started
  }

  /** A container that never runs and only holds volumes, so the engine can fill and read them ({@link keptFolder}). */
  keeper(owner: Owner, volumes: readonly string[]): Promise<Result<string, EngineFault>> {
    const Mounts = volumes.map((Source, at) => ({
      ...{ Type: 'volume', Source, Target: keptFolder(at), VolumeOptions: { NoCopy: true } },
    }))
    return this.helper(owner, 'keeper', { HostConfig: { Mounts } })
  }

  async #remove(thing: Thing): Promise<Result<unknown, EngineFault>> {
    const path = [PATHS[thing.kind], thing.name]
    let gone: Result<unknown, EngineFault>
    switch (thing.kind) {
      case 'container':
        gone = await this.engine.remove(path, { force: '1', v: '1' })
        break
      case 'image':
        // Its parent is the lab's own image: that one stays.
        gone = await this.engine.remove(path, { force: '1', noprune: '1' })
        break
      case 'network':
      case 'volume':
        gone = await this.engine.remove(path)
        break
      default:
        return assertNever(thing.kind)
    }
    if (!isErr(gone)) this.#journal.removed(thing)
    return gone
  }

  /** Removes `things`, containers first: they hold the rest. A failure leaves its entry, and is thrown at the end. */
  async #removeAll(things: readonly Thing[]): Promise<void> {
    const failures: unknown[] = []
    for (const kind of ['container', 'network', 'volume', 'image'] as const)
      for (const thing of things.filter(one => one.kind === kind))
        try {
          const gone = await this.#remove(thing)
          if (isErr(gone)) failures.push(gone.error.said)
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

  /** What the engine holds with both labels of this gate and a name only a gate gives. Rejects as `recover` does. */
  async #labelled(): Promise<Thing[]> {
    const filters = JSON.stringify({ label: [COPY_LABEL, `${GATE_LABEL}=${this.#gate}`] })
    const ofKind = (kind: Thing['kind'], list: unknown, namesOf: (one: Entry) => unknown[]) =>
      asList(list).flatMap(raw => {
        const names = namesOf(asRecord(raw)).map(asText)
        return names.filter(isGateName).map(name => ({ kind, name }))
      })
    const list = async (path: readonly string[], query: Readonly<Record<string, string>> = {}) =>
      unwrapOrThrow(await this.engine.get(path, { ...query, filters }), engineError)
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

  async state(container: string): Promise<Result<ReturnType<typeof stateOf>, EngineFault>> {
    return mapResult(await this.engine.get(['containers', container, 'json']), stateOf)
  }

  /**
   * Runs `body`, which pauses any of `containers` when it wants. All of them run again when this settles, whatever happened.
   * When `signal` fires they go on at once, before anything else: `body` may still wait for the engine then, and what it
   * copies from there on is of no use to anyone.
   */
  async whilePaused<T, E>(
    containers: readonly string[],
    signal: AbortSignal,
    body: (
      pause: (some: readonly string[]) => Promise<Result<unknown, EngineFault>>,
    ) => Promise<Result<T, E>>,
  ): Promise<Result<T, E>> {
    this.#journal.pausing(containers)
    const pauses: Promise<unknown>[] = []
    const work = body(async some => {
      signal.throwIfAborted()
      const now = some.map(id => this.engine.post(['containers', id, 'pause']))
      pauses.push(...now)
      return settled(now)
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
    const now = ifThere(await this.state(container))
    if (!isErr(now) && now.value?.paused !== true) return true
    const freed = isErr(now)
      ? now
      : ifThere(await this.engine.post(['containers', container, 'unpause']))
    if (!isErr(freed)) return true
    // Anything else the engine answers is looked at again; so is an engine that does not answer.
    log(freed.error.said)
    return false
  }
}
