/**
 * The lab copy gate (`layer: runtime`): the one program that turns a request of Kovo's server into calls to the engine.
 * It answers four requests (`src/domain/lab-copies.ts`), one after the other, and trusts neither the server nor anything a
 * lab says.
 *
 * What a copy needs is kept in memory only, since it holds the lab's settings. So a gate that starts lets go on what an
 * earlier one left paused, removes all that one made, and knows no frozen data and no copy.
 */
import { randomBytes } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { isCopyId, isFrozenId, readLabCopyRequest } from '../../../domain/lab-copies.ts'
import type {
  CopyId,
  FrozenId,
  LabCopyAnswer,
  LabCopyRemoval,
  LabCopyRequest,
} from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { readCopy, startCopy } from './copy.ts'
import type { Copy, CopySetup } from './copy.ts'
import { Engine } from './engine.ts'
import { freeze } from './freeze.ts'
import type { Frozen } from './freeze.ts'
import { Journal } from './journal.ts'
import type { Made } from './journal.ts'
import { containersOf, recordedLab, recordedLabs } from './lab-record.ts'
import { Refused } from './refusal.ts'
import { Workshop } from './workshop.ts'
import type { Log } from './workshop.ts'

export interface GateSetup extends CopySetup {
  readonly socketPath: string
  /** The record of the labs Kovo booted, mounted read-only (`lab-record.ts`). */
  readonly recordFile: string
  readonly stateDir: string
  /** An image with `node`, for the gate's own containers. */
  readonly helperImage: string
  readonly log: Log
}

function newId<T extends FrozenId | CopyId>(is: (value: unknown) => value is T): T {
  const id: unknown = randomBytes(16).toString('hex')
  if (!is(id)) throw new Error('the gate drew an id that is none')
  return id
}

export class LabCopyGate {
  readonly #setup: GateSetup
  readonly #journal: Journal
  readonly #shop: Workshop
  readonly #frozen = new Map<string, Frozen>()
  /** Each copy with the frozen data it was started from. */
  readonly #copies = new Map<string, { readonly copy: Copy; readonly from: FrozenId }>()
  readonly #stopping = new AbortController()
  #turn: Promise<unknown> = Promise.resolve()

  constructor(setup: GateSetup) {
    this.#setup = setup
    this.#journal = new Journal(setup.stateDir)
    const engine = new Engine(setup.socketPath)
    const { helperImage, log, reachNetwork: gate } = setup
    const { signal: stopping } = this.#stopping
    this.#shop = new Workshop(engine, this.#journal, { gate, helperImage, log, stopping })
  }

  /**
   * Puts right what an earlier gate left. The labs come first, whatever state the journal is in. Rejects when something
   * could not be removed; the gate can take requests all the same.
   */
  recover(): Promise<void> {
    const work = this.#turn.then(async () => {
      await this.#shop.resume(this.#leftPaused())
      await this.#shop.removeEverything()
    })
    this.#turn = work.catch(() => {})
    return work
  }

  /** What an earlier gate may have left paused. Without a journal to say so, it may be any lab a gate could have frozen. */
  #leftPaused(): readonly string[] {
    if (this.#journal.whole) return this.#journal.paused
    const labs = recordedLabs(this.#setup.recordFile)
    const event = labs === null ? 'no_journal_and_no_record' : 'no_journal'
    this.#setup.log(event, new Error('there is no journal, or it is damaged'))
    const left = (labs ?? []).flatMap(containersOf)
    // Written down before the first of them goes on: this gate may be killed too.
    this.#journal.pausing(left)
    return left
  }

  /** Ends the request that is worked on. Settles once its lab goes on and what it made is removed, in that order. */
  async stop(): Promise<void> {
    this.#stopping.abort(new Error('the gate is stopping'))
    await this.#turn
  }

  /**
   * The answer to one request body. Requests take turns: `begins` is called when this one has its turn, and `signal` fires
   * when nobody waits for it any more.
   */
  answer(body: string, signal: AbortSignal, begins: () => void): Promise<LabCopyAnswer> {
    const read = readLabCopyRequest(body)
    if (read.kind === 'malformed_request') return Promise.resolve(read)
    const either = AbortSignal.any([signal, this.#stopping.signal])
    const mine = this.#turn.then(() => {
      if (!either.aborted) begins()
      return this.#answered(read.request, either)
    })
    this.#turn = mine
    return mine
  }

  /** Whether `frozen` is of the containers its lab has now. The same name may be another app's by now. */
  #isOfToday({ recorded }: Frozen): boolean {
    return isDeepStrictEqual(recordedLab(this.#setup.recordFile, recorded.lab), recorded)
  }

  async #answered(request: LabCopyRequest, signal: AbortSignal): Promise<LabCopyAnswer> {
    try {
      signal.throwIfAborted()
      return await this.#do(request, signal)
    } catch (err) {
      if (err instanceof Refused) return err.refusal
      this.#setup.log('request_failed', err)
      return {
        kind: 'engine_error',
        reason:
          'The container engine did not do a step of this request. The log of the gate has the cause.',
      }
    }
  }

  async #do(request: LabCopyRequest, signal: AbortSignal): Promise<LabCopyAnswer> {
    const { recordFile } = this.#setup
    switch (request.kind) {
      case 'freeze': {
        const id = newId(isFrozenId)
        const lab = recordedLab(recordFile, request.lab)
        return this.#making(id, signal, async () => {
          const { frozen, answer } = await freeze(this.#shop, lab, id, this.#setup, signal)
          return { answer, keep: () => this.#frozen.set(id, frozen) }
        })
      }
      case 'copy': {
        const id = newId(isCopyId)
        const frozen = this.#frozen.get(request.frozen)
        if (frozen === undefined)
          throw new Refused('unknown_frozen', 'The gate holds no frozen data under this id.')
        if (!this.#isOfToday(frozen))
          throw new Refused('unknown_frozen', 'The lab was started anew since its data was frozen.')
        return this.#making(id, signal, async () => {
          const { copy, answer } = await startCopy(this.#shop, this.#setup, frozen, id, signal)
          return { answer, keep: () => this.#copies.set(id, { copy, from: request.frozen }) }
        })
      }
      case 'read': {
        const known = this.#copies.get(request.copy)
        const from = this.#frozen.get(known?.from ?? '')
        if (known === undefined || from === undefined)
          throw new Refused('unknown_copy', 'The gate runs no copy under this id.')
        if (!this.#isOfToday(from))
          throw new Refused('unknown_copy', 'The lab was started anew since this copy was made.')
        return readCopy(this.#shop, known.copy, signal)
      }
      case 'remove':
        await this.#remove(request.what)
        return { kind: 'removed' }
      default:
        return assertNever(request)
    }
  }

  /** Runs `make`. When it fails, or nobody waits for its answer any more, everything it made is removed. */
  async #making(
    id: FrozenId | CopyId,
    signal: AbortSignal,
    make: () => Promise<{ readonly answer: LabCopyAnswer; readonly keep: () => unknown }>,
  ): Promise<LabCopyAnswer> {
    try {
      const { answer, keep } = await make()
      signal.throwIfAborted()
      keep()
      return answer
    } catch (err) {
      try {
        await this.#shop.remove(made => made.owner === id)
      } catch (left) {
        // It stays in the journal: a `remove` of the lab, or the next start of the gate, tries again.
        this.#setup.log('left_behind', left)
      }
      throw err
    }
  }

  /** A lab need not be recorded any more to have its copies removed. */
  async #remove(what: LabCopyRemoval): Promise<void> {
    const copiesOf = (frozen: string): string[] =>
      [...this.#copies].filter(([, { from }]) => from === frozen).map(([id]) => id)
    let is: (made: Made) => boolean
    switch (what.kind) {
      case 'copy':
        is = made => made.owner === what.copy
        break
      case 'frozen': {
        const owners = new Set<string>([what.frozen, ...copiesOf(what.frozen)])
        is = made => owners.has(made.owner)
        break
      }
      case 'lab':
        is = made => made.lab === what.lab
        break
      default:
        return assertNever(what)
    }
    const owners = new Set(this.#journal.made.filter(is).map(made => made.owner as string))
    if (owners.size === 0 && what.kind === 'copy')
      throw new Refused('unknown_copy', 'The gate runs no copy under this id.')
    if (owners.size === 0 && what.kind === 'frozen')
      throw new Refused('unknown_frozen', 'The gate holds no frozen data under this id.')
    await this.#shop.remove(is)
    for (const owner of owners) {
      this.#frozen.delete(owner)
      this.#copies.delete(owner)
    }
  }
}
