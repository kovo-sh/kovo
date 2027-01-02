/**
 * The lab copy gate (`layer: runtime`): the one program that turns a request of Kovo's server into calls to the engine.
 * It answers the requests of `src/domain/lab-copies.ts`, one after the other, and trusts neither the server nor anything a
 * lab says.
 *
 * What a copy needs is kept in memory only, since it holds the lab's settings. So a gate that starts lets go on what an
 * earlier one left paused, removes all that one made, and knows no frozen data and no copy. Whether that one ran out of its
 * memory is in the journal, for the caller who got no answer (`watch.ts`).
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
  LabName,
} from '../../../domain/lab-copies.ts'
import { LAB_COPY_GATE_MEMORY_BYTES } from '../../core/budgets/run-safety-budgets-lab.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { readCopy, startCopy } from './copy.ts'
import type { Copy, CopySetup } from './copy.ts'
import { Engine } from './engine.ts'
import { freeze } from './freeze.ts'
import type { Frozen } from './freeze.ts'
import { Journal } from './journal.ts'
import type { Made } from './journal.ts'
import { containersOf, recordedLab, recordedLabs } from './lab-record.ts'
import { refused } from './refusal.ts'
import type { Refused, Undone } from './refusal.ts'
import type { Send } from './row-sums.ts'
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

const NEWLINE = 0x0a

/** The requests that take turns. */
type LabCopyWork = Exclude<LabCopyRequest, { readonly kind: 'lost' }>

export class LabCopyGate {
  readonly #setup: GateSetup
  readonly #journal: Journal
  readonly #shop: Workshop
  readonly #frozen = new Map<string, Frozen>()
  /** Each copy with the frozen data it was started from. */
  readonly #copies = new Map<string, { readonly copy: Copy; readonly from: FrozenId }>()
  /** The lab an earlier gate was at work on when it ran out of its memory, until this one freezes that lab. */
  #ranOutOn: LabName | null = null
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
      const { work: left } = this.#journal
      if (left?.end === 'out_of_memory') this.#ranOutOn = left.lab
      this.#journal.idle()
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
   * The answer to one request body, as JSON. Requests take turns: `interim` is called when this one has its turn, and
   * for a freeze also when the lab begins to stand still and when it goes on. `signal` fires when nobody waits for it
   * any more. What goes before the answer, the rows of a copy, is given to `send` within the turn: a gate that runs out
   * of memory over it was at work on this lab, and not on the next.
   */
  answer(body: string, signal: AbortSignal, interim: () => void, send: Send): Promise<Buffer> {
    const written = (answer: LabCopyAnswer): Buffer => Buffer.from(JSON.stringify(answer))
    const read = readLabCopyRequest(body)
    if (read.kind === 'malformed_request') return Promise.resolve(written(read))
    if (read.request.kind === 'lost')
      return Promise.resolve(written(this.#becameOf(read.request.lab)))
    const { request } = read
    const either = AbortSignal.any([signal, this.#stopping.signal])
    let isCut = false
    const sending: Send = async piece => {
      if (piece.length > 0) isCut = piece.at(-1) !== NEWLINE
      await send(piece)
    }
    const says = (): void => {
      if (!either.aborted) interim()
    }
    const mine = this.#turn.then(async () => {
      says()
      try {
        const answer = written(await this.#answered(request, either, sending, says))
        // A refusal may come in the middle of a row. It still has a line of its own.
        return isCut ? Buffer.concat([Buffer.of(NEWLINE), answer]) : answer
      } finally {
        this.#journal.idle()
      }
    })
    this.#turn = mine.catch(() => {})
    return mine
  }

  #becameOf(lab: LabName): LabCopyAnswer {
    if (this.#ranOutOn !== lab) return { kind: 'not_known' }
    const reason =
      'The helper that makes private copies of a lab ran out of its memory ' +
      `(${LAB_COPY_GATE_MEMORY_BYTES / 2 ** 20} MB) while it worked on this lab.`
    return { kind: 'out_of_memory', reason }
  }

  /** Whether `frozen` is of the containers its lab has now. The same name may be another app's by now. */
  #isOfToday({ recorded }: Frozen): Result<boolean, Refused> {
    return mapResult(recordedLab(this.#setup.recordFile, recorded.lab), now =>
      isDeepStrictEqual(now, recorded),
    )
  }

  async #answered(
    request: LabCopyWork,
    signal: AbortSignal,
    send: Send,
    interim: () => void,
  ): Promise<LabCopyAnswer> {
    const failed = (cause: unknown): LabCopyAnswer => {
      this.#setup.log('request_failed', cause)
      return {
        kind: 'engine_error',
        reason:
          'The container engine did not do a step of this request. The log of the gate has the cause.',
      }
    }
    try {
      signal.throwIfAborted()
      const done = await this.#do(request, signal, send, interim)
      if (!isErr(done)) return done.value
      switch (done.error.kind) {
        case 'refused':
          return done.error.refusal
        case 'said_no':
        case 'missing':
        case 'unanswered':
          return failed(done.error.said)
        default:
          return assertNever(done.error)
      }
    } catch (err) {
      return failed(err)
    }
  }

  async #do(
    request: LabCopyWork,
    signal: AbortSignal,
    send: Send,
    interim: () => void,
  ): Promise<Result<LabCopyAnswer, Undone>> {
    const { recordFile } = this.#setup
    switch (request.kind) {
      case 'freeze': {
        const id = newId(isFrozenId)
        const found = recordedLab(recordFile, request.lab)
        if (isErr(found)) return found
        const lab = found.value
        if (this.#ranOutOn === lab.lab) this.#ranOutOn = null
        this.#journal.working(lab.lab)
        return this.#making(id, signal, async () => {
          const made = await freeze(this.#shop, lab, id, this.#setup, signal, interim)
          return mapResult(made, ({ frozen, answer }) => ({
            ...{ answer, keep: () => this.#frozen.set(id, frozen) },
          }))
        })
      }
      case 'copy': {
        const id = newId(isCopyId)
        const frozen = this.#frozen.get(request.frozen)
        if (frozen === undefined)
          return refused('unknown_frozen', 'The gate holds no frozen data under this id.')
        const isOfToday = this.#isOfToday(frozen)
        if (isErr(isOfToday)) return isOfToday
        if (!isOfToday.value)
          return refused('unknown_frozen', 'The lab was started anew since its data was frozen.')
        this.#journal.working(frozen.recorded.lab)
        return this.#making(id, signal, async () => {
          const made = await startCopy(this.#shop, this.#setup, frozen, id, signal)
          return mapResult(made, ({ copy, answer }) => ({
            ...{ answer, keep: () => this.#copies.set(id, { copy, from: request.frozen }) },
          }))
        })
      }
      case 'read': {
        const known = this.#copies.get(request.copy)
        const from = this.#frozen.get(known?.from ?? '')
        if (known === undefined || from === undefined)
          return refused('unknown_copy', 'The gate runs no copy under this id.')
        const isOfToday = this.#isOfToday(from)
        if (isErr(isOfToday)) return isOfToday
        if (!isOfToday.value)
          return refused('unknown_copy', 'The lab was started anew since this copy was made.')
        this.#journal.working(from.recorded.lab)
        return readCopy(this.#shop, known.copy, send, signal)
      }
      case 'remove':
        return this.#remove(request.what)
      default:
        return assertNever(request)
    }
  }

  /** Runs `make`. When it fails, or nobody waits for its answer any more, everything it made is removed. */
  async #making(
    id: FrozenId | CopyId,
    signal: AbortSignal,
    make: () => Promise<
      Result<{ readonly answer: LabCopyAnswer; readonly keep: () => unknown }, Undone>
    >,
  ): Promise<Result<LabCopyAnswer, Undone>> {
    let isKept = false
    try {
      const made = await make()
      if (isErr(made)) return made
      signal.throwIfAborted()
      made.value.keep()
      isKept = true
      return ok(made.value.answer)
    } finally {
      if (!isKept)
        try {
          await this.#shop.remove(made => made.owner === id)
        } catch (left) {
          // It stays in the journal: a `remove` of the lab, or the next start of the gate, tries again.
          this.#setup.log('left_behind', left)
        }
    }
  }

  /** A lab need not be recorded any more to have its copies removed. */
  async #remove(what: LabCopyRemoval): Promise<Result<LabCopyAnswer, Undone>> {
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
      return refused('unknown_copy', 'The gate runs no copy under this id.')
    if (owners.size === 0 && what.kind === 'frozen')
      return refused('unknown_frozen', 'The gate holds no frozen data under this id.')
    await this.#shop.remove(is)
    for (const owner of owners) {
      this.#frozen.delete(owner)
      this.#copies.delete(owner)
    }
    return ok({ kind: 'removed' })
  }
}
