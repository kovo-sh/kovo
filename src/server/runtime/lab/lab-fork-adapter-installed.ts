/**
 * Private copies of a lab `kovo lab boot` started (`layer: runtime`), made by the lab copy gate. The server holds none of
 * the engine's rights: it asks the gate for a copy, reaches the copy's app through the relay the gate names, and reads its
 * rows through the gate. Every copy is a fork like any other above {@link LabForkPort}.
 *
 *   - One {@link FrozenLab} is one freeze of the lab with its own fork pool (`lab-fork-pool.ts`), which keeps one booted
 *     copy ready, serves the checkouts in order and gives every copy back when its proof ends, fails or is cut off.
 *   - Start: read the original, freeze, read it again, make the first copy and compare its answers
 *     (`lab-copy-answers.ts`). Only then is the lab forkable. Whatever fails on the way leaves the run without copies, as
 *     without a gate, and its report says why ({@link LAB_COPIES_REFUSED}). The next proof asks again after what is of the moment:
 *     the app held a table back, or the gate took a request and gave no answer Kovo can read.
 *   - Every later copy is compared too, before anyone gets it.
 *   - A gate that restarted knows none of its copies any more. The next checkout freezes the lab again: another `S_0`,
 *     attested anew.
 *   - A run loses its copies for good when the gate ran out of its memory over the lab, which it says once it runs again and which
 *     the next try would meet too, or when the gate is gone and does not come back. From then on the run is one without copies:
 *     its lab is attested as one that has none, so new proofs begin on the lab itself. One that began on a copy does not: it
 *     would put facts of two states together (`prove-auto-fork.ts`). That is also why no other refusal says so: a copy that went
 *     wrong once says nothing of the next, and the live lab would take the writes a copy was there for.
 *   - End: the frozen data goes with everything made from it, then what an unanswered request may have left, unless another
 *     run uses the lab. What a server that died holds is written down, and the next one that starts has it removed
 *     (`lab-copy-ledger.ts`).
 */
import { textOf } from '../../core/ids/lab-ids.ts'
import { channel } from 'node:diagnostics_channel'
import { setTimeout as delay } from 'node:timers/promises'
import type {
  CopyId,
  FrozenId,
  LabCopyAnswer,
  LabCopyRefusal,
  LabCopyRequest,
  LabName,
} from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, isOk, ok, unwrapOrThrow, type Result } from '../../core/fx/result.ts'
import { independentBootOf } from '../../core/ports/fork-entropy.ts'
import type { ForkNeed } from '../../core/ports/fork-entropy.ts'
import { labCopyForkId } from '../../core/ports/universe-dial.ts'
import { resolveAndValidateHost } from '../../boundary/egress/gateway-address.ts'
import { keep } from '../../interlock/memory.ts'
import { closeForwarderBounded } from '../sandbox/container-supervisor-reaper.ts'
import { Copies, CopiesFailure, copiesOfRun, No, On } from './lab-copies-machine.ts'
import type { CopiesTools, RunCopies } from './lab-copies-machine.ts'
import { giveAllBack } from './lab-machine.ts'
import { differingRead, isComingUp, readAnswers } from './lab-copy-answers.ts'
import type { AppAddress, AppAnswers } from './lab-copy-answers.ts'
import { askLabCopyGate, labCopyGateError } from './lab-copy-gate-client.ts'
import type { LabCopyAnswerTo, LabCopyAsked, LabCopyGateFault } from './lab-copy-gate-client.ts'
import { LabCopyLedger } from './lab-copy-ledger.ts'
import { LabStandstill } from './lab-copy-standstill.ts'
import type { LabCopyReading } from './lab-copy-rows.ts'
import { LabCopySpool } from './lab-copy-spool.ts'
import type { LabForkOutcome, LabForkPort, LaunchedForkUniverse } from './lab-fork-coordinator.ts'
import { hold, openForkLifetime } from './lab-fork-lifetime.ts'
import { LabForkPool } from './lab-fork-pool.ts'
import type {
  ForkLease,
  ForkReapOutcome,
  ForkUnavailable,
  PoolLaunchOutcome,
  PoolPrewarmOutcome,
} from './lab-fork-pool-types.ts'
import { NO_LAB, noLabForkPort } from './lab-no-lab-fork-port.ts'
import { createLabCopyForwarder } from './lab-proxy-relay.ts'
import { forkRefusal, S0Ledger, unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding, S0Reading } from './lab-s0-forkability.ts'
import { untilAborted } from './until-aborted.ts'
import { attestCleanS0Heap } from './vm/vm-clone-gates.ts'

/** The setting that names the gate's address, which `docker-compose-copies.yml` gives the server. Unset or empty: no gate. */
export const LAB_COPY_GATE_ENV = 'KOVO_LAB_COPY_GATE_URL'

/** A lab `kovo lab boot` started, and the gate that copies it. */
export interface InstalledLab {
  /** The `http:` origin the server reaches the lab's app at. */
  readonly origin: string
  readonly lab: LabName
  readonly gate: string
  /** The paths whose answers a copy must repeat (`harmlessReadsOf`). */
  readonly reads: readonly string[]
}

/** One message each time a run is refused a copy, with the reason in plain words: `{ runId, reason }`. */
export const LAB_COPIES_REFUSED = 'lab.fork.copies_refused'
const copiesRefused = channel(LAB_COPIES_REFUSED)
/** One message per freeze, with how long the lab stood still for it: `{ runId, pausedMs, copiedBytes }`. */
export const LAB_COPIES_FROZEN = 'lab.fork.copies_frozen'
const copiesFrozen = channel(LAB_COPIES_FROZEN)
/** One message when a run that had copies lost them for good, and why: `{ runId, reason }`. Its later proofs are on the lab itself. */
export const LAB_COPIES_LOST = 'lab.fork.copies_lost'
const copiesLost = channel(LAB_COPIES_LOST)

type CopyLease = ForkLease<LaunchedForkUniverse>
type MadeCopy =
  | { readonly kind: 'made'; readonly lease: CopyLease }
  | { readonly kind: 'refused'; readonly reason: string }
  /** Of the moment, and no fact about the lab: the next try may get a copy. */
  | { readonly kind: 'not_now'; readonly reason: string }
/** The gate went away and did not come back in the time a copy has to start. */
type GateGone = Omit<LabCopyGateFault, 'kind'> & { readonly kind: 'gone' }
type Worked<A> = Promise<Result<A | LabCopyRefusal, LabCopyGateFault | GateGone>>

const NEVER = new AbortController().signal
/** Between two looks at an app that is not up yet. */
const ASK_AGAIN_MS = 100
const COPY_FAILED = 'fork_volume_clone_failed'
const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** One freeze of the lab for one run, and every copy made from it. */
class FrozenLab {
  /** The gate knows nothing of it any more. */
  lost = false
  /** Why the lab has no copies, once its start was refused. */
  refusal = ''
  readonly pool: LabForkPool<
    { readonly kind: 'ready' },
    { readonly id: string },
    LaunchedForkUniverse
  >
  readonly #at: InstalledLab
  readonly #runId: string
  readonly #appWaitMs: number
  /** Whether the run had copies before: then a refusal is a fault of the moment. */
  readonly #hadCopies: boolean
  readonly #onForkable: () => void
  readonly #ledger: LabCopyLedger
  readonly #stateDir: string
  #isForkable = false
  /** Why the run, which had copies, gets none any more; null while it may. */
  over: string | null = null
  #frozen: FrozenId | null = null
  /** The gate ran out of its memory over this lab: nothing more is asked of it but to remove. */
  #ranOut: Extract<LabCopyRefusal, { readonly kind: 'out_of_memory' }> | null = null
  #originals: readonly AppAnswers[] = []
  /** The copy the start compared, until a checkout or the end takes it. */
  #first: CopyLease | null = null
  readonly #running = new Set<CopyId>()
  #given = 0
  #givenBack = Promise.withResolvers<void>()

  constructor(
    runId: string,
    at: InstalledLab,
    appWaitMs: number,
    hadCopies: boolean,
    onForkable: () => void,
    ledger: LabCopyLedger,
    stateDir: string,
  ) {
    this.#stateDir = stateDir
    this.#runId = runId
    this.#at = at
    this.#appWaitMs = appWaitMs
    this.#hadCopies = hadCopies
    this.#onForkable = onForkable
    this.#ledger = ledger
    const key = { id: at.lab }
    const none = () => Promise.reject(new Error('lab copy: the server has no engine'))
    this.pool = new LabForkPool({
      label: 'lab copy',
      now: () => performance.now(),
      s0: new S0Ledger(),
      exec: { run: none, listSqliteFiles: none },
      originOf: () => at.origin,
      keyOf: () => key,
      start: (_runId, signal) => this.#start(signal),
      // The gate copies the lab's disks and names no container of it.
      survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
      gradeOf: () => 'independent_boot',
      // The gate makes one copy at a time and knows what memory is left. One copy is kept ready beside those in use.
      sizing: (_runId, _started, _key, _grade, { armed }) => ({
        ...{ depth: armed ? 1 : 0, wanted: 1, poolBytes: 0 },
        ...{ maxConcurrentBoots: 1, bootFits: true },
      }),
      launch: (_runId, _started, _key, _grade, signal) => this.#launch(signal),
      dropStarted: () => this.#drop(),
    })
  }

  /** `interim`: called when the gate has come to this request, and at what else it says before its answer. */
  #ask<K extends LabCopyRequest['kind']>(
    request: LabCopyRequest & { readonly kind: K },
    signal: AbortSignal,
    interim: () => void = () => {},
  ): LabCopyAsked<K> {
    return askLabCopyGate<K>(this.#at.gate, request, signal, interim)
  }

  /**
   * The answer to a request that has the gate work on the lab, sent by `ask`, which calls `begun` when the gate has come to it. When
   * the gate was lost over it, or has lost what an earlier one held, the gate that runs now is asked why. Once
   * the lab is frozen, so is one that did not answer at all: if it starts again within the time of every fork, it has the next answer.
   * `standstill` is the freeze's own; no other request pauses the lab.
   */
  async #worked<A extends LabCopyAnswer>(
    signal: AbortSignal,
    ask: (begun: () => void) => Promise<Result<A | LabCopyRefusal, LabCopyGateFault>>,
    standstill = new LabStandstill(this.#runId),
  ): Worked<A> {
    if (this.#ranOut !== null) return ok(this.#ranOut)
    let begun = false
    const asked = await ask(() => void (begun = true))
    if (isOk(asked)) {
      const { kind } = asked.value
      if (kind !== 'unknown_frozen' && kind !== 'unknown_copy') return asked
    } else
      switch (asked.error.kind) {
        case 'unreachable':
        case 'no_answer':
          standstill.gateAway()
          if (!begun && this.#frozen === null && !this.#hasCopies) return asked
          break
        case 'unreadable':
        case 'not_kept':
          return asked
        default:
          return assertNever(asked.error.kind)
      }
    if (this.over !== null) return asked
    const why = await this.#whyLost(signal)
    if (why === null) {
      if (isOk(asked)) return asked
      const over = { reason: standstill.endedOver, cause: labCopyGateError(asked.error) }
      const { reason, cause } = begun ? over : asked.error
      this.#losesAll(reason)
      return err({ kind: 'gone', reason, cause })
    }
    if (isErr(why)) return why
    standstill.gateBack()
    if (why.value.kind !== 'out_of_memory') return asked
    this.#ranOut = why.value
    this.#losesAll(why.value.reason)
    return ok(why.value)
  }

  get #hasCopies(): boolean {
    return this.#hadCopies || this.#isForkable
  }

  /** No copy of the lab comes any more. */
  #losesAll(reason: string): void {
    this.#refuse(reason)
    if (!this.#hasCopies || this.over !== null) return
    this.over = reason
    copiesLost.publish({ runId: this.#runId, reason })
  }

  /** What the gate says once it runs again, null when it does not in the time every fork has to come up. */
  async #whyLost(signal: AbortSignal): Promise<Awaited<LabCopyAsked<'lost'>> | null> {
    const bound = AbortSignal.any([signal, AbortSignal.timeout(this.#appWaitMs)])
    try {
      for (;;) {
        const answer = await this.#ask({ kind: 'lost', lab: this.#at.lab }, bound)
        if (isOk(answer)) return answer
        switch (answer.error.kind) {
          case 'unreachable':
          case 'no_answer':
            await delay(ASK_AGAIN_MS)
            break
          case 'unreadable':
          case 'not_kept':
            return answer
          default:
            return assertNever(answer.error.kind)
        }
      }
    } catch (err) {
      signal.throwIfAborted()
      if (bound.aborted) return null
      throw err
    }
  }

  #refuse(reason: string): string {
    copiesRefused.publish({ runId: this.#runId, reason })
    return reason
  }

  /** A step that failed. Its message is the reason the run hears; what lies under it goes to the log of the server. */
  #failed(err: unknown): MadeCopy {
    const reason = errDetail(err)
    if (err instanceof Error && err.cause !== undefined)
      console.warn(`[lab] no copy of ${this.#at.lab}: ${reason} Cause:`, err.cause)
    return { kind: 'refused', reason }
  }

  /** What a request without an answer says of the next try. A gate that froze the lab and is not reached has restarted since. */
  #unanswered(fault: LabCopyGateFault | GateGone): MadeCopy {
    const made = this.#failed(labCopyGateError(fault))
    switch (fault.kind) {
      case 'unreachable':
        return this.#frozen === null ? made : { kind: 'not_now', reason: fault.reason }
      case 'gone':
        return made
      case 'no_answer':
      case 'unreadable':
      case 'not_kept':
        return { kind: 'not_now', reason: fault.reason }
      default:
        return assertNever(fault)
    }
  }

  async #readOriginal(signal: AbortSignal): Promise<AppAnswers> {
    const { origin, reads } = this.#at
    const policy = { allowLocalLab: true, allowedOrigins: [origin], labTargetOrigin: () => true }
    const found = await untilAborted(resolveAndValidateHost(origin, policy), signal)
    if (isErr(found)) throw new Error(`Kovo did not ask the app of the lab. ${found.error.reason}`)
    const { url, hostname: host, addresses: all } = found.value
    const app = { host, addresses: all.map(a => a.address), port: Number(url.port || 80) }
    try {
      return await readAnswers(app, url.host, reads, signal)
    } catch (err) {
      signal.throwIfAborted()
      throw new Error(`The app of the lab gave Kovo no answer (${errDetail(err)}).`, { cause: err })
    }
  }

  /** `work`, given up once the app of a copy had the time every fork has to come up and answer, from `begins` on. */
  async #inTimeFrom<T>(
    signal: AbortSignal,
    work: (bound: AbortSignal, begins: () => void) => Promise<T>,
  ): Promise<T> {
    const over = new AbortController()
    let clock: NodeJS.Timeout | undefined
    const begins = (): void => void (clock ??= setTimeout(() => over.abort(), this.#appWaitMs))
    try {
      return await work(AbortSignal.any([signal, over.signal]), begins)
    } catch (err) {
      signal.throwIfAborted()
      if (!over.signal.aborted) throw err
      throw new Error('The app of a copy did not answer in the time a copy has to start.')
    } finally {
      clearTimeout(clock)
    }
  }

  /** {@link #inTimeFrom} for what is asked of the app itself: its time runs at once. */
  #inTime<T>(signal: AbortSignal, work: (bound: AbortSignal) => Promise<T>): Promise<T> {
    return this.#inTimeFrom(signal, (bound, begins) => {
      begins()
      return work(bound)
    })
  }

  // ---- Start ----

  async #start(signal: AbortSignal): Promise<{ readonly kind: 'ready' } | RefusedFinding> {
    let made: MadeCopy
    try {
      made = await this.#freeze(signal)
    } catch (err) {
      signal.throwIfAborted()
      made = this.#failed(err)
    }
    if (made.kind === 'made') {
      this.#first = made.lease
      this.#isForkable = true
      this.#onForkable()
      return { kind: 'ready' }
    }
    this.refusal = this.#refuse(made.reason)
    if (this.#hadCopies || made.kind === 'not_now') return unsettled(COPY_FAILED, this.refusal)
    this.lost = false // attested for good: no later freeze may say otherwise
    return NO_LAB
  }

  async #freeze(signal: AbortSignal): Promise<MadeCopy> {
    const before = await this.#readOriginal(signal)
    const asked = await this.#frozenBy(signal)
    if (isErr(asked)) return this.#unanswered(asked.error)
    const answer = asked.value
    if (answer.kind === 'data_locked') return { kind: 'not_now', reason: answer.reason }
    if (answer.kind !== 'frozen') return { kind: 'refused', reason: answer.reason }
    this.#frozen = answer.frozen
    this.#ledger.holds(this.#at.gate, answer.frozen)
    const { pausedMs, copiedBytes } = answer
    if (copiesFrozen.hasSubscribers)
      copiesFrozen.publish({ runId: this.#runId, pausedMs, copiedBytes })
    else
      console.warn(
        `[lab] ${this.#at.lab} stood still for ${pausedMs} ms while ${copiedBytes} bytes of its data were copied`,
      )
    if (answer.startsEmpty.length > 0)
      console.warn(
        `[lab] copies of ${this.#at.lab} start without what its app keeps only in memory, in ` +
          JSON.stringify(answer.startsEmpty),
      )
    if (answer.leftOut.length > 0)
      console.warn(
        `[lab] of the SQLite files of ${this.#at.lab}, Kovo takes these for no data of its app: ` +
          JSON.stringify(answer.leftOut),
      )
    if (answer.notChecked.length > 0)
      console.warn(
        `[lab] SQLite could not check these databases of ${this.#at.lab}, so nobody knows whether they are whole: ` +
          JSON.stringify(answer.notChecked),
      )
    this.#originals = [before, await this.#readOriginal(signal)]
    return this.#make(answer.frozen, signal)
  }

  /** The gate's answer to `freeze`, with what the run hears of the lab standing still. */
  async #frozenBy(signal: AbortSignal): Worked<LabCopyAnswerTo<'freeze'>> {
    const standstill = new LabStandstill(this.#runId)
    const ask = (begun: () => void) =>
      this.#ask({ kind: 'freeze', lab: this.#at.lab }, signal, () => {
        begun()
        standstill.interim()
      })
    try {
      return await this.#worked(signal, ask, standstill)
    } finally {
      standstill.over()
    }
  }

  // ---- Copies ----

  async #launch(signal: AbortSignal): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
    const first = this.#first
    this.#first = null
    if (first !== null) return { kind: 'launched', lease: first }
    if (this.#frozen === null) throw new Error('lab copy: nothing is frozen')
    let made: MadeCopy
    try {
      made = await this.#make(this.#frozen, signal)
    } catch (err) {
      signal.throwIfAborted()
      made = this.#failed(err)
    }
    if (made.kind === 'made') return { kind: 'launched', lease: made.lease }
    return forkRefusal(COPY_FAILED, this.#refuse(made.reason))
  }

  /**
   * The gate's answer to one `copy`. While memory or disk is short, a copy that is given back is another try. The gate may
   * be at work for somebody else first: that is not the app's time.
   */
  async #copied(frozen: FrozenId, signal: AbortSignal): Worked<LabCopyAnswerTo<'copy'>> {
    for (;;) {
      const [given, givenBack] = [this.#given, this.#givenBack.promise]
      const answer = await this.#worked(signal, begun =>
        this.#inTimeFrom(signal, (bound, begins) =>
          this.#ask({ kind: 'copy', frozen }, bound, () => {
            begun()
            begins()
          }),
        ),
      )
      if (isErr(answer)) return answer
      const { kind } = answer.value
      if (kind !== 'too_little_memory' && kind !== 'too_little_disk') return answer
      if (given === this.#given) {
        if (this.#running.size === 0) return answer
        await untilAborted(givenBack, signal)
      }
    }
  }

  /** One copy whose app answers as the original's. One that is refused is given back first. */
  async #make(frozen: FrozenId, signal: AbortSignal): Promise<MadeCopy> {
    const asked = await this.#copied(frozen, signal)
    if (isErr(asked)) return this.#unanswered(asked.error)
    const answer = asked.value
    if (answer.kind === 'unknown_frozen') this.lost = true
    if (answer.kind !== 'copied') return { kind: 'refused', reason: answer.reason }
    const { copy, reach } = answer
    this.#running.add(copy)
    const lifetime = openForkLifetime(labCopyForkId(copy), () => this.#giveBack(copy))
    try {
      const { server, port } = await createLabCopyForwarder(reach, signal)
      lifetime.onBeforeTeardown(async () => void (await closeForwarderBounded(server)))
      const app = { host: '127.0.0.1', addresses: ['127.0.0.1'], port }
      const differs = await this.#inTime(signal, bound => this.#differingRead(app, bound))
      if (differs === null) return { kind: 'made', lease: this.#leaseOf(copy, app, lifetime) }
      await lifetime.close()
      const [path = ''] = differs.split('?')
      const reason = `The app of a copy answered ${path} differently from the original.`
      return { kind: 'refused', reason }
    } catch (err) {
      await lifetime.close()
      throw err
    }
  }

  async #differingRead(copy: AppAddress, signal: AbortSignal): Promise<string | null> {
    const { origin, reads } = this.#at
    for (;;) {
      const answers = await readAnswers(copy, new URL(origin).host, reads, signal)
      if (differingRead(answers, this.#originals) === null) return null
      // What changes with the time of day may have stood still between the first two reads of the original.
      const now = await this.#readOriginal(signal)
      const differs = differingRead(answers, [...this.#originals, now])
      if (differs === null || !isComingUp(answers, now)) return differs
      await delay(ASK_AGAIN_MS, undefined, { signal })
    }
  }

  /** Every row the copy has now. They are on the disk until somebody closes them, and no longer than the copy lives. */
  async #read(
    copy: CopyId,
    lifetime: CopyLease['lifetime'],
    signal: AbortSignal,
  ): Promise<LabCopyReading> {
    const rows = await LabCopySpool.in(this.#stateDir)
    try {
      const ask = (begun: () => void) =>
        askLabCopyGate(this.#at.gate, { kind: 'read', copy }, signal, begun, rows)
      const answer = unwrapOrThrow(await this.#worked(signal, ask), labCopyGateError)
      if (answer.kind === 'unknown_copy') this.lost = true
      if (answer.kind !== 'rows') throw new Error(answer.reason)
      const close = (): Promise<void> => rows.close()
      lifetime.onBeforeTeardown(close)
      return { databases: rows.databases, everyDatabase: answer.everyDatabase, close }
    } catch (err) {
      await rows.close()
      throw err
    }
  }

  #leaseOf(copy: CopyId, app: AppAddress, lifetime: CopyLease['lifetime']): CopyLease {
    const forkId = labCopyForkId(copy)
    const { origin, reads } = this.#at
    const [first = '/'] = reads
    // The gate starts the containers of a copy once, for this copy alone, and none of them is ever started again.
    const containerName = `${textOf(forkId)}-app`
    const boot = { containerId: containerName, startedAt: 'once' }
    const entropy = independentBootOf({ engine: { kind: 'host' }, ...boot }, 'boot_only')
    const universe: LaunchedForkUniverse = {
      ...{ forkId, backend: 'gate_copy', origin: `http://${app.host}:${app.port}` },
      coldRestart: async () => Object.freeze({ kind: 'unsupported', reason: 'installed_copy' }),
      containerName,
      oobPeers: { kind: 'unattributed', reason: 'no_egress_sink' },
      fsSentinel: { kind: 'not_armed' },
      statementJournal: { kind: 'unavailable', reason: 'gate_copy_has_no_engine' },
      witness: { kind: 'unavailable', reason: 'no_lab' },
      sql: {
        kind: 'copy_rows',
        read: signal => this.#read(copy, lifetime, AbortSignal.any([signal, lifetime.signal])),
      },
      ...{ entropy, heap: attestCleanS0Heap({ kind: 'independent_boot', boot: entropy }) },
    }
    return {
      ...{ universe, lifetime },
      readmit: async () => ({ kind: 'admitted' }),
      vitality: async signal => {
        try {
          const { host } = new URL(origin)
          await this.#inTime(signal, bound => readAnswers(app, host, [first], bound))
          return { kind: 'alive' }
        } catch (err) {
          signal.throwIfAborted()
          return { kind: 'dead', container: universe.containerName, detail: errDetail(err) }
        }
      },
    }
  }

  // ---- End ----

  /** The gate's answer to a `remove`. One that does not run removes everything it made when it starts. */
  async #removed(
    what: Extract<LabCopyRequest, { kind: 'remove' }>['what'],
  ): Promise<Result<void, Error>> {
    const answer = await this.#ask({ kind: 'remove', what }, NEVER)
    if (isErr(answer))
      switch (answer.error.kind) {
        case 'unreachable':
        case 'no_answer':
          console.warn(
            `[lab] copies of ${this.#at.lab} are left to the next start of their gate. Cause:`,
            answer.error.cause,
          )
          return ok(undefined)
        case 'unreadable':
        case 'not_kept':
          return err(labCopyGateError(answer.error))
        default:
          return assertNever(answer.error.kind)
      }
    switch (answer.value.kind) {
      case 'removed':
      case 'unknown_copy':
      case 'unknown_frozen':
        return ok(undefined)
      default:
        return err(new Error(answer.value.reason))
    }
  }

  /** Whoever waits for this copy to go is heard either way: one that could not be removed is nothing to wait for. */
  async #giveBack(copy: CopyId): Promise<ForkReapOutcome> {
    try {
      const removed = await this.#removed({ kind: 'copy', copy })
      if (isOk(removed)) return { kind: 'gone', faults: [] }
      return { kind: 'retained', remaining: [textOf(labCopyForkId(copy))], errors: [removed.error] }
    } finally {
      this.#running.delete(copy)
      this.#given += 1
      this.#givenBack.resolve()
      this.#givenBack = Promise.withResolvers()
    }
  }

  async #drop(): Promise<void> {
    const first = this.#first
    this.#first = null
    if (first !== null) await first.lifetime.close()
    if (this.#frozen === null) return
    unwrapOrThrow(await this.#removed({ kind: 'frozen', frozen: this.#frozen }), error => error)
    this.#ledger.gone(this.#frozen)
    this.#frozen = null
  }

  /** Whatever requests of this lab without an answer left at the gate. */
  async sweep(): Promise<void> {
    unwrapOrThrow(await this.#removed({ kind: 'lab', lab: this.#at.lab }), error => error)
  }
}

/** What a run is attested that has no copies any more: the same as one that never had any. */
const WITHOUT_COPIES = noLabForkPort()

/** The copies of one run's lab: the freeze in use, and the teardown of those before it. */
class RunLabCopies implements RunCopies {
  readonly #runId: string
  readonly #at: InstalledLab
  readonly #appWaitMs: number
  readonly #ledger: LabCopyLedger
  readonly #stateDir: string
  readonly #ending = new Set<Promise<void>>()
  readonly #faults: unknown[] = []
  #now: FrozenLab
  #hadCopies = false
  /** What a prewarm keeps a copy ready for. */
  #standby: AbortSignal = AbortSignal.abort()

  constructor(
    runId: string,
    at: InstalledLab,
    appWaitMs: number,
    ledger: LabCopyLedger,
    stateDir: string,
  ) {
    this.#stateDir = stateDir
    this.#runId = runId
    this.#at = at
    this.#appWaitMs = appWaitMs
    this.#ledger = ledger
    this.#now = this.#fresh()
  }

  get lab(): string {
    return `${this.#at.gate} ${this.#at.lab}`
  }

  #fresh(): FrozenLab {
    const onForkable = (): void => void (this.#hadCopies = true)
    return new FrozenLab(
      ...([this.#runId, this.#at, this.#appWaitMs] as const),
      ...([this.#hadCopies, onForkable, this.#ledger, this.#stateDir] as const),
    )
  }

  /** The freeze to ask now: a new one once the gate forgot the last. */
  #current(): FrozenLab {
    const last = this.#now
    if (!last.lost || last.over !== null) return last
    const ended = last.pool.disposeRun(this.#runId)
    hold(
      this.#ending,
      ended.catch((err: unknown) => void this.#faults.push(err)),
    )
    this.#now = this.#fresh()
    // Whoever asked starts it; a prewarm that fails is answered by the next checkout.
    if (!this.#standby.aborted)
      this.#now.pool.prewarm(this.#runId, this.#standby).catch(() => undefined)
    return this.#now
  }

  async forkability(signal: AbortSignal): Promise<S0Reading> {
    const at = this.#current()
    const reading = at.over === null ? await at.pool.forkability(this.#runId, signal) : null
    return reading !== null && at.over === null ? reading : WITHOUT_COPIES.forkability(signal)
  }

  async fork<N extends ForkNeed>(signal: AbortSignal, need: N): Promise<LabForkOutcome<N>> {
    if (need.kind === 'cold_restart_container')
      return forkRefusal(
        'fork_engine_locality_unattested',
        'The installed-copy gate owns the app container lifecycle.',
      )
    const at = this.#current()
    if (at.over !== null) return forkRefusal(NO_LAB.reason, at.over)
    const out = await at.pool.fork(this.#runId, signal, need)
    return out.kind === 'unavailable' ? this.#explained(at, out) : out
  }

  async prewarm(signal: AbortSignal): Promise<PoolPrewarmOutcome> {
    this.#standby = signal
    const at = this.#current()
    if (at.over !== null) return forkRefusal(NO_LAB.reason, at.over)
    const out = await at.pool.prewarm(this.#runId, signal)
    return out.kind === 'unavailable' ? this.#explained(at, out) : out
  }

  /** A refusal with its cause. A checkout that a forgotten freeze cut off may be asked again: its successor answers. */
  #explained(at: FrozenLab, refusal: ForkUnavailable): ForkUnavailable {
    if (at.over !== null) return forkRefusal(NO_LAB.reason, at.over)
    if (at.lost) return forkRefusal(COPY_FAILED, 'The gate restarted: the lab is frozen again.')
    if (refusal.reason !== NO_LAB.reason) return refusal
    // Said again: the first time may have been before anyone wrote the run's report.
    copiesRefused.publish({ runId: this.#runId, reason: at.refusal })
    return forkRefusal(refusal.reason, at.refusal)
  }

  async giveBack(): Promise<readonly unknown[]> {
    const [end] = await Promise.allSettled([this.#now.pool.disposeRun(this.#runId)])
    while (this.#ending.size > 0) await Promise.all([...this.#ending])
    return [...this.#faults.splice(0), ...(end.status === 'rejected' ? [end.reason] : [])]
  }

  sweep(): Promise<void> {
    return this.#now.sweep()
  }
}

/** The copies of every run on an installed lab. */
export class InstalledLabCopies {
  /** How long the app of a copy may take to answer: the ceiling every fork's health wait has. */
  readonly #appWaitMs: number
  readonly #ledger: LabCopyLedger
  readonly #stateDir: string
  readonly #runs = keep(copiesOfRun, {
    born: Copies.None(),
    together: () => {},
    tools: { leave: (...left) => this.#leave(...left) } satisfies CopiesTools,
    crashed: (runId, error) => {
      console.error(`[lab] run ${runId}: a bug in giving back its private copies`, error)
    },
  })

  /** `stateDir`: where the server writes down what it holds at a gate, and has the rows of a copy while a proof asks for them. */
  constructor(appWaitMs: number, stateDir: string) {
    this.#stateDir = stateDir
    this.#appWaitMs = appWaitMs
    this.#ledger = new LabCopyLedger(stateDir)
  }

  /** The run's port on `at`. Nothing is asked of the gate before the port is used, and nothing while the copies are removed. */
  portFor(runId: string, at: InstalledLab): LabForkPort {
    const refused = forkRefusal('run_disposed', No.Ending)
    return {
      forkability: async signal =>
        this.#use(runId, at)?.forkability(signal) ?? unsettled(refused.reason, No.Ending),
      fork: async (signal, need) => this.#use(runId, at)?.fork(signal, need) ?? refused,
      prewarm: async signal => this.#use(runId, at)?.prewarm(signal) ?? refused,
    }
  }

  /** The run's copies, which it has from its first use on; none while they are removed. */
  #use(runId: string, at: InstalledLab): RunCopies | undefined {
    const now = this.#runs.read(runId)
    if (now.kind === 'Serving') return now.copies
    const copies = new RunLabCopies(runId, at, this.#appWaitMs, this.#ledger, this.#stateDir)
    const used = this.#runs.send(runId, On.Use({ copies }))
    return isOk(used) && used.value.kind === 'Serving' ? used.value.copies : undefined
  }

  /** Nothing of the lab may be left at the gate, unless another run has copies of it. */
  async #leave(
    runId: string,
    copies: RunCopies,
    faults: readonly unknown[],
  ): ReturnType<CopiesTools['leave']> {
    const isShared = this.#runs.known().some(id => {
      const other = this.#runs.read(id)
      const hasCopies = other.kind === 'Serving' || other.kind === 'Ending'
      return id !== runId && hasCopies && other.copies.lab === copies.lab
    })
    const swept = await giveAllBack(isShared ? [] : [() => copies.sweep()])
    const errors = isErr(swept) ? [...faults, swept.error.error] : faults
    if (errors.length === 0) return ok(undefined)
    const text = `lab copies of run ${runId} were not all given back`
    return err(CopiesFailure.NotGivenBack({ error: new AggregateError(errors, text) }))
  }

  async disposeRun(runId: string): Promise<void> {
    unwrapOrThrow(this.#runs.send(runId, On.End()), no => new Error(no))
    const end = await this.#runs.until(runId, s => s.kind !== 'Ending' && s.kind !== 'Leaving')
    if (end.kind === 'Left') throw end.failure.error
  }

  async disposeAll(): Promise<void> {
    const runs = this.#runs.known()
    const settled = await Promise.allSettled(runs.map(id => this.disposeRun(id)))
    const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
    if (failures.length > 0) throw new AggregateError(failures, 'lab copies: disposeAll failed')
  }
}
