/**
 * merge-train-speculative-pipeline: deterministic speculative pipelined merge-train state machine
 * (THROUGHPUT-10X-LAYER2 b).
 *
 * While `Batch N` gates on node A, `Batch N+1` is merged speculatively onto `Batch N`'s candidate tree and starts
 * gating on node B. The machine is pure bookkeeping: the executor (merge daemon) feeds it events and performs the
 * actions it returns (`build_and_gate`, `land`, `discard`, `settled`). In-flight batches form one linear chain:
 * `chain[0]` is built on the train's view of `origin/main`, and every later entry is built on its predecessor's
 * candidate tip.
 *
 * Soundness invariants (ZERO speculative risk):
 *   - A batch lands ONLY when its gate passed AND the exact base it was built and gated on equals the train's current
 *     `origin/main`; the `land` action is a compare-and-swap fast-forward `from` that base `to` the gated tip. A
 *     speculative child therefore lands only after its parent landed (origin === parent tip === child base).
 *   - A red gate (merge conflict or failing check) settles `failed` only once the batch is the chain head on
 *     `origin/main`; a speculative child's failure is held until its parents land (if a parent fails instead, the
 *     child was judged on a tree that never landed and is re-queued for a fair retry).
 *   - When a batch fails, its land is rejected, or `origin/main` is observed at an
 *     unexpected SHA, every in-flight batch whose base chain no longer starts at `origin/main` is discarded (its
 *     gate cancelled, its candidate dropped) and re-queued at the FRONT of the queue in its original order, so it
 *     is rebuilt on the actual `origin/main`. A failed batch itself settles as failed; a rejected land is re-queued.
 *   - Only batches whose file sets are mutually disjoint from every in-flight chain batch are pipelined; an
 *     overlapping queue head waits (strict FIFO, no reordering) until the chain drains.
 *   - Every gate attempt carries a monotonically increasing `attempt`; executor events naming a discarded attempt
 *     are reported as `ignored_stale` and never change state. An event that contradicts a live attempt's phase is a
 *     protocol violation and throws.
 * Settled batches leave the machine (reported once via `settled`), so state is bounded by queue + chain + nodes.
 */

export interface TrainBatch {
  readonly id: string
  readonly branches: readonly string[]
  /** Repo-relative paths the batch changes; pipelining requires disjointness from every in-flight batch. */
  readonly files: readonly string[]
}

/** `failed`: a speculative batch's red gate, held until its parent lands (then settled) or is discarded (re-queued). */
export type InFlightPhase = 'building' | 'gating' | 'passed' | 'landing' | 'failed'

export interface InFlightBatch {
  readonly batch: TrainBatch
  readonly attempt: number
  /** Gate node while building / gating; null once the gate finished. */
  readonly node: string | null
  /** The SHA the candidate was merged onto (origin/main for chain[0], the parent's tip when speculative). */
  readonly base: string
  /** Speculative parent batch id, or null when built directly on origin/main. */
  readonly parent: string | null
  readonly phase: InFlightPhase
  /** Candidate merged tip; null until `candidate_built`. */
  readonly tip: string | null
  /** Gate failure reason while phase is `failed`; null otherwise. */
  readonly failure: string | null
}

export type TrainEvent =
  | { readonly type: 'enqueue'; readonly batch: TrainBatch }
  | {
      readonly type: 'candidate_built'
      readonly batchId: string
      readonly attempt: number
      readonly tip: string
    }
  | { readonly type: 'gate_passed'; readonly batchId: string; readonly attempt: number }
  | {
      readonly type: 'gate_failed'
      readonly batchId: string
      readonly attempt: number
      readonly reason: string
    }
  | {
      readonly type: 'land_result'
      readonly batchId: string
      readonly attempt: number
      readonly outcome: 'landed'
    }
  | {
      readonly type: 'land_result'
      readonly batchId: string
      readonly attempt: number
      readonly outcome: 'rejected'
      /** origin/main as observed by the failed compare-and-swap. */
      readonly origin: string
    }
  | { readonly type: 'origin_observed'; readonly origin: string }

export type DiscardReason = 'parent_failed' | 'origin_moved' | 'land_rejected'

export type TrainAction =
  | {
      readonly type: 'build_and_gate'
      readonly batchId: string
      readonly attempt: number
      readonly node: string
      readonly base: string
      readonly speculativeParent: string | null
      readonly branches: readonly string[]
    }
  | {
      readonly type: 'land'
      readonly batchId: string
      readonly attempt: number
      readonly from: string
      readonly to: string
    }
  | {
      readonly type: 'discard'
      readonly batchId: string
      readonly attempt: number
      /** Node whose in-flight gate must be cancelled, or null when the gate had already finished. */
      readonly node: string | null
      readonly reason: DiscardReason
    }
  | {
      readonly type: 'settled'
      readonly batchId: string
      readonly outcome: 'landed'
      readonly tip: string
      readonly speculative: boolean
    }
  | {
      readonly type: 'settled'
      readonly batchId: string
      readonly outcome: 'failed'
      readonly reason: string
    }
  | {
      readonly type: 'ignored_stale'
      readonly batchId: string
      readonly attempt: number
      readonly event: TrainEvent['type']
    }

export interface TrainSnapshot {
  readonly origin: string
  readonly queue: readonly TrainBatch[]
  readonly chain: readonly InFlightBatch[]
  readonly freeNodes: readonly string[]
}

type Mutable<T> = { -readonly [K in keyof T]: T[K] }
type Entry = Mutable<InFlightBatch> & { readonly speculative: boolean }

export class SpeculativeMergeTrain {
  readonly #nodes: readonly string[]
  readonly #busy = new Set<string>()
  #origin: string
  #queue: TrainBatch[] = []
  #chain: Entry[] = []
  #attempts = 0

  constructor(opts: { readonly nodes: readonly string[]; readonly origin: string }) {
    if (opts.nodes.length === 0)
      throw new RangeError('merge-train-pipeline: at least one gate node is required')
    if (new Set(opts.nodes).size !== opts.nodes.length)
      throw new RangeError(`merge-train-pipeline: duplicate gate node in ${opts.nodes.join(',')}`)
    if (!opts.origin) throw new TypeError('merge-train-pipeline: origin SHA is required')
    this.#nodes = [...opts.nodes]
    this.#origin = opts.origin
  }

  snapshot(): TrainSnapshot {
    return {
      origin: this.#origin,
      queue: [...this.#queue],
      chain: this.#chain.map(({ speculative: _s, ...e }) => ({ ...e })),
      freeNodes: this.#nodes.filter(n => !this.#busy.has(n)),
    }
  }

  /** Apply one executor event; returns the actions the executor must perform, in order. */
  dispatch(event: TrainEvent): TrainAction[] {
    const actions: TrainAction[] = []
    switch (event.type) {
      case 'enqueue':
        this.#enqueue(event.batch)
        break
      case 'origin_observed':
        this.#observeOrigin(event.origin, actions)
        break
      case 'candidate_built':
      case 'gate_passed':
      case 'gate_failed':
      case 'land_result': {
        const idx = this.#chain.findIndex(e => e.batch.id === event.batchId)
        const entry = this.#chain[idx]
        if (!entry || entry.attempt !== event.attempt) {
          actions.push({
            type: 'ignored_stale',
            batchId: event.batchId,
            attempt: event.attempt,
            event: event.type,
          })
          return actions
        }
        this.#onAttemptEvent(idx, entry, event, actions)
        break
      }
      default:
        assertNever(event)
    }
    this.#schedule(actions)
    return actions
  }

  #enqueue(batch: TrainBatch): void {
    if (!batch.id) throw new TypeError('merge-train-pipeline: batch id is required')
    const live =
      this.#queue.some(b => b.id === batch.id) || this.#chain.some(e => e.batch.id === batch.id)
    if (live)
      throw new Error(`merge-train-pipeline: batch ${batch.id} is already queued or in flight`)
    this.#queue.push(batch)
  }

  #onAttemptEvent(
    idx: number,
    entry: Entry,
    event: Exclude<TrainEvent, { type: 'enqueue' | 'origin_observed' }>,
    actions: TrainAction[],
  ): void {
    const expect = (phases: readonly InFlightPhase[]): void => {
      if (!phases.includes(entry.phase))
        throw new Error(
          `merge-train-pipeline: ${event.type} for ${entry.batch.id}#${entry.attempt} in phase ${entry.phase}`,
        )
    }
    switch (event.type) {
      case 'candidate_built':
        expect(['building'])
        entry.phase = 'gating'
        entry.tip = event.tip
        return
      case 'gate_passed':
        expect(['gating'])
        entry.phase = 'passed'
        this.#freeNode(entry)
        return
      case 'gate_failed':
        expect(['building', 'gating'])
        this.#freeNode(entry)
        // Children were built on this red tree: never land-able, rebuild them on whatever lands instead.
        this.#discardFrom(idx + 1, 'parent_failed', actions)
        // A speculative failure is held: its tree carried unlanded parents, so it only settles once they land.
        entry.phase = 'failed'
        entry.failure = event.reason
        return
      case 'land_result':
        expect(['landing'])
        if (idx !== 0)
          throw new Error(`merge-train-pipeline: ${entry.batch.id} landed out of chain order`)
        if (event.outcome === 'landed') {
          if (entry.tip === null)
            throw new Error(`merge-train-pipeline: ${entry.batch.id} landed without a tip`)
          this.#origin = entry.tip
          this.#chain.shift()
          actions.push({
            type: 'settled',
            batchId: entry.batch.id,
            outcome: 'landed',
            tip: this.#origin,
            speculative: entry.speculative,
          })
          return
        }
        this.#origin = event.origin
        this.#discardFrom(0, 'land_rejected', actions)
        return
      default:
        assertNever(event)
    }
  }

  #observeOrigin(origin: string, actions: TrainAction[]): void {
    if (origin === this.#origin) return
    // A land in flight is resolved only by its own CAS result (it may be the very move observed here).
    if (this.#chain[0]?.phase === 'landing') return
    this.#origin = origin
    this.#discardFrom(0, 'origin_moved', actions)
  }

  /** Discard chain[from..] (cancel gates, drop candidates) and re-queue them at the queue front in order. */
  #discardFrom(from: number, reason: DiscardReason, actions: TrainAction[]): void {
    const dropped = this.#chain.splice(from)
    for (const e of dropped) {
      actions.push({
        type: 'discard',
        batchId: e.batch.id,
        attempt: e.attempt,
        node: e.node,
        reason,
      })
      this.#freeNode(e)
    }
    this.#queue.unshift(...dropped.map(e => e.batch))
  }

  #freeNode(entry: Entry): void {
    if (entry.node !== null) this.#busy.delete(entry.node)
    entry.node = null
  }

  #schedule(actions: TrainAction[]): void {
    for (let head = this.#chain[0]; head && head.base === this.#origin; head = this.#chain[0]) {
      if (head.phase === 'failed') {
        this.#chain.shift()
        actions.push({
          type: 'settled',
          batchId: head.batch.id,
          outcome: 'failed',
          reason: head.failure ?? 'gate failed',
        })
        continue
      }
      if (head.phase === 'passed' && head.tip !== null) {
        head.phase = 'landing'
        actions.push({
          type: 'land',
          batchId: head.batch.id,
          attempt: head.attempt,
          from: head.base,
          to: head.tip,
        })
      }
      break
    }
    for (;;) {
      const next = this.#queue[0]
      const node = this.#nodes.find(n => !this.#busy.has(n))
      if (!next || node === undefined) return
      const last = this.#chain.at(-1)
      let base = this.#origin
      if (last) {
        // Speculate only onto a built, not-red parent tree, and only with a file set disjoint from the chain.
        if (last.tip === null || last.phase === 'failed' || !this.#disjointFromChain(next)) return
        base = last.tip
      }
      this.#queue.shift()
      this.#busy.add(node)
      this.#attempts += 1
      const entry: Entry = {
        batch: next,
        attempt: this.#attempts,
        node,
        base,
        parent: last ? last.batch.id : null,
        phase: 'building',
        tip: null,
        failure: null,
        speculative: last !== undefined,
      }
      this.#chain.push(entry)
      actions.push({
        type: 'build_and_gate',
        batchId: next.id,
        attempt: entry.attempt,
        node,
        base: entry.base,
        speculativeParent: entry.parent,
        branches: next.branches,
      })
    }
  }

  #disjointFromChain(batch: TrainBatch): boolean {
    const inFlight = new Set(this.#chain.flatMap(e => e.batch.files))
    return batch.files.every(f => !inFlight.has(f))
  }
}

function assertNever(x: never): never {
  throw new Error(`merge-train-pipeline: unhandled ${JSON.stringify(x)}`)
}
