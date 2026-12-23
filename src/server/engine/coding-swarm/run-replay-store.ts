/**
 * The run-wide replay store `kovo-run --prove ... --from <id>` reads: every explore round's script and the `kovo.state`
 * it left, keyed `<worker>:r<N>` (`w1:r3`). One store per run ledger, so any worker replays any worker's round with that
 * round's own script AND state, also after the round's workspace is gone. A bare `r<N>` is the caller's own round.
 */

/** The `kovo.state` one explore round left: unread while it runs; an unreadable state fails its replay closed. */
export type ReplayState =
  | { readonly kind: 'running' }
  | { readonly kind: 'settled'; readonly snapshot: Readonly<Record<string, unknown>> }
  | { readonly kind: 'unreadable'; readonly error: unknown }

export interface ReplayRound {
  readonly script: string
  readonly state: ReplayState
}

/** The store as one worker addresses it: its own rounds as `r<N>`, a peer's as `<worker>:r<N>`. */
export interface ReplayView {
  get(from: string): ReplayRound | undefined
  /** Every replayable id: the worker's own rounds first, then its peers', each in round order. */
  ids(): string[]
}

export class RunReplayStore {
  private readonly workers = new Map<string, Map<string, ReplayRound>>()

  /** Record a round's script before it runs. */
  begin(workerId: string, roundId: string, script: string): void {
    const rounds = this.workers.get(workerId) ?? new Map<string, ReplayRound>()
    this.workers.set(workerId, rounds.set(roundId, { script, state: { kind: 'running' } }))
  }

  /** Freeze the state a finished (or host-errored) round left; never throws: the round already ran. */
  settle(
    workerId: string,
    roundId: string,
    readState: () => Readonly<Record<string, unknown>>,
  ): void {
    const rounds = this.workers.get(workerId)
    const round = rounds?.get(roundId)
    if (rounds === undefined || round === undefined) return
    let state: ReplayState
    try {
      state = { kind: 'settled', snapshot: readState() }
    } catch (err) {
      state = { kind: 'unreadable', error: err }
    }
    rounds.set(roundId, { script: round.script, state })
  }

  /** One worker's own round ids (`r<N>`), in round order. */
  roundIdsOf(workerId: string): string[] {
    return [...(this.workers.get(workerId)?.keys() ?? [])]
  }

  viewOf(workerId: string): ReplayView {
    return {
      get: from => {
        const at = from.indexOf(':')
        const owner = at < 0 ? workerId : from.slice(0, at)
        return this.workers.get(owner)?.get(from.slice(at + 1))
      },
      ids: () => [
        ...this.roundIdsOf(workerId),
        ...[...this.workers.keys()]
          .filter(w => w !== workerId)
          .flatMap(w => this.roundIdsOf(w).map(id => `${w}:${id}`)),
      ],
    }
  }
}
