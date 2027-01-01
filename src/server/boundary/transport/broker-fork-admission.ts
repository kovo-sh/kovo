/**
 * Whose pacing, 429 cooldown and breaker state admits a broker hop. A lab fork is its own process, so a fork hop uses
 * its fork's own lane (`quiesceLaneOf`, the same lane its quiesce barrier uses): one fork's burst, rate limit or crash
 * never defers a sibling fork or the live target. Every other hop, a redirect that left the fork included, stays on its
 * origin's shared state. Only the state is per lane: refusals, audits and load events keep naming the canonical origin.
 */
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { quiesceLaneOf } from './broker-origin-quiesce.ts'

interface LaneOwner {
  readonly runKey: string
  readonly forkId: string
}

export class ForkAdmissionLanes {
  readonly #owners = new Map<string, LaneOwner>()
  readonly #dropState: (lane: string, runKey: string) => void

  /** `dropState` forgets all admission state held for a lane; `runKey` is the run that last owned it. */
  constructor(dropState: (lane: string, runKey: string) => void) {
    this.#dropState = dropState
  }

  /** The lane of one hop. A forwarder port a new fork (or run) took over starts clean, never on its last owner's state. */
  laneOf(
    runKey: string,
    hop: { readonly origin: string; readonly forkDial: RuntimeForkDial | null },
  ): string {
    const lane = quiesceLaneOf(hop)
    if (hop.forkDial === null || lane === hop.origin) return lane
    const { forkId } = hop.forkDial
    const owner = this.#owners.get(lane)
    if (owner?.forkId === forkId && owner.runKey === runKey) return lane
    if (owner !== undefined) this.#dropState(lane, owner.runKey)
    this.#owners.set(lane, { runKey, forkId })
    return lane
  }

  disposeRun(runKey: string): void {
    for (const [lane, owner] of this.#owners) {
      if (owner.runKey !== runKey) continue
      this.#owners.delete(lane)
      this.#dropState(lane, runKey)
    }
  }
}
