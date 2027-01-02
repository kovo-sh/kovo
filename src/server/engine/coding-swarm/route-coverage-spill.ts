/**
 * The one writer of `/kovo-shared/route-coverage.json`, off the event loop. One write runs at a time and at most one
 * waits behind it: every caller that finds a write waiting joins it, and it reads the run's facts only when it starts, so
 * a burst of rounds costs one more write of the latest state. Each replaces the file atomically: a reader sees a whole
 * document, never an older state after a newer one.
 *
 * `flush` settles once a write that began after the call is on disk (a round's own bookkeeping, boot, `finish_scan`), so
 * whoever awaited it reads its own facts back; `request` leaves that to the background (`kovo-board route`). `close` is
 * the run's last write: the file a run ends with holds every fact recorded before it.
 */
import { writeRouteCoverageAsync, type RouteCoverageFacts } from './root-finish-telemetry.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'

/** `waiting`: `write` has not read the facts yet. `closed` is final; the last write may still wait or run. */
type SpillPhase =
  | { readonly kind: 'idle' }
  | { readonly kind: 'waiting'; readonly write: Promise<void> }
  | { readonly kind: 'closed' }

export class RouteCoverageSpill {
  private readonly plane: RunSharedPlane
  private readonly read: () => RouteCoverageFacts
  private readonly counter: (name: string) => void
  /** The latest write, settled either way: the next one starts after it. */
  private last: Promise<void> = Promise.resolve()
  private phase: SpillPhase = { kind: 'idle' }
  private writtenAt: string | null = null

  constructor(
    plane: RunSharedPlane,
    read: () => RouteCoverageFacts,
    counter: (name: string) => void,
  ) {
    this.plane = plane
    this.read = read
    this.counter = counter
  }

  /** Path commands read the file at (`null`: not written yet). */
  get file(): string | null {
    return this.writtenAt
  }

  /** The recorded facts changed: rewrite the file in the background (a failed write is counted). */
  request(): void {
    this.flush().catch(() => {}) // counted by `write`; the next write carries the same facts
  }

  /** Settles once the facts as of this call are on disk; rejects with the disk's error when they could not be written. */
  async flush(): Promise<void> {
    const { phase } = this
    switch (phase.kind) {
      case 'closed':
        return this.counter('root.route_coverage.request_after_close')
      case 'waiting':
        return await phase.write
      case 'idle': {
        const write = this.write(this.last)
        this.phase = { kind: 'waiting', write }
        this.last = write.catch(() => this.counter('root.route_coverage.write_failed'))
        return await write
      }
      default:
        return assertNever(phase, 'SpillPhase')
    }
  }

  /** The final flush; whatever asks afterwards is counted and writes nothing into a plane being released. */
  async close(): Promise<void> {
    const last = this.flush()
    this.phase = { kind: 'closed' }
    await last
  }

  private async write(prior: Promise<void>): Promise<void> {
    await prior
    // A caller from here on has newer facts than the ones read next; a closed writer stays closed.
    if (this.phase.kind === 'waiting') this.phase = { kind: 'idle' }
    this.writtenAt = await writeRouteCoverageAsync(this.plane, this.read())
  }
}
