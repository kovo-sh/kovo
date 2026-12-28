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

export class RouteCoverageSpill {
  private readonly plane: RunSharedPlane
  private readonly read: () => RouteCoverageFacts
  private readonly counter: (name: string) => void
  /** The latest write, settled either way: the next one starts after it. */
  private last: Promise<void> = Promise.resolve()
  /** The write that has not read the facts yet. */
  private waiting: Promise<void> | null = null
  private closed = false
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
    if (this.closed) return this.counter('root.route_coverage.request_after_close')
    if (this.waiting === null) {
      this.waiting = this.write(this.last)
      this.last = this.waiting.catch(() => this.counter('root.route_coverage.write_failed'))
    }
    await this.waiting
  }

  /** The final flush; whatever asks afterwards is counted and writes nothing into a plane being released. */
  async close(): Promise<void> {
    const last = this.flush()
    this.closed = true
    await last
  }

  private async write(prior: Promise<void>): Promise<void> {
    await prior
    this.waiting = null // a caller from here on has newer facts than the ones read next
    this.writtenAt = await writeRouteCoverageAsync(this.plane, this.read())
  }
}
