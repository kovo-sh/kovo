/**
 * The one writer of `/kovo-shared/route-coverage.json`. A round, a settled prove and a `kovo-board route` only mark it
 * stale (`request`), so no round waits on the disk; every request made while a write runs is one later write of the state
 * then current. `flush` is awaited at boot, at `finish_scan` and at run close (`close`), so the file a run ends with holds
 * every fact recorded before it. One write runs at a time, and each replaces the file atomically: a reader sees a whole
 * document or the previous one, never an older state after a newer one.
 */
import { writeRouteCoverageAsync, type RouteCoverageFacts } from './root-finish-telemetry.ts'
import type { RunSharedPlane } from './run-artifacts.ts'

export class RouteCoverageSpill {
  private readonly plane: RunSharedPlane
  private readonly read: () => RouteCoverageFacts
  private readonly counter: (name: string) => void
  private stale = false
  private closed = false
  /** The write loop while it runs; it rejects when its last write failed. */
  private writing: Promise<void> | null = null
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

  /** The recorded facts changed: rewrite the file in the background (a failed write is counted, never thrown here). */
  request(): void {
    if (this.closed) return this.counter('root.route_coverage.request_after_close')
    this.stale = true
    if (this.writing !== null) return
    this.writing = this.writeWhileStale()
    this.writing.catch(() => this.counter('root.route_coverage.write_failed'))
  }

  /** Settles once the state as of this call is on disk; rejects with the disk's error when it could not be written. */
  async flush(): Promise<void> {
    this.request()
    await this.writing
  }

  /** The final flush; whatever asks afterwards is counted and writes nothing into a plane being released. */
  async close(): Promise<void> {
    const last = this.flush()
    this.closed = true
    await last
  }

  private async writeWhileStale(): Promise<void> {
    let failure: { readonly error: unknown } | null = null
    try {
      await Promise.resolve() // the caller's own synchronous folds land in this write
      while (this.stale) {
        this.stale = false
        try {
          this.writtenAt = await writeRouteCoverageAsync(this.plane, this.read())
          failure = null
        } catch (error) {
          failure = { error }
        }
      }
    } finally {
      this.writing = null
    }
    if (failure !== null) throw failure.error
  }
}
