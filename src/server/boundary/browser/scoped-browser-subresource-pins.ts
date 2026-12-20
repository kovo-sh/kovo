/**
 * Run-scoped passive subresource pin cache of the isolated visit (`scoped-browser-isolated-visit.ts`): the SHA-256
 * pinned bytes of document-referenced third-party `<script src>` / stylesheet subresources, evicted per run by
 * `ScopedBrowser.releaseRun` at run disposal.
 */
import type { Grant } from '../transport/broker.ts'

/** Read-through pin of one document-referenced subresource: the first fetched 2xx bytes every later visit sees. */
export interface PinnedSubresource {
  readonly status: number
  readonly headers: Record<string, string> | undefined
  readonly contentType: string | undefined
  readonly bytes: Buffer
  readonly sha256: string
}

// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS — per-grant pinned subresource entries / total body bytes.
export const PASSIVE_SUBRESOURCE_PIN_ENTRIES = 512
// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS
export const PASSIVE_SUBRESOURCE_PIN_BYTES = 33_554_432

export interface SubresourcePins {
  readonly entries: Map<string, PinnedSubresource>
  bytes: number
}

/**
 * Host read-through pin cache keyed by the visit grant (one bound grant spans a round's probe AND control visits) and
 * the exact subresource URL: both arms execute byte-identical (SHA-256 pinned) third-party code, and a re-visit never
 * re-fetches it (offline / no-egress benches stay deterministic). One store per `ScopedBrowser`: a run-scoped grant's
 * pins sit under its run key and are evicted at run disposal (`ScopedBrowser.releaseRun`); a run-less grant's pins are
 * collected with the grant.
 */
export class SubresourcePinStore {
  private readonly pinsByRun = new Map<string, WeakMap<Grant, SubresourcePins>>()
  private readonly runlessPins = new WeakMap<Grant, SubresourcePins>()

  /** The grant's pin cache, keyed by its scope-policy run (else the visit's `runId`). */
  pinsFor(grant: Grant, runId: string | undefined): SubresourcePins {
    const run = grant.scopePolicy?.runId ?? runId
    let byGrant = this.runlessPins
    if (run) {
      const known = this.pinsByRun.get(run)
      if (known) byGrant = known
      else this.pinsByRun.set(run, (byGrant = new WeakMap()))
    }
    let pins = byGrant.get(grant)
    if (!pins) byGrant.set(grant, (pins = { entries: new Map(), bytes: 0 }))
    return pins
  }

  /** Evict every subresource pin of `runId` (run disposal); `true` when the run had a pin cache. */
  releaseRun(runId: string): boolean {
    return this.pinsByRun.delete(runId)
  }
}
