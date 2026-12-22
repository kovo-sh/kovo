/**
 * QA-4F35-C: single-flight bookkeeping for the route ledger's observed mount-prefix spec probes
 * (`SwarmRouteLedger.probeMountSpecs`). Concurrent explore rounds that see the same mount prefix share ONE in-flight
 * probe and all await its settlement; a prefix retires only once the walk that probed it settles (`settled`), never
 * while in flight and never on an `unsettled` walk (the next round retries it). Run-scoped: one instance per ledger.
 */

/** How one probe walk over a batch of prefixes ended: `unsettled` keeps every prefix of the batch open. */
export type MountPrefixProbeSettlement = 'settled' | 'unsettled'

export class MountPrefixSingleFlight {
  /** Prefixes whose probe walk settled: never probed again this run. */
  private readonly retired = new Set<string>()
  /** Prefix -> the one in-flight walk probing it (removed when that walk settles, cleanly or not). */
  private readonly inFlight = new Map<string, Promise<void>>()

  /**
   * Probe every open prefix of `prefixes` exactly once across concurrent callers: in-flight prefixes join the walk
   * already probing them, the rest launch ONE new walk over `fresh`. Resolves once every joined and launched walk
   * settles; a walk failure propagates to every caller awaiting it.
   */
  async run(
    prefixes: readonly string[],
    probe: (fresh: readonly string[]) => Promise<MountPrefixProbeSettlement>,
  ): Promise<void> {
    const open = [...new Set(prefixes)].filter(p => !this.retired.has(p))
    const flights = new Set<Promise<void>>()
    for (const p of open) {
      const f = this.inFlight.get(p)
      if (f !== undefined) flights.add(f)
    }
    const fresh = open.filter(p => !this.inFlight.has(p))
    if (fresh.length > 0) {
      // Launched from a microtask: `flight` is registered for every fresh prefix before the walk can settle.
      const flight: Promise<void> = Promise.resolve()
        .then(() => probe(fresh))
        .then(settlement => {
          if (settlement === 'settled') for (const p of fresh) this.retired.add(p)
        })
        .finally(() => {
          for (const p of fresh) if (this.inFlight.get(p) === flight) this.inFlight.delete(p)
        })
      for (const p of fresh) this.inFlight.set(p, flight)
      flights.add(flight)
    }
    await Promise.all(flights)
  }
}
