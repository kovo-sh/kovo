/**
 * Run-scoped per-grant host cache for `ScopedBrowser` (e.g. the isolated visit's passive subresource pins): one value
 * per grant, filed under the grant's scope-policy run (else the caller's `runId`) so `ScopedBrowser.releaseRun` evicts
 * a whole run at run disposal; a run-less grant's value is collected with the grant (`WeakMap`).
 */
import type { Grant } from '../transport/broker.ts'

export class RunScopedGrantCache<T> {
  private readonly byRun = new Map<string, WeakMap<Grant, T>>()
  private readonly runless = new WeakMap<Grant, T>()
  private readonly create: () => T

  constructor(create: () => T) {
    this.create = create
  }

  /** The grant's value (created on first use), keyed by its scope-policy run, else `runId`. */
  valueFor(grant: Grant, runId: string | undefined): T {
    const run = grant.scopePolicy?.runId ?? runId
    let byGrant = this.runless
    if (run) {
      const known = this.byRun.get(run)
      if (known) byGrant = known
      else this.byRun.set(run, (byGrant = new WeakMap()))
    }
    let value = byGrant.get(grant)
    if (value === undefined) byGrant.set(grant, (value = this.create()))
    return value
  }

  /** Evict every value of `runId` (run disposal); `true` when the run had any. */
  releaseRun(runId: string): boolean {
    return this.byRun.delete(runId)
  }
}
