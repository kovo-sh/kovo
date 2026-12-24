/**
 * The real `RequestBroker` for a test that drives it without a run session: a broker sends nothing for a run nobody
 * sealed, so each run is sealed once, ahead of its first hop, as a session on a remote target would seal it (attested to
 * have no lab, so its seal refuses no hop). A run the test or a session seals itself keeps that seal. A run id reused
 * after its disposal is sealed again, as the next session would: a late-hop test drives a plain `RequestBroker`.
 */
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { normalizeRunKey } from '../../src/server/boundary/transport/broker-types.ts'
import { sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import { remoteForkUniverse } from './forkable-at-s0.ts'

export class SealedRunBroker extends RequestBroker {
  readonly #sealed = new Set<string>()

  override bindRunEgressSeal(...args: Parameters<RequestBroker['bindRunEgressSeal']>): void {
    this.#sealed.add(normalizeRunKey(args[0]))
    super.bindRunEgressSeal(...args)
  }

  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.#sealed.delete(normalizeRunKey(runId))
  }

  protected override resolveScopeRunKey(
    ...args: Parameters<RequestBroker['resolveScopeRunKey']>
  ): string {
    const runKey = super.resolveScopeRunKey(...args)
    if (runKey !== normalizeRunKey(null) && !this.#sealed.has(runKey))
      sealRunEgress(this, runKey, {
        authority: 'grant',
        ...{ approvedOrigins: ['http://app-a.test'], personas: new Map() },
        forkUniverse: remoteForkUniverse,
      })
    return runKey
  }
}
