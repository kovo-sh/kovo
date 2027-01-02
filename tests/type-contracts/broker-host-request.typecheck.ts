/**
 * Compile-time suite (type-only; never executed): a request the broker sends for another one takes its run and its copy of
 * the app from there, and only such a request can be asked as the host. Each `@ts-expect-error` sits beside a positive
 * control. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import { BrokerExchangeStagesBase } from '../../src/server/boundary/transport/broker-exchange-stages.ts'
import { HostRequest } from '../../src/server/boundary/transport/broker-host-request.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import type { RuntimeForkDial } from '../../src/server/core/ports/kovo-scan-runtime-http.ts'

declare const sentFor: BrokerHttpRequest
declare const forkDial: RuntimeForkDial
declare const grant: Grant
declare const signal: AbortSignal

const terms = { round: 'none', lane: 'none', hold: 'none', time: 'default' } as const
const page = { origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/me' } as const

// --- what `own` may say ---
export const read = HostRequest.for({
  ...{ sentFor, ...terms },
  own: { origin: page.origin, method: 'GET', pathAndQuery: '/me' },
})
export const otherCopy = HostRequest.for({
  ...{ sentFor, ...terms },
  // @ts-expect-error the copy of the app comes from `sentFor`
  own: { origin: page.origin, method: 'GET', pathAndQuery: '/me', forkDial },
})
export const otherRun = HostRequest.for({
  ...{ sentFor, ...terms },
  // @ts-expect-error the run comes from `sentFor`
  own: { origin: page.origin, method: 'GET', pathAndQuery: '/me', runId: 'run-b' },
})
// @ts-expect-error only `HostRequest.for` makes one
export const handMade = new HostRequest(sentFor)

// --- who may be asked as the host ---
export abstract class Asker extends BrokerExchangeStagesBase {
  built() {
    return this.askAsHost(read, grant, signal, {})
  }
  plain() {
    // @ts-expect-error a request built by hand may have lost the copy
    return this.askAsHost(read.request, grant, signal, {})
  }
}
