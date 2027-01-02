/**
 * Rendered-visit wall-clock contract: every `kovo.browser` hop the live seam records into the run's ONE host fact log
 * carries a host wall-clock window, so sealing the log never leaves it unplaced (an unplaced fact rejects every later
 * verdict of the run as `host_clock_unplaced`) and the hop-start `timestampMs` stamp rate-limit custody reads.
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { sealHostFactEvidence } from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const visit = (pathAndQuery: string, durationMs: number): BrokerExchangeResult => {
  const hop: Partial<BrokerExchangeResult> = {
    origin: 'http://app.local',
    method: 'GET',
    pathAndQuery,
    personaHandle: null,
    status: 200,
    reqHeaders: sentHeadersOf({ accept: 'text/html' }),
    reqBody: null,
    respHeaders: brokerHeaderFields({ 'content-type': 'text/html' }),
    body: '<html></html>',
    durationMs,
  }
  return hop as BrokerExchangeResult
}

test('recorded browser visits are host wall-clock windowed and placed on the sealed timeline', () => {
  const factLog = new HostFactLog()
  let n = 0
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: { personas: new Map() },
    count: () => undefined,
    factLog,
    persist: () => `ex_${(n += 1)}`,
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  const before = Date.now()
  const ids = [recorder.record(visit('/', 12), null), recorder.record(visit('/settings', 0), null)]
  const after = Date.now()

  for (const id of ids) {
    const fact = factLog.getExchange(id)
    assert.ok(fact, `${id} is a host fact`)
    assert.ok(fact.endedAt !== undefined && fact.endedAt >= before && fact.endedAt <= after)
    assert.ok(fact.startedAt !== undefined && fact.startedAt <= fact.endedAt)
    assert.equal(factLog.getExchangeTiming(id)?.kind, 'windowed')
    // The host clock stamp rate-limit custody (`prove-xff-ratelimit-route.ts`) re-reads verbatim: the hop start.
    assert.ok(fact.timestampMs !== undefined && fact.timestampMs > 0)
    assert.equal(fact.timestampMs, fact.startedAt)
  }
  const first = factLog.getExchange(ids[0]!)!
  assert.ok(first.endedAt! - first.startedAt! >= 12, 'start derived from the transport duration')

  const sealed = sealHostFactEvidence(factLog, null)
  assert.equal(sealed.unplaced.size, 0)
})
