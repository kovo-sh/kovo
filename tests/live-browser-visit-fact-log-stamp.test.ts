/**
 * Live seam rendered-visit sink contract: every brokered `kovo.browser` hop lands in the run's ONE host fact log, so
 * the attested browser ledger feed receives a real host `factLogSeq` on the same timeline as broker probes. A hop
 * whose request-body projection is absent or clipped is a host fact with an unread body, and is dropped (counted) from
 * the ledger.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { openBrowserHopDispatch } from '../src/server/boundary/browser/wire-tap-dispatch-span.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { observedCustodyText } from '../src/server/core/http/body-observation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { isFactResponseBinary } from '../src/server/verify/fact-response-custody.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'

const ORIGIN = 'http://app.local'
const persona = (handle: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: handle, tenantRef: 'main', privilege: null }) as ResolvedPersona
const grant: Pick<Grant, 'personas'> = {
  personas: new Map([
    ['owner', persona('owner')],
    ['viewer', persona('viewer')],
  ]),
}

const visit = (
  handle: string,
  status: number,
  over: Partial<BrokerExchangeResult> = {},
): BrokerExchangeResult =>
  ({
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/settings',
    personaHandle: handle,
    status,
    reqHeaders: { accept: 'application/json', authorization: '[redacted]' },
    reqBody: null,
    respHeaders: { 'content-type': 'application/json' },
    body: status === 200 ? JSON.stringify({ data: [{ id: 1, title: 'q3' }] }) : '{}',
    durationMs: 3,
    credentialFingerprint: `fp-${handle}`,
    wireCredentialProvenance: {
      authenticated: true,
      source: 'persona_vault',
      sources: ['persona_vault'],
      personaHandle: handle,
      session: null,
      headerNames: ['authorization'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: ['authorization'],
      callerAuthHeaderNames: [],
      authMutated: false,
    },
    ...over,
  }) as BrokerExchangeResult

/** A visit as the wire tap hands it on: bound to the live target it dialed. */
const tapped = (x: BrokerExchangeResult): BrokerExchangeResult => {
  openBrowserHopDispatch({
    grant: {},
    url: new URL(ORIGIN),
    method: x.method,
    assetHydration: false,
    universe: { kind: 'canonical' },
  }).bind(x)
  return x
}

test('rendered visits are host fact-log stamped and reach the role-denial ledger', () => {
  const factLog = new HostFactLog()
  const ledger = new LiveRoleDenialLedger({})
  let n = 0
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant,
    count: () => undefined,
    factLog,
    persist: () => `ex_${(n += 1)}`,
    liveRoleDenial: { ledger },
  })
  // A broker probe already holds seq 1 of the run's ONE timeline.
  factLog.recordExchange({
    exchangeId: 'ex_broker',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/me',
    status: 200,
    requestHeaders: {},
    responseHeaders: {},
  })
  const ownerId = recorder.record(tapped(visit('owner', 200)), null)
  const viewerId = recorder.record(tapped(visit('viewer', 403)), null)
  assert.equal(factLog.getExchange(ownerId)?.seq, 2)
  assert.equal(factLog.getExchange(viewerId)?.seq, 3)
  assert.equal(factLog.getExchange(viewerId)?.actor, 'viewer')
  assert.equal(recorder.dropped, 0)
  assert.equal(ledger.pairsRecorded, 1)
})

test('a hop with an absent or clipped request body is a host fact marked unread (dropped, counted)', () => {
  const factLog = new HostFactLog()
  const ledger = new LiveRoleDenialLedger({})
  let n = 0
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant,
    count: () => undefined,
    factLog,
    persist: () => `ex_${(n += 1)}`,
    liveRoleDenial: { ledger },
  })
  const absent = recorder.record(tapped(visit('viewer', 403, { reqBody: undefined })), null)
  const clipped = recorder.record(
    tapped(
      visit('viewer', 403, {
        method: 'POST',
        reqBody: { text: 'a', wireBytes: 9, truncated: true, wireSha256: 'ab'.repeat(32) },
      }),
    ),
    null,
  )
  const bodyOf = (id: string) => factLog.getExchange(id)?.rawRequestBody
  assert.equal(bodyOf(clipped), `[binary sha256:${'ab'.repeat(32)} bytes:9]`)
  for (const id of [absent, clipped]) {
    const body = bodyOf(id)
    assert.ok(typeof body === 'string', 'recorded, and never as "no body sent"')
    assert.equal(observedCustodyText(body), null, 'its readers take the body as unread')
  }
  assert.equal(ledger.pairsRecorded, 0)
  assert.equal(recorder.dropped, 2)
  // Anonymous visits are recorded as host facts but never ledger evidence (neither fed nor counted).
  const anon = recorder.record(
    tapped(visit('anon', 200, { personaHandle: null, wireCredentialProvenance: undefined })),
    null,
  )
  assert.equal(factLog.getExchange(anon)?.actor, null)
  assert.equal(recorder.dropped, 2)
})

test('a binary visit is stamped as binary custody; a text one is not', () => {
  const factLog = new HostFactLog()
  let n = 0
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant,
    count: () => undefined,
    factLog,
    persist: () => `ex_${(n += 1)}`,
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  const bytes = Buffer.from([0x1f, 0x8b, 0x08, 0xff]).toString('base64')
  const binary = recorder.record(
    tapped(visit('owner', 200, { rawResponseBodyBase64: bytes })),
    null,
  )
  const text = recorder.record(tapped(visit('owner', 200)), null)
  const stamped = [binary, text].map(id => isFactResponseBinary(factLog.getExchange(id)!))
  assert.deepEqual(stamped, [true, false])
})
