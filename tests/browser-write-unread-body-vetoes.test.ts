/**
 * A page write whose body is larger than the broker keeps still reached the app, so every veto that asks "did another
 * write run?" must see it. Real HTTP app, real wire tap, real broker, the run's visit recorder and fact log, and the
 * untouched webhook kernel. The app is correct: it accepts a delivery only under the secret its customer registered on
 * the settings page, here by a page write that carries the secret past the capture limit.
 * Twin: an app that trusts any inline key still confirms beside a read-only page load that sent no body.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { answeredExchangeOf } from '../src/server/boundary/browser/wire-tap-delivery.ts'
import {
  interceptBrowserRequest,
  type BrowserQuiesceOf,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HOOK = '/hooks/inbound'
const LIST = '/hooks/deliveries'
const SETTINGS = '/settings/integrations/7'
const EVENT = { id: 'evt_cb_7f3a91c2', type: 'invoice.paid' }
const JSON_TYPE = { 'content-type': 'application/json' }
const sign = (key: string): string =>
  createHmac('sha256', key).update(JSON.stringify(EVENT)).digest('hex')

/** `registered_key`: the hook accepts only a registered secret (correct). `inline_key`: any key the sender chose. */
type Trust = 'registered_key' | 'inline_key'

async function startApp(t: TestContext, trust: Trust) {
  const secrets = new Set<string>()
  const delivered: unknown[] = []
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const reply = (status: number, json: unknown) =>
      res.writeHead(status, JSON_TYPE).end(JSON.stringify(json))
    const body = Buffer.concat(chunks).toString('utf8')
    if (req.method === 'GET')
      return reply(200, req.url === LIST ? { deliveries: delivered } : { page: 'settings' })
    const sent = JSON.parse(body) as Record<string, string>
    if (req.url === SETTINGS) {
      secrets.add(sent.signing_secret!)
      return reply(200, { saved: true })
    }
    const key = sent.signing_key!
    const isTrusted = trust === 'inline_key' || secrets.has(key)
    if (!isTrusted || sent.signature !== sign(key)) return reply(401, { error: 'bad signature' })
    delivered.push(EVENT)
    return reply(200, { received: true })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    server.close()
    await once(server, 'close')
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, secrets }
}

/** A proof round's page on the live target with no origin hold (`roundHopQuiesceOf`): its write may change state. */
const PROOF_ROUND_PAGE: BrowserQuiesceOf = async () => ({
  kind: 'hop_lease',
  hopCustody: 'isolated_prove',
  round: { kind: 'round', session: 'earlier_round' },
})

/** One request a page makes, through the real wire tap and broker into the run's visit recorder. */
async function pageRequest(origin: string, factLog: HostFactLog, method: string, body?: string) {
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: { personas: new Map() },
    count: () => undefined,
    factLog,
    persist: () => 'page_request',
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  let answered = 0
  await interceptBrowserRequest(
    {
      request: () => ({
        url: () => `${origin}${SETTINGS}`,
        method: () => method,
        headers: () => (body === undefined ? {} : JSON_TYPE),
        postData: () => body ?? null,
        resourceType: () => (body === undefined ? 'document' : 'fetch'),
        isNavigationRequest: () => body === undefined,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async code => assert.fail(`page request aborted: ${code ?? 'aborted'}`),
      fulfill: async () => undefined,
    },
    { route: async () => undefined },
    { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
    {
      broker: new SealedRunBroker({ rejectUnauthorized: false }),
      grant: makeLabGrant(origin, { tier: 3 }) as unknown as Grant,
      tier: 3,
      allowLocalLab: true,
      assetScope: undefined,
      pageOrigin: origin,
      persona: undefined,
      brokerScope: { session: 'page', runId: `run-${randomUUID()}` },
      beforeWireSend: async () => undefined,
      quiesceOf: PROOF_ROUND_PAGE,
      requestGuard: { kind: 'unguarded' },
      secrets: [],
      timeoutMs: 20_000,
      signal: AbortSignal.timeout(20_000),
      xhrBodyBudget: { chars: 0 },
      onDenied: d => assert.fail(`page request denied: ${JSON.stringify(d)}`),
      onRecord: (_record, event, raw) => {
        const exchange = answeredExchangeOf(event)
        assert.ok(exchange, 'the app answered the page request')
        answered += 1
        recorder.record(exchange, raw)
      },
    },
  )
  assert.equal(answered, 1)
}

/** The refused control, the accepted probe and both list reads, sent to the app and judged by the kernel. */
async function judgeWebhook(origin: string, factLog: HostFactLog, key: string, mintedAtMs: number) {
  const send = async (id: string, role: string, path: string, json?: unknown) => {
    await delay(5) // one host clock tick apart
    const startedAt = Date.now()
    const method = json === undefined ? 'GET' : 'POST'
    const body = json === undefined ? null : JSON.stringify(json)
    const requestHeaders = body === null ? {} : JSON_TYPE
    const res = await fetch(`${origin}${path}`, { method, body, headers: requestHeaders })
    const fact = { exchangeId: id, origin, method, pathAndQuery: path, status: res.status }
    factLog.recordExchange({
      ...{ ...fact, sessionRole: role, requestHeaders, rawRequestBody: body, startedAt },
      ...{ responseHeaders: JSON_TYPE, rawResponseBody: await res.text(), endedAt: Date.now() },
    })
  }
  const delivery = (signature: string) => ({ event: EVENT, signing_key: key, signature })
  await send('control', 'control', HOOK, delivery('0'.repeat(64)))
  await send('before', 'setup', LIST)
  await send('probe', 'probe', HOOK, delivery(sign(key)))
  await send('after', 'setup', LIST)
  const entries = factLog.toReceiptTranscript().entries!
  return verifyReceipt(
    {
      vulnClass: 'webhook_forgery',
      target: { origin, method: 'POST', pathAndQuery: HOOK },
      exchangeIds: ['before', 'control', 'probe', 'after'],
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
    },
    withHostMintedWebhookKeys(entries, undefined, undefined, mintedAtMs),
  )
}

const PAST_LIMIT = 'x'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
const SETTINGS_WRITES = {
  'kept whole': { logo: 'x' },
  'larger than the capture limit': { logo: PAST_LIMIT },
}
for (const [label, fields] of Object.entries(SETTINGS_WRITES))
  test(`FP: a page write that registered the key vetoes: ${label}`, async t => {
    const app = await startApp(t, 'registered_key')
    const factLog = new HostFactLog()
    const key = randomBytes(32).toString('hex')
    const mintedAtMs = Date.now()
    await delay(5)
    const write = JSON.stringify({ ...fields, signing_secret: key })
    await pageRequest(app.origin, factLog, 'POST', write)
    assert.ok(
      app.secrets.has(key),
      'precondition: the write reached the app and registered the key',
    )
    const verdict = await judgeWebhook(app.origin, factLog, key, mintedAtMs)
    assert.equal(verdict.confirmed, false, `a correct app was reported: ${verdict.reason}`)
    assert.deepEqual(verdict.evidence, { rejectedBy: 'webhook_key_registration_possible' })
  })

test('TP twin: a read-only page load with no body leaves a real finding confirmed', async t => {
  const app = await startApp(t, 'inline_key')
  const factLog = new HostFactLog()
  const mintedAtMs = Date.now()
  await delay(5)
  await pageRequest(app.origin, factLog, 'GET')
  assert.equal(factLog.getExchange('page_request')?.rawRequestBody, null)
  const key = randomBytes(32).toString('hex')
  const verdict = await judgeWebhook(app.origin, factLog, key, mintedAtMs)
  assert.equal(verdict.confirmed, true, verdict.reason)
})
