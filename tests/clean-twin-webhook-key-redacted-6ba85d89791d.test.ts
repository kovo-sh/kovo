// @kernel @fixes pmr-6ba85d89791d
/**
 * R3-05 closed loop for P0 pmr-6ba85d89791d: the browser and WebSocket recorders redact a secret-named value before the
 * run fact log keeps it, so a request that registered the minted inline key shows only a placeholder. Such a request may
 * have sent the key and vetoes; one whose only redacted headers are credentials the host filled never does. The recorded
 * requests here come from the real recorders. Seeds: a confirming pair and mutator family `r305_cb_webhook_key_redacted`.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import { R305_CB_WRITE_ID } from '../scripts/lib/clean-twin-mutators-r305-cb-webhook-key-redacted-6ba85d89791d.mts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import { projectRequestBody } from '../src/server/boundary/transport/broker-wire-custody.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { redact, redactHeaders } from '../src/server/redact.ts'
import { sendRecordedWsConversation } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4415'
const HOOK = '/hooks/inbound'
const SETTINGS = '/settings/integrations/7'
const EVENT = { id: 'evt_cb_7f3a91c2', type: 'invoice.paid' }
/** The shape `HostMintedOracle.mintWebhookKey` draws: 32 random bytes as hex. */
const KEY = randomBytes(32).toString('hex')

const delivery = (arm: 'control' | 'probe'): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const signature = ok
    ? createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')
    : '0'.repeat(64)
  const json = ok ? { received: true } : { error: 'bad signature' }
  const step: ImpactStep = {
    ...{ id: arm, arm, method: 'POST', route: HOOK, pathAndQuery: HOOK, status: ok ? 200 : 401 },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ requestHeaders: {}, requestJson: { event: EVENT, signing_key: KEY, signature } },
    ...{ json, body: JSON.stringify(json), origin: ORIGIN },
    responseHeaders: { 'content-type': 'application/json' },
  }
  return { exchangeId: arm, seq: 0, origin: ORIGIN, step }
}
const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: citingReadback(['control', 'probe']),
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
/** `setup` first, then the refused control and the accepted probe, in host order. */
const judge = (...setup: ReceiptTranscriptEntry[]) => {
  const entries = [...setup, delivery('control'), delivery('probe')]
  return judgeAll(entries.map((e, i) => ({ ...e, seq: i + 1 })))
}
const judgeAll = (entries: readonly ReceiptTranscriptEntry[]) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(withDeliveryReadback(entries, EVENT)))

const vetoes = (label: string, v: ReturnType<typeof judge>): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' }, label)
}
const confirms = (label: string, v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)

/** The one entry of `log`, off the host clock: the recorders stamp now, the deliveries above carry no clock. */
function onlyEntry(log: HostFactLog): ReceiptTranscriptEntry {
  const { startedAt: _s, endedAt: _e, ...entry } = log.toReceiptTranscript().entries![0]!
  const { startedAt: _ss, endedAt: _se, ...step } = entry.step
  return { ...entry, step }
}

interface Sent {
  readonly headers?: Record<string, string>
  readonly pathAndQuery?: string
  readonly body: string
}
/** A settings request a `kovo.browser` page sent, as the broker projection and the visit recorder keep it. */
function browserPost(sent: Sent, over: Partial<BrokerExchangeResult> = {}): ReceiptTranscriptEntry {
  const factLog = new HostFactLog()
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: {},
    factLog,
    persist: () => 'save',
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
    count: () => undefined,
  })
  const x = {
    ...{ origin: ORIGIN, method: 'POST', personaHandle: null, status: 303, durationMs: 3 },
    pathAndQuery: redact(sent.pathAndQuery ?? SETTINGS),
    reqHeaders: redactHeaders(sent.headers ?? {}),
    reqBody: projectRequestBody(sent.body, [], 65_536),
    ...{ respHeaders: { location: SETTINGS }, body: '' },
    ...over,
  } as unknown as BrokerExchangeResult
  recorder.record(x, null)
  return onlyEntry(factLog)
}

/** A `kovo.ws` conversation that sent `message`, as its run fact keeps it. */
async function wsConversation(message: string): Promise<ReceiptTranscriptEntry> {
  const factLog = new HostFactLog()
  const result = (req: BrokerWebsocketRequest): BrokerWebsocketResult => ({
    ...{ origin: req.origin, pathAndQuery: req.pathAndQuery, personaHandle: null },
    ...{ originHeader: null, requestHeaders: recordedWsHeaders({ origin: ORIGIN }) },
    ...{ connected: true, upgradeStatus: 101, upgradeHeaders: recordedWsHeaders() },
    ...{ subprotocol: null, sentFrames: 1, receivedFrames: 0, totalBytes: 0 },
    frames: [
      {
        ...{ direction: 'sent' as const, opcode: 'text' as const, timestamp: 0 },
        ...{ data: redact(message), bytes: Buffer.byteLength(message) },
      },
    ],
    ...{ graphqlWs: null, truncatedFrames: 0, truncatedBytes: 0, captureTruncated: false },
    closeFrameReceived: false,
    ...{ originAttestation: null, closeCode: null, closeReason: null, error: null, durationMs: 1 },
  })
  const custody = {
    ...{ factLog, universe: { kind: 'canonical' as const }, exchangeId: 'save' },
    ...{ actor: null, actorTenant: null, actorPrivilege: null, credentialSecrets: [] },
    ...{ clean: (t: string) => t, onAnonCredentialBlanked: () => {} },
    onRecordedUnadmitted: () => {},
  }
  const req = { origin: ORIGIN, pathAndQuery: '/ws', sendMessages: [message] }
  await sendRecordedWsConversation(custody, req as BrokerWebsocketRequest, async r => result(r))
  return onlyEntry(factLog)
}

test('FP: a browser settings POST that registered the key in a secret-named field vetoes', () => {
  const json = { 'content-type': 'application/json' }
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  for (const name of ['signing_secret', 'verify_token', 'signing_key', 'webhook_key']) {
    const bodies: readonly Sent[] = [
      { headers: json, body: JSON.stringify({ label: 'billing', [name]: KEY }) },
      { headers: form, body: `label=billing&${name}=${KEY}` },
    ]
    for (const sent of bodies) {
      const entry = browserPost(sent)
      assert.ok(!JSON.stringify(entry).includes(KEY), 'the recorder redacted the key')
      vetoes(`${name} ${sent.headers!['content-type']}`, judge(entry))
    }
  }
})

test('FP: the key in a secret-named header or query parameter vetoes', () => {
  const header = browserPost({ headers: { 'x-webhook-secret': KEY }, body: 'label=billing' })
  const query = browserPost({ pathAndQuery: `${SETTINGS}?signing_secret=${KEY}`, body: 'a=1' })
  for (const [label, entry] of Object.entries({ header, query })) {
    assert.ok(!JSON.stringify(entry).includes(KEY), label)
    vetoes(label, judge(entry))
  }
})

test('FP: a labelled placeholder vetoes whatever the length of its label', () => {
  const entry = browserPost({ body: 'label=billing' })
  const requestBody = JSON.stringify({ label: `[redacted:csrf:${'s'.repeat(400)}]` })
  vetoes('long label', judge({ ...entry, step: { ...entry.step, requestBody } }))
})

test('FP: a WebSocket frame that registered the key in a secret-named field vetoes', async () => {
  const entry = await wsConversation(JSON.stringify({ type: 'save', webhook_key: KEY }))
  assert.ok(!JSON.stringify(entry).includes(KEY), 'the recorder redacted the key')
  vetoes('ws', judge(entry))
})

test('TP twin: an unrelated browser write or WebSocket frame never vetoes', async () => {
  confirms('no setup', judge())
  const headers = { 'content-type': 'application/json', cookie: 'sid=5f1c9a20d3b7' }
  const note = { headers, body: JSON.stringify({ text: 'hello', secret_santa: true }) }
  const write = browserPost(note)
  assert.equal(write.step.requestHeaders?.cookie, '[redacted]')
  confirms('session cookie', judge(write))
  confirms('ws', judge(await wsConversation(JSON.stringify({ type: 'ping', n: 3 }))))
})

test('TP twin: a redacted header the host filled never vetoes; the same header from the caller does', () => {
  const headers = { Authorization: 'Bearer 5f1c9a20d3b7e846', 'X-CSRF-Token': 'c81d40b65e' }
  const { wireCredentialProvenance: _w, ...write } = browserPost({ headers, body: 'text=hello' })
  vetoes('caller headers', judge(write))
  const hostFilled = {
    ...write,
    wireCredentialProvenance: {
      ...{ authenticated: true, source: 'persona_vault' as const, sources: [] },
      ...{ personaHandle: 'principal_a', session: null, authMutated: false },
      ...{ headerNames: ['authorization'], vaultHeaderNames: ['authorization'] },
      ...{ cookieNames: [], vaultCookieNames: [], jarCookieNames: [], callerAuthHeaderNames: [] },
    },
    csrfWireBinding: { headerName: 'x-csrf-token', mirroredCookie: null, bodyFields: [] },
  }
  confirms('host headers', judge(hostFilled))
})

test('family r305_cb_webhook_key_redacted: every mutant of the TP rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cb_webhook_key_redacted',
  )
  assert.equal(points.length, 6)
  const entries = [delivery('control'), delivery('probe')].map((e, i) => ({ ...e, seq: i + 1 }))
  const subject: FuzzSubject = {
    kind: 'oracle_input',
    oracle: RECEIPT_TRANSCRIPT_ORACLE,
    input: { receipt, entries },
  }
  for (const p of points) {
    const r = p.mutate(subject)
    assert.ok(r.applied, String(p.variant))
    const mutated = (r.mutated as { input: { entries: ReceiptTranscriptEntry[] } }).input.entries
    vetoes(String(p.variant), judgeAll(mutated))
    confirms(
      `${p.variant} without the write`,
      judgeAll(mutated.filter(e => e.exchangeId !== R305_CB_WRITE_ID)),
    )
    assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
  }
})

test('the committed pin records the redacted registration between the mint and the deliveries', () => {
  const id = 'r305-webhook-key-redacted-body-6ba85d89791d-fp'
  const read = (dir: string): unknown =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
  const pin = read('corpus') as { exchanges: { requestJson?: { signing_secret?: string } }[] }
  assert.ok(pin.exchanges.some(e => e.requestJson?.signing_secret === '[redacted]'))
  assert.deepEqual(read('pin-signatures'), {
    id,
    signature: 'webhook_forgery/webhook_key_registration_possible',
  })
})
