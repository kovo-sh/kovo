/**
 * Wire header value ADT across transport and egress: a value past the ceiling is minted `clipped` (never a silent
 * slice), and every reader surfaces that state; the clean twin (a value at the ceiling) stays whole and unflagged.
 * Real loopback: one host-owned HTTP / WebSocket server behind the production broker. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'

import { headersToRecord } from '../src/server/boundary/egress/gateway-headers.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/egress/gateway-types.ts'
import { createEgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import {
  clipWireHeaders,
  mintWireHeaderValue,
  wireHeaderText,
} from '../src/server/boundary/egress/wire-header-value.ts'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  canonicalizeUniqueHeaders,
  fillHeaderProfileGaps,
} from '../src/server/boundary/transport/transport-config.ts'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { APPROVAL_JUDGE_HEADER_VALUE_MAX_CHARS } from '../src/server/run-safety-budgets.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { sendRecordedWsConversation } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import '../src/server/storage/oob-relay.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const ATTRS = '; Path=/; SameSite=Lax'
/** One `Set-Cookie` line of exactly `chars` chars whose attributes sit at its end. */
const cookieLine = (chars: number): string =>
  `sid=${'v'.repeat(chars - 'sid='.length - ATTRS.length)}${ATTRS}`

/** Loopback target: every HTTP answer and WS upgrade serves one `Set-Cookie` line of `?chars=` chars. */
async function openBroker(t: TestContext) {
  const lineFor = (url: string | undefined): string =>
    cookieLine(Number(new URL(url ?? '/', 'http://x').searchParams.get('chars')))
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': lineFor(req.url) })
    res.end('ok')
  })
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.end(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\nSet-Cookie: ${lineFor(req.url)}\r\n\r\n`,
    )
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const broker = new SealedRunBroker({ killSwitch: new GlobalKillSwitch() })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  return { broker, grant, origin }
}

describe('WireHeaderValue minter', () => {
  test('keeps a value at the ceiling whole and records a longer one as clipped', () => {
    const whole = 'a'.repeat(HEADER_VALUE_CEILING_CHARS)
    assert.deepEqual(mintWireHeaderValue(whole), { kind: 'complete', text: whole })
    const cut = mintWireHeaderValue(`${whole}bc`)
    assert.deepEqual(cut, { kind: 'clipped', prefix: whole, wireChars: whole.length + 2 })
    assert.equal(wireHeaderText(cut), whole)
    assert.deepEqual(mintWireHeaderValue(['a', 'b']), { kind: 'complete', text: 'a, b' })
  })

  test('the plane lower-cases names, lists each clipped one, and reads a numeric h2 :status', () => {
    const plane = clipWireHeaders({
      'X-Long': 'x'.repeat(HEADER_VALUE_CEILING_CHARS + 1),
      'X-Ok': 'y',
      ':status': 200 as unknown as string,
    })
    assert.deepEqual([...plane.clippedNames], ['x-long'])
    assert.equal(plane.headers['x-long']?.length, HEADER_VALUE_CEILING_CHARS)
    assert.equal(plane.headers['x-ok'], 'y')
    assert.equal(plane.headers[':status'], '200')
  })
})

test('a profile gap fill never doubles a header the caller sent in another case', () => {
  const profile = { headers: new Map(Object.entries({ Accept: 'text/html', 'X-Gap': '1' })) }
  const head = canonicalizeUniqueHeaders({ ACCEPT: 'application/json' }, 'test headers')
  fillHeaderProfileGaps(head, profile)
  assert.deepEqual({ ...head }, { accept: 'application/json', 'x-gap': '1' })
  const fetched = headersToRecord({ Accept: 'application/json' })
  fillHeaderProfileGaps(fetched, profile)
  assert.deepEqual(fetched, { accept: 'application/json', 'x-gap': '1' })
})

test('header projection keeps own wire names and the last Set-Cookie value', () => {
  const headers = headersToRecord([
    ['__proto__', 'label'],
    ['Set-Cookie', 'first=1'],
    ['set-cookie', 'last=2'],
  ])
  assert.deepEqual(Object.entries(headers), [
    ['__proto__', 'label'],
    ['set-cookie', 'last=2'],
  ])
})

test('egress sanitization keeps own keys while scrubbing nested values', () => {
  const sanitizer = createEgressSanitizer({
    secrets: [{ value: 'fixture-secret', placeholder: '[redacted]' }],
  })
  const headers = { ['__proto__']: 'fixture-secret', cookie: 'session=example' }
  const payload = { ['__proto__']: { label: 'fixture-secret' }, headers }
  const expectedHeaders = { ['__proto__']: '[redacted]', cookie: '[redacted]' }
  const expectedPayload = { ['__proto__']: { label: '[redacted]' }, headers: expectedHeaders }
  for (const channel of ['llm_tool_args', 'worker_rpc'] as const) {
    assert.deepEqual(sanitizer.sanitizeHttpHeaders(headers, channel), expectedHeaders)
    assert.deepEqual(sanitizer.sanitizeValue(payload, channel), expectedPayload)
  }
})

for (const [label, chars, cut] of [
  ['over the ceiling', HEADER_VALUE_CEILING_CHARS + 1, true],
  ['at the ceiling (clean twin)', HEADER_VALUE_CEILING_CHARS, false],
] as const) {
  test(`a Set-Cookie ${label}: HTTP and WS hops record clipped=${cut}`, async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const { broker, grant, origin } = await openBroker(t)
      const pathAndQuery = `/socket?chars=${chars}`
      const http = await broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery, hopCustody: 'host_choreography' },
          egress: { plane: 'script_http', roundId: null },
        },
        grant,
        AbortSignal.timeout(3_000),
      )
      assert.equal(http.status, 200)
      assert.equal(http.headerTruncated, cut)
      assert.equal(http.responseSetCookieHeaderTruncated === true, cut)

      const factLog = new HostFactLog()
      const res = await sendRecordedWsConversation(
        {
          ...{ factLog, universe: { kind: 'canonical' }, exchangeId: 'ws-x1', clean: x => x },
          ...{ actor: null, actorTenant: null, actorPrivilege: null, credentialSecrets: [] },
          onAnonCredentialBlanked: () => {},
          onRecordedUnadmitted: () => {},
        },
        { origin, pathAndQuery, timeoutMs: 2_000 },
        req =>
          broker.probeWebsocket(
            { ...req, custody: { kind: 'grant' } },
            grant,
            AbortSignal.timeout(3_000),
          ),
      )
      assert.equal(res.upgradeStatus, 101)
      const fact = factLog.getExchange('ws-x1')
      assert.ok(fact)
      assert.equal(fact.responseSetCookieHeaderTruncated === true, cut)
    })
  })
}

test('the Safety Judge prompt names a clipped structural header (clean twin: no field)', async () => {
  const promptFor = async (contentType: string): Promise<Record<string, unknown>> => {
    const prompts: string[] = []
    await evaluateTier3Approval({
      policy: 'auto_review',
      origin: requireCanonicalOrigin('https://app.example'),
      method: 'POST',
      pathAndQuery: '/api/notes',
      personaHandle: 'user_a',
      bodyPreview: '{"v":1}',
      headers: { 'Content-Type': contentType },
      offline: false,
      llmCall: async ({ userPrompt }) => {
        prompts.push(userPrompt)
        return JSON.stringify({ decision: 'escalate_human', riskLevel: 'low', reason: 'r' })
      },
    })
    assert.equal(prompts.length, 1)
    return JSON.parse(prompts[0]!) as Record<string, unknown>
  }
  const long = `application/json; x=${'p'.repeat(APPROVAL_JUDGE_HEADER_VALUE_MAX_CHARS)}`
  assert.deepEqual((await promptFor(long)).truncatedHeaderNames, ['content-type'])
  assert.equal('truncatedHeaderNames' in (await promptFor('application/json')), false)
})

test('a canary callback header is redacted whole, then clipped on record (clean twin: at the ceiling)', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  const runId = 'run-callback-header'
  const cap = CANARY_CALLBACK_CAPTURE_BUDGETS.maxHeaderValueChars
  const served = broker.issueReadbackToken(runId, 'ssrf-readback', 'https://target.example')
  const captured = async (value: string) => {
    const callback = broker.mintCanary(runId, 'exfil-callback', 'https://target.example')
    const res = await fetch(callback.httpUrl, {
      headers: { 'x-note': value },
      signal: AbortSignal.timeout(3_000),
    })
    await res.text()
    const { hits } = broker.checkCanary(callback.token, { runId })
    assert.equal(hits.length, 1)
    const hit = hits[0]!
    assert.ok(hit.capture !== 'legacy_lossy', 'an in-memory hit keeps its capture bounds')
    return hit
  }

  // The served secret straddles the ceiling: a cut before redaction would keep its first half.
  const half = served.responseSecret.length / 2
  const straddling = await captured(`${'- '.repeat((cap - half) / 2)}${served.responseSecret}`)
  assert.deepEqual(straddling.capture?.clippedFields, ['header'])
  assert.equal(String(straddling.headers['x-note']).length, cap)
  assert.ok(!JSON.stringify(straddling).includes(served.responseSecret.slice(0, half)))
  assert.deepEqual(
    straddling.servedSecretEchoes?.map(e => e.plane),
    ['header'],
  )

  const whole = '- '.repeat(cap / 2 - 1) + 'ok'
  const clean = await captured(whole)
  assert.equal(clean.headers['x-note'], whole)
  assert.deepEqual(clean.capture?.clippedFields, [])
})
