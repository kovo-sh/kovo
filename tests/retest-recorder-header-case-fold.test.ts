/**
 * `HostFactLog.recordBrokerExchange` merges the caller's headers with the broker's lowercased outbound ones. Header names
 * are case-insensitive, so `X-Custom` beside the wire's `x-custom` is ONE header: recorded twice, the kernel reads a
 * repeated name and refuses the whole request plane. A name that really was repeated must still read as repeated, and so
 * must one whose value the broker redacted or replaced: the wire's copy is then not the value the caller sent.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { repeatsHeaderName } from '../src/server/kernel/support/request-credentials.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

type Headers = Record<string, string>

function recorded(caller: Headers | undefined, wire: Headers) {
  const target = { origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/api/items' }
  const fact = new HostFactLog().recordBrokerExchange(
    'hop-1',
    { ...target, ...(caller ? { headers: caller } : {}) },
    {
      ...target,
      personaHandle: null,
      status: 200,
      reqHeaders: wire,
      respHeaders: { 'content-type': 'application/json' },
      body: '{"ok":true}',
      bodyTruncated: false,
      durationMs: 1,
    },
  )
  return { headers: { ...fact.requestHeaders }, repeats: repeatsHeaderName(fact) }
}

describe('recordBrokerExchange: request header names fold case-insensitively', () => {
  test('a mixed-case caller header the wire carried is recorded once, as sent', () => {
    const { headers, repeats } = recorded({ 'X-Custom': 'a' }, { 'x-custom': 'a', accept: '*/*' })
    assert.deepEqual(headers, { 'x-custom': 'a', accept: '*/*' })
    assert.equal(repeats, false)
  })

  for (const [what, name, sent, wire] of [
    ['a redacted credential header', 'X-Service-Key', 'real-service-secret-9999', '[redacted]'],
    ['a partly redacted value', 'X-Trace-Note', 'job 7 key=abc', 'job 7 key=[redacted]'],
    ['a redacted cookie', 'Cookie', 'sid=alice-session-001', '[redacted]'],
    ['a value the broker replaced', 'Authorization', 'Bearer caller', '[persona:victim:secret]'],
  ] as const)
    test(`0 FP: ${what} keeps the caller's value and reads as repeated`, () => {
      const { headers, repeats } = recorded({ [name]: sent }, { [name.toLowerCase()]: wire })
      assert.deepEqual(headers, { [name]: sent, [name.toLowerCase()]: wire })
      assert.equal(repeats, true)
    })

  test('a caller header the wire did not report stays on the fact', () => {
    const { headers, repeats } = recorded({ 'X-Only-Caller': '1' }, { accept: '*/*' })
    assert.deepEqual(headers, { 'X-Only-Caller': '1', accept: '*/*' })
    assert.equal(repeats, false)
  })

  test('no caller headers: the wire plane alone', () => {
    assert.deepEqual(recorded(undefined, { accept: '*/*' }).headers, { accept: '*/*' })
  })

  test('0 FP: a name repeated on the wire stays repeated', () => {
    const wire = { 'X-Org': 'org-a', 'x-org': 'org-b' }
    const { headers, repeats } = recorded({ 'X-ORG': 'org-a' }, wire)
    assert.deepEqual(headers, { 'X-ORG': 'org-a', ...wire })
    assert.equal(repeats, true)
  })

  test('0 FP: a wire repeat matching the caller value still keeps every spelling', () => {
    const wire = { 'X-Org': 'org-b', 'x-org': 'org-a' }
    const { headers, repeats } = recorded({ 'X-ORG': 'org-a' }, wire)
    assert.deepEqual(headers, { 'X-ORG': 'org-a', ...wire })
    assert.equal(repeats, true)
  })

  test('0 FP: a name the caller itself repeated stays repeated', () => {
    const { repeats } = recorded({ 'X-Org': 'org-a', 'x-org': 'org-b' }, { 'x-org': 'org-b' })
    assert.equal(repeats, true)
  })

  test('0 FP: a whitespace-padded caller repeat stays repeated', () => {
    const { headers, repeats } = recorded(
      { ' X-Org': 'org-a', 'X-Org': 'org-b' },
      { 'x-org': 'org-b' },
    )
    assert.deepEqual(headers, { ' X-Org': 'org-a', 'X-Org': 'org-b', 'x-org': 'org-b' })
    assert.equal(repeats, true)
  })

  test('0 FP: a non-ASCII respelling never folds into an ASCII wire name', () => {
    const { headers, repeats } = recorded({ 'X-\u212aey': 'v' }, { 'x-key': 'v' })
    assert.deepEqual(headers, { 'X-\u212aey': 'v', 'x-key': 'v' })
    assert.equal(repeats, true)
  })

  for (const [callerName, wireName] of [
    ['Constructor', 'constructor'],
    ['Prototype', 'prototype'],
    ['__Proto__', '__proto__'],
  ] as const)
    test(`0 FP: mixed-case ${callerName} is preserved when wire carries lowercase ${wireName}`, () => {
      const wire = Object.assign(Object.create(null) as Headers, { [wireName]: 'secret-mode' })
      const { headers, repeats } = recorded({ [callerName]: 'secret-mode' }, wire)
      assert.deepEqual(headers, { [callerName]: 'secret-mode' })
      assert.equal(repeats, false)
    })
})

const TOKENS = { victim: 'victim-session-3c71e9a04b', peer: 'peer-session-58d2f6b1c7' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const
const HANDLES = ['victim', 'peer'] as const

/** One private-note app; `leaky` skips the read guard for anonymous callers. Returns the prove verdict over it. */
async function proveAnonymousRead(t: TestContext, twin: 'leaky' | 'guarded') {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const actor = HANDLES.find(h => TOKENS[h] === req.headers['x-session'])
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'POST') {
        if (!actor) return reply(401, { error: 'unauthorized' })
        const { body } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string }
        const note = { id: String(101 + notes.size), tenant: TENANTS[actor], body }
        notes.set(note.id, note)
        return reply(201, note)
      }
      const note = notes.get(req.url?.split('/').at(-1) ?? '')
      const isServed = note && (actor ? TENANTS[actor] === note.tenant : twin === 'leaky')
      return isServed ? reply(200, note) : reply(404, { error: 'not_found' })
    })
  })
  const persona = (handle: (typeof HANDLES)[number]) =>
    ({
      id: `persona-${handle}`,
      handle,
      roleLabel: `member:${TENANTS[handle]}`,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Session',
      secret: TOKENS[handle],
      canaryMarkers: [],
      session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(HANDLES.map(h => [h, persona(h)])),
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-header-case-fold',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        followRedirects: false,
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        // The caller's own spelling: the broker reports this line back as `x-client-mode`.
        headers: { ...(req.headers ?? {}), 'X-Client-Mode': 'web' },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `fold:x${recordedIds.size + 1}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
      const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: ex.status, headers, body: ex.body }
    },
    personas: attestedPersonas(
      HANDLES.map(id => ({
        id,
        tenant: TENANTS[id],
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return host.runProofScript({
    oracle: 'missing_authentication',
    mode: 'read',
    targetPath: '/notes/101',
    script: `
const c = kovo.mint('victimCanary')
const r = await kovo.setup(() => kovo.user('victim').fetch('/notes', { method: 'POST', json: { body: c } }))
const note = '/notes/' + (await r.json()).id
await kovo.user('victim').fetch(note)
await kovo.user('anonymous').fetch('/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch(note))
await kovo.probe(() => kovo.user('anonymous').fetch(note))
`,
  })
}

// This oracle also tolerated the old duplicate, so the pair guards the verdict beside the pins above; the recorded
// plane cases are the ones that fail without the fold.
describe('rounds with a mixed-case caller header (real broker, fact log and prove host)', () => {
  test('TP twin: an unguarded anonymous read still confirms', async t => {
    const out = await proveAnonymousRead(t, 'leaky')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('clean twin: a guarded read never confirms', async t => {
    const out = await proveAnonymousRead(t, 'guarded')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The kernel judged the refused probe itself, not a broken round.
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })
})

/** The cross-site form POST round of a cookie app: the caller's `Cookie` line, redacted on the wire. */
test('TP: a redacted mixed-case Cookie line keeps the cross-site form POST finding', () => {
  const origin = 'https://app-a.test'
  const log = new HostFactLog({ signingKey: 'test-signing-key-0002' })
  const hop = (id: string, arm: 'control' | 'probe', email: string, respHeaders: Headers) => {
    const isProbe = arm === 'probe'
    const target = { origin, method: isProbe ? 'POST' : 'GET', pathAndQuery: '/v1/profile' }
    const form: Headers = isProbe
      ? { origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' }
      : {}
    log.recordBrokerExchange(
      id,
      {
        ...target,
        headers: { Cookie: 'sid=alice-session-001', ...form },
        ...(isProbe ? { body: `email=${encodeURIComponent(email)}` } : {}),
      },
      {
        ...target,
        personaHandle: 'alice',
        status: 200,
        reqHeaders: { cookie: '[redacted]', ...form },
        respHeaders: { 'content-type': 'application/json', ...respHeaders },
        body: JSON.stringify({ email }),
        bodyTruncated: false,
        durationMs: 1,
      },
      { arm, actorTenant: 'acme', actorRole: 'member', startedAt: log.size * 1000 + 1000 },
    )
  }
  hop('ex-pre', 'control', 'alice@app-a.test', {
    'set-cookie': 'sid=alice-session-001; Path=/; SameSite=None; Secure',
  })
  hop('ex-prb', 'probe', 'pwned@evil.example', {})
  hop('ex-post', 'control', 'pwned@evil.example', {})
  const out = verifyReceipt(
    {
      vulnClass: 'csrf',
      target: { origin, method: 'POST', pathAndQuery: '/v1/profile' },
      exchangeIds: ['ex-pre', 'ex-prb', 'ex-post'],
      claimedDelta: 'Email changed via cross-origin simple form POST with SameSite=None cookie',
    },
    log.toHostSignedTranscript(),
  )
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

describe('0 FP: mixed-case reserved-key custom headers stay on the fact and veto CSRF', () => {
  for (const [callerName, wireName] of [
    ['Constructor', 'constructor'],
    ['Prototype', 'prototype'],
    ['__Proto__', '__proto__'],
  ] as const)
    test(`0 FP: ${callerName} is not erased when wire carries lowercase ${wireName}`, () => {
      const origin = 'https://app-a.test'
      const log = new HostFactLog({ signingKey: 'test-signing-key-0003' })
      const hop = (id: string, arm: 'control' | 'probe', email: string, respHeaders: Headers) => {
        const isProbe = arm === 'probe'
        const target = { origin, method: isProbe ? 'POST' : 'GET', pathAndQuery: '/v1/profile' }
        const form: Headers = isProbe
          ? { origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' }
          : {}
        const reqWire = isProbe
          ? Object.assign(Object.create(null) as Headers, {
              cookie: '[redacted]',
              ...form,
              [wireName]: '1',
            })
          : { cookie: '[redacted]' }
        log.recordBrokerExchange(
          id,
          {
            ...target,
            headers: {
              Cookie: 'sid=alice-session-001',
              ...form,
              ...(isProbe ? { [callerName]: '1' } : {}),
            },
            ...(isProbe ? { body: `email=${encodeURIComponent(email)}` } : {}),
          },
          {
            ...target,
            personaHandle: 'alice',
            status: 200,
            reqHeaders: reqWire,
            respHeaders: { 'content-type': 'application/json', ...respHeaders },
            body: JSON.stringify({ email }),
            bodyTruncated: false,
            durationMs: 1,
          },
          { arm, actorTenant: 'acme', actorRole: 'member', startedAt: log.size * 1000 + 1000 },
        )
      }
      hop('ex-pre', 'control', 'alice@app-a.test', {
        'set-cookie': 'sid=alice-session-001; Path=/; SameSite=None; Secure',
      })
      hop('ex-prb', 'probe', 'pwned@evil.example', {})
      hop('ex-post', 'control', 'pwned@evil.example', {})
      const out = verifyReceipt(
        {
          vulnClass: 'csrf',
          target: { origin, method: 'POST', pathAndQuery: '/v1/profile' },
          exchangeIds: ['ex-pre', 'ex-prb', 'ex-post'],
          claimedDelta:
            'Email changed via cross-origin POST requiring CORS-unsafe reserved-key header',
        },
        log.toHostSignedTranscript(),
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
})

const CANARY = 'kovo_tc_f82d9c4b1e7a6035d28f4a9c1b3e5760'
type Plane = { readonly query?: string; readonly headers?: Headers }

/**
 * A round where the anonymous probe reads the victim's note that the peer was refused (403), after an anonymous create
 * was refused (401). `refused` / `read` are what the caller adds to those requests; the broker redacts all of it.
 */
function anonymousReadConfirms(refused: Plane, read: Plane): boolean {
  const origin = 'http://app-a.test'
  const log = new HostFactLog()
  const note = JSON.stringify({ id: '101', tenant: 'tenant-a', body: CANARY })
  const hop = (
    persona: 'victim' | 'peer' | null,
    [method, path, status, resBody]: [string, string, number, string],
    plane: Plane,
    body?: string,
  ) => {
    const json: Headers = body ? { 'content-type': 'application/json' } : {}
    const redacted = Object.keys(plane.headers ?? {}).map(k => [k.toLowerCase(), '[redacted]'])
    const fact = log.recordBrokerExchange(
      `ex-${log.size}`,
      {
        origin,
        method,
        pathAndQuery: path + (plane.query ? `?${plane.query}` : ''),
        headers: { ...json, ...plane.headers },
        ...(body ? { body } : {}),
        ...(persona ? { persona } : {}),
      },
      {
        origin,
        method,
        pathAndQuery: path + (plane.query ? '?[redacted]' : ''),
        personaHandle: persona,
        status,
        reqHeaders: {
          ...json,
          ...(Object.fromEntries(redacted) as Headers),
          ...(persona ? { 'x-session': `[persona:${persona}:secret]` } : {}),
        },
        respHeaders: { 'content-type': 'application/json' },
        body: resBody,
        bodyTruncated: false,
        durationMs: 2,
        ...(persona
          ? {
              wireCredentialProvenance: {
                authenticated: true,
                source: 'persona_vault' as const,
                sources: ['persona_vault' as const],
                personaHandle: persona,
                session: null,
                headerNames: ['x-session'],
                cookieNames: [],
                vaultCookieNames: [],
                jarCookieNames: [],
                vaultHeaderNames: ['x-session'],
                callerAuthHeaderNames: [],
                authMutated: false,
              },
            }
          : {}),
      },
      {
        ...(persona ? { actorTenant: TENANTS[persona], actorRole: 'member' } : {}),
        startedAt: 1000 * (log.size + 1),
      },
    )
    return {
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      origin: fact.origin,
      method: fact.method,
      path: fact.pathAndQuery,
      status: fact.status ?? 0,
      requestHeaders: { ...fact.requestHeaders },
      requestBody: fact.rawRequestBody ?? undefined,
      responseHeaders: { ...fact.responseHeaders },
      responseBody: resBody,
      responseJson: JSON.parse(resBody) as unknown,
      actorPersona: fact.actor ?? 'anonymous',
      actorTenant: fact.actorTenant,
      startedAt: fact.startedAt,
      endedAt: fact.endedAt,
      timestampMs: fact.timestampMs,
      attestedAuthHeaders: fact.wireCredentialProvenance?.vaultHeaderNames ?? [],
    }
  }
  const setup = hop('victim', ['POST', '/notes', 201, note], {}, JSON.stringify({ body: CANARY }))
  const anon = hop(
    null,
    ['POST', '/notes', 401, '{"error":"unauthorized"}'],
    refused,
    '{"body":"x"}',
  )
  const query = read.query ? { query: read.query } : {}
  const peer = hop('peer', ['GET', '/notes/101', 403, '{"error":"forbidden"}'], query)
  const probe = hop(null, ['GET', '/notes/101', 200, note], read)
  return evaluateAnonymousPrivateRead({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'victim',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    controlExchanges: [peer],
    anonExchanges: [anon],
    transcript: [setup, anon, peer, probe],
    priorRunGrants: [],
  } as Parameters<typeof evaluateAnonymousPrivateRead>[0]).confirmed
}

describe('a value the broker redacted never reads as an anonymous read', () => {
  test('TP control: the same round with nothing redacted confirms', () => {
    assert.equal(anonymousReadConfirms({}, {}), true)
  })

  for (const name of ['X-Service-Key', 'X-Org-Passphrase'])
    test(`0 FP: a wrong then a valid ${name} are not one header pair`, () => {
      const wrong = { headers: { [name]: 'wrong-service-key-0000' } }
      const valid = { headers: { [name]: 'real-service-secret-9999' } }
      assert.equal(anonymousReadConfirms(wrong, valid), false)
    })

  test('0 FP: a short secret-named query value may have authenticated the read', () => {
    assert.equal(anonymousReadConfirms({}, { query: 'api_key=k12345' }), false)
  })

  for (const [callerName, wireName] of [
    ['Constructor', 'constructor'],
    ['Prototype', 'prototype'],
    ['__Proto__', '__proto__'],
  ] as const)
    test(`0 FP: unredacted mixed-case ${callerName} on the probe never reads as an anonymous read`, () => {
      const origin = 'http://app-a.test'
      const log = new HostFactLog()
      const note = JSON.stringify({ id: '101', tenant: 'tenant-a', body: CANARY })
      const hop = (
        persona: 'victim' | 'peer' | null,
        [method, p, status, resBody]: [string, string, number, string],
        extra: Headers,
        body?: string,
      ) => {
        const json: Headers = body ? { 'content-type': 'application/json' } : {}
        const wireExtra = Object.create(null) as Headers
        for (const [k, v] of Object.entries(extra)) wireExtra[k.toLowerCase()] = v
        const fact = log.recordBrokerExchange(
          `ex-${log.size}`,
          {
            origin,
            method,
            pathAndQuery: p,
            headers: { ...json, ...extra },
            ...(body ? { body } : {}),
            ...(persona ? { persona } : {}),
          },
          {
            origin,
            method,
            pathAndQuery: p,
            personaHandle: persona,
            status,
            reqHeaders: Object.assign(
              Object.create(null) as Headers,
              json,
              wireExtra,
              persona ? { 'x-session': `[persona:${persona}:secret]` } : {},
            ),
            respHeaders: { 'content-type': 'application/json' },
            body: resBody,
            bodyTruncated: false,
            durationMs: 2,
            ...(persona
              ? {
                  wireCredentialProvenance: {
                    authenticated: true,
                    source: 'persona_vault' as const,
                    sources: ['persona_vault' as const],
                    personaHandle: persona,
                    session: null,
                    headerNames: ['x-session'],
                    cookieNames: [],
                    vaultCookieNames: [],
                    jarCookieNames: [],
                    vaultHeaderNames: ['x-session'],
                    callerAuthHeaderNames: [],
                    authMutated: false,
                  },
                }
              : {}),
          },
          {
            ...(persona ? { actorTenant: TENANTS[persona], actorRole: 'member' } : {}),
            startedAt: 1000 * (log.size + 1),
          },
        )
        return {
          exchangeId: fact.exchangeId,
          seq: fact.seq,
          origin: fact.origin,
          method: fact.method,
          path: fact.pathAndQuery,
          status: fact.status ?? 0,
          requestHeaders: { ...fact.requestHeaders },
          requestBody: fact.rawRequestBody ?? undefined,
          responseHeaders: { ...fact.responseHeaders },
          responseBody: resBody,
          responseJson: JSON.parse(resBody) as unknown,
          actorPersona: fact.actor ?? 'anonymous',
          actorTenant: fact.actorTenant,
          startedAt: fact.startedAt,
          endedAt: fact.endedAt,
          timestampMs: fact.timestampMs,
          attestedAuthHeaders: fact.wireCredentialProvenance?.vaultHeaderNames ?? [],
        }
      }
      const setup = hop(
        'victim',
        ['POST', '/notes', 201, note],
        {},
        JSON.stringify({ body: CANARY }),
      )
      const anon = hop(
        null,
        ['POST', '/notes', 401, '{"error":"unauthorized"}'],
        {},
        '{"body":"x"}',
      )
      const peer = hop('peer', ['GET', '/notes/101', 403, '{"error":"forbidden"}'], {})
      const probe = hop(null, ['GET', '/notes/101', 200, note], {
        [callerName]: 'internal-read-key',
      })
      assert.equal(Object.hasOwn(probe.requestHeaders, callerName), true, wireName)
      const verdict = evaluateAnonymousPrivateRead({
        mode: 'read',
        victimCanary: CANARY,
        hostMintLedger: [
          {
            canary: CANARY,
            purpose: 'victim_seed',
            ownerPersona: 'victim',
            ownerTenant: 'tenant-a',
            mintedInExchangeId: setup.exchangeId,
          },
        ],
        victimSetupExchange: setup,
        probeExchange: probe,
        controlExchanges: [peer],
        anonExchanges: [anon],
        transcript: [setup, anon, peer, probe],
        priorRunGrants: [],
      } as Parameters<typeof evaluateAnonymousPrivateRead>[0])
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
    })
})
