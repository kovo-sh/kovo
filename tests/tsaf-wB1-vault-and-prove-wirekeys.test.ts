/**
 * Wire header names that collide with `Object.prototype` members (`__proto__`, `constructor`, `toString`) stay plain
 * data through the vault login-header codecs and every prove-host header fold (script call, dispatch, handle
 * resolution, vault-secret substitution, host persona ride, RBAC witness replay). The prove hops ride the real broker
 * to a 127.0.0.1 target; each is judged by the request the prove host handed the broker and by the raw header lines the
 * target received. The broker's own caller-header admission (`validateCallerHeaders`, still pinned in the plain-object
 * ledger) drops `__proto__`, so that one name is asserted at the broker hand-off only. `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import {
  loginPersonaFrame,
  personaExtraHeaderSecrets,
  resolvePostLoginHeaders,
} from '../src/server/boundary/custody/vault-login-headers.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault-bundle.ts'
import { framingHeadersOf } from '../src/server/core/http/framing-headers.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import type { RoundlessHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { memberAliveProbeOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import {
  type AuthHandshakePort,
  kovoSecretPlaceholder,
  openAuthHandshakeSession,
  runProveAuthHandshake,
} from '../src/server/verify/coding-prove/prove-auth-handshake.ts'
import { resolveProveWire } from '../src/server/verify/coding-prove/prove-chain-ablation.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { hostPersonaSessionSend } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  brokeredReadRequest,
  sendWithinBudget,
} from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { normalizeProveHttpCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PROTO_PAIRS = [
  ['__proto__', 'p1'],
  ['constructor', 'c1'],
  ['toString', 't1'],
] as const
/** Own data properties (`fromEntries` defines, never assigns), as `JSON.parse` of an operator config yields them. */
const protoHeaders = (): Record<string, string> => Object.fromEntries(PROTO_PAIRS)

/** The prototype-named fields of `headers`, read as own properties only, names lower-cased as the wire compares them. */
const ownProtoFields = (headers: Readonly<Record<string, string>> | null | undefined) =>
  protoFieldsOf(Object.entries(headers ?? {}))
const protoFieldsOf = (pairs: readonly (readonly [string, string])[]) =>
  pairs
    .map(([k, v]) => [k.toLowerCase(), v] as const)
    .filter(([k]) => PROTO_PAIRS.some(([name]) => name.toLowerCase() === k))
    .sort(([a], [b]) => (a < b ? -1 : 1))
const EXPECTED = protoFieldsOf(PROTO_PAIRS)
const withoutProto = (fields: readonly (readonly [string, string])[]) =>
  fields.filter(([k]) => k !== '__proto__')

const MEMBER: LoopbackPersona = {
  handle: 'member',
  tenant: 'tenant-a',
  role: 'member',
  token: 'sess-member-41c7be90d2',
}

/** A prove host core whose sends ride the real broker to a loopback target that keeps each request's raw header lines. */
async function loopbackRound(t: TestContext) {
  const received: { path: string; fields: (readonly [string, string])[] }[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const fields: (readonly [string, string])[] = []
    for (let i = 0; i < req.rawHeaders.length; i += 2)
      fields.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!])
    received.push({ path: req.url ?? '', fields })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"id":7}')
  })
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, [MEMBER], log))
  const handedOff: { path: string; headers: Readonly<Record<string, string>> }[] = []
  const send: typeof recording.send = (persona, req, signal, stamper) => {
    handedOff.push({ path: new URL(req.url).pathname, headers: req.headers ?? {} })
    return recording.send(persona, req, signal, stamper)
  }
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-tsaf-wb1-wirekeys',
    targetOrigin: origin,
    personas: loopbackPersonaInfos([MEMBER]),
    send,
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  /** The one request to `path` carried every prototype-named field to the broker, and on to the target. */
  const assertCarried = (path: string) => {
    const out = handedOff.filter(r => r.path === path)
    const hits = received.filter(r => r.path === path)
    assert.deepEqual([out.length, hits.length], [1, 1], `one request reached ${path}`)
    assert.deepEqual(ownProtoFields(out[0]!.headers), EXPECTED)
    assert.deepEqual(withoutProto(protoFieldsOf(hits[0]!.fields)), withoutProto(EXPECTED))
    return hits[0]!.fields
  }
  return { origin, core, state, send, assertCarried }
}

test('vault login headers: prototype-named extras and captures resolve as own fields', () => {
  const { headers, secretHeaders } = resolvePostLoginHeaders({
    extraHeaders: protoHeaders(),
    captures: {},
    primaryHeaders: { Authorization: 'Bearer tok' },
  })
  assert.deepEqual(ownProtoFields(headers), EXPECTED)
  assert.deepEqual(ownProtoFields(secretHeaders), EXPECTED)

  const session: MintedPersonaSession = {
    headerType: 'cookie',
    value: '__proto__=cap-p; constructor=cap-c',
    adapterUsed: 'test',
  }
  const extraHeaders = {
    ...protoHeaders(),
    'X-Proto': '$ref(capture:__proto__)',
    'X-Ctor': '$ref(capture:constructor)',
  }
  const frame = { headers: { Cookie: session.value }, cookies: [], storage: null }
  const framed = loginPersonaFrame({ extraHeaders, headerName: null }, session, frame)
  assert.deepEqual(ownProtoFields(framed?.headers), EXPECTED)
  assert.equal(framed?.headers['X-Proto'], 'cap-p')
  assert.equal(framed?.headers['X-Ctor'], 'cap-c')
  // The redaction keyring tracks exactly the values the frame sends.
  const secrets = personaExtraHeaderSecrets({ authKind: 'login', extraHeaders, session })
  assert.deepEqual(ownProtoFields(secrets.secretHeaders), EXPECTED)
})

test('vault login headers: session fields survive framing, inherited members never fill a slot', () => {
  const session: MintedPersonaSession = { headerType: 'bearer', value: 'tok', adapterUsed: 'test' }
  const frame = {
    headers: { Authorization: 'Bearer tok', ...protoHeaders() },
    cookies: [],
    storage: null,
  }
  const framed = loginPersonaFrame(
    { extraHeaders: { 'X-App': 'a' }, headerName: null },
    session,
    frame,
  )
  assert.deepEqual(ownProtoFields(framed?.headers), EXPECTED)
  for (const [name] of PROTO_PAIRS)
    assert.throws(
      () =>
        loginPersonaFrame(
          { extraHeaders: { 'X-Slot': `$ref(capture:${name})` }, headerName: null },
          session,
          { headers: { Authorization: 'Bearer tok' }, cookies: [], storage: null },
        ),
      { code: 'unresolved_capture_ref', capture: name },
    )
})

test('kovo.http call and handle resolution keep prototype-named headers', () => {
  const call = normalizeProveHttpCall('member', { url: '/x', headers: protoHeaders() })
  assert.deepEqual(ownProtoFields(call.req.headers), EXPECTED)
  const clean = normalizeProveHttpCall('member', { url: '/x', headers: { 'x-a': '1' } })
  assert.deepEqual(Object.entries(clean.req.headers ?? {}), [['x-a', '1']])
  const wire = resolveProveWire('http://127.0.0.1:1', new Map(), {
    url: '/x',
    headers: asRawCallerHeaders(protoHeaders()),
    wireBody: undefined,
    body: undefined,
  })
  assert.deepEqual(ownProtoFields(wire.resolvedHeaders), EXPECTED)
})

test('a dispatched prove hop sends prototype-named headers and defaults only the content type', async t => {
  const round = await loopbackRound(t)
  for (const [persona, path] of [
    ['member', '/as-member'],
    ['anonymous', '/as-anonymous'],
  ] as const) {
    const ex = await dispatchExchange(round.core, round.state, persona, {
      url: path,
      method: 'POST',
      headers: protoHeaders(),
      json: { a: 1 },
    })
    assert.equal(ex.status, 200)
    const contentTypes = round
      .assertCarried(path)
      .filter(([k]) => k.toLowerCase() === 'content-type')
    assert.deepEqual(
      contentTypes.map(([, v]) => v),
      ['application/json'],
    )
  }
})

test('an RBAC witness replay re-sends prototype-named framing headers', async t => {
  const { core, state, origin, assertCarried } = await loopbackRound(t)
  const port = memberAliveProbeOf(core, state)
  if (port.kind !== 'bound') return assert.fail(port.kind)
  const read = await sendWithinBudget(
    port.send,
    brokeredReadRequest({
      origin,
      pathAndQuery: '/witness',
      framingHeaders: framingHeadersOf(protoHeaders(), () => false),
      credKey: 'member',
      timeoutMs: 5_000,
    }),
  )
  assert.equal(read.kind, 'sent')
  assertCarried('/witness')
})

test('a host persona ride carries script and captured prototype-named headers', async t => {
  const { state, origin, send, assertCarried } = await loopbackRound(t)
  const ride = hostPersonaSessionSend(
    send,
    new Map([
      [
        'auth-handshake:api',
        {
          kind: 'registered',
          incarnation: {
            tenant: null,
            role: null,
            fingerprint: null,
            creationSeq: 0,
            previous: null,
          },
          rides: { kind: 'anonymous_jar' },
          jarKey: 'ns:auth-handshake:wb1',
          headerOrigin: origin,
          // `constructor` is a captured credential header: it replaces the script's own.
          headers: new Map([['constructor', 'c1']]),
          secrets: new Set<string>(),
          owner: state,
        },
      ],
    ]),
    { evidence: { kind: 'unbound', reason: 'wire_key_test' }, onCounter: () => {} },
  )
  await ride(
    'auth-handshake:api',
    {
      round: { kind: 'no_round', reason: 'test' },
      method: 'GET',
      url: `${origin}/ride`,
      headers: { ...protoHeaders(), constructor: 'script-value' },
      hopCustody: 'isolated_prove',
    },
    new AbortController().signal,
  )
  assertCarried('/ride')
})

test('a sign-in step substitutes a vault secret inside a prototype-named header', async () => {
  const origin = 'http://127.0.0.1:41001'
  const secret = 'vault-pw-5b1e07'
  const sent: RoundlessHttpRequest[] = []
  const port: AuthHandshakePort = {
    targetOrigin: origin,
    allowedOrigins: new Set(),
    jarNamespace: 'r1:1',
    declaredPersonas: () => [{ tenant: 't-a' }],
    send: async (_jarKey, req) => {
      sent.push(req)
      return { status: 401, headers: {}, body: '' }
    },
    loginPersona: async () => assert.fail('an external flow never signs a persona in'),
    stepUpFactorCode: () => null,
    personaLoginOrigins: () => new Set([origin]),
    vaultSecret: () => secret,
    bindWireValue: () => assert.fail('a refused sign-in binds no credential'),
    onCounter: () => {},
    now: () => 1_700_000_000_000,
    nextGenerationOrdinal: () => 0,
  }
  const session = openAuthHandshakeSession(port)
  const placeholder = kovoSecretPlaceholder(session, 'alice', 'password')
  const headers = Object.fromEntries([...PROTO_PAIRS, ['__proto__', placeholder]])
  await runProveAuthHandshake(
    session,
    {
      mode: 'external_flow',
      label: 's',
      steps: [{ request: { method: 'GET', url: `${origin}/login`, headers } }],
    },
    new AbortController().signal,
  )
  session.dispose()
  assert.equal(sent.length, 1)
  assert.deepEqual(
    ownProtoFields(sent[0]!.headers),
    protoFieldsOf([...PROTO_PAIRS.slice(1), ['__proto__', secret]]),
  )
})

test('no migrated module is pinned in the plain-object wire-key ledger', () => {
  const url = new URL('../scripts/plain-object-wire-keys-baseline.json', import.meta.url)
  const { folds } = JSON.parse(readFileSync(url, 'utf8')) as { folds: Record<string, unknown> }
  const prove = 'src/server/verify/coding-prove'
  for (const file of [
    'src/server/boundary/custody/vault-login-headers.ts',
    `${prove}/prove-host-dispatch.ts`,
    `${prove}/prove-chain-ablation.ts`,
    `${prove}/prove-host-persona-sessions.ts`,
    `${prove}/prove-auth-handshake.ts`,
    `${prove}/prove-sandbox-api.ts`,
    `${prove}/choreography/families/rbac.choreography.ts`,
  ])
    assert.ok(!Object.hasOwn(folds, file), file)
})
