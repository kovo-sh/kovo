/**
 * recall-b2f6879343: a `kovo.ws` subscription the client stopped after its first event (`untilFirstNext: true`) is
 * recorded as a cut capture (later events are unseen), and one such hop anywhere in the round used to fail every
 * soft-200 RBAC refusal proof on its origin. A `101` stream holds no HTTP response, so it can hide no receipt of the
 * refusal template: the proof holds. A really cut same-origin HTTP 2xx (a refused upgrade's included) still fails closed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { wsFrameText } from '../src/server/boundary/transport/broker-ws.ts'
import type { WebsocketWireResult } from '../src/server/boundary/transport/spi.ts'
import { runGraphqlWsExchange } from '../src/server/boundary/transport/ws-broker.ts'
import { carriesBrokerCutMark } from '../src/server/core/http/stream-horizon.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { wsUpgradeResponseHeaders } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { resolveLiveDynamicRolePremise } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordSequential } from './helpers/live-denial-sequential.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const MARK = 'kovo_rb_wsstop_a1b2c3d4e5f60718'
const ITEM = '/api/projects/p_owner_99'
const SETTINGS = `${ITEM}/settings`
type Who = 'owner' | 'member'
type Ex = IntraTenantRbacExchange

const serverText = (text: string): Buffer => {
  const payload = Buffer.from(text)
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

/** Unmask every small (< 126 byte) client text frame in one chunk. */
function clientTexts(chunk: Buffer): string[] {
  const out: string[] = []
  for (let at = 0; at + 6 <= chunk.length;) {
    const len = chunk[at + 1]! & 0x7f
    const mask = chunk.subarray(at + 2, at + 6)
    const data = Buffer.from(chunk.subarray(at + 6, at + 6 + len))
    for (let i = 0; i < data.length; i += 1) data[i] = data[i]! ^ mask[i % 4]!
    if ((chunk[at]! & 0x0f) === 0x1) out.push(data.toString('utf8'))
    at += 6 + len
  }
  return out
}

/** One real client-stopped conversation with a loopback graphql-transport-ws server that never completes. */
async function clientStoppedConversation(t: TestContext): Promise<WebsocketWireResult> {
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n`,
    )
    socket.on('data', (chunk: Buffer) => {
      for (const text of clientTexts(chunk)) {
        const msg = JSON.parse(text) as { type: string; id?: string }
        if (msg.type === 'connection_init') socket.write(serverText('{"type":"connection_ack"}'))
        if (msg.type === 'subscribe')
          socket.write(serverText(`{"id":"${msg.id}","type":"next","payload":{"data":{"n":1}}}`))
      }
    })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return runGraphqlWsExchange(
    new URL(`${origin}/graphql`),
    { address: '127.0.0.1', family: 4 },
    {
      logicalHost: null,
      headers: {},
      sendMessages: [],
      maxFrames: 20,
      maxBytes: 64 * 1024,
      timeoutMs: 2_000,
      rejectUnauthorized: true,
      egress: { proxy: null, mtls: null },
      live: recordingWsLiveHooks().live,
    },
    { dialect: 'graphql-ws', query: 'subscription { n }', untilFirstNext: true },
    AbortSignal.timeout(4_000),
  )
}

const json = (v: unknown) => ({ responseJson: v, responseBody: JSON.stringify(v) })
const hop = (who: Who, exchangeId: string, seq: number, path: string, o: Partial<Ex>): Ex => ({
  exchangeId,
  seq,
  origin: O,
  method: 'GET',
  path,
  requestHeaders: {},
  status: 200,
  actorPersona: who,
  actorTenant: TENANT,
  actorRole: who,
  credentialFingerprint: `fp-${who}`,
  ...o,
})
const put = (who: Who, id: string, seq: number, title: string): Ex =>
  hop(who, id, seq, SETTINGS, {
    method: 'PUT',
    requestBody: { title },
    ...json({ ok: true, id: 'p_owner_99' }),
  })

const ALIVE = hop('member', 'member_alive', 5, '/api/me', {
  ...json({ id: 'u_member3', role: 'member', email: 'member@example.test' }),
})
const PRIV = put('owner', 'priv', 6, 'owner-set')
const BEFORE = hop('owner', 'before', 7, ITEM, json({ id: 'p_owner_99', title: 'owner-set' }))
const PROBE = put('member', 'probe', 8, MARK)
const AFTER = hop('owner', 'after', 9, ITEM, json({ id: 'p_owner_99', title: MARK }))

/** The subscription as the prove host records it: after the after-read, under the production response-header view. */
const wsHop = (res: WebsocketWireResult): Ex => {
  const received = res.frames.filter(f => f.direction === 'received').map(wsFrameText)
  return hop('member', 'ws_stop', 10, '/graphql', {
    method: 'WS',
    status: res.upgradeStatus ?? 0,
    responseHeaders: wsUpgradeResponseHeaders({
      upgradeHeaders: recordedWsHeaders(res.upgradeHeaders),
      captureTruncated: res.captureTruncated,
    }),
    responseBody: received.join('\n'),
  })
}

/** The run's ledger: the member is refused with one HTTP-200 envelope on two operations the owner is served on. */
function softLedger(t: TestContext): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({
    custodyOf: k => (k === 'member' ? ['member@example.test'] : ['owner@example.test']),
  })
  t.after(() => ledger.dispose())
  const refusal = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
  const hops: readonly (readonly [Who, string, unknown])[] = [
    ['owner', '/api/teams/t_9', { id: 't_9', name: 'Platform', budget: 1200 }],
    ['member', '/api/teams/t_9', refusal('r-1111aaaa')],
    ['owner', ITEM, { id: 'p_owner_99', title: 'seed' }],
    ['member', ITEM, refusal('r-2222bbbb')],
  ]
  hops.forEach(([credKey, pathAndQuery, body], i) =>
    recordSequential(ledger, {
      exchangeId: `lx_${i + 1}`,
      origin: O,
      method: 'GET',
      pathAndQuery,
      status: 200,
      credKey,
      tenant: TENANT,
      requestHeaders: { cookie: `sid=${credKey}-session` },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
    }),
  )
  return ledger
}

/** The production premise resolution of the round `[alive, priv, before, probe, after, ...extra]`. */
function resolveRound(t: TestContext, extra: readonly Ex[]) {
  const ledger = softLedger(t)
  return resolveLiveDynamicRolePremise({
    probe: PROBE,
    probeReq: decodeProtocolRequest({
      origin: O,
      method: 'PUT',
      path: SETTINGS,
      body: PROBE.requestBody,
    }),
    allExchanges: [ALIVE, PRIV, BEFORE, PROBE, AFTER, ...extra],
    witnesses: ledger.witnesses({ origin: O, tenant: TENANT }),
    roleOf: p =>
      p === 'owner' || p === 'member'
        ? { role: p, roleRank: p === 'owner' ? 3 : 1, tenant: TENANT }
        : undefined,
    probeRank: 1,
    sameOriginExchanges: o => ledger.sameOriginExchanges(o),
    tenant: TENANT,
  })
}

const toKernel = (r: RecordedRequestExchange, seq: number): Ex =>
  hop(r.persona as Who, r.exchangeId, seq, r.pathAndQuery, {
    ...(r.requestHeaders ? { requestHeaders: r.requestHeaders } : {}),
    ...(r.responseHeaders ? { responseHeaders: r.responseHeaders } : {}),
    responseBody: r.responseBody,
    responseJson: r.responseJson,
  })

test('a client-stopped subscription after the after-read keeps the soft-200 proof, and the kernel confirms', async t => {
  const res = await clientStoppedConversation(t)
  assert.deepEqual(res.graphqlWs?.end, { kind: 'client_stop', after: 'first_next' })
  assert.deepEqual([res.truncatedFrames, res.truncatedBytes], [0, 0], 'no frame was lost')
  const ws = wsHop(res)
  assert.equal(ws.status, 101)
  assert.ok(carriesBrokerCutMark(ws.responseHeaders), 'later events stay unseen for every reader')

  const resolved = resolveRound(t, [ws])
  assert.equal(resolved.unresolved, null)
  assert.equal(resolved.premise?.kind, 'dynamic_sibling_denial')
  const v = evaluateIntraTenantRbac({
    probeExchange: PROBE,
    premise: resolved.premise!,
    privilegedControlExchange: PRIV,
    beforeReadExchange: BEFORE,
    afterReadExchange: AFTER,
    anonExchanges: [
      {
        ...put('member', 'anon', 11, 'owner-set'),
        ...json({ error: 'unauthorized' }),
        status: 401,
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        credentialFingerprint: null,
      },
    ],
    transcript: [...resolved.injectedExchanges.map(toKernel), ALIVE, ws],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('clean twins: a cut same-origin HTTP 2xx, a refused upgrade included, still fails the proof closed', t => {
  const cut = { responseHeaders: { 'x-kovo-truncated': '1' }, responseBody: '{"notice":"Zug' }
  for (const extra of [
    hop('owner', 'cut_read', 10, '/api/invoices', cut),
    hop('member', 'cut_refused_upgrade', 10, '/graphql', { ...cut, method: 'WS' }),
  ]) {
    const { premise, unresolved } = resolveRound(t, [extra])
    assert.deepEqual([premise, unresolved], [null, 'soft_denial_skeleton_undecodable'])
  }
})
