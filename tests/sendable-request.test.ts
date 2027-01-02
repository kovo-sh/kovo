/**
 * A recorded request whose text was masked for good is never sent again (rung 1, no network). Every row comes from its
 * real recorder (`openPlaywrightRoundRecorder`, `enrolCrossSitePageExchanges`, `recordHandshakeHop`, `dispatchExchange`)
 * and goes through the real replays; only the broker send and Chromium's exchange are doubles.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostDerivedJws } from '../src/server/core/ports/host-derived-jws.ts'
import { roundReadbackJarSessionKey } from '../src/server/broker-session-isolation.ts'
import {
  replayDifferentialArm,
  replayExchangeWithHostCookieSwap,
  sendReplay,
} from '../src/server/verify/coding-prove/prove-control-replay.ts'
import { enrolCrossSitePageExchanges } from '../src/server/verify/coding-prove/prove-cross-site-enrol.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  HANDSHAKE_HOP_ROLE,
  handshakeHopTick,
  recordHandshakeHop,
} from '../src/server/verify/coding-prove/prove-handshake-ledger.ts'
import type { ProveHopRequest } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { mintMathChallenge } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { retagRecordedExchange } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { armRedirectBenignTwin } from '../src/server/verify/coding-prove/prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { postProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import { SendableRequest } from '../src/server/verify/coding-prove/prove-sendable-request.ts'
import { ProveHttpTransportError } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { wireRouteOf } from '../src/server/verify/coding-prove/prove-wire-diff.ts'
import { losslessWire } from './helpers/cross-site-session-fake.ts'
import { pageSessionStandIn } from './helpers/real-browser-ports.ts'
import {
  attestedPersonas,
  testCredentialFingerprint,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

function lab() {
  const sent: ProveHopRequest[] = []
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-sendable',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async (_persona, req) => {
      sent.push(req)
      const answer = { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
      if (req.authMutation === undefined) return answer
      const derivedJws = new HostDerivedJws(
        ...([{ kind: 'authorization_bearer' }, 'h.p.changed', 'h.p.real'] as const),
        () => assert.fail('no settlement asks for it'),
      )
      return { ...answer, derivedJws }
    },
  })
  const { state } = openRoundSandbox(
    ...([core, 1, 1, { args: {} }, new Set<string>(), new Map()] as const),
    [],
    ...([PROOF_ROUND_IO, null] as const),
  )
  const challenge = mintMathChallenge(core, state, new Set())
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  /** One answered request of alice's page, through the production round tap. */
  const page = (path: string, method = 'GET', headers: Record<string, string> = {}) => {
    tap.commit({
      url: new URL(path, ORIGIN),
      request: {
        ...{ method, resourceType: 'document', headers: asRawCallerHeaders(headers) },
        body: { kind: 'none' },
      },
      exchange: {
        ...{ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery: path },
        ...{ personaHandle: 'alice', status: 200, reqHeaders: {}, setCookies: [] },
        ...{ respHeaders: { 'content-type': 'text/html' }, body: 'ok', bodyBytes: 2 },
        ...{ bodyTruncated: false, credentialFingerprint: testCredentialFingerprint('alice') },
      } as unknown as BrokerExchangeResult,
      ...{ wireView: null, exchangeRef: `hop-${state.seq + 1}`, redirectedFrom: null },
      ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
    })
    return state.exchanges.at(-1)!
  }
  /** One sign-in step whose body holds a credential, through the handshake ledger. */
  const signIn = () => {
    recordHandshakeHop(core, state, {
      persona: 'alice',
      req: { method: 'POST', url: `${ORIGIN}/login`, headers: {}, body: 'pw=lab-password-41' },
      res: { status: 200, headers: {}, body: '{}' },
      ...{ sentOrder: handshakeHopTick(state), doneOrder: handshakeHopTick(state) },
      secrets: new Set(['lab-password-41']),
    })
    return state.exchanges.at(-1)!
  }
  return { core, state, challenge, sent, counters, page, signIn }
}

type Lab = ReturnType<typeof lab>

async function assertNeverSent(at: Lab, row: RecordedProveExchange, kind: string): Promise<void> {
  const { core, state, sent } = at
  const refusal = SendableRequest.of(row)
  assert.deepEqual(refusal, { ok: false, error: { kind, exchangeId: row.exchangeId } })
  const replay = await sendReplay(core, state, row, [])
  assert.ok(!replay.ok && replay.error.kind === 'no_answer', JSON.stringify(replay))
  assert.equal(replay.error.reasonCode, kind)
  assert.equal(sent.length, 0, 'nothing reached the app')
}

describe('a page request that held the expected answer', () => {
  it('is refused, never sent with the mark in its address', async () => {
    const at = lab()
    const row = at.page(`/orders/${at.challenge.expected}`)
    assert.equal(row.path, `/orders/${at.challenge.expected}`, 'the app was asked for the number')
    await assertNeverSent(at, row, 'request_answer_masked')
    await assertNeverSent(at, { ...row, roleTag: 'probe' }, 'request_answer_masked')
  })

  it('is refused when a header or the page Chromium opened itself held it', async () => {
    const at = lab()
    const referer = `${ORIGIN}/orders/${at.challenge.expected}`
    await assertNeverSent(at, at.page('/orders', 'GET', { referer }), 'request_answer_masked')
    const plane = { kind: 'lossless', lines: [] } as const
    const hopOf = (path: string) => ({
      exchange: {
        ...{ sealed: true, resourceType: 'document', method: 'GET', url: ORIGIN + path },
        ...{ requestHeaders: plane, requestEntity: { kind: 'lossless', text: '' }, status: 200 },
        ...{ responseHeaders: plane, responseEntity: { kind: 'lossless', text: 'ok' } },
      },
    })
    const crossSite: CrossSitePageRecord = {
      ...{ origin: 'http://xs.test', targetOrigin: ORIGIN, dial: CANONICAL_DIAL },
      session: pageSessionStandIn({
        browserContextId: 'c1',
        close: async () => undefined,
        wireLog: losslessWire(['/orders', `/orders/${at.challenge.expected}`].map(hopOf)),
      }),
      actions: () => [],
      twinReplay: { routes: new Map(), replay: async () => assert.fail('no page is replayed') },
    }
    await enrolCrossSitePageExchanges(at.core, at.state, [crossSite])
    const [plain, masked] = at.state.exchanges.slice(-2)
    assert.ok(SendableRequest.of(plain!).ok)
    await assertNeverSent(at, masked!, 'request_answer_masked')
  })

  it('stays masked in the record: the shown route and the restoring-write guard rest on it', () => {
    const at = lab()
    const { expected } = at.challenge
    assert.equal(wireRouteOf(at.page(`/orders/${expected}`)), '/orders/:id')
    // Stored plain, the number would read as an action name and the write after the probe as another handler's.
    const probe = retagRecordedExchange(
      at.page(`/index.php?action=save-${expected}`, 'POST'),
      'probe',
    )
    const write = at.page('/index.php?action=notify', 'POST')
    assert.equal(postProbeMutationOf(unadjudicated([probe, write]))?.exchangeId, write.exchangeId)
    const shown = { ...probe, rawRequestUrl: `${ORIGIN}${probe.pathAndQuery}` }
    assert.equal(postProbeMutationOf(unadjudicated([shown, write])), null)
  })
})

describe('a sign-in request', () => {
  it('is refused, also when a copy lost its role tag', async () => {
    const at = lab()
    const row = at.signIn()
    assert.equal(row.roleTag, HANDSHAKE_HOP_ROLE)
    await assertNeverSent(at, row, 'request_masked')
    await assertNeverSent(at, retagRecordedExchange(row), 'request_masked')
    await assertNeverSent(at, retagRecordedExchange(row, 'probe'), 'request_masked')
  })

  it('ends each other replay as a missing answer, with nothing sent', async () => {
    const at = lab()
    const { core, state, sent, counters } = at
    const row = retagRecordedExchange(at.signIn(), 'variant')
    const swap = { name: 'sid', value: 'other' }
    const jar = roundReadbackJarSessionKey(state.session)
    const cookie = await replayExchangeWithHostCookieSwap(core, state, row.exchangeId, swap, jar)
    assert.ok(!cookie.ok && cookie.error.kind === 'no_answer')
    assert.equal(cookie.error.reasonCode, 'request_masked')
    const family = 'query_differential'
    const src = { ...row, wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' as const } }
    const arms = replayDifferentialArm(core, state, {
      family,
      steps: [
        { src, swap: { family, arm: 'baseline', trueHandle: 'a', baseHandle: 'b' } },
        { src, swap: { family, arm: 'true_arm' } },
        { src, swap: { family, arm: 'false_arm' } },
      ],
    })
    await assert.rejects(
      arms,
      (e: unknown) => e instanceof ProveHttpTransportError && e.reasonCode === 'request_masked',
    )
    await armRedirectBenignTwin(core, state, row, 'https://c1.canary.test')
    const failed = 'coding_prove.neg_control.open_redirect.benign_twin.failed.transport'
    assert.equal(counters.filter(n => n === failed).length, 1)
    assert.equal(sent.length, 0)
  })
})

describe('a request the broker sent with a changed JWT', () => {
  it('is refused: a repeat would carry the real token and ask another question', async () => {
    const at = lab()
    const { core, state, sent } = at
    const row = await dispatchExchange(core, state, 'alice', {
      ...{ method: 'GET', url: '/me', headers: {}, authMutation: { kind: 'bad_sig' } },
    })
    assert.equal(sent.length, 1)
    assert.deepEqual(sent[0]!.authMutation, { kind: 'bad_sig' })
    sent.length = 0
    await assertNeverSent(at, row, 'request_token_changed')
    await assertNeverSent(at, retagRecordedExchange(row, 'probe'), 'request_token_changed')
  })
})

describe('every other request', () => {
  it('a script request is sent again byte for byte', async () => {
    const { core, state, sent, challenge } = lab()
    const row = await dispatchExchange(core, state, 'alice', {
      ...{
        method: 'POST',
        url: '/orders/4711?q=%20a',
        headers: { 'x-note': challenge.exprHandle },
      },
      body: `v=${challenge.exprHandle}&n=1`,
    })
    const again = await sendReplay(core, state, row, [])
    assert.ok(again.ok)
    const [first, second] = sent.map(({ method, url, headers, body }) => ({
      ...{ method, url, headers, body },
    }))
    assert.deepEqual(second, first)
    assert.ok(first!.body?.includes(challenge.expr), 'the handle is the secret again on the wire')
  })

  it('a page request with a secret keeps its handle, and the send turns it back', async () => {
    const { core, state, sent, challenge, page } = lab()
    const query = `/calc?v=${encodeURIComponent(challenge.expr)}`
    const row = page(query)
    assert.ok(row.usedHandles.includes(challenge.exprHandle))
    assert.ok((await sendReplay(core, state, row, [])).ok)
    const asked = new URL(sent[0]!.url, ORIGIN)
    assert.equal(asked.searchParams.get('v'), challenge.expr)
  })

  it('a row no round recorded is refused by name', async () => {
    const at = lab()
    const { exchangeId, method } = at.page('/orders')
    const loose = { exchangeId, method, actorPersona: 'alice' } as RecordedProveExchange
    await assertNeverSent(at, loose, 'request_not_committed')
  })
})
