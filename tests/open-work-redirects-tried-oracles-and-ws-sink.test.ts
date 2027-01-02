/**
 * Three facts the open work and the stored-sink re-arm no longer drop (Rung 1, < 5s, `$0`, no internal mocks):
 *   - a refused operation's `[host facts]` row names where its redirects pointed;
 *   - a row keeps every input oracle a verdict settled on it, also where its input is undeclared or unknown to the host;
 *   - a post stored over a WebSocket is rendered as each other principal, and still never replayed as an HTTP request.
 * Real surface ledger and adapter; the re-arm runs on the real prove host, broker and kernel over 127.0.0.1, with only
 * Chromium a double that runs the markup the board really served.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { sourceIdentityOf } from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProbedInput, SurfaceProof } from '../src/server/core/coverage/surface-ledger-types.ts'
import type { RuntimeBrowserAttestedCallback } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  probedUnservedOf,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import {
  planStoredSinkArm,
  storedSinkPersonasOf,
  type StoredSinkSurface,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from './helpers/quirk-kit/quirks-wire.ts'
import { NO_PROVES } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://app-a.test'
const WRITE = 'POST /invoices'
const REFUTED: SurfaceProof['verdict'] = { kind: 'kernel_judged', outcome: 'enforced_control' }

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  const keyOf = (op: string) => {
    const at = sourceIdentityOf({ origin: APP, ...partsOf(op) })
    assert.ok(at.kind !== 'rejected', op)
    return at.identity.key
  }
  let n = 0
  return {
    answer(op: string, status: number, location?: string) {
      const { method, path } = partsOf(op)
      const sent = { url: `${APP}${path}`, method, persona: 'mia', status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...(location === undefined ? {} : { location }) }))
    },
    send: (op: string, names: readonly string[], unread: boolean) =>
      ledger.recordSentParams(keyOf(op), { names: paramNamesOf('body', names), unread }, true),
    declare: (op: string, ...names: string[]) =>
      ledger.recordDeclaredParams(keyOf(op), paramNamesOf('body', names), ['html_form']),
    settle(
      op: string,
      oracle: string,
      probedInput: ProbedInput,
      reasonCode = 'public_operation_veto',
    ) {
      const by = { oracle, persona: 'mia', attestedOwners: [], wireObservedServedIdParams: [] }
      const proof = { ...by, verdict: REFUTED, reasonCode, probedInput }
      assert.equal(ledger.recordProve({ origin: APP, ...partsOf(op), ...proof }).kind, 'recorded')
    },
    params: (op: string) => adapter.tally().open.find(r => openOpOf(r) === op)?.params,
    refused: () => probedUnservedOf(adapter.tally().probedUnserved),
    claim: (op: string) =>
      rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unproved_served_claims.get(op) ??
      assert.fail(op),
  }
}

const body = (...names: string[]): ProbedInput => ({
  kind: 'params',
  params: paramNamesOf('body', names),
})
const UNATTRIBUTED: ProbedInput = { kind: 'unattributed' }

describe('where a refused operation redirected', () => {
  it('TP: each distinct route is named on its row', () => {
    const s = surface()
    s.answer('GET /admin', 302, '/sign-in')
    s.answer('GET /admin', 302, '/sign-in')
    s.answer('GET /admin', 302, '/welcome')
    assert.match(s.refused().get('GET /admin') ?? '', / redirectsTo=\/sign-in,\/welcome$/)
  })

  it('clean twin: a plain refusal names none', () => {
    const s = surface()
    s.answer('GET /admin', 403)
    assert.equal(s.refused().get('GET /admin'), 'answered=mia:403 untested=anonymous')
  })
})

describe('the input oracles already tried on a row', () => {
  it('TP: an undeclared row keeps them beside what was sent there', () => {
    const s = surface()
    s.answer(WRITE, 200)
    s.send(WRITE, ['note', 'ada@example.test'], true)
    s.settle(WRITE, 'xss_stored', body('note'))
    s.settle(WRITE, 'query_differential', UNATTRIBUTED)
    s.settle(WRITE, 'xss_stored', UNATTRIBUTED)
    assert.deepEqual(s.params(WRITE), {
      ...{ kind: 'undeclared', sentCount: 2, unreadRequests: 1 },
      triedInputOracles: ['xss_stored', 'query_differential'],
    })
    const claim = s.claim(WRITE)
    assert.match(
      claim,
      / params=undeclared\(sent=2\) triedInputOracles=xss_stored,query_differential/,
    )
    assert.ok(!claim.includes('ada@example.test'))
  })

  it('TP: a declared row names the ones no testedBy cell shows', () => {
    const s = surface()
    s.answer(WRITE, 200)
    s.declare(WRITE, 'title')
    s.settle(WRITE, 'xss_stored', body('title'))
    assert.ok(!s.claim(WRITE).includes('triedInputOracles='), 'testedBy already says it')
    s.settle(WRITE, 'query_differential', UNATTRIBUTED)
    assert.deepEqual(s.params(WRITE)?.triedInputOracles, ['xss_stored', 'query_differential'])
    assert.match(
      s.claim(WRITE),
      / testedBy=xss_stored\(body:title\) triedInputOracles=query_differential/,
    )
  })

  it('clean twin: an access verdict, or a round that faulted only its own attempt, tried none', () => {
    const s = surface()
    s.answer(WRITE, 200)
    s.settle(WRITE, 'intra_tenant_rbac', UNATTRIBUTED)
    s.settle(WRITE, 'xss_stored', UNATTRIBUTED, 'browser_exec_clean_twin_missing')
    assert.deepEqual(s.params(WRITE)?.triedInputOracles, [])
    assert.ok(!s.claim(WRITE).includes('triedInputOracles='))
  })
})

const PERSONAS: readonly LoopbackPersona[] = ['writer', 'viewer'].map(handle => ({
  ...{ handle, tenant: 't-a', role: 'member', token: `${handle}-session-token` },
  ...{ privilege: 'member' as const, signIn: 'cookie' as const },
}))

/** A board that shows its last post; `/live` takes one over a socket and closes it cleanly, `POST /posts` over HTTP. */
async function startBoard(t: TestContext, render: 'raw' | 'escaped') {
  let post = 'plain post'
  const httpWrites: string[] = []
  const { server, origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      if (req.method === 'POST') {
        httpWrites.push(req.url ?? '')
        post = (JSON.parse(raw) as { text: string }).text
        return res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":1}')
      }
      const shown = render === 'raw' ? post : post.replaceAll('<', '&lt;')
      return res
        .writeHead(200, { 'content-type': 'text/html' })
        .end(`<html><body>${shown}</body></html>`)
    })
  })
  server.on('upgrade', (req, socket, head) => {
    acceptWsUpgrade(req, socket, null)
    onWsText(socket, head, text => {
      post = (JSON.parse(text) as { text: string }).text
      socket.write(wsFrame(1, Buffer.from('{"ok":1}')))
      socket.write(wsFrame(8, Buffer.from([0x03, 0xe8])))
    })
  })
  return { origin, httpWrites }
}

/** A browser double: it loads the page over the run's brokered transport and runs the one script the board served raw. */
function boardBrowser(
  origin: string,
  send: CodingProveHostOptions['send'],
): CodingProveHostOptions['browserPort'] {
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const get = { method: 'GET', url, headers: { accept: 'text/html' } }
    const res = await send(
      persona,
      { ...get, round, hopCustody: 'isolated_prove' },
      AbortSignal.timeout(5_000),
    )
    const html = String(res.body)
    const nonce = o?.attestationNonce
    const ran = nonce !== undefined && html.includes(`<script>__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: origin, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    return {
      ...{ status: res.status, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: ran,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === undefined
          ? null
          : {
              ...{ verified: ran, callbackCount: callbacks.length, rejectedAttempts: 0, callbacks },
              ...{ frameOrigin: ran ? origin : null, attestedAtMs: ran ? at : null },
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      documentLoad: sealedLoad(url, String(res.headers['x-kovo-exchange-id'])),
    }
  }
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      visitPage(persona, url, { attestationNonce } as Parameters<typeof visitPage>[2]),
    ),
    visitPage,
  }
  return {
    kind: 'bound',
    forRound: () => browser,
    crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
    crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
  }
}

const PLANTS = {
  socket: "await kovo.ws('writer', { url: '/live', messages: [{ text }] })",
  http: "await kovo.user('writer').fetch('/posts', { method: 'POST', json: { text } })",
}

/** The writer plants and opens only its own view of the board: nobody else's page is in the script. */
async function selfViewedRound(
  t: TestContext,
  render: 'raw' | 'escaped',
  plant: keyof typeof PLANTS,
) {
  const { origin, httpWrites } = await startBoard(t, render)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    sendWebsocket: 'loopback_broker',
    hopSpacing: 'distinct_ms',
    browserPort: send => boardBrowser(origin, send),
  })
  const outcome = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const text = '<script>__kovoAttestExecution("' + n + '")</script>'
      await kovo.setup(() => kovo.user('viewer').fetch('/board'))
      await kovo.setup(() => kovo.user('writer').fetch('/board'))
      await kovo.probe(async () => {
        ${PLANTS[plant]}
      }, { observe: async () => {
        await (await kovo.user('writer').newPage()).goto('/board')
      } })`,
  })
  const armer = [...counters].filter(([name]) => name.includes('stored_sink'))
  return { outcome, httpWrites, armer, why: JSON.stringify([outcome, [...counters]]) }
}

describe('a post stored over a WebSocket that only its writer opened', () => {
  for (const plant of ['http', 'socket'] as const)
    it(`TP (${plant}): confirms once the host renders it as the other principal`, async t => {
      const { outcome, armer, httpWrites, why } = await selfViewedRound(t, 'raw', plant)
      assert.equal(outcome.confirmed, true, why)
      // The re-arm alone confirmed it, and on no other outcome.
      assert.deepEqual(
        armer.map(([name]) => name),
        ['coding_prove.auto_armer.stored_sink.confirmed'],
      )
      if (plant === 'socket') assert.deepEqual(httpWrites, [], 'never replayed as HTTP')
    })

  it('clean twin: a board that escapes the post never confirms', async t => {
    const { outcome, httpWrites, why } = await selfViewedRound(t, 'escaped', 'socket')
    assert.equal(outcome.confirmed, false, why)
    assert.deepEqual(httpWrites, [])
  })
})

describe('planStoredSinkArm on a socket write', () => {
  const write = (method: 'WS' | 'POST') =>
    ({
      ...{ exchangeId: 'w1', method, origin: APP, path: '/live', pathAndQuery: '/live' },
      ...{ requestHeaders: {}, rawRequestHeaders: {}, requestBody: '{"text":"x"}' },
      ...{ actorPersona: 'writer', actorTenant: 't-a', credentialFingerprint: 'fp-writer' },
    }) as unknown as RecordedProveExchange
  const plan = (method: 'WS' | 'POST', rejectCode: string, surface: StoredSinkSurface) => {
    const member = {
      tenant: 't-a',
      role: 'member',
      authenticated: true,
      privilege: 'member' as const,
    }
    const all = ['writer', 'viewer'].map(id => ({ id, ...member }))
    const personas = storedSinkPersonasOf({ run: all, round: all }, write(method), p => `fp-${p}`)
    const out = planStoredSinkArm({ rejectCode, write: write(method), personas, surface })
    return out.kind === 'steps' ? out.steps.map(s => `${s.kind} ${s.persona}`) : out.reason
  }
  const view = { kind: 'writer_self' } as const
  const browser = { kind: 'browser', probeSource: 'script_page', view } as const

  it('renders it as the other principal, alone where a replant would follow', () => {
    assert.deepEqual(plan('WS', 'frame_is_writer_self_render', browser), ['render_as viewer'])
    assert.deepEqual(plan('WS', 'xss_stored_privileged_writer', browser), ['render_as viewer'])
  })

  it('clean twin: an outbound trigger is never re-sent, as its frames are no HTTP request', () => {
    const oob = { kind: 'oob', triggers: [] } as const
    assert.equal(plan('WS', 'trigger_is_actor', oob), 'write_not_http_replayable')
    assert.deepEqual(plan('POST', 'trigger_is_actor', oob), ['retrigger_as viewer'])
  })
})
