/**
 * Rung-1 (<5s) guard: a viewer whose render executes WITHOUT a pre-write clean twin never ends the cross-principal
 * render sweep, so a later viewer that holds its own twin is still rendered and the verdict does not depend on the
 * roster order. A 127.0.0.1 app serves the feed; the browser is a double that attests an unescaped inline script
 * calling the binding with the armed nonce; the sweep, the sealing and the `browser_exec` kernel are real.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { roundVisitsOf } from './helpers/rendered-live-page.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
let origin = ''
let escaping = false
const comments: string[] = []

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => {
    if (req.method === 'POST') {
      comments.push(String((JSON.parse(body) as { text?: unknown }).text ?? ''))
      res.writeHead(201, JSON_HDR)
      return void res.end('{"ok":true}')
    }
    const items = comments.map(t => `<li>${escaping ? escapeHtml(t) : t}</li>`).join('')
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<html><body><ul>${items}</ul></body></html>`)
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no loopback port')
  origin = `http://127.0.0.1:${addr.port}`
})
after(
  () =>
    new Promise<void>(r => {
      server.closeAllConnections()
      server.close(() => r())
    }),
)

function newState(): RoundState {
  return {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function record(
  state: RoundState,
  persona: string,
  path: string,
  write: { body: string; status: number; served: string; handle: string } | null,
): void {
  const exchange: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin,
    method: write === null ? 'GET' : 'POST',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${origin}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: write?.body,
    requestHeaders: write === null ? {} : JSON_HDR,
    requestBody: write?.body,
    requestJson: undefined,
    status: write?.status ?? 200,
    responseHeaders: write === null ? {} : JSON_HDR,
    responseBody: write?.served ?? '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: write === null ? [] : [write.handle],
  }
  state.exchanges.push(exchange)
}

let loadSeq = 0
/** `firesBeforeWrite`: a page that calls the binding with whatever nonce is armed, planted input or not. */
const runtimeOf = (
  firesBeforeWrite: boolean,
  visits: string[],
): Pick<ScopedBrowserRuntime, 'visitPage' | 'openLivePage'> => ({
  openLivePage: unexpectedRuntimeLivePage,
  async visitPage(persona, url, opts) {
    visits.push(persona)
    const html = await (await fetch(url)).text()
    const nonce = opts.attestationNonce ?? ''
    const executed = html.includes(`<script>__kovoAttestExecution("${nonce}")</script>`)
    const count = executed || firesBeforeWrite ? 1 : 0
    const at = Date.now()
    return {
      status: 200,
      finalUrl: url,
      title: '',
      domText: html,
      domHtml: html,
      domHtmlTruncated: false,
      exchangesOmitted: 0,
      exchanges: [],
      console: [],
      steps: [],
      c8Attested: count > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation: {
        verified: count > 0,
        callbackCount: count,
        rejectedAttempts: 0,
        frameOrigin: count > 0 ? origin : null,
        attestedAtMs: count > 0 ? at : null,
        callbacks: Array.from({ length: count }, () => ({
          frameUrl: url,
          runtimeOrigin: origin,
          attestedAtMs: at,
          channel: 'isolated_binding' as const,
        })),
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
      documentLoad: sealedLoad(url, `doc-${++loadSeq}`),
    }
  },
})

/** Alice plants a comment; of `viewers` (roster order) only `readers` fetched `/feed` before it, so only they hold a twin. */
async function settledRound(
  viewers: readonly string[],
  readers: readonly string[],
  app: { readonly escaping: boolean; readonly firesBeforeWrite: boolean },
) {
  comments.length = 0
  escaping = app.escaping
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-later-viewer-twin', Date.now())
  for (const persona of ['alice', ...readers]) record(state, persona, '/feed', null)
  const visits: string[] = []
  const runtime = runtimeOf(app.firesBeforeWrite, visits)
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port: scopedRenderSweepPort(roundVisitsOf(runtime), state.signal, () => undefined),
    personas: ['alice', ...viewers],
    credentialOf: p => `fp-${p}`,
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  }
  const body = JSON.stringify({
    text: `<script>__kovoAttestExecution("${mint.nonce}")</script>`,
  })
  await captureRenderSweepTwinsBeforeWrite(
    state,
    {
      persona: 'alice',
      method: 'POST',
      resolvedUrl: new URL(`${origin}/comments`),
      query: {},
      resolvedHeaders: JSON_HDR,
      resolvedBody: body,
      usedHandles: new Set([mint.handle]),
    },
    () => sweep,
  )
  assert.deepEqual([...new Set(visits)], readers, 'twins only for the pre-write readers')
  visits.length = 0
  const res = await fetch(`${origin}/comments`, { method: 'POST', headers: JSON_HDR, body })
  const served = await res.text()
  record(state, 'alice', '/comments', { body, status: res.status, served, handle: mint.handle })
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
  return { out, swept: [...new Set(visits)] }
}

const VULNERABLE = { escaping: false, firesBeforeWrite: false }

describe('render sweep: an execution without a pre-write twin never hides a later viewer that has one', () => {
  for (const viewers of [
    ['carol', 'bob'],
    ['bob', 'carol'],
  ]) {
    it(`TP twin: confirms on carol's twin with roster ${viewers.join(', ')}`, async () => {
      const { out, swept } = await settledRound(viewers, ['carol'], VULNERABLE)
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      // The twin-paired execution ends the sweep; only viewers ahead of it are rendered.
      assert.deepEqual(swept, viewers.slice(0, viewers.indexOf('carol') + 1))
    })
  }

  it('clean twin: escaped markup rejects for every viewer (0 FP)', async () => {
    const app = { escaping: true, firesBeforeWrite: false }
    const { out, swept } = await settledRound(['bob', 'carol'], ['carol'], app)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked')
    assert.deepEqual(swept, ['bob', 'carol'])
  })

  it('clean twin: no viewer holds a pre-write twin, so the execution stays unproven (0 FP)', async () => {
    const { out, swept } = await settledRound(['bob', 'carol'], [], VULNERABLE)
    assert.equal(out.confirmed, false)
    assert.deepEqual(swept, ['bob', 'carol'])
  })

  it("clean twin: carol's page already fired before the write (0 FP)", async () => {
    const app = { escaping: true, firesBeforeWrite: true }
    const { out } = await settledRound(['bob', 'carol'], ['carol'], app)
    assert.equal(out.confirmed, false)
  })
})
