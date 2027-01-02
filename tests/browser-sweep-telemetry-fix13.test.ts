/**
 * Rung 1 (<5s): what a render sweep spends before the planting write, and what it reports.
 *   - pages the run merely loaded end with the first one that has less room than this target's own settled visits took;
 *   - the capture before the planting write keeps an earlier settled render of such a page instead of opening it again;
 *   - each missing twin is counted by why; a page's refused subresources reach the `binding_not_invoked` hint;
 *   - a plain replay that stops because the served document was not read whole says so.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { plainReplayTwinOf } from '../src/server/verify/coding-prove/prove-browser-exec-plain-replay.ts'
import { prewriteTwinsOf } from '../src/server/verify/coding-prove/prove-browser-exec-prewrite-capture.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { sweptRecordOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import {
  capturePrewriteTwins,
  type RenderSweepBrowserPort,
  type SweptRender,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { newState, ORIGIN } from './helpers/live-witness-round.ts'
import { pagePlantRound } from './helpers/page-plant-round.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const SWEEP = 'coding_prove.browser_render_sweep.'
const DROPPED = `${SWEEP}prewrite_twin_dropped.`
const NONCE = 'fix13_nonce_0123456789abcdefghij'

/** `bob` loaded each of `paths` as an HTML page during the run. */
function loadedLog(paths: readonly string[]): HostFactLog {
  const log = new HostFactLog()
  paths.forEach((pathAndQuery, i) =>
    log.recordExchange({
      ...{ exchangeId: `x${i}`, method: 'GET', url: `${ORIGIN}${pathAndQuery}`, origin: ORIGIN },
      ...{ pathAndQuery, status: 200, requestHeaders: {}, rawRequestBody: null, actor: 'bob' },
      ...{ rawResponseBody: '<p>x</p>', responseHeaders: { 'content-type': 'text/html' } },
      ...{ startedAt: 10 * i + 1, endedAt: 10 * i + 2 },
    }),
  )
  return log
}

interface Page {
  readonly status?: number
  readonly rejected?: number
  readonly hydration?: RuntimeBrowserHydration
}

const attestationOf = (url: string, { status = 200, rejected = 0, hydration }: Page = {}) =>
  ({
    hydration: hydration ?? QUIESCED_HYDRATION,
    ...{ renderedMarkupCarriesNonce: false, renderedMarkupTruncated: false, callback: null },
    ...{ callbackCount: 0, callbacks: [], rejectedAttempts: rejected },
    documentLoad: sealedLoad(url, `doc-${url}`, status),
    shortAlias: { status: 'intact' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }) as const

/** A browser whose every visit takes `visitMs` of `clock`, or all the time it was given when that is less. */
function timedPort(
  clock: { now: number },
  visitMs: number,
  pageOf: (path: string) => Page = () => ({}),
) {
  const visits: string[] = []
  const port: RenderSweepBrowserPort = {
    visit: async ({ url, timeoutMs }) => {
      const path = url.slice(ORIGIN.length)
      visits.push(path)
      const startedAtMs = clock.now
      clock.now += Math.min(visitMs, timeoutMs)
      if (timeoutMs < visitMs) return { kind: 'failed', cause: 'timed_out', reason: 'timeout' }
      const page = pageOf(path)
      return {
        ...{ kind: 'loaded', startedAtMs, endedAtMs: clock.now, wire: [], finalUrl: url },
        documentLoad: { finalUrl: url, status: page.status ?? 200 },
        attestation: attestationOf(url, page),
        hydration: page.hydration ?? QUIESCED_HYDRATION,
        subresources: null,
      }
    },
  }
  return { port, visits }
}

describe('pre-write twins of pages the run merely loaded', () => {
  const capture = async (budgetMs: number) => {
    const clock = { now: 0 }
    const { port, visits } = timedPort(clock, 400)
    const counters: string[] = []
    const twins = await capturePrewriteTwins(
      {
        ...{ log: loadedLog(Array.from({ length: 50 }, (_, i) => `/p${i}`)), exchanges: [], port },
        ...{ personas: ['alice', 'bob'], credentialOf: p => p, declaredPrivilegeOf: () => 'low' },
        ...{ budget: { remainingMs: () => budgetMs - clock.now }, attestationNonce: NONCE },
        emitCounter: name => void counters.push(name),
      },
      'alice',
      'POST /comments',
    )
    return { counters, visits, kept: twins?.of('bob').size, leftMs: budgetMs - clock.now }
  }

  it('stops, counted once, when less is left than a settled visit took', async () => {
    const { counters, visits, kept, leftMs } = await capture(1_000)
    assert.equal(counters.filter(c => c.startsWith(`${DROPPED}visit_failed`)).length, 0)
    assert.deepEqual(counters, [`${DROPPED}left_to_write.loaded_only`])
    assert.deepEqual([visits.length, kept, leftMs], [1, 1, 600])
  })

  it('renders every page while there is room for them all', async () => {
    const { counters, kept } = await capture(100_000)
    assert.deepEqual([counters, kept], [[], 50])
  })
})

describe('the capture right before the planting write', () => {
  it('keeps settled renders of merely loaded pages, and opens every other page again', async () => {
    const pages: Record<string, Page> = {
      '/settled': {},
      '/hung': { hydration: { kind: 'unreadable', reason: 'test', elapsedMs: 1 } },
      '/old-payload': { rejected: 1 },
      '/gone': { status: 404 },
    }
    const state = newState()
    const mint = mintBrowserExecNonce(state, 'run-fix13', Date.now())
    const { port, visits } = timedPort({ now: 0 }, 1, path => pages[path]!)
    const counters: string[] = []
    const sweep: BrowserExecRenderSweep = {
      ...{ kind: 'bound', port, personas: ['alice', 'bob'], credentialOf: p => `fp-${p}` },
      ...{ declaredPrivilegeOf: () => 'low', log: loadedLog(Object.keys(pages)) },
      ...{ budget: { remainingMs: () => 30_000 }, openWriteSeal: openTestWriteSeal },
      emitCounter: name => void counters.push(name),
    }
    const write = (path: string, handles: readonly string[]) =>
      captureRenderSweepTwinsBeforeWrite(
        state,
        {
          ...{ persona: 'alice', method: 'POST', resolvedUrl: new URL(path, ORIGIN), query: {} },
          ...{ resolvedHeaders: {}, resolvedBody: undefined, usedHandles: new Set(handles) },
        },
        () => sweep,
      )
    await write('/settings', [])
    assert.deepEqual(visits.splice(0), Object.keys(pages))
    await write('/comments', [mint.handle])
    assert.deepEqual(visits, ['/hung', '/old-payload', '/gone'])
    assert.deepEqual(counters, [`${SWEEP}prewrite_twin_reused`])
    const kept = [...(prewriteTwinsOf(state)?.twins.of('bob').keys() ?? [])]
    assert.deepEqual(
      kept.map(u => u.slice(ORIGIN.length)),
      Object.keys(pages),
      'the kept render still pairs',
    )
  })
})

describe('why a visit failed', () => {
  const causeOf = async (thrown: Error, round = new AbortController()) => {
    const visitPage = () => Promise.reject(thrown)
    const visit = await scopedRenderSweepPort({ visitPage }, round.signal, () => undefined).visit({
      ...{ persona: 'bob', url: `${ORIGIN}/feed`, timeoutMs: 30_000, attestationNonce: NONCE },
      guard: { kind: 'consult', consult: () => 'proceed' },
    })
    return visit.kind === 'failed' ? visit.cause : visit.kind
  }

  it('tells a timeout, the end of the round and a browser error apart', async () => {
    const timeout = new DOMException('no answer in time', 'TimeoutError')
    assert.equal(await causeOf(timeout), 'timed_out')
    assert.equal(await causeOf(new Error('net::ERR_ABORTED')), 'browser_error')
    const ended = new AbortController()
    ended.abort(timeout)
    assert.equal(await causeOf(timeout, ended), 'round_aborted')
  })

  it("logs the error's own first line beside the counted cause", async t => {
    const warned = t.mock.method(console, 'warn', () => undefined)
    const visitPage = () => Promise.reject(new Error('net::ERR_ABORTED\nCall log: hidden'))
    const counters: string[] = []
    const emitCounter = (name: string) => void counters.push(name)
    await capturePrewriteTwins(
      {
        ...{ log: loadedLog(['/feed']), exchanges: [], emitCounter, attestationNonce: NONCE },
        ...{ personas: ['alice', 'bob'], credentialOf: p => p, declaredPrivilegeOf: () => 'low' },
        budget: { remainingMs: () => 30_000 },
        port: scopedRenderSweepPort({ visitPage }, new AbortController().signal, emitCounter),
      },
      'alice',
      'POST /comments',
    )
    assert.deepEqual(counters, [`${DROPPED}visit_failed.browser_error`])
    assert.deepEqual(
      warned.mock.calls.map(c => c.arguments),
      [['[coding-prove] render visit failed (browser_error): net::ERR_ABORTED']],
    )
  })
})

describe('refused subresources of a swept page', () => {
  it('are named in the binding_not_invoked hint', async t => {
    const denied = [{ origin: 'https://cdn.fixture.test', count: 2 }]
    const subresources = { documentBytes: 512, denied, pinned: [], heldBack: [] }
    const round = pagePlantRound({ fires: () => false, subresources })
    t.after(round.end)
    await round.plant()
    const out = await round.settle()
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'binding_not_invoked'])
    assert.match(out.hint ?? '', /subresourceDenied=\[https:\/\/cdn\.fixture\.test x 2\]/)
  })
})

describe('plain replay of a page whose document was not read whole', () => {
  const replay = async (responseHeaders: Record<string, string>) => {
    const url = `${ORIGIN}/app/search?q=${NONCE}`
    const load = sealedLoad(url, 'doc-probe')
    const render: SweptRender = {
      ...{ persona: 'bob', url, documentLoad: load, startedAtMs: 1, endedAtMs: 2 },
      ...{ attestationNonce: NONCE, finalPageUrl: url, priorExchangeCount: 0, subresources: null },
      attestation: { ...attestationOf(url), documentLoad: load },
    }
    const log = new HostFactLog()
    log.recordExchange({
      ...{ exchangeId: 'doc-probe', method: 'GET', url, origin: ORIGIN, status: 200 },
      ...{ pathAndQuery: url.slice(ORIGIN.length), requestHeaders: {}, rawRequestBody: null },
      ...{ rawResponseBody: '<main>', responseHeaders, actor: 'bob', startedAt: 1, endedAt: 2 },
    })
    const state = newState()
    const counters: string[] = []
    const { port } = timedPort({ now: 0 }, 1)
    const twin = await plainReplayTwinOf(state, sweptRecordOf(state, render, 'probe'), render, {
      ...{ kind: 'bound', port, log, budget: { remainingMs: () => 30_000 } },
      ...{ openWriteSeal: openTestWriteSeal, emitCounter: name => void counters.push(name) },
    })
    return { twin, counters }
  }

  it('counts the unread document and opens no replay', async () => {
    const { twin, counters } = await replay({ [BROKER_CUT_MARK_HEADER]: '1' })
    assert.equal(twin, null)
    assert.deepEqual(counters, ['coding_prove.browser_exec.plain_replay.unrun.document_unread'])
  })

  it('a whole document without the input is replayed', async () => {
    const { counters } = await replay({})
    assert.ok(!counters.some(c => c.endsWith('document_unread')), counters.join())
  })
})
