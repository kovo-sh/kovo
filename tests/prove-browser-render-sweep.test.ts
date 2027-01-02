/**
 * Rung-1 (<5s) cross-principal `browser_exec` render-settlement sweep (C94 M1), against one canonical in-memory
 * sweep browser port:
 *   (a) read templates are re-rendered as `principal_b !== writer`, each pair keeps WireTap `finalUrl` parity and the
 *       write's real `completedAtMs`;
 *   (b) a non-safe wire method aborts the candidate fail-closed to `inconclusive`;
 *   (c) a pre-write clean twin is captured ONLY on zero-parameter templates both personas fetched 2xx;
 *   (d) the operator round budget halts the sweep cleanly with no count cap.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  capturePrewriteTwins,
  sweepCrossPrincipalRenders,
  type FailedManualNavigationMap,
  type RenderSweepBrowserPort,
  type RenderSweepHost,
  type RenderSweepVisit,
  type RenderSweepWireEvent,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

/** Attestor facts of an armed visit on which nothing called the binding. */
const NOT_ATTESTED: ArmedVisitFacts = {
  hydration: QUIESCED_HYDRATION,
  renderedMarkupCarriesNonce: false,
  renderedMarkupTruncated: false,
  callback: null,
  callbackCount: 0,
  callbacks: [],
  documentLoad: null,
  rejectedAttempts: 0,
  shortAlias: { status: 'intact' },
  binding: { kind: 'attached' },
  priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
}

const ORIGIN = 'http://127.0.0.1:4100'
const HANDLE = '__KOVO_MINT_sweep__'
const NO_FAILED_NAVS: FailedManualNavigationMap = new Map()
let seq = 0

function exchange(
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status = 200,
): RecordedProveExchange {
  const u = new URL(pathAndQuery, ORIGIN)
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path: u.pathname,
    pathAndQuery,
    query: Object.fromEntries(u.searchParams),
    rawRequestUrl: u.href,
    rawRequestHeaders: {},
    rawRequestBody: method === 'GET' ? undefined : '{"text":"x"}',
    requestHeaders: method === 'GET' ? {} : { 'content-type': 'application/json' },
    requestBody: method === 'GET' ? undefined : '{"text":"x"}',
    requestJson: method === 'GET' ? undefined : { text: 'x' },
    status,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona,
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: actorPersona,
    usedHandles: method === 'GET' ? [] : [HANDLE],
  }
}

interface FakeVisitScript {
  readonly wire?: readonly RenderSweepWireEvent[]
  readonly finalUrl?: string
  readonly failed?: boolean
}

/** The one canonical sweep port fake: drives `guard` over each scripted wire event like the WireTap would. */
function fakePort(
  clock: { now: number },
  scripts: (persona: string, url: string) => FakeVisitScript,
) {
  const visits: { persona: string; url: string; timeoutMs: number }[] = []
  const port: RenderSweepBrowserPort = {
    async visit({ persona, url, timeoutMs, guard }): Promise<RenderSweepVisit> {
      visits.push({ persona, url, timeoutMs })
      const s = scripts(persona, url)
      if (s.failed) return { kind: 'failed', cause: 'browser_error', reason: 'navigation_error' }
      const startedAtMs = (clock.now += 10)
      const wire: RenderSweepWireEvent[] = [{ method: 'GET', url }, ...(s.wire ?? [])]
      for (const event of wire) {
        if (guard.kind === 'consult' && guard.consult(event) === 'abort')
          return { kind: 'aborted', event, startedAtMs, endedAtMs: (clock.now += 1) }
      }
      return {
        kind: 'loaded',
        hydration: QUIESCED_HYDRATION,
        subresources: null,
        documentLoad: { finalUrl: s.finalUrl ?? url, status: 200 },
        startedAtMs,
        endedAtMs: (clock.now += 5),
        wire,
        finalUrl: s.finalUrl ?? url,
        attestation: NOT_ATTESTED,
      }
    },
  }
  return { port, visits }
}

function host(
  exchanges: RecordedProveExchange[],
  port: RenderSweepBrowserPort,
  remainingMs: () => number | null = () => 30_000,
) {
  const counters: string[] = []
  const h: RenderSweepHost = {
    exchanges,
    personas: ['alice', 'bob'],
    credentialOf: p => p,
    declaredPrivilegeOf: () => 'low',
    port,
    log: undefined,
    budget: { remainingMs },
    attestationNonce: 'sweep-nonce-0123456789abcdef',
    emitCounter: name => void counters.push(name),
  }
  return { h, counters }
}

describe('cross-principal render sweep', () => {
  it('(a) sweeps read templates as principal_b with finalUrl parity and the real write completedAtMs', async () => {
    const clock = { now: 1_000 }
    const { port, visits } = fakePort(clock, () => ({}))
    const ledger = [exchange('alice', 'GET', '/comments'), exchange('bob', 'GET', '/comments')]
    const { h, counters } = host(ledger, port)
    const twins = await capturePrewriteTwins(h, 'alice', 'POST /comments')
    const write = exchange('alice', 'POST', '/comments', 201)
    ledger.push(write, exchange('alice', 'GET', '/comments/42'))
    clock.now = 1_500
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 1_500 },
      twins,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind, 'swept')
    if (res.kind !== 'swept') return
    assert.deepEqual(res.viewers, ['bob'])
    assert.equal(res.halt, 'complete')
    assert.ok(visits.every(v => v.persona === 'bob'))
    const [paired, unpaired] = res.candidates
    assert.equal(paired?.kind, 'paired')
    if (paired?.kind !== 'paired') return
    assert.equal(paired.twin.documentLoad.finalUrl, paired.probe.documentLoad.finalUrl)
    assert.equal(paired.write.completedAtMs, 1_500)
    assert.notEqual(paired.write.completedAtMs, paired.probe.startedAtMs)
    assert.equal(unpaired?.kind, 'probe_only')
    assert.deepEqual(counters, [
      'coding_prove.browser_render_sweep.candidates_visited',
      'coding_prove.browser_render_sweep.prewrite_twin_settled',
      'coding_prove.browser_render_sweep.candidates_visited',
    ])
  })

  it('(a) a twin / probe finalUrl divergence settles inconclusive, never paired', async () => {
    const clock = { now: 1_000 }
    let afterWrite = false
    const { port } = fakePort(clock, (_p, url) =>
      afterWrite ? { finalUrl: `${url}/elsewhere` } : {},
    )
    const ledger = [exchange('alice', 'GET', '/feed'), exchange('bob', 'GET', '/feed')]
    const { h } = host(ledger, port)
    const twins = await capturePrewriteTwins(h, 'alice', 'POST /comments')
    const write = exchange('alice', 'POST', '/feed', 201)
    ledger.push(write)
    afterWrite = true
    clock.now = 1_100
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 1_100 },
      twins,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind, 'swept')
    if (res.kind !== 'swept') return
    assert.deepEqual(res.candidates[0], {
      kind: 'inconclusive',
      url: `${ORIGIN}/feed`,
      reason: 'final_url_mismatch',
      drift: {
        kind: 'stored_twin_parity_drift',
        dimension: 'route_template',
        probe: {
          persona: 'bob',
          page: { origin: ORIGIN, pathTemplate: '/feed/elsewhere' },
          queryKeys: [],
        },
        twin: { persona: 'bob', page: { origin: ORIGIN, pathTemplate: '/feed' }, queryKeys: [] },
      },
    })
  })

  it('(a) refuses a writer with no distinct principal and an unobserved write', async () => {
    const { port } = fakePort({ now: 0 }, () => ({}))
    const write = exchange('alice', 'POST', '/comments', 201)
    const { h } = host([write], port)
    const solo = await sweepCrossPrincipalRenders(
      { ...h, personas: ['alice'] },
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(solo.kind, 'no_distinct_principal')
    const missing = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: 'ex-nope', handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(missing.kind, 'write_not_observed')
  })

  it('(a) a second label on the writer credential is the same principal, never principal_b', async () => {
    const { port, visits } = fakePort({ now: 0 }, () => ({}))
    const write = exchange('alice', 'POST', '/comments', 201)
    const { h } = host([exchange('alice', 'GET', '/feed', 200), write], port)
    const sweep = (personas: readonly string[], credentialOf: (p: string) => string | null) =>
      sweepCrossPrincipalRenders(
        { ...h, personas, credentialOf },
        { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
        null,
        NO_FAILED_NAVS,
      )
    // `bob` is a different label, but the host attests it rides the credential alice's write carried on the wire.
    const aliasOnly = await sweep(['alice', 'bob'], p => (p === 'bob' ? 'alice' : null))
    assert.equal(aliasOnly.kind, 'no_distinct_principal')
    // An unattested alias label (no host credential) is never a distinct principal.
    const anonWriter = exchange('anonymous', 'POST', '/comments', 201)
    const anon = await sweepCrossPrincipalRenders(
      { ...host([anonWriter], port).h, personas: ['anonymous', 'anon'], credentialOf: () => null },
      { exchangeId: anonWriter.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(anon.kind, 'no_distinct_principal')
    assert.equal(visits.length, 0, 'no same-principal render was ever visited')
    // A genuine second principal after the alias is chosen instead.
    const chosen = await sweep(['alice', 'bob', 'carol'], p => (p === 'bob' ? 'alice' : p))
    assert.equal(chosen.kind, 'swept')
    if (chosen.kind === 'swept') assert.deepEqual(chosen.viewers, ['carol'])
  })

  it('(b) a non-safe wire method aborts fail-closed to inconclusive; a sibling safe page still renders', async () => {
    const { port } = fakePort({ now: 1_000 }, (_p, url) =>
      url.endsWith('/a')
        ? { wire: [{ method: 'POST', url: `${ORIGIN}/api/mark-read` }] }
        : { wire: [{ method: 'GET', url: `${ORIGIN}/b.js` }] },
    )
    const write = exchange('alice', 'POST', '/a', 201)
    const { h, counters } = host(
      [write, exchange('alice', 'GET', '/a'), exchange('alice', 'GET', '/b')],
      port,
    )
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind, 'swept')
    if (res.kind !== 'swept') return
    assert.deepEqual(
      res.candidates.map(c => (c.kind === 'inconclusive' ? c.reason : c.kind)),
      ['wire_unsafe_method', 'probe_only'],
    )
    assert.ok(!counters.includes('coding_prove.browser_render_sweep.prewrite_twin_settled'))
  })

  it('(b) a port that let an unsafe request through on a loaded visit still fails closed', async () => {
    const leaky: RenderSweepBrowserPort = {
      async visit({ url }) {
        return {
          kind: 'loaded',
          hydration: QUIESCED_HYDRATION,
          subresources: null,
          documentLoad: { finalUrl: url, status: 200 },
          startedAtMs: 10,
          endedAtMs: 20,
          wire: [{ method: 'DELETE', url }],
          finalUrl: url,
          attestation: NOT_ATTESTED,
        }
      },
    }
    const write = exchange('alice', 'POST', '/x', 201)
    const { h } = host([write, exchange('alice', 'GET', '/x')], leaky)
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind === 'swept' && res.candidates[0]?.kind, 'inconclusive')
  })

  it('(c) pre-write twins only on templates principal_b fetched 2xx before the write (path params and queries included)', async () => {
    const { port, visits } = fakePort({ now: 1_000 }, () => ({}))
    const ledger = [
      exchange('alice', 'GET', '/both'),
      exchange('bob', 'GET', '/both'),
      exchange('alice', 'GET', '/items/12345'),
      exchange('bob', 'GET', '/items/12345'),
      exchange('alice', 'GET', '/search?q=x'),
      exchange('bob', 'GET', '/search?q=x'),
      exchange('alice', 'GET', '/solo'),
      exchange('alice', 'GET', '/denied'),
      exchange('bob', 'GET', '/denied', 403),
    ]
    const { h } = host(ledger, port)
    const twins = await capturePrewriteTwins(h, 'alice', 'POST /comments')
    assert.ok(twins)
    const fetchedByBob = [`${ORIGIN}/both`, `${ORIGIN}/items/12345`, `${ORIGIN}/search?q=x`]
    assert.deepEqual([...twins.of('bob').keys()], fetchedByBob)
    // `/solo` (never fetched by bob) and `/denied` (bob got 403) are never twin-rendered.
    assert.deepEqual(
      visits.map(v => v.url),
      fetchedByBob,
    )
  })

  it('(c) counts every pre-write twin it drops by reason, and none it captured', async () => {
    const { port } = fakePort({ now: 1_000 }, (_p, url) => {
      if (url.endsWith('/unsafe')) return { wire: [{ method: 'POST', url: `${ORIGIN}/seen` }] }
      return url.endsWith('/broken') ? { failed: true } : {}
    })
    const ledger = ['/unsafe', '/broken', '/ok'].map(path => exchange('bob', 'GET', path))
    const dropped = async (remainingMs?: () => number | null) => {
      const { h, counters } = host(ledger, port, remainingMs)
      const twins = await capturePrewriteTwins(h, 'alice', 'POST /comments')
      const name = 'coding_prove.browser_render_sweep.prewrite_twin_dropped.'
      assert.ok(counters.every(c => c.startsWith(name)))
      return { kept: twins?.of('bob').size, reasons: counters.map(c => c.slice(name.length)) }
    }
    assert.deepEqual(await dropped(), {
      kept: 1,
      reasons: ['wire_unsafe_method', 'visit_failed.browser_error'],
    })
    assert.deepEqual(await dropped(() => 0), { kept: 0, reasons: ['budget_exhausted'] })
    assert.deepEqual(await dropped(() => null), { kept: 0, reasons: ['round_clock_unarmed'] })
  })

  it('(c) twins of pages the round read leave the write room for as much as one more visit', async () => {
    const clock = { now: 0 }
    const { port, visits } = fakePort(clock, () => ({}))
    const tookMs: number[] = []
    const timed: RenderSweepBrowserPort = {
      visit: async req => {
        const from = clock.now
        clock.now += 95
        const visit = await port.visit(req)
        tookMs.push(clock.now - from)
        return visit
      },
    }
    const ledger = Array.from({ length: 40 }, (_, i) => exchange('bob', 'GET', `/page-${i}`))
    const { h, counters } = host(ledger, timed, () => Math.max(0, 1_000 - clock.now))
    const twins = await capturePrewriteTwins(h, 'alice', 'POST /comments')
    const leftMs = 1_000 - clock.now
    const longestMs = Math.max(...tookMs)
    assert.ok(leftMs >= longestMs, `left ${leftMs}ms, one visit took ${longestMs}ms`)
    // It stops for the write alone: one more visit would have left less than that.
    assert.ok(leftMs < 2 * longestMs, `left ${leftMs}ms, one visit took ${longestMs}ms`)
    assert.equal(twins?.of('bob').size, visits.length)
    assert.equal(counters.length, 40 - visits.length)
    assert.ok(counters.every(c => c.endsWith('.prewrite_twin_dropped.left_to_write.likely')))
  })

  it('(c) twins captured after the write reached the ledger never pair', async () => {
    const { port } = fakePort({ now: 1_000 }, () => ({}))
    const write = exchange('alice', 'POST', '/both', 201)
    const ledger = [exchange('alice', 'GET', '/both'), exchange('bob', 'GET', '/both'), write]
    const { h } = host(ledger, port)
    const late = await capturePrewriteTwins(h, 'alice', 'POST /comments')
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      late,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind === 'swept' && res.candidates[0]?.kind, 'probe_only')
  })

  it('(d) the operator round budget halts the sweep cleanly without a count cap', async () => {
    const { port, visits } = fakePort({ now: 1_000 }, () => ({}))
    const write = exchange('alice', 'POST', '/w', 201)
    const reads = Array.from({ length: 40 }, (_, i) =>
      exchange('alice', 'GET', `/page-${String.fromCharCode(97 + (i % 26))}${i}`),
    )
    let budget = 3
    const { h } = host([write, ...reads], port, () => (budget-- > 0 ? 1_000 : 0))
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(res.kind, 'swept')
    if (res.kind !== 'swept') return
    assert.equal(res.halt, 'budget_exhausted')
    assert.equal(visits.length, 3)
    assert.ok(visits.every(v => v.timeoutMs === 1_000))
    assert.equal(res.candidates.length, 40)
    assert.equal(res.candidates.filter(c => c.kind === 'not_visited').length, 37)

    const unlimited = fakePort({ now: 1_000 }, () => ({}))
    const all = await sweepCrossPrincipalRenders(
      host([write, ...reads], unlimited.port).h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(all.kind === 'swept' && all.halt, 'complete')
    assert.equal(unlimited.visits.length, 40)

    const unarmed = await sweepCrossPrincipalRenders(
      host([write, ...reads], port, () => null).h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      NO_FAILED_NAVS,
    )
    assert.equal(unarmed.kind === 'swept' && unarmed.halt, 'round_clock_unarmed')
  })
})
