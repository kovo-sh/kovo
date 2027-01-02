/**
 * Rung-1 (<5s) Post-Redirect-Get stored-XSS planting writes (C104b Change 4 / Edge E4):
 *   (a) a same-origin 302 / 303 handle-carrying write binds a distinct-principal render and the sweep visits it
 *       (`coding_prove.browser_exec.prg_planting_write_bound`);
 *   (b) a PRG write viewed by its own writer (validation-flash self-render) never binds;
 *   (c) a login-sink or cross-origin redirect, a refused write, or a handle-free write is never a planting write;
 *   (d) URLs a manual navigation loaded non-2xx are excluded from the render-sweep fallback;
 *   (e) a viewer's PRG write re-submitting the nonce the server already served it (a form round-tripping a stored
 *       field) is a read-back echo, not a second planting actor; a viewer write without that host-observed read-back
 *       of its own target (self-plant elsewhere, reflected echo, shared session, read-back before the plant) stays an
 *       originator (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
  originatingPlantingWrites,
} from '../src/server/verify/coding-prove/prove-browser-planting-write.ts'
import {
  failedManualNavigationUrls,
  sweepCrossPrincipalRenders,
  type RenderSweepBrowserPort,
  type RenderSweepHost,
  type RenderSweepVisit,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const HANDLE = '__KOVO_MINT_prg__'
const PRG_COUNTER = 'coding_prove.browser_exec.prg_planting_write_bound'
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
let seq = 0

function exchange(
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status = 200,
  opts: {
    location?: string
    handles?: readonly string[]
    responseBody?: string
    credentialFingerprint?: string
  } = {},
): RecordedProveExchange {
  const u = new URL(pathAndQuery, ORIGIN)
  const write = method !== 'GET'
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
    rawRequestBody: write ? 'text=x' : undefined,
    requestHeaders: write ? { 'content-type': 'application/x-www-form-urlencoded' } : {},
    requestBody: write ? 'text=x' : undefined,
    requestJson: undefined,
    status,
    responseHeaders: opts.location === undefined ? {} : { location: opts.location },
    responseBody: opts.responseBody ?? '',
    responseJson: undefined,
    actorPersona,
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: opts.credentialFingerprint ?? actorPersona,
    usedHandles: opts.handles ?? (write ? [HANDLE] : []),
  }
}

/** Canonical loaded-visit sweep port fake (every request is a safe GET of the visited URL). */
function fakePort(clock: { now: number }) {
  const visits: string[] = []
  const port: RenderSweepBrowserPort = {
    async visit({ url, guard }): Promise<RenderSweepVisit> {
      visits.push(url)
      const startedAtMs = (clock.now += 10)
      const event = { method: 'GET', url }
      if (guard.kind === 'consult' && guard.consult(event) === 'abort')
        return { kind: 'aborted', event, startedAtMs, endedAtMs: clock.now }
      return {
        kind: 'loaded',
        hydration: QUIESCED_HYDRATION,
        subresources: null,
        documentLoad: { finalUrl: url, status: 200 },
        startedAtMs,
        endedAtMs: (clock.now += 5),
        wire: [event],
        finalUrl: url,
        attestation: NOT_ATTESTED,
      }
    },
  }
  return { port, visits }
}

function host(exchanges: RecordedProveExchange[], port: RenderSweepBrowserPort) {
  const counters: string[] = []
  const h: RenderSweepHost = {
    exchanges,
    personas: ['alice', 'bob'],
    credentialOf: p => p,
    declaredPrivilegeOf: () => 'low',
    port,
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    attestationNonce: 'prg-nonce-0123456789abcdef',
    emitCounter: name => void counters.push(name),
  }
  return { h, counters }
}

function manualNav(url: string, status: number | null): BrowserAttestationRecord {
  return {
    ...NOT_ATTESTED,
    navigationId: `s:nav:${url}`,
    committedUrls: [url],
    finalPageUrl: url,
    entry: 'visit',
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag: null,
    attestationNonce: 'prg-nonce-0123456789abcdef',
    documentLoad: status === null ? null : { url, finalUrl: url, status, hops: [{ url, status }] },
    startedAtMs: 0,
    endedAtMs: 1,
    priorExchangeCount: 0,
  }
}

describe('PRG planting writes', () => {
  for (const status of [302, 303]) {
    it(`(a) a same-origin ${status} cross-principal PRG write binds and the sweep renders as principal_b`, async () => {
      const write = exchange('alice', 'POST', '/comments', status, { location: '/comments' })
      const ledger = [write, exchange('alice', 'GET', '/comments')]
      const { port, visits } = fakePort({ now: 1_000 })
      const { h, counters } = host(ledger, port)
      const [planted] = findHandlePlantingWrites(ledger, ledger.length, HANDLE)
      assert.equal(planted?.commit, 'post_redirect_get')
      const res = await sweepCrossPrincipalRenders(
        h,
        { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 1_000 },
        null,
        new Map(),
      )
      assert.equal(res.kind, 'swept')
      assert.equal(res.kind === 'swept' && res.viewers.join(), 'bob')
      assert.deepEqual(visits, [`${ORIGIN}/comments`])
      assert.ok(counters.filter(c => c === PRG_COUNTER).length > 0)
    })
  }

  it('(b) a validation-flash self-render (viewer === writer) of a PRG write never binds', () => {
    const write = exchange('alice', 'POST', '/comments/new', 302, { location: '/comments/new' })
    const [planted] = findHandlePlantingWrites([write], 1, HANDLE)
    assert.ok(planted)
    const counters: string[] = []
    const self = bindPlantingWriteViewer(planted, 'alice', n => void counters.push(n))
    assert.equal(self.kind, 'self_render_unwitnessed')
    assert.deepEqual(counters, [])
    // A 2xx write binds without the PRG counter (the kernel still separates writer / viewer itself).
    const ok = exchange('alice', 'POST', '/comments', 201)
    const [accepted] = findHandlePlantingWrites([ok], 1, HANDLE)
    assert.equal(accepted?.commit, 'accepted_2xx')
    const acceptedCounters: string[] = []
    const bound = bindPlantingWriteViewer(accepted!, 'bob', n => void acceptedCounters.push(n))
    assert.equal(bound.kind, 'bound')
    assert.equal(acceptedCounters.length, 0)
  })

  it('(c) login-sink / cross-origin redirects, refused, handle-free and post-render writes are not planting writes', async () => {
    const ledger = [
      exchange('alice', 'POST', '/a', 302, { location: 'http://evil.test/a' }),
      exchange('alice', 'POST', '/b', 302, { location: '/login?next=/b' }),
      exchange('alice', 'POST', '/c', 301, { location: '/c' }),
      exchange('alice', 'POST', '/d', 422),
      exchange('alice', 'POST', '/e', 302, { location: '/e', handles: [] }),
      exchange('alice', 'POST', '/f', 303, { location: '/f' }),
    ]
    const found = findHandlePlantingWrites(ledger, ledger.length, HANDLE)
    assert.deepEqual(
      found.map(w => w.exchange.pathAndQuery),
      ['/f'],
    )
    // Only exchanges completed before the render began count.
    assert.deepEqual(findHandlePlantingWrites(ledger, ledger.length - 1, HANDLE), [])
    const { port, visits } = fakePort({ now: 0 })
    const res = await sweepCrossPrincipalRenders(
      host(ledger, port).h,
      { exchangeId: ledger[0]!.exchangeId, handle: HANDLE, completedAtMs: 0 },
      null,
      new Map(),
    )
    assert.equal(res.kind, 'write_not_observed')
    assert.deepEqual(visits, [])
  })

  it('(d) a URL a manual navigation loaded non-2xx is excluded from the render-sweep fallback', async () => {
    const write = exchange('alice', 'POST', '/posts', 303, { location: '/posts' })
    const ledger = [write, exchange('alice', 'GET', '/posts'), exchange('alice', 'GET', '/broken')]
    const failed = failedManualNavigationUrls([
      manualNav(`${ORIGIN}/broken#frag`, 500),
      manualNav(`${ORIGIN}/posts`, 200),
      manualNav(`${ORIGIN}/unrecorded`, null),
    ])
    assert.deepEqual(failed, new Map([['bob', new Set([`${ORIGIN}/broken`])]]))
    const { port, visits } = fakePort({ now: 1_000 })
    const { h, counters } = host(ledger, port)
    const res = await sweepCrossPrincipalRenders(
      h,
      { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: 1_000 },
      null,
      failed,
    )
    assert.equal(res.kind, 'swept')
    if (res.kind !== 'swept') return
    assert.deepEqual(visits, [`${ORIGIN}/posts`])
    assert.deepEqual(
      res.candidates.map(c => c.kind),
      ['probe_only', 'failed_manual_navigation'],
    )
    assert.ok(
      counters.includes('coding_prove.browser_render_sweep.failed_manual_navigation_skipped'),
    )
  })

  describe('(e) read-back echo attribution', () => {
    const NONCE = 'SsNdkNUXvBB96_UTubpvrTJOVWDrrERN'
    const MINT = { handle: HANDLE, nonce: NONCE }
    const stored = `<textarea name="description">pgt&lt;/textarea&gt;&lt;img onerror="x('${NONCE}')"&gt;</textarea>`
    const actorsOf = (ledger: RecordedProveExchange[]) =>
      originatingPlantingWrites(
        ledger,
        findHandlePlantingWrites(ledger, ledger.length, HANDLE),
        MINT,
      ).map(w => w.exchange.actorPersona)
    // The low writer's public contact-form plant (200), then the viewer converts it: GET the change form (served the
    // stored nonce), POST it back (302 PRG; the round-tripped textarea carries the nonce).
    const plantThenConvert = (read: Parameters<typeof exchange>[4]) => [
      exchange('principal_a', 'POST', '/en/contact-form/u1/', 200),
      exchange('admin', 'GET', '/en/123/crm/request/9/change/', 200, read),
      exchange('admin', 'POST', '/en/123/crm/request/9/change/', 302, {
        location: '/en/123/crm/request/',
      }),
    ]

    it('a viewer PRG re-submission of server-served content is an echo: one planting actor (the writer)', () => {
      const ledger = plantThenConvert({ responseBody: stored })
      assert.equal(findHandlePlantingWrites(ledger, ledger.length, HANDLE).length, 2)
      assert.deepEqual(actorsOf(ledger), ['principal_a'])
    })

    it('a viewer that wrote the nonce without a host-observed read-back stays a second planting actor', () => {
      assert.deepEqual(actorsOf(plantThenConvert({ responseBody: '<form></form>' })), [
        'principal_a',
        'admin',
      ])
    })

    it('a read-back never binds a viewer write to another target: a self-plant elsewhere stays an originator', () => {
      const ledger = [
        exchange('principal_a', 'POST', '/en/contact-form/u1/', 200),
        exchange('admin', 'GET', '/en/123/crm/request/9/change/', 200, { responseBody: stored }),
        exchange('admin', 'POST', '/en/123/notes/', 302, { location: '/en/123/notes/' }),
      ]
      assert.deepEqual(actorsOf(ledger), ['principal_a', 'admin'])
      // A shorter collection path (a fresh create) is not an action on the read resource either.
      const create = [
        exchange('principal_a', 'POST', '/en/contact-form/u1/', 200),
        exchange('admin', 'GET', '/en/123/crm/request/9/change/', 200, { responseBody: stored }),
        exchange('admin', 'POST', '/en/123/crm/request/', 302, {
          location: '/en/123/crm/request/',
        }),
      ]
      assert.deepEqual(actorsOf(create), ['principal_a', 'admin'])
    })

    it('a viewer action on the read resource (a sub-path) is an echo', () => {
      const ledger = [
        exchange('principal_a', 'POST', '/en/contact-form/u1/', 200),
        exchange('admin', 'GET', '/en/123/crm/request/9', 200, { responseBody: stored }),
        exchange('admin', 'POST', '/en/123/crm/request/9/convert', 302, {
          location: '/en/123/crm/request/9',
        }),
      ]
      assert.deepEqual(actorsOf(ledger), ['principal_a'])
    })

    it('a read-back reflecting the viewer-carried handle is no server-held witness', () => {
      const ledger = plantThenConvert({ responseBody: stored, handles: [HANDLE] })
      assert.deepEqual(actorsOf(ledger), ['principal_a', 'admin'])
    })

    it('a read-back under the writer credential (shared session) is no distinct-principal witness', () => {
      const ledger = plantThenConvert({
        responseBody: stored,
        credentialFingerprint: 'principal_a',
      })
      assert.deepEqual(actorsOf(ledger), ['principal_a', 'admin'])
    })

    it('a read-back before the writer plant, or a viewer self-plant first, never shifts the writer', () => {
      const early = [
        exchange('admin', 'GET', '/en/123/crm/request/9/change/', 200, { responseBody: stored }),
        exchange('principal_a', 'POST', '/en/contact-form/u1/', 200),
        exchange('admin', 'POST', '/en/123/crm/request/9/change/', 302, {
          location: '/en/123/crm/request/',
        }),
      ]
      assert.deepEqual(actorsOf(early), ['principal_a', 'admin'])
      // The viewer planted first: the later writer touch echoes the viewer's content, so the viewer stays the writer.
      const selfPlant = [
        exchange('admin', 'POST', '/notes', 303, { location: '/notes' }),
        exchange('principal_a', 'GET', '/notes', 200, { responseBody: stored }),
        exchange('principal_a', 'POST', '/notes', 200),
      ]
      assert.deepEqual(actorsOf(selfPlant), ['admin'])
    })
  })
})
