/**
 * Live Next.js Server Action ledger: Phase-0 records only `Next-Action` ids observed on the wire (a captured browser
 * request frame), bound to the page route they were POSTed to, and persists one bounded fact per origin. Export-name
 * pairing against `'use server'` declarations happens downstream (`pairStaticServerActions`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { BrowserVisitResult, ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  MAX_NEXT_ACTIONS_PER_ORIGIN,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { noteBrowserNextActionFrame } from '../src/server/discovery/providers/phase0/stages/origin-browser-next-signals.ts'
import type { RepoServerActionDeclaration } from '../src/server/discovery/server-action-declarations.ts'
import { pairStaticServerActions } from '../src/server/engine/app-knowledge-static-ops.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://shop.example.test'
const ID_CHECKOUT = 'a1'.repeat(20) // 40 hex
const ID_PROFILE = '7f' + 'b2'.repeat(20) // 42 hex (Next 15 type-prefixed)
const hex40 = (n: number): string => n.toString(16).padStart(40, '0')

interface CapturedFact {
  origin: string
  summary: string
  data?: Record<string, unknown>
  sourceOrigins?: string[]
}

function recordingStorage(opts: { run?: boolean; worker?: boolean } = {}) {
  const facts: CapturedFact[] = []
  const events: Array<{ kind: string; payload?: Record<string, unknown> }> = []
  const storage = {
    run: () => (opts.run === false ? undefined : { id: 'run_1' }),
    worker: () => (opts.worker === false ? undefined : { id: 'asg_1', sourceOrigins: [ORIGIN] }),
    addFact: (_r: unknown, _a: unknown, input: CapturedFact) => {
      facts.push(input)
      return input
    },
    event: (_runId: string, kind: string, _msg: string, payload?: Record<string, unknown>) => {
      events.push({ kind, payload })
    },
  }
  return { storage, facts, events }
}

describe('Next.js Server Action ledger', () => {
  it('addObserved lowercases ids, keeps the first page route, dedupes, and rejects malformed ids', () => {
    const ledger = new NextServerActionLedger()
    const first = ledger.addObserved({ origin: ORIGIN, actionId: ` ${ID_CHECKOUT.toUpperCase()} `, pageRoute: '/checkout?step=1' })
    assert.deepEqual(first, { origin: ORIGIN, actionId: ID_CHECKOUT, pageRoute: '/checkout', headerHint: 'Next-Action' })
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: ID_CHECKOUT, pageRoute: '/other' })?.pageRoute, '/checkout')

    // A route-less first sighting adopts the first route seen later.
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: ID_PROFILE })?.pageRoute, undefined)
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: ID_PROFILE, pageRoute: '/profile#x' })?.pageRoute, '/profile')

    for (const bad of ['not-a-hash', 'ab'.repeat(10), 'g'.repeat(40), hex40(1) + 'abc', '']) {
      assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: bad }), null, bad)
    }
    assert.deepEqual(ledger.hints().map(h => h.actionId), [ID_CHECKOUT, ID_PROFILE])
  })

  it('caps distinct ids per origin and counts overflow as dropped', () => {
    const ledger = new NextServerActionLedger()
    for (let i = 0; i < MAX_NEXT_ACTIONS_PER_ORIGIN + 5; i += 1) ledger.addObserved({ origin: ORIGIN, actionId: hex40(i) })
    assert.equal(ledger.hints().length, MAX_NEXT_ACTIONS_PER_ORIGIN)
    // An already-recorded id is still returned on a full bucket; a new one is not.
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: hex40(0) })?.actionId, hex40(0))
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: hex40(MAX_NEXT_ACTIONS_PER_ORIGIN + 9) }), null)
    // The cap is per origin.
    assert.ok(ledger.addObserved({ origin: 'https://other.example.test', actionId: hex40(1) }))

    const { storage, events } = recordingStorage()
    ledger.flush(storage as never, 'run_1', 'asg_1')
    assert.deepEqual(events[0]!.payload, {
      actions: MAX_NEXT_ACTIONS_PER_ORIGIN + 1,
      withPageRoute: 0,
      dropped: 6,
      observed: MAX_NEXT_ACTIONS_PER_ORIGIN + 1,
    })
  })

  it('flush writes one next_server_actions fact per origin with the ledger hints', () => {
    const ledger = new NextServerActionLedger()
    const other = 'https://admin.example.test'
    ledger.addObserved({ origin: ORIGIN, actionId: ID_CHECKOUT, pageRoute: '/checkout' })
    ledger.addObserved({ origin: ORIGIN, actionId: ID_PROFILE })
    ledger.addObserved({ origin: other, actionId: ID_CHECKOUT, pageRoute: '/admin' })

    const { storage, facts, events } = recordingStorage()
    assert.equal(ledger.flush(storage as never, 'run_1', 'asg_1'), 2)
    assert.deepEqual(events, [
      { kind: 'phase0.next_server_actions', payload: { actions: 3, withPageRoute: 2, dropped: 0, observed: 3 } },
    ])
    assert.deepEqual(facts.map(f => [f.origin, f.summary, f.sourceOrigins]), [
      [ORIGIN, `2 live Next-Action id(s) observed on ${ORIGIN}.`, [ORIGIN]],
      [other, `1 live Next-Action id(s) observed on ${other}.`, [other]],
    ])
    assert.equal(facts[0]!.data?.subkind, 'next_server_actions')
    assert.equal(facts[0]!.data?.origin, ORIGIN)
    assert.deepEqual(facts[0]!.data?.actions, [
      { origin: ORIGIN, actionId: ID_CHECKOUT, pageRoute: '/checkout', headerHint: 'Next-Action' },
      { origin: ORIGIN, actionId: ID_PROFILE, headerHint: 'Next-Action' },
    ])
  })

  it('flush is a no-op without actions, and writes no fact without run + assignment rows', () => {
    const strict = {
      run: () => { throw new Error('unexpected') },
      worker: () => { throw new Error('unexpected') },
      addFact: () => { throw new Error('unexpected') },
      event: () => { throw new Error('unexpected') },
    }
    assert.equal(new NextServerActionLedger().flush(strict as never, 'run_1', 'asg_1'), 0)

    const ledger = new NextServerActionLedger()
    ledger.addObserved({ origin: ORIGIN, actionId: ID_CHECKOUT })
    for (const [opts, assignmentId] of [
      [{ run: false }, 'asg_1'],
      [{ worker: false }, 'asg_1'],
      [{}, undefined],
    ] as const) {
      const { storage, facts, events } = recordingStorage(opts)
      assert.equal(ledger.flush(storage as never, 'run_1', assignmentId), 0)
      assert.equal(facts.length, 0)
      assert.deepEqual(events.map(e => e.kind), ['phase0.next_server_actions'])
    }
  })

  it('a failing fact write is reported as an event, not thrown', () => {
    const ledger = new NextServerActionLedger()
    ledger.addObserved({ origin: ORIGIN, actionId: ID_CHECKOUT })
    const { storage, events } = recordingStorage()
    storage.addFact = () => { throw new Error('disk full') }
    assert.equal(ledger.flush(storage as never, 'run_1', 'asg_1'), 0)
    assert.deepEqual(events.map(e => e.kind), ['phase0.next_server_actions', 'phase0.next_server_actions_fact_failed'])
    assert.deepEqual(events[1]!.payload, { origin: ORIGIN, error: 'disk full' })
  })
})

describe('browser Next-Action frame observation', () => {
  const frame = (over: Partial<{ method: string; url: string; origin: string; requestHeaders: Record<string, string> }> = {}) => ({
    method: 'POST',
    url: `${ORIGIN}/checkout?x=1`,
    origin: ORIGIN,
    requestHeaders: { 'next-action': ID_CHECKOUT },
    ...over,
  })

  it('records a same-origin POST Next-Action id once per (id, page route)', () => {
    const run = { nextActionLedger: new NextServerActionLedger() }
    const oc = { origin: ORIGIN }
    const upper = frame({ requestHeaders: { 'Next-Action': ID_CHECKOUT.toUpperCase() } })
    const hint = noteBrowserNextActionFrame(run as never, oc as never, upper)
    assert.deepEqual(hint, { origin: ORIGIN, actionId: ID_CHECKOUT, pageRoute: '/checkout', headerHint: 'Next-Action' })
    assert.equal(noteBrowserNextActionFrame(run as never, oc as never, frame()), null, 'repeat frame is not re-reported')
    assert.equal(run.nextActionLedger.hints().length, 1)
  })

  it('ignores non-POST, cross-origin, header-less, and malformed-id frames', () => {
    const run = { nextActionLedger: new NextServerActionLedger() }
    const oc = { origin: ORIGIN }
    for (const f of [
      frame({ method: 'GET' }),
      frame({ origin: 'https://evil.example.test', url: 'https://evil.example.test/checkout' }),
      frame({ url: 'https://evil.example.test/checkout' }),
      frame({ requestHeaders: { accept: 'text/x-component' } }),
      frame({ requestHeaders: { 'next-action': 'not-a-hash' } }),
    ]) {
      assert.equal(noteBrowserNextActionFrame(run as never, oc as never, f), null, JSON.stringify(f))
    }
    assert.equal(run.nextActionLedger.hints().length, 0)
  })

  it('Phase-0 records an observed action as POST <pageRoute> without any fetched Next.js chunk', async t => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-browser-signals-'))
    t.after(() => rmSync(repoDir, { recursive: true, force: true }))
    const APP = 'https://app.example.test'
    const OBSERVED_ID = 'ab'.repeat(20)

    const exchange = (
      req: Pick<BrokerHttpRequest, 'origin' | 'method' | 'pathAndQuery'>,
      status: number,
      mediaType: string,
      body: string,
    ): BrokerExchangeResult =>
      ({
        id: `ex-${Math.random().toString(36).slice(2)}`,
        origin: req.origin,
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        status,
        mediaType,
        respHeaders: { 'content-type': mediaType },
        reqHeaders: {},
        body,
        bodyPreview: body.slice(0, 256),
        bodySha256: '0'.repeat(64),
        truncated: false,
        elapsedMs: 1,
        redirectPaths: [],
        redirectOrigins: [req.origin],
        finalOrigin: req.origin,
        finalPathAndQuery: req.pathAndQuery,
        personaHandle: null,
        createdAt: Date.now(),
      }) as unknown as BrokerExchangeResult

    const brokerPaths: string[] = []
    const broker = {
      async executeHttp(req: BrokerHttpRequest) {
        brokerPaths.push(req.pathAndQuery)
        // The seed document carries no `/_next/` script (an auth shell); only the browser renders the app.
        if (req.pathAndQuery === '/') return exchange(req, 200, 'text/html', '<html><body>loading</body></html>')
        return exchange(req, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker

    type FrameSink = (frame: Record<string, unknown>) => void
    const browser = {
      async visitPage(req: { origin: string; pathAndQuery: string; onCapturedFrame?: FrameSink }): Promise<BrowserVisitResult> {
        const list = { origin: APP, method: 'GET' as const, pathAndQuery: '/environments/env_1/surveys' }
        req.onCapturedFrame?.({
          method: 'POST',
          url: `${APP}/environments/env_1/surveys`,
          origin: APP,
          resourceType: 'fetch',
          persona: null,
          requestHeaders: { 'Next-Action': OBSERVED_ID.toUpperCase(), accept: 'text/x-component' },
          requestBody: '[]',
          requestBodyTruncated: false,
          status: 200,
          mediaType: 'text/x-component',
          responseBody: null,
          responseBodyTruncated: false,
          frameworkRpc: true,
        })
        return {
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          finalUrl: `${req.origin}${req.pathAndQuery}`,
          title: 'app',
          links: [],
          forms: [],
          xhrRequests: [],
          allRequests: [],
          exchanges: [exchange(list, 200, 'text/html', '<html><body>surveys</body></html>')],
          localStorageKeys: [],
          sessionStorageKeys: [],
          postMessageListeners: { count: 0, hasOnMessage: false },
          domSnippet: '<html><body>app</body></html>',
        } as unknown as BrowserVisitResult
      },
    } as unknown as ScopedBrowser

    const grant = {
      runId: 'test-run',
      scopeRevision: 1,
      tier: 2,
      allowLocalLab: true,
      personas: new Map(),
      canRead: (origin: string) => origin.startsWith(APP),
      canWrite: (origin: string) => origin.startsWith(APP),
      canUseAuth: () => true,
      audit() {},
    } as unknown as Grant
    const { storage } = makeStore(t, 'kovo-next-browser-signals-')
    const setup = await setupApprovedRun(storage, { seeds: [APP], tier: 2 })
    const run = storage.run(setup.runId)
    const asset = run.candidates.find(c => c.origin === APP) ?? run.candidates[0]!
    const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0', 'Next actions', { sourceOrigins: [APP] })
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 2,
      origins: [APP],
      perOriginCap: 40,
      reposDir: repoDir,
      broker,
      browser,
      grant,
      signal: AbortSignal.timeout(20_000),
      assignmentId: worker.id,
    })

    assert.ok(!brokerPaths.some(p => p.includes('/_next/')), 'the broker never fetched a Next.js script')
    const observed = (result.runtimeServerActions ?? []).find(a => a.actionId === OBSERVED_ID)
    assert.equal(observed?.pageRoute, '/environments/env_1/surveys', JSON.stringify(observed))
    const endpoints = storage.listEndpoints(setup.runId, { origin: APP, offset: 0 })
    const pageEp = endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/environments/:id/surveys')
    assert.ok(pageEp, 'the observed action is recorded as POST <pageRoute>')
    assert.ok(
      storage.listEndpointParams(setup.runId).some(p => p.endpointId === pageEp.id && p.name === 'Next-Action' && p.location === 'header'),
      'with a Next-Action header param',
    )
    assert.ok(!endpoints.some(e => e.pathTemplate.startsWith('/_next/action')), 'no synthetic /_next/action endpoint')
    const fact = storage
      .listFacts(setup.runId, { kind: 'note' })
      .find(f => (f.data as { subkind?: string } | undefined)?.subkind === 'next_server_actions')
    assert.ok(fact, 'structured next_server_actions fact persisted')
    assert.equal(fact.summary, `1 live Next-Action id(s) observed on ${APP}.`)
  })
})

/** One `'use server'` declaration; its colocated `app/` file is the page template the closure fallback matches. */
const declaration = (name: string, file: string, line: number): RepoServerActionDeclaration => ({ name, file, line })

describe('route-module closure fallback pairing', () => {
  const origin = 'http://app.test'
  const records = [
    declaration('updateSurveyAction', 'app/environments/[environmentId]/surveys/actions.ts', 4),
    declaration('createTagAction', 'app/environments/[environmentId]/tags/actions.ts', 3),
    declaration('deleteTagAction', 'app/environments/[environmentId]/tags/actions.ts', 9),
  ]

  it('pairs a nameless live action with its page sole unpaired static export', () => {
    const { live, sourceOnly } = pairStaticServerActions(
      [{ origin, actionId: hex40(20), pageRoute: '/environments/env-1/surveys' }],
      records,
    )
    assert.equal(live[0]!.source?.name, 'updateSurveyAction')
    assert.deepEqual(sourceOnly.map(s => s.symbol).sort(), ['createTagAction', 'deleteTagAction'])
  })

  it('stays unpaired on ambiguity: two static exports on the page, or two nameless live actions', () => {
    const twoStatic = pairStaticServerActions([{ origin, actionId: hex40(21), pageRoute: '/environments/env-1/tags' }], records)
    assert.equal(twoStatic.live[0]!.source, undefined)
    const twoLive = pairStaticServerActions(
      [
        { origin, actionId: hex40(22), pageRoute: '/environments/env-1/surveys' },
        { origin, actionId: hex40(23), pageRoute: '/environments/env-1/surveys' },
      ],
      records,
    )
    assert.deepEqual(twoLive.live.map(l => l.source), [undefined, undefined])
    // Once the named action pairs, the remaining nameless one is its page's sole unpaired action again.
    const named = pairStaticServerActions(
      [
        { origin, actionId: hex40(24), exportName: 'createTagAction', pageRoute: '/environments/env-1/tags' },
        { origin, actionId: hex40(25), pageRoute: '/environments/env-1/tags' },
      ],
      records,
    )
    assert.deepEqual(named.live.map(l => l.source?.name), ['createTagAction', 'deleteTagAction'])
  })
})
