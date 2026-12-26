/**
 * Rung-1 (< 5s, $0) for two coding-prove choreography legs, each beside its clean twin:
 *   - the render sweep tries every distinct viewer, pairs each with its own pre-write twin, and keeps one persona's
 *     refused manual navigation from hiding the URL from another;
 *   - an item the target itself served by a digitless primary id has a parent collection; a static leaf has none.
 * The stored-sink re-arm and write-canary twins live beside their harnesses (`dj-ssm-s1-stored-sink-auto-armer`,
 * `anon-control-write-canary-swap`).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  brokerPreProbeRoleRestriction,
  type PreProbeWitnessDeps,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  idScopedParentCollectionOf,
  observedPrimaryIdsOf,
} from '../src/server/verify/coding-prove/choreography/path-parent.ts'
import {
  capturePrewriteTwins,
  failedManualNavigationUrls,
  sweepCrossPrincipalRenders,
  type RenderSweepHost,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const HANDLE = '__KOVO_MINT_nk3__'
const JSON_HDR = { 'content-type': 'application/json' }

const exchange = (
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId'>,
): RecordedProveExchange => ({
  seq: 1,
  origin: ORIGIN,
  method: 'GET',
  path: '/feed',
  pathAndQuery: '/feed',
  query: {},
  rawRequestUrl: `${ORIGIN}/feed`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: over.actorPersona ?? 'alice',
  usedHandles: [],
  ...over,
})

describe('render sweep: every distinct viewer until one executes', () => {
  const facts = (callbackCount: number): ArmedVisitFacts => ({
    hydration: QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: false,
    callback: null,
    callbackCount,
    callbacks: [],
    documentLoad: null,
    rejectedAttempts: 0,
    shortAlias: { status: 'intact' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  })

  /** `alice` writes after bob, carol and dave read `/feed`; only `executesFor` renders the stored input live. */
  async function sweep(
    executesFor: string | null,
    manual: readonly BrowserAttestationRecord[] = [],
    visitsLeft = Number.POSITIVE_INFINITY,
  ) {
    let now = 0
    let left = visitsLeft
    let written = false
    const visits: string[] = []
    const viewers = ['bob', 'carol', 'dave']
    const exchanges = viewers.map(p => exchange({ exchangeId: `read-${p}`, actorPersona: p }))
    const host: RenderSweepHost = {
      exchanges,
      personas: ['alice', ...viewers],
      credentialOf: p => p,
      budget: { remainingMs: () => (written && left-- <= 0 ? 0 : 1_000) },
      attestationNonce: 'nk3-nonce-0123456789abcdef',
      emitCounter: () => {},
      port: {
        async visit({ persona, url }) {
          if (written) visits.push(persona)
          return {
            kind: 'loaded',
            hydration: QUIESCED_HYDRATION,
            documentLoad: { finalUrl: url, status: 200 },
            startedAtMs: ++now,
            endedAtMs: ++now,
            wire: [{ method: 'GET', url }],
            finalUrl: url,
            attestation: facts(written && persona === executesFor ? 1 : 0),
          }
        },
      },
    }
    const twins = await capturePrewriteTwins(host, 'alice')
    exchanges.push(
      exchange({
        exchangeId: 'write',
        method: 'POST',
        path: '/feed',
        requestHeaders: JSON_HDR,
        requestBody: '{"text":"x"}',
        requestJson: { text: 'x' },
        status: 201,
        usedHandles: [HANDLE],
      }),
    )
    written = true
    const out = await sweepCrossPrincipalRenders(
      host,
      { exchangeId: 'write', handle: HANDLE, completedAtMs: now },
      twins,
      failedManualNavigationUrls(manual),
    )
    assert.ok(out.kind === 'swept')
    return { out, visits }
  }

  const refusedNav = (persona: string): BrowserAttestationRecord => ({
    ...facts(0),
    navigationId: `nav-${persona}`,
    navigatedUrls: [`${ORIGIN}/feed`, `${ORIGIN}/feed`],
    entry: 'visit',
    stepsCarryNonce: false,
    persona,
    roleTag: null,
    attestationNonce: 'nk3-nonce-0123456789abcdef',
    documentLoad: {
      url: `${ORIGIN}/feed`,
      finalUrl: `${ORIGIN}/feed`,
      status: 403,
      hops: [{ url: `${ORIGIN}/feed`, status: 403 }],
    },
    startedAtMs: 0,
    endedAtMs: 1,
    priorExchangeCount: 0,
  })

  test('TP twin: passes a silent 200 viewer, pairs the executing one with its own twin, then stops', async () => {
    const { out, visits } = await sweep('carol')
    assert.deepEqual(visits, ['bob', 'carol'])
    assert.deepEqual(out.viewers, ['bob', 'carol'])
    for (const c of out.candidates)
      assert.ok(c.kind === 'paired' && c.twin.persona === c.probe.persona)
  })

  test('clean twin: silent for everyone, so every viewer is tried and nothing executes', async () => {
    const { out, visits } = await sweep(null)
    assert.deepEqual(visits, ['bob', 'carol', 'dave'])
    assert.ok(
      out.candidates.every(c => c.kind === 'paired' && c.probe.attestation.callbackCount === 0),
    )
  })

  test("one viewer's refused manual navigation never hides the URL from another", async () => {
    const { out, visits } = await sweep('carol', [refusedNav('bob')])
    assert.deepEqual(visits, ['carol'])
    assert.deepEqual(
      out.candidates.map(c => c.kind),
      ['failed_manual_navigation', 'paired'],
    )
  })

  test('a spent round budget halts the remaining viewers', async () => {
    const { out, visits } = await sweep('carol', [], 1)
    assert.deepEqual(visits, ['bob'])
    assert.equal(out.halt, 'budget_exhausted')
  })
})

describe('parent collection of an item the target served by a digitless primary id', () => {
  const COLLECTION = '/api/projects'
  const LISTING = JSON.stringify([{ id: 'acme-docs' }, { id: 'Other Docs' }])
  const served = (responseBody: string, over: Partial<RecordedProveExchange> = {}) =>
    exchange({ exchangeId: 'list', responseHeaders: JSON_HDR, responseBody, ...over })
  const resolve = (path: string, round: readonly RecordedProveExchange[]) =>
    idScopedParentCollectionOf(path, () =>
      observedPrimaryIdsOf(ORIGIN, { kind: 'truncated' }, round),
    )

  test('resolves a served slug at the leaf or above one tail, decoded, with its scoping query', () => {
    const round = [served(LISTING)]
    const via = 'observed_primary_id'
    for (const [path, parent] of [
      [`${COLLECTION}/acme-docs`, COLLECTION],
      [`${COLLECTION}/acme-docs/archive?org=a`, `${COLLECTION}?org=a`],
      [`${COLLECTION}/Other%20Docs`, COLLECTION],
    ] as const)
      assert.deepEqual(resolve(path, round), { kind: 'collection', path: parent, via })
    const own = [served('{"id":"acme-docs","name":"Docs"}')]
    assert.equal(resolve(`${COLLECTION}/acme-docs`, own).kind, 'collection')
  })

  test('an id-shaped segment decides without reading any recorded response', () => {
    const out = idScopedParentCollectionOf(`${COLLECTION}/p-7/archive`, () =>
      assert.fail('the recorded responses were read'),
    )
    assert.deepEqual(out, { kind: 'collection', path: COLLECTION, via: 'concrete_id_shape' })
  })

  test('names nothing for a static leaf, a refused or foreign-origin listing, or a non-id field', () => {
    const none = { kind: 'none' }
    const slug = `${COLLECTION}/acme-docs`
    assert.deepEqual(resolve(`${COLLECTION}/settings`, [served(LISTING)]), none)
    assert.deepEqual(resolve(slug, [served(LISTING, { status: 403 })]), none)
    assert.deepEqual(resolve(slug, [served(LISTING, { origin: 'http://other.test' })]), none)
    assert.deepEqual(resolve(slug, [served('[{"id":"p-1","ownerId":"acme-docs"}]')]), none)
    assert.deepEqual(resolve('/acme-docs', [served(LISTING)]), none)
  })

  /** The live pre-probe leg over a loopback app that lists `/api/projects` to `readers`. */
  async function preProbe(t: TestContext, readers: readonly string[], leaf: string) {
    const { origin } = await listenDisposable(t, (req, res) => {
      const ok = readers.includes(String(req.headers['x-persona']))
      res.writeHead(ok ? 200 : 403, JSON_HDR).end(ok ? LISTING : '{"error":"forbidden"}')
    })
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    const hops: string[] = []
    const counters: string[] = []
    const read = async (persona: string, pathAndQuery: string) => {
      const res = await fetch(`${origin}${pathAndQuery}`, { headers: { 'x-persona': persona } })
      const n = hops.push(`${persona} ${pathAndQuery} ${res.status}`)
      const ex: RecordedRequestExchange = {
        exchangeId: `x-${n}`,
        origin,
        method: 'GET',
        pathAndQuery,
        persona,
        requestHeaders: { accept: 'application/json' },
        status: res.status,
        responseHeaders: Object.fromEntries(res.headers.entries()),
        responseBody: await res.text(),
        timestampMs: n,
      }
      ledger.recordExchange({
        ...ex,
        ...custodyStamps({}),
        credKey: persona,
        tenant: 'tenant-a',
        dispatchedAfter: n - 1,
      })
      return ex
    }
    // The owner's own earlier listing is what makes `acme-docs` a served primary id.
    await read('owner', COLLECTION)
    hops.length = 0
    const persona = (id: string) => ({ id, tenant: 'tenant-a', role: id })
    const deps: PreProbeWitnessDeps = {
      personas: [persona('owner'), persona('member')],
      personaInfoOf: persona,
      roleWitnesses: createRoleWitnessPort(ledger),
      memberAlive: {
        kind: 'bound',
        budgetMs: () => 2_000,
        send: req => read(req.credKey, req.pathAndQuery),
      },
      onCounter: name => void counters.push(name),
    }
    const probe = { origin, pathAndQuery: `${COLLECTION}/${leaf}`, actorPersona: 'member' }
    await brokerPreProbeRoleRestriction(deps, probe, new Set(), [])
    return { ledger, hops, counters }
  }
  const PARENT = 'coding_prove.auto_armer.rbac_parent_witness'

  test('TP twin: the served slug brokers the pair and the ledger holds the role denial', async t => {
    const { ledger, hops, counters } = await preProbe(t, ['owner'], 'acme-docs')
    assert.deepEqual(hops.slice(0, 2), [`owner ${COLLECTION} 200`, `member ${COLLECTION} 403`])
    assert.equal(ledger.pairsRecorded, 1)
    assert.ok(counters.includes(`${PARENT}_brokered`))
    assert.ok(
      counters.includes('coding_prove.auto_armer.rbac_parent_collection.observed_primary_id'),
    )
  })

  test('clean twins: a member who may list mints no denial; a static leaf sends nothing', async t => {
    const open = await preProbe(t, ['owner', 'member'], 'acme-docs')
    assert.equal(open.ledger.pairsRecorded, 0)
    const fixed = await preProbe(t, ['owner'], 'settings')
    assert.deepEqual(fixed.hops, [])
    assert.deepEqual(fixed.counters, [`${PARENT}.no_concrete_id_leaf`])
  })
})
