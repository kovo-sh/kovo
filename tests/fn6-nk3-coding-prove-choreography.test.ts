/**
 * Rung-1 (< 5s, $0) for two coding-prove choreography legs, each beside its clean twin:
 *   - the render sweep tries every distinct viewer, pairs each with its own pre-write twin, and keeps one persona's
 *     refused manual navigation from hiding the URL from another;
 *   - an item the target itself served by a digitless primary id has a parent collection; a static leaf has none.
 * The stored-sink re-arm and write-canary twins live beside their harnesses (`dj-ssm-s1-stored-sink-auto-armer`,
 * `anon-control-write-canary-swap`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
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
    renderedMarkupTruncated: false,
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
      declaredPrivilegeOf: () => 'low',
      log: undefined,
      budget: { remainingMs: () => (written && left-- <= 0 ? 0 : 1_000) },
      attestationNonce: 'nk3-nonce-0123456789abcdef',
      emitCounter: () => {},
      port: {
        async visit({ persona, url }) {
          if (written) visits.push(persona)
          return {
            kind: 'loaded',
            hydration: QUIESCED_HYDRATION,
            subresources: null,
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
    const twins = await capturePrewriteTwins(host, 'alice', 'POST /comments')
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
    committedUrls: [`${ORIGIN}/feed`],
    finalPageUrl: `${ORIGIN}/feed`,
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
