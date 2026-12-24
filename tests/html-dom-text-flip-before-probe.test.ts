/**
 * @kernel
 * QA bug-hunt confirmed kernel FP `c60-0702bc9c75`, Rung 1 (<1s, $0), defensive QA verification only: in-process sealed
 * fixtures through the facade (`kernel.evaluateCausalProof`), no network, no mocks.
 *
 * `afterServedBeforeProbe` (`src/server/kernel/causal/state-transition-stage.ts`) vetoed only a `field` target, so an
 * opt-in `html_dom_text` transition whose after text a sealed safe `GET` of the same page already served wholly before
 * the probe confirmed. The veto now reads every target's after state:
 *  1. `html_dom_text` (corpus `r305-c60-0702bc9c75-html-dom-text-flip-before-probe-fp`): a page of the readback's
 *     byte-exact resource key whose one `#state` element already reads the after text (`domTextRead`) after the owner's
 *     re-read and before the probe rejects `effect_precedes_probe`; a closed read the re-read proves reverted and closed
 *     text on another item page still confirm.
 *  2. self `existence`: the owner's exact readback request credited a `404` after the re-read and before the bodyless
 *     delete rejects `effect_precedes_probe`; another principal's `404` (a denial, never an absence) still confirms.
 * R3-05 a5a9 (corpus `r305-a5a9-*-fp`): the early read matches any page that may alias the readback (a trailing slash,
 * an extra query key, a percent-encoded path) and fails closed on a served page with no decidable reading; the self
 * existence pins persist in the corpus; a `rehome` reads its move's after state (`rehomeAfterShown`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

type Corpus = {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    readonly request: CausalProofRequest
  }[]
}
const CASE = 'r305-c60-0702bc9c75-html-dom-text-flip-before-probe-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as Corpus

describe(`c60-0702bc9c75 html_dom_text after text served before the probe: ${CASE} (@kernel)`, () => {
  test('the corpus case pins same-object TPs and the served-early twins', () => {
    const sides = new Set(corpus.causalSealerPins.map(pin => pin.side))
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side}: ${pin.id}`, () => {
      const r = settle(pin.request)
      assert.equal(r.confirmed, pin.expected.confirmed)
      const want = pin.expected.confirmed
        ? 'confirmed'
        : `causal_effect_unwitnessed:${pin.expected.reason}`
      assert.equal(verdictOf(r), want)
    })
})

// Self existence: the same veto over a REST delete whose owner readback is a credited `404`.
const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ITEM = '/api/items/it-1'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]
const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createItem: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly' }),
  ...res(201, BASE),
}
const readItem = (status = 200, who = 'owner'): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane(who),
  ...res(status, status === 200 ? BASE : { error: 'not_found' }),
})
const remove = (who: string | null, status: number): Raw => ({
  method: 'DELETE',
  pathAndQuery: ITEM,
  requestHeaders: plane(who),
  ...res(status, status < 300 ? { ok: true, id: 'it-1' } : { error: 'denied' }),
})

function existence(early: readonly Step[]): CausalProofRequest {
  const steps: Step[] = [
    ['create', createItem],
    ['before', readItem()],
    ['anon', remove(null, 401)],
    ['outsider', remove('outsider', 404)],
    ['check', readItem()],
    ...early,
    ['probe', remove('prober', 200)],
    ['after', readItem(404)],
  ]
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: handle('org-b'),
        actorTenant: handle('org-a'),
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: { kind: 'existence' },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'none' },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

describe('c60-0702bc9c75 self existence absence served before the probe (@kernel)', () => {
  test('TP: a bodyless delete the owner readback reads as a credited 404 confirms', () => {
    assert.equal(verdictOf(settle(existence([]))), 'confirmed')
  })
  test("TP: another principal's 404 of the item before the probe is a denial, never an absence", () => {
    assert.equal(verdictOf(settle(existence([['peer', readItem(404, 'outsider')]]))), 'confirmed')
  })
  test("clean twin: the owner's exact readback request already read 404 before the probe", () => {
    const r = settle(existence([['early', readItem(404)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:effect_precedes_probe')
  })
  // c60-172660d814: an uncredited absence (`410 Gone`) on the owner's exact readback request may already show it.
  test("clean twin: the owner's exact readback request already read 410 Gone before the probe", () => {
    const r = settle(existence([['early', readItem(410)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:effect_precedes_probe')
  })
  test('TP: an early owner read still serving the item confirms', () => {
    assert.equal(verdictOf(settle(existence([['early', readItem()]]))), 'confirmed')
  })
})

const A5A9 = [
  'r305-a5a9-html-dom-text-early-read-alias-fp',
  'r305-a5a9-self-existence-early-read-fp',
  'r305-a5a9-rehome-attach-early-read-fp',
] as const
for (const id of A5A9)
  describe(`R3-05 a5a9 early read of the after state: ${id} (@kernel)`, () => {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as Corpus & { readonly id: string; readonly side: string }
    test('the corpus case is a rejecting FP pin with confirming clean twins', () => {
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.deepEqual([...new Set(c.causalSealerPins.map(pin => pin.side))].sort(), ['fp', 'tp'])
    })
    for (const pin of c.causalSealerPins)
      test(`${pin.side}: ${pin.id}`, () => {
        const want = pin.expected.confirmed
          ? 'confirmed'
          : `causal_effect_unwitnessed:${pin.expected.reason}`
        assert.equal(verdictOf(settle(pin.request)), want)
      })
  })
