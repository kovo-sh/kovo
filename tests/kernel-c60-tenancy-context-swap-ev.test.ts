/**
 * C60-1FILE-TENANCY-CONTEXT-SWAP (@kernel, R3-05): `tenancy-context-swap.ts` reads order, request bodies, response
 * Flight bodies and query custody only through the sealed EvidenceView. Pins:
 *   - the swapped-baseline gate (anchor < baseline < probe) and the delete parent-FK victim-ownership window fail closed
 *     on host-order straddles and mixed-stamp (unordered) arms, where completion `seq` alone used to say "before";
 *   - wholly unstamped (legacy host-window seq fallback) and strictly stamped clean twins still confirm;
 *   - `hasQueryConflict` keeps its duplicate-key / claimed-query disagreement verdicts off the sealed fact target;
 *   - the `r305-c60-context-swap-straddle-fp` corpus `c21Pins` replay against the real oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  deleteParentFk,
  deleteResultMayDeclareZero,
  hasQueryConflict,
  responseLeaf,
} from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: TenancyCanaryInput
  readonly expectedRejectedBy?: string
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c60-context-swap-straddle-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly id: string; readonly side: string; readonly c21Pins: readonly Pin[] }

type Order = { readonly sentOrder?: number; readonly doneOrder?: number }
const o = (sentOrder: number, doneOrder: number): Order => ({ sentOrder, doneOrder })

test('corpus pin: straddled swapped baseline rejects, its stamped clean twin confirms', () => {
  assert.equal(CORPUS.side, 'fp')
  assert.ok(CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'))
  for (const p of CORPUS.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})

/** The corpus clean twin re-stamped: setup (anchor), baseline, probe, anon replay. */
function swapInput(setup: Order, baseline: Order, probe: Order, anon: Order): TenancyCanaryInput {
  const tp = structuredClone(CORPUS.c21Pins.find(p => p.side === 'tp')!.input)
  const strip = (x: TenancyCanaryExchange, ord: Order): TenancyCanaryExchange => {
    const { sentOrder: _s, doneOrder: _d, ...rest } = x
    return { ...rest, ...ord }
  }
  return {
    ...tp,
    victimSetupExchange: strip(tp.victimSetupExchange!, setup),
    attackerBaselineExchange: strip(tp.attackerBaselineExchange!, baseline),
    probeExchange: strip(tp.probeExchange, probe),
    anonExchanges: (tp.anonExchanges ?? []).map(a => strip(a, anon)),
  }
}

test('swapped baseline: unstamped seq fallback and strictly stamped order confirm', () => {
  for (const input of [
    swapInput({}, {}, {}, {}),
    swapInput(o(10, 20), o(30, 40), o(50, 60), o(70, 80)),
  ]) {
    const v = evaluateTenancyCanary(input)
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  }
})

test('swapped baseline: anchor / probe straddle and mixed stamps fail closed before any credit', () => {
  const swap = 'tenant_context_operation_mismatch'
  const cases: readonly [string, TenancyCanaryInput, string][] = [
    ['baseline overlaps anchor', swapInput(o(10, 30), o(20, 40), o(50, 60), o(70, 80)), swap],
    ['baseline overlaps probe', swapInput(o(10, 20), o(30, 55), o(50, 60), o(70, 80)), swap],
    // C78-W1A (F3): an unstamped anchor beside a stamped probe is unordered; the `Before` gate rejects it first.
    [
      'unstamped anchor beside stamped arms',
      swapInput({}, o(30, 40), o(50, 60), o(70, 80)),
      'probe_precedes_victim_anchor',
    ],
    ['baseline after probe', swapInput(o(10, 20), o(61, 65), o(50, 60), o(70, 80)), swap],
  ]
  for (const [name, input, code] of cases) {
    const v = evaluateTenancyCanary(input)
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, code, name)
  }
})

const CANARY = 'kovo_tc_5d1e9a7c3b2f4e6a8c0d2b4f6e8a1c3d'
const SURVEY = 'clsvya7k2m9q4x8r1t6w3p0z'
const RESP = 'clrspa4t7w1y3z6b8d0f2h5j'
const ENV = 'clenvb1d3f5h7j9l2n4p6r8t'
const victimP = { actorPersona: 'org-a:owner', actorTenant: 'org-a' } as const
const attackerP = { actorPersona: 'org-b:owner', actorTenant: 'org-b' } as const
const rec = { id: RESP, surveyId: SURVEY, data: { q1: CANARY } }
const tex = (
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange => ({
  origin: 'http://127.0.0.1',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

/** `deleteParentFk` over mint, victim before-read (anchor, terminal survey path), attacker reset probe, extra pool arms. */
function parentFk(before: Order, probe: Order, extra: readonly TenancyCanaryExchange[] = []) {
  const mint = tex({
    exchangeId: 'mint',
    seq: 2,
    method: 'POST',
    path: '/api/v1/management/responses',
    ...victimP,
    requestBody: { surveyId: SURVEY, data: { q1: CANARY } },
    responseJson: { data: rec },
  })
  const anchor = tex({
    exchangeId: 'before',
    seq: 4,
    method: 'GET',
    // QA-55351BC6B n10: the anchor addresses the survey as its own terminal path object (a `?surveyId=` filter never owns it).
    path: `/api/v1/management/surveys/${SURVEY}`,
    ...victimP,
    responseJson: { data: [rec] },
    ...before,
  })
  const prb = tex({
    exchangeId: 'probe',
    seq: 8,
    method: 'POST',
    path: `/environments/${ENV}/surveys/${SURVEY}/summary`,
    requestBody: [{ surveyId: SURVEY }],
    ...attackerP,
    responseJson: { data: { success: true } },
    ...probe,
  })
  const pool = [mint, anchor, ...extra]
  const graph = buildOracleFactGraph([...pool, prb])
  return deleteParentFk(
    { mode: 'delete', victimCanary: CANARY, probeExchange: prb },
    graph,
    pool,
    anchor,
    RESP,
    'org-a',
  )
}

test('delete parent FK: victim proof placed before the probe binds (unstamped and stamped)', () => {
  assert.equal(parentFk({}, {}), SURVEY)
  assert.equal(parentFk(o(10, 20), o(30, 40)), SURVEY)
})

test('delete parent FK: a straddled or unordered victim proof never binds', () => {
  assert.equal(parentFk(o(10, 35), o(30, 40)), null, 'anchor overlaps probe')
  assert.equal(parentFk(o(10, 20), {}), null, 'stamped anchor, unstamped probe')
  assert.equal(parentFk({}, o(30, 40)), null, 'unstamped anchor, stamped probe')
})

test('delete parent FK: a non-victim carrier binds only when host order places it after a proof', () => {
  const carrier = (ord: Order) =>
    tex({
      exchangeId: 'att_carrier',
      seq: 6,
      method: 'POST',
      path: '/api/v1/lookup',
      requestBody: { surveyId: SURVEY },
      ...attackerP,
      status: 403,
      responseJson: { error: 'forbidden' },
      ...ord,
    })
  assert.equal(parentFk(o(10, 20), o(50, 60), [carrier(o(30, 40))]), SURVEY, 'after the proof')
  assert.equal(parentFk(o(10, 30), o(50, 60), [carrier(o(25, 40))]), null, 'straddles the proof')
  assert.equal(parentFk(o(30, 40), o(50, 60), [carrier(o(10, 20))]), null, 'before the proof')
  assert.equal(parentFk(o(10, 20), o(50, 60), [carrier({})]), null, 'unordered carrier')
})

test('hasQueryConflict: duplicate keys and claimed-query disagreement read off the sealed fact target', () => {
  const q = (path: string, query?: Record<string, string>) =>
    hasQueryConflict(
      tex({ exchangeId: 'q', seq: 1, method: 'GET', path, ...(query ? { query } : {}) }),
    )
  assert.equal(q('/x?a=1&a=2'), true, 'repeated path key')
  assert.equal(q('/x?a=1', { a: '2' }), true, 'claimed query disagrees with the path')
  assert.equal(q('/x?a=1&b=2', { a: '1' }), false, 'claimed query agrees')
  assert.equal(q('/x?q=a+b%20c'), false, 'form-encoded value decodes identically')
  assert.equal(q('/x', { a: '2' }), false, 'no path query')
})

test('R3-05 review: a cut Flight delete result has no credit leaf but keeps the zero-affected veto', () => {
  const body = '0:{"deleted":0}\n'
  const fact = (contentLength: number | null) =>
    buildOracleFactGraph([
      {
        exchangeId: 'del',
        seq: 1,
        method: 'POST',
        path: '/notes',
        origin: 'http://app.test',
        status: 200,
        responseHeaders: {
          'content-type': 'text/x-component',
          ...(contentLength === null ? {} : { 'content-length': String(contentLength) }),
        },
        responseBody: body,
        actorPersona: 'member_b',
        actorTenant: 'tenant-b',
      },
    ]).exchanges[0]!
  const whole = fact(Buffer.byteLength(body)),
    cut = fact(Buffer.byteLength(body) + 64)
  assert.deepEqual(responseLeaf(whole), { deleted: 0 })
  assert.equal(deleteResultMayDeclareZero(whole), true)
  assert.equal(responseLeaf(cut), undefined)
  assert.equal(deleteResultMayDeclareZero(cut), true, 'unobservable result vetoes')
})
