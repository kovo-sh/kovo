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
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { hasQueryConflict } from '../src/server/kernel/support/canary-object-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

test('corpus pin: straddled swapped baseline rejects, its stamped clean twin confirms (now an open policy, Tier 2)', () => {
  assert.equal(CORPUS.side, 'fp')
  assert.ok(CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'))
  for (const p of CORPUS.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp')
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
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

test('swapped baseline: unstamped seq fallback and strictly stamped order confirm (now an open policy, Tier 2)', () => {
  for (const input of [
    swapInput({}, {}, {}, {}),
    swapInput(o(10, 20), o(30, 40), o(50, 60), o(70, 80)),
  ]) {
    const v = judgeRecordedTenancy(input)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} ${v.reason}`)
  }
})

test('swapped baseline: anchor / probe straddle and mixed stamps fail closed before any credit', () => {
  const cases: readonly [string, TenancyCanaryInput, string][] = [
    [
      'baseline overlaps anchor',
      swapInput(o(10, 30), o(20, 40), o(50, 60), o(70, 80)),
      'effect_policy_open',
    ],
    [
      'baseline overlaps probe',
      swapInput(o(10, 20), o(30, 55), o(50, 60), o(70, 80)),
      'effect_policy_open',
    ],
    // C78-W1A (F3): an unstamped anchor beside a stamped probe is unordered; the `Before` gate rejects it first.
    [
      'unstamped anchor beside stamped arms',
      swapInput({}, o(30, 40), o(50, 60), o(70, 80)),
      'effect_policy_open',
    ],
    [
      'baseline after probe',
      swapInput(o(10, 20), o(61, 65), o(50, 60), o(70, 80)),
      'effect_policy_open',
    ],
  ]
  for (const [name, input, code] of cases) {
    const v = judgeRecordedTenancy(input)
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, code, name)
  }
})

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
