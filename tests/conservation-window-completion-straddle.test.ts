/**
 * QA 799f24772 n5 residual: `checkConservationWindow` (family-3) orders the baseline readback, the actions and the final
 * readback by host span (`host-order.ts`: `a` completed strictly before `b` was sent), not by send stamps alone.
 *
 * Before the fix `HRec` carried only `timestampMs` and `toOracleRecord` dropped the host span, so an action sent while
 * the baseline readback was still in flight (or a final readback sent while an action was in flight) passed the window
 * whenever the send stamps were strictly increasing. Every rejecting case below has strictly increasing distinct
 * `timestampMs` values and passes the window on base.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HEntry, HRec } from '../src/server/kernel/oracles/family-1.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { toOracleRecord } from '../src/server/kernel/support/hydrate-2.ts'
import type { HostClockedEntry } from '../src/server/kernel/support/host-order.ts'

const WALLET = '/api/v1/wallets/w_7Hk3'
type Span = readonly [number, number] | null
const rec = (id: string, method: string, ts: number, span: Span, status = 200): HRec => ({
  id,
  origin: 'http://127.0.0.1',
  method,
  route: WALLET,
  pathAndQuery: WALLET,
  actorId: 'member_a',
  status,
  timestampMs: ts,
  ...(span ? { startedAt: span[0], endedAt: span[1] } : {}),
  hostSignature: `host-sig-straddle-${id}`,
  json: method === 'GET' ? { balance: 100 } : { ok: true },
  body: '{}',
})
const windowOf = (base: HRec, actions: readonly HRec[], fin: HRec): string | null =>
  checkConservationWindow({
    verifySignature: () => true,
    baselineReadback: base,
    actions,
    finalReadback: fin,
  })
const base = (span: Span) => rec('base', 'GET', 1000, span)
const act = (i: number, ts: number, span: Span) => rec(`act${i}`, 'POST', ts, span)
const fin = (span: Span) => rec('fin', 'GET', 3000, span)

describe('conservation window: completion-order straddle (host span)', () => {
  test('clean twin: disjoint baseline -> actions -> final spans pass', () => {
    const acts = [act(0, 2000, [2000, 2100]), act(1, 2500, [2500, 2600])]
    assert.equal(windowOf(base([1000, 1100]), acts, fin([3000, 3100])), null)
  })

  test('clean twin: a wholly untimed window keeps the strict host-instant order', () => {
    assert.equal(windowOf(base(null), [act(0, 2000, null)], fin(null)), null)
  })

  test('an action sent before the baseline readback completed rejects (distinct increasing stamps)', () => {
    assert.equal(
      windowOf(base([1000, 2050]), [act(0, 2000, [2000, 2100])], fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
    const acts = [act(0, 2500, [2500, 2600]), act(1, 2000, [2000, 2100])]
    assert.equal(
      windowOf(base([1000, 2050]), acts, fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
  })

  test('a final readback sent before an action completed rejects (distinct increasing stamps)', () => {
    assert.equal(
      windowOf(base([1000, 1100]), [act(0, 2000, [2000, 3050])], fin([3000, 3100])),
      'final_readback_precedes_actions',
    )
  })

  test('a baseline still in flight when the final readback was sent orders nothing', () => {
    assert.equal(
      windowOf(base([1000, 3050]), [act(0, 2000, [2000, 2100])], fin([3000, 3100])),
      'non_monotonic_baseline_final_timestamp',
    )
  })

  test('a touching span (done == next sent) is no order', () => {
    assert.equal(
      windowOf(base([1000, 2000]), [act(0, 2000, [2000, 2100])], fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
    assert.equal(
      windowOf(base([1000, 1100]), [act(0, 2000, [2000, 3000])], fin([3000, 3100])),
      'final_readback_precedes_actions',
    )
  })

  test('a mixed spanned / untimed pair fails closed', () => {
    assert.equal(
      windowOf(base([1000, 1100]), [act(0, 2000, null)], fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
  })

  test('a malformed (inverted or one-sided) span fails closed', () => {
    assert.equal(
      windowOf(base([1000, 1100]), [act(0, 2000, [2100, 2000])], fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
    const oneSided: HRec = { ...act(0, 2000, null), startedAt: 2000 }
    assert.equal(
      windowOf(base([1000, 1100]), [oneSided], fin([3000, 3100])),
      'action_precedes_baseline_readback',
    )
  })
})

// ============================================================================
// hydration: toOracleRecord keeps the entry's host clock span
// ============================================================================

type ClockedEntry = HEntry & HostClockedEntry
type Clock = Partial<Pick<HostClockedEntry, 'startedAt' | 'endedAt'>> & {
  step?: Partial<Pick<HostClockedEntry['step'], 'startedAt' | 'endedAt'>>
}
const entry = (id: string, method: string, ts: number, clock: Clock) => {
  const e: ClockedEntry = {
    exchangeId: id,
    timestampMs: ts,
    origin: 'http://127.0.0.1',
    hostSignature: `host-sig-straddle-${id}`,
    ...clock,
    step: {
      arm: 'probe',
      method,
      route: WALLET,
      pathAndQuery: WALLET,
      status: 200,
      actor: { handle: 'member_a' },
      body: '{}',
      json: { ok: true },
      ...clock.step,
    },
  }
  return e
}
const stepClock = (startedAt: number, endedAt: number): Clock => ({
  step: { startedAt, endedAt },
})

describe('toOracleRecord: host clock span preservation', () => {
  test('copies the step span, prefers an entry-level span, omits an untimed span', () => {
    const fromStep = toOracleRecord(entry('s', 'GET', 1000, stepClock(1000, 1100)), '')
    assert.deepEqual([fromStep.startedAt, fromStep.endedAt], [1000, 1100])
    const both = entry('e', 'GET', 1000, {
      startedAt: 900,
      endedAt: 950,
      ...stepClock(1, 2),
    })
    const fromEntry = toOracleRecord(both, '')
    assert.deepEqual([fromEntry.startedAt, fromEntry.endedAt], [900, 950])
    const untimed = toOracleRecord(entry('u', 'GET', 1000, {}), '')
    assert.equal('startedAt' in untimed || 'endedAt' in untimed, false)
  })

  test('a one-sided entry span stays one-sided (never backfilled from the step)', () => {
    const r = toOracleRecord(entry('o', 'GET', 1000, { endedAt: 950, ...stepClock(1, 2) }), '')
    assert.equal(r.startedAt, undefined)
    assert.equal(r.endedAt, 950)
  })

  test('hydrated records carry the straddle into the window (rejects), clean twin passes', () => {
    const hydrate = (id: string, method: string, ts: number, s: number, d: number) =>
      toOracleRecord(entry(id, method, ts, stepClock(s, d)), '')
    const straddle = windowOf(
      hydrate('base', 'GET', 1000, 1000, 2050),
      [hydrate('act0', 'POST', 2000, 2000, 2100)],
      hydrate('fin', 'GET', 3000, 3000, 3100),
    )
    assert.equal(straddle, 'action_precedes_baseline_readback')
    const clean = windowOf(
      hydrate('base', 'GET', 1000, 1000, 1100),
      [hydrate('act0', 'POST', 2000, 2000, 2100)],
      hydrate('fin', 'GET', 3000, 3000, 3100),
    )
    assert.equal(clean, null)
  })
})
