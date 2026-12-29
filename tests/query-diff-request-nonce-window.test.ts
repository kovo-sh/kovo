/**
 * `query_differential` over arms whose script-authored `Date` header is fresh per request (byte-envelope parity lets it
 * vary). The host's replayed windows send every arm with the baseline's `Date`, so the minted operand is the only request
 * byte that moves with polarity. Re-sending each arm's own `Date` froze one value per polarity: the kernel read a second
 * split leaf and rejected a genuine finding `slot_unresolved`. Real prove host, broker and kernel over a `127.0.0.1`
 * target; synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { FIRST_ORDER_PAIR_FLOOR } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const holds = (id: string): boolean => {
  const eq = /([\d.]+)\s*=\s*([\d.]+)/.exec(id)
  return eq === null || eq[1] === eq[2]
}
interface Sent {
  readonly id: string
  readonly date: string
}
type Target = (sent: Sent) => boolean
const interpreted: Target = ({ id }) => holds(id)
const bound: Target = ({ id }) => id === '1'
/** Ignores the operand: rows follow the parity of the `Date` header's seconds alone. */
const dateKeyed: Target = ({ date }) => new Date(date).getUTCSeconds() % 2 === 0

const PRELUDE = `
  let tick = 0;
  const get = id => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(id), {
    headers: { Date: new Date(Date.UTC(2026, 0, 1, 0, 0, tick++)).toUTCString() },
  });
  const p1 = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
`
/** Two baselines and both nested pairs. */
const SIX_ARM = `${PRELUDE}
  const p2 = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await get(p1.base);
  await get(p1.base);
  await get(p1.trueArm);
  await get(p1.falseArm);
  await get(p2.falseArm);
  await get(p2.trueArm);
`
/** The same six arms over `booleanOperands` records. */
const SIX_ARM_OPERANDS = `${PRELUDE}
  const arm = (r, b) => get('1 AND ' + r.a + '=' + b);
  const r1 = kovo.mint('booleanOperands', { format: 'numeric' });
  const r2 = kovo.mint('booleanOperands', { format: 'numeric' });
  await get('1');
  await get('1');
  await arm(r1, r1.bEqual);
  await arm(r1, r1.bUnequal);
  await arm(r2, r2.bUnequal);
  await arm(r2, r2.bEqual);
`
/** One pair and one baseline: the host replays the screen too. */
const ONE_PAIR = `${PRELUDE}
  await get(p1.base);
  await get(p1.trueArm);
  await get(p1.falseArm);
`

async function prove(t: TestContext, target: Target, script: string) {
  const sent: Sent[] = []
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    const id = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    const one = { id, date: String(req.headers.date ?? '') }
    sent.push(one)
    const items = target(one) ? [{ id: 1, title: 'Quarterly plan' }] : []
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ items, total: items.length }))
  })
  const rt = await createSeamScanRuntime({ target: origin })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script,
  })
  return { out, sent, counters: rt.counters() }
}

describe('query_differential replays arms that carry a fresh Date per request', () => {
  for (const [name, script] of [
    ['recorded six arms', SIX_ARM],
    ['recorded six arms, booleanOperands', SIX_ARM_OPERANDS],
    ['one recorded pair', ONE_PAIR],
  ] as const) {
    it(`${name}: an interpreted operand confirms on the proof window`, async t => {
      const { out, sent, counters } = await prove(t, interpreted, script)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok((counters['coding_prove.query_diff.first_order_randomized_replay'] ?? 0) > 0)
      const window = sent.slice(-(2 + 2 * FIRST_ORDER_PAIR_FLOOR))
      const dates = [...new Set(window.map(s => s.date))]
      assert.equal(dates.length, 1, JSON.stringify(dates))
      const recorded = sent.find(s => s.date === dates[0])
      assert.equal(recorded?.id, '1', 'the shared Date is a recorded baseline one')
      assert.notEqual(dates[0], '')
    })

    for (const [twin, target] of [
      ['bound operand', bound],
      ['Date-keyed page', dateKeyed],
    ] as const)
      it(`${name}: a clean ${twin} never confirms`, async t => {
        const { out } = await prove(t, target, script)
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })
  }
})
