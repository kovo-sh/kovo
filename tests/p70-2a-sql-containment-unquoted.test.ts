/**
 * @kernel
 * SQL Token-Containment Law, unquoted canary (`kernel/causal/effects/sql-containment.ts` rules U1-U4): a host-minted
 * `(select(number) operator number)` subquery confirms only where the application itself interpolates one scalar value with no quote.
 * Pins: `tests/parity/corpus/r305-p70-2a-sql-containment-unquoted-{fp,tp}.json` `sqlContainmentPins`, plus inline
 * canary-spec, attribution and KIS capsule checks. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'

interface SqlPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly description: string
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
  readonly round: SqlContainmentRound
}
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }
const load = (side: 'tp' | 'fp'): readonly SqlPin[] => {
  const file = `parity/corpus/r305-p70-2a-sql-containment-unquoted-${side}.json`
  const parsed = JSON.parse(readFileSync(join(import.meta.dirname, file), 'utf8')) as {
    sqlContainmentPins: SqlPin[]
  }
  return parsed.sqlContainmentPins
}
const [TP, FP] = [load('tp'), load('fp')]

/** The first TP round, edited. */
function settle(edit: (r: Mutable<SqlContainmentRound>) => void) {
  const round = structuredClone(TP[0]!.round) as Mutable<SqlContainmentRound>
  edit(round)
  return settleQueryDifferentialRound(round as SqlContainmentRound)
}
const canaryOf = (r: Mutable<SqlContainmentRound>) => {
  assert.ok(r.canary.kind === 'host_minted_unquoted')
  return r.canary
}
const editSql = (r: Mutable<SqlContainmentRound>, edit: (sql: string) => string) => {
  assert.ok(r.journal.kind === 'complete')
  for (const e of r.journal.entries) if (e.text.kind === 'whole') e.text.sql = edit(e.text.sql)
}

describe('unquoted SQL Token-Containment: corpus pins', () => {
  it('ships confirming TPs beside the rejecting FPs', () => {
    assert.ok(TP.length >= 10 && FP.length >= 10)
    for (const p of TP) assert.ok(p.side === 'tp' && p.expected.confirmed, p.id)
    for (const p of FP) assert.ok(p.side === 'fp' && !p.expected.confirmed, p.id)
  })
  for (const pin of [...TP, ...FP])
    it(`${pin.id} => ${pin.expected.reasonCode}: ${pin.description}`, () => {
      const v = settleQueryDifferentialRound(structuredClone(pin.round))
      assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
    })
})

describe('unquoted SQL Token-Containment: canary spec, attribution and context', () => {
  it('a confirmed round names the operator, not a quote', () => {
    assert.match(settle(() => undefined).reason, /minted operator ran as SQL/)
  })
  it('a narrow, misplaced or model-supplied canary is refused', () => {
    const code = (edit: Parameters<typeof settle>[0]) => settle(edit).reasonCode
    assert.equal(
      code(r => void (canaryOf(r).entropyBits = 126)),
      'canary_entropy_too_narrow',
    )
    for (const offset of [-1, 1, 1.5, 999])
      assert.equal(
        code(r => void (canaryOf(r).operatorOffset = offset)),
        'canary_not_host_minted',
        String(offset),
      )
    assert.equal(
      code(r => void (r.canary = { kind: 'model_supplied' })),
      'canary_not_host_minted',
    )
    assert.equal(
      code(r => void (canaryOf(r).mintedOrder = 10)),
      'canary_not_fresh',
    )
  })
  it('the operator that joins the canary to its base is no operand pair of its own', () => {
    assert.equal(settle(r => void (canaryOf(r).operatorOffset = 0)).confirmed, false)
  })
  it('a token running across either end of the slot never confirms', () => {
    assert.equal(settle(r => editSql(r, q => q.replace('= 7', '= x7'))).confirmed, false)
    assert.equal(
      settle(r => editSql(r, q => q.replace(' ORDER BY', '0 ORDER BY'))).confirmed,
      false,
    )
  })
  it('an AND outside a BETWEEN and a function argument open no scalar value slot', () => {
    for (const context of [
      'price BETWEEN 1 AND 2 AND ',
      'id = coalesce(',
      'id = coalesce(1, ',
      'NOT (',
    ])
      assert.equal(
        settle(r => editSql(r, q => q.replace('id = ', context))).confirmed,
        false,
        context,
      )
  })
  it('client texts that only resemble SQL leave a TP confirmed; the same column and operator do not', () => {
    const withPair = (text: string) =>
      settle(r => void (r.probe.pathAndQuery += `&x=${encodeURIComponent(text)}`))
    for (const text of ["it's fine", '"a", "b"', 'id', 'price = 3', '100%', '$', '/*', 'select'])
      assert.equal(withPair(text).confirmed, true, text)
    for (const text of ['where id =', '=', 'SELECT id', "'x' id =", 'id /* c */ ='])
      assert.equal(withPair(text).reasonCode, 'operand_not_host_fresh', text)
  })
  it('a filled-in value beside the slot widens the context to the SQL before it, and no further', () => {
    const withText = (text: string) =>
      settle(r => {
        editSql(r, q => q.replace('WHERE id = ', 'WHERE tenant = 4 LIMIT '))
        r.probe.pathAndQuery += `&x=${encodeURIComponent(text)}`
      })
    for (const text of ['id, title', 'tenant', '4', '{"sort":"title","limit":4}', 'items where'])
      assert.equal(withText(text).confirmed, true, text)
    for (const text of ['tenant = $x LIMIT $y', '{"q":"tenant\\n= $x"}'])
      assert.equal(withText(text).reasonCode, 'operand_not_host_fresh', text)
  })
  it('a client text of many openers is read in linear time', () => {
    const v = settle(r => void (r.probe.pathAndQuery += `&x=${"%27'$".repeat(50_000)}1%20id%20=`))
    assert.equal(v.reasonCode, 'operand_not_host_fresh', v.reason)
  })
})

describe('unquoted SQL Token-Containment: KIS capsule', () => {
  for (const pin of [TP[0]!, FP[0]!])
    it(`${pin.id} is shielded, parses and replays to the live verdict`, () => {
      const live = settleQueryDifferentialRound(pin.round)
      const snap = captureQueryDifferentialSnapshot(pin.round, live, {})
      assert.ok(pin.round.canary.kind === 'host_minted_unquoted')
      assert.deepEqual(
        snap.canaries.map(c => c.value),
        [pin.round.canary.value],
      )
      const persisted = JSON.parse(JSON.stringify(pin.round)) as Record<string, unknown>
      assert.equal(queryDiffRoundParses(persisted), true)
      const { operatorOffset: _dropped, ...noOffset } = pin.round.canary
      assert.equal(queryDiffRoundParses({ ...persisted, canary: noOffset }), false)
      assert.equal(replayQueryDifferentialRound(pin.round).reasonCode, snap.verdict.reasonCode)
    })
})
