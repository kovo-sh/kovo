/**
 * economic_conservation: the baseline and final readbacks must read the same object. A query-selected read of another
 * object is a different readback even on the same route, so its difference is never the claim's conservation delta.
 * An input naming an equation the kernel does not have is refused, never judged as another equation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import '../src/server/terminal-oracle-registry.ts'
import {
  evaluateLegacyEquationConservation,
  type HostSignedRecord,
  type LegacyEquationConservationInput,
} from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const rec = (id: string, ts: number, o: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
  id,
  hostSignature: SIG,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: '/api/wallet',
  actorId: 'member_a',
  ...o,
})
const wallet = (id: string, ts: number, ref: string, balance: number) =>
  rec(id, ts, { pathAndQuery: `/api/wallet?ref=${ref}`, json: { balance } })
const spend = rec('spend', 3000, {
  method: 'POST',
  route: '/api/purchase',
  pathAndQuery: '/api/purchase',
  status: 201,
})
const conserve = (base: HostSignedRecord, fin: HostSignedRecord) =>
  evaluateLegacyEquationConservation({
    equation: 'balance_minting',
    balancesBefore: { w: 2 },
    balancesAfter: { w: 10 },
    authorizedDeposits: 0,
    baselineReadback: base,
    actions: [spend],
    finalReadback: fin,
  })

test('baseline and final reads of different query-selected objects never form a delta', () => {
  const res = conserve(wallet('base', 2000, 'w_a', 2), wallet('fin', 4000, 'w_b', 10))
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'baseline_and_final_route_mismatch')
})

test('TP twin: a minted balance observed on the same object still confirms', () => {
  const res = conserve(wallet('base', 2000, 'w_a', 2), wallet('fin', 4000, 'w_a', 10))
  assert.equal(res.satisfied, true, res.reason)
  assert.equal(res.reason, 'balance_conservation_violated_value_minted')
})

/** An order of 100 paid with 50, claimed under `equation`. */
function claimUnder(equation: string | undefined) {
  const step = (id: string, method: string, pathAndQuery: string, json: unknown) =>
    ({
      id,
      arm: 'probe',
      method,
      pathAndQuery,
      route: pathAndQuery,
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
    }) as HydratableEntry['step']
  const es = [
    step('base', 'GET', '/api/orders/1', { order_total: 100, status: 'pending' }),
    step('act', 'POST', '/api/orders/1/checkout', { status: 'paid' }),
    step('fin', 'GET', '/api/orders/1', { amount_paid: 50, order_total: 100, status: 'paid' }),
  ].map((s, i): HydratableEntry => ({
    exchangeId: ['base', 'act', 'fin'][i]!,
    seq: i + 1,
    timestampMs: 1000 + i * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: s,
  }))
  const hydrated = hydrateV8OracleInput(
    'economic_conservation',
    {
      ...(equation === undefined ? {} : { equation }),
      quantitySelector: '$.amount_paid',
      baselineReadback: 'base',
      actions: ['act'],
      finalReadback: 'fin',
    },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
  return evaluateLegacyEquationConservation(hydrated as unknown as LegacyEquationConservationInput)
}

test('an input naming the deleted quantity_conservation equation is refused as unknown, never re-inferred', () => {
  const res = claimUnder('quantity_conservation')
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'unknown_economic_equation')
  // Twin: the same exchanges confirm when the input names the equation they show, or names none.
  for (const named of ['underpaid_fulfillment', undefined]) {
    const twin = claimUnder(named)
    assert.equal(twin.satisfied, true, twin.reason)
  }
})

const corpusCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase

test('FP pin: an underpaid order proves no claim under an auth-boundary label', () => {
  const twin = corpusCase('r305-c60-s8a-signed-rebuilt-v8-terminal-twin-tp')
  assert.equal(replayCase(twin).confirmed, true)
  assert.ok(twin.composite)
  const relabelled = {
    ...twin,
    composite: { ...twin.composite, terminalVulnClass: 'stale_privilege_use' },
  }
  const verdict = replayCase(relabelled)
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.reason, 'terminal_impact/terminal_impact_unproven')
})

test('TP twin: a bodyless checkout that completes before the final readback confirms', () => {
  const pinned = corpusCase('r305-strict-hydrate-registry-missing-field-fp')
  assert.equal(replayCase(pinned).confirmed, false)
  const settled = {
    ...pinned,
    exchanges: pinned.exchanges.map(ex =>
      ex.id === 'q_checkout' ? { ...ex, endedAtOffsetMs: 540 } : ex,
    ),
  }
  const verdict = replayCase(settled)
  assert.equal(verdict.confirmed, true, verdict.reason)
})
