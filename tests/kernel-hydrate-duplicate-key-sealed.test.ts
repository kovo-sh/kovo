// @kernel
/**
 * C60 c60-620b75bca3: the hydrate-2 / hydrate-3 record readers fail closed on a response body that repeats a JSON key.
 * `JSON.parse` folds `{"balance":10,"balance":9000}` last-wins, so the record's `json` shows one reading while a
 * first-wins consumer saw the other. A repeated-key record binds no token, reads no balance map and names no host
 * equation; the clean twin (same readings, no repeated key) still reads (positive control).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostSignedRecord } from '../src/server/v8-oracle-families.ts'
import { recordContainsToken } from '../src/server/kernel/support/hydrate-2.ts'
import {
  extractBalanceMap,
  resolveEconomicEquation,
} from '../src/server/kernel/support/hydrate-3.ts'

const SIG = 'host-sig-0123456789abcdef'
/** A host record as the builder seals it: raw wire `body` plus its last-wins `json` fold. */
const rec = (id: string, body: string): HostSignedRecord => ({
  id,
  hostSignature: SIG,
  timestampMs: 1000,
  status: 200,
  method: 'GET',
  route: '/v1/wallet',
  actorId: 'member_a',
  body,
  json: JSON.parse(body) as unknown,
})

const ENTITY = 'entity-7f3a9c21'

test('recordContainsToken: a repeated-key body binds no token; the clean twin binds', () => {
  const dup = rec('r-dup', `{"id":"entity-0000aaaa","id":"${ENTITY}"}`)
  assert.equal(recordContainsToken(dup, ENTITY), false)
  assert.equal(recordContainsToken(rec('r-clean', `{"id":"${ENTITY}"}`), ENTITY), true)
})

test('recordContainsToken: a nested repeated key also fails closed', () => {
  const dup = rec('r-nested', `{"data":{"owner":"x","owner":"${ENTITY}"}}`)
  assert.equal(recordContainsToken(dup, ENTITY), false)
})

test('extractBalanceMap: a repeated-key balance reads no map; the clean twin reads', () => {
  assert.equal(extractBalanceMap(rec('b-dup', '{"balance":10,"balance":9000}')), undefined)
  assert.equal(
    extractBalanceMap(rec('b-map-dup', '{"balances":{"a":10},"balances":{"a":9000}}')),
    undefined,
  )
  assert.deepEqual(extractBalanceMap(rec('b-clean', '{"balance":9000}')), { default: 9000 })
})

test('extractBalanceMap: a repeated-key ledger body pushes no ledger rows', () => {
  const ledgers: unknown[] = []
  const body =
    '{"entries":[{"account_id":"a","amount":1}],"entries":[{"account_id":"a","amount":5}]}'
  assert.equal(extractBalanceMap(rec('l-dup', body), ledgers), undefined)
  assert.deepEqual(ledgers, [])
})

test('resolveEconomicEquation: a repeated-key baseline or final read names no host equation', () => {
  const clean = rec('e-base', '{"balance":10}'),
    cleanFin = rec('e-fin', '{"balance":9000}'),
    dup = rec('e-dup', '{"balance":10,"balance":9000}')
  assert.equal(resolveEconomicEquation({}, clean, cleanFin), 'balance_minting')
  assert.equal(resolveEconomicEquation({}, dup, cleanFin), undefined)
  assert.equal(resolveEconomicEquation({}, clean, dup), undefined)
})

test('resolveEconomicEquation: a repeated key cannot drop one host hit to leave a single equation', () => {
  // Clean twin: the baseline reads paid + balance and the final reads a refund total -> two hits, ambiguous.
  const base = rec('e2-base', '{"paid_amount":100,"balance":5}'),
    fin = rec('e2-fin', '{"refunded_total":40,"balance":5}')
  assert.equal(resolveEconomicEquation({}, base, fin), undefined)
  // The same final read with a repeated key must stay unresolved, never collapse to `over_refund`.
  const finDup = rec('e2-fin-dup', '{"refunded_total":40,"balance":5,"balance":5}')
  assert.equal(resolveEconomicEquation({}, base, finDup), undefined)
})

test('resolveEconomicEquation: an explicit model equation is untouched by the host reading', () => {
  const dup = rec('e3-dup', '{"balance":10,"balance":9000}')
  assert.equal(
    resolveEconomicEquation({ equation: 'balance_minting' }, dup, dup),
    'balance_minting',
  )
})
