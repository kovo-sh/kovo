// @kernel @fixes pmr-487640bea1e7 pmr-7f4f24be1157
/**
 * R3-05 closed loop for P0s pmr-487640bea1e7 and pmr-7f4f24be1157: a probe answered only by a health clock, liveness
 * words, or a job handle and its link reached no protected data. Seeds: every recorded `auth_bypass` TP the causal
 * adapter confirms, under mutator family `r305_bz_auth_bypass_contentless_body`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { AUTH_BYPASS_CAUSAL_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-bz-auth-bypass-contentless-body-487640bea1e7.mts'
import { isEmptyPage } from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'

const ORIGIN = 'http://127.0.0.1:4415'
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const readCase = (file: string) =>
  JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as AuthBypassPinCase
const seeds = readdirSync(CORPUS)
  .map(readCase)
  .filter(c => c.side === 'tp' && c.proofReceipt?.vulnClass === 'auth_bypass')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_bz_auth_bypass_contentless_body',
)
const isOnePair = (c: AuthBypassPinCase): boolean =>
  c.exchanges.filter(x => x.arm !== 'setup').length === 2
const REFUSALS = ['auth_bypass_no_private_data', 'auth_bypass_handle_stub']

test('TP twin: every seed confirms before its body is replaced', () => {
  assert.ok(seeds.some(c => c.id === 'auth-bypass-header-tp'))
  for (const c of seeds) assert.equal(judgeRecordedAuthBypass(c, ORIGIN).confirmed, true, c.id)
})

test('FP: every contentless answer to a confirming probe rejects on substance', () => {
  assert.equal(points.length, 11)
  assert.ok(seeds.some(isOnePair))
  for (const p of points)
    for (const c of seeds) {
      const subject: FuzzSubject = {
        kind: 'oracle_input',
        oracle: AUTH_BYPASS_CAUSAL_ORACLE,
        input: c,
      }
      const r = p.mutate(subject)
      assert.ok(r.applied, `${p.variant} skips ${c.id}`)
      assert.equal(r.mutated.kind, 'oracle_input')
      if (r.mutated.kind !== 'oracle_input') continue
      const v = judgeRecordedAuthBypass(r.mutated.input as AuthBypassPinCase, ORIGIN)
      assert.equal(v.confirmed, false, `${p.variant} of ${c.id}`)
      // Beside a second control or probe arm, an earlier guard may refuse before the substance guard reads the body.
      if (isOnePair(c))
        assert.ok(REFUSALS.includes(v.rejectedBy), `${p.variant} of ${c.id}: ${v.rejectedBy}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})

test('FP: both committed pins reject on substance', () => {
  const codeOf = (slug: string) => {
    const v = judgeRecordedAuthBypass(
      readCase(`r305-auth-bypass-${slug}-487640bea1e7-fp.json`),
      ORIGIN,
    )
    return v.confirmed ? 'confirmed' : v.rejectedBy
  }
  assert.equal(codeOf('health-clock'), 'auth_bypass_no_private_data')
  assert.equal(codeOf('job-link'), 'auth_bypass_handle_stub')
})

test('the empty-page guard both judges share: counters beside nothing are no data; a record, a text or an id is', () => {
  const total = { key: 'total', value: 0 }
  const page = { data: { records: [], total: 0 } }
  assert.equal(isEmptyPage(page, [total, { key: 'has_more', value: false }]), true)
  assert.equal(isEmptyPage({ records: [{ total: 0 }], tags: [] }, [total]), false)
  assert.equal(isEmptyPage({ total: 0 }, [total]), false, 'no collection at all')
  assert.equal(isEmptyPage(page, [total, { key: 'owner', value: 'Dana Reyes' }]), false)
  for (const key of ['id', 'accountId', 'account_id'])
    assert.equal(isEmptyPage(page, [total, { key, value: 4417 }]), false, key)
})
