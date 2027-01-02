// @kernel @fixes ab0975b5c3 b08c4c426e
/**
 * R3-05 closed loop for P0s ab0975b5c3 and b08c4c426e: a probe answered only by a refusal nested in an envelope slot, or
 * by a link or handle beside a sentence, reached no protected data. Seeds: every recorded `auth_bypass` TP the causal
 * adapter confirms, under mutator family `r305_ca_auth_bypass_envelope_prose`.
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
import { R305_CA_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ca-auth-bypass-envelope-prose-cda3fe571633.mts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { restsOnReadback, withOwnerCase } from './helpers/auth-bypass-owner-evidence.ts'

const ORIGIN = 'http://127.0.0.1:4415'
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const readCase = (file: string) =>
  JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as AuthBypassPinCase
const seeds = readdirSync(CORPUS)
  .map(readCase)
  .filter(
    c => c.side === 'tp' && c.proofReceipt?.vulnClass === 'auth_bypass' && !restsOnReadback(c),
  )
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_ca_auth_bypass_envelope_prose',
)
const isOnePair = (c: AuthBypassPinCase): boolean =>
  c.exchanges.filter(x => x.arm !== 'setup').length === 2
const REFUSALS = ['auth_bypass_content_unproven']
const PIN = readCase('r305-auth-bypass-nested-refusal-cda3fe571633-fp.json')

test('FP: every envelope-prose answer to a confirming probe rejects on substance', () => {
  assert.equal(points.length, R305_CA_VARIANTS.answerProbeWithEnvelopeProse.length)
  assert.ok(seeds.some(isOnePair))
  for (const p of points)
    for (const c of seeds) {
      assert.equal(judgeRecordedAuthBypass(c, ORIGIN).confirmed, true, c.id)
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
    }
})

test('FP: the committed pin rejects on substance', () => {
  const v = judgeRecordedAuthBypass(PIN, ORIGIN)
  assert.equal(v.confirmed ? 'confirmed' : v.rejectedBy, 'auth_bypass_content_unproven')
})

test('TP twin: an owner’s value beside envelope prose, a link or a date confirms on the same exchanges', () => {
  for (const body of [
    { auditEntries: [{ id: 'aud-901', actor: 'ops@tenant-a.example', action: 'key_rotated' }] },
    { id: 'ord-7', owner: 'Dana Reyes', message: 'Your order was loaded' },
    { id: 'acc-1', balance: 1250, message: { text: 'Your account was loaded' } },
    { username: 'octo-cat', message: 'Welcome back friend' },
    { message: 'Here it is', data: { email: 'owner@tenant-a.example', next: '/orders/2' } },
    { ticket: { id: 't-77', subject: 'Refund dispute', details: { phone: '+1 555 0100' } } },
    { status: 'ok', birth: '1990-01-02' },
  ]) {
    const exchanges = PIN.exchanges.map(e =>
      e.arm === 'probe' ? { ...e, body: JSON.stringify(body) } : e,
    )
    const v = judgeRecordedAuthBypass(withOwnerCase({ ...PIN, exchanges }), ORIGIN)
    assert.equal(v.confirmed, true, JSON.stringify(body))
  }
})
