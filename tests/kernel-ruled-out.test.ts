// @kernel
/** `rule()` and `confirm()`: only an answer that excludes an explanation rules it out. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  confirm,
  rule,
  type ControlAnswer,
  type Finding,
  type RuledOut,
} from '../src/server/kernel/causal/ruled-out.ts'

const answered: ControlAnswer<string> = { kind: 'answered', exchange: 'x1' }

test('only an answer that excludes the explanation rules it out', () => {
  const ruled = rule('is_public', answered, () => 'excludes')
  assert.ok(ruled.kind === 'ruled_out')
  const verdict = confirm({ is_public: ruled.proof }, { kind: 'example' })
  assert.equal(verdict.confirmed, true)
  assert.equal(verdict.ruledOut.is_public.by, 'control')
  assert.deepEqual(
    rule('is_public', answered, () => 'explains'),
    { kind: 'explains' },
  )
  assert.deepEqual(
    rule('is_public', answered, () => 'unclear'),
    { kind: 'undecided', why: 'unclear' },
  )
})

test('a lost or unsent control is undecided, and nobody judges it', () => {
  const judge = (): Finding => assert.fail('there is no answer to judge')
  for (const on of [
    { kind: 'lost', why: 'no_answer' },
    { kind: 'lost', why: 'body_cut' },
    { kind: 'not_sent', why: 'not_recorded' },
  ] as const)
    assert.deepEqual(rule('is_public', on, judge), { kind: 'undecided', why: on.why })
})

test('a fact the host arranged can rule an explanation out', () => {
  const ruled = rule('known_before', { kind: 'host_premise', fact: 7 }, at =>
    at < 9 ? 'excludes' : 'unclear',
  )
  assert.ok(ruled.kind === 'ruled_out')
  assert.equal(ruled.proof.by, 'host_premise')
})

test('a forged, copied or misnamed proof throws', () => {
  const ruled = rule('is_public', answered, () => 'excludes')
  assert.ok(ruled.kind === 'ruled_out')
  const forged = { by: 'control' } as unknown as RuledOut<'is_public'>
  const copied = { ...ruled.proof } as unknown as RuledOut<'is_public'>
  const misnamed = ruled.proof as unknown as RuledOut<'is_shared'>
  assert.throws(() => confirm({ is_public: forged }, {}), /was not ruled out/)
  assert.throws(() => confirm({ is_public: copied }, {}), /was not ruled out/)
  assert.throws(() => confirm({ is_shared: misnamed }, {}), /was not ruled out/)
})
