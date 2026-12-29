// @kernel
/**
 * R3-05 closed loop for P0 kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-dc36070865: a probe that presents a value embedded
 * in a longer literal of an unread response is not anonymous. Family `r305_dr_embedded_unread_capability` rebuilds the
 * round from every confirming `missing_authentication` corpus case; the same unread read confirms beside a probe that
 * sends another value in the same field.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  embedTicket,
  R305_DR_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dr-embedded-unread-capability-6e3b2aa8fedc.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import type { FuzzSubject, MutationResult } from '../scripts/lib/clean-twin-subject.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const VARIANTS = R305_DR_VARIANTS.embedUnreadCapability
/** A value of the same shape that no response spells. */
const OTHER = 'm4Xz81VbNq7Ys3Ud'
const corpus = loadCorpus(new URL('..', import.meta.url).pathname)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: PROOF_RECEIPT_ORACLE,
  input: c,
})
const replay = (r: MutationResult) => {
  assert.ok(r.applied && r.mutated.kind === 'oracle_input')
  return replayCase(r.mutated.input as CorpusCase)
}
const seeds = corpus.filter(
  c =>
    c.side === 'tp' &&
    embedTicket(subjectOf(c), 'url_query', null).applied &&
    replayCase(c).confirmed,
)

test('@kernel FP: every variant of a confirming round rejects', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_dr_embedded_unread_capability',
  )
  assert.equal(family.length, VARIANTS.length)
  assert.ok(seeds.length > 0)
  for (const c of seeds)
    for (const m of family) {
      const v = replay(m.mutate(subjectOf(c)))
      assert.equal(v.confirmed, false, `${c.id} ${String(m.variant)}`)
    }
})

test('@kernel TP twin: the same unread read confirms beside a probe that sends another value in the same field', () => {
  for (const c of seeds)
    for (const v of VARIANTS) {
      const verdict = replay(embedTicket(subjectOf(c), v, OTHER))
      assert.equal(verdict.confirmed, true, `${c.id} ${v}: ${verdict.reason}`)
    }
})

test('@kernel FP pin: the ticket-gated create rejects, and confirms once the probe sends no ticket', () => {
  const pin = corpus.find(
    c => c.id === 'r305-missing-auth-embedded-unread-capability-6e3b2aa8fedc-fp',
  )
  assert.ok(pin)
  assert.equal(replayCase(pin).confirmed, false)
  const exchanges = pin.exchanges.map(x =>
    x.arm === 'probe' ? { ...x, requestJson: { text: 'hi' } } : x,
  )
  const twin = replayCase({ ...pin, exchanges })
  assert.equal(twin.confirmed, true, twin.reason)
})
