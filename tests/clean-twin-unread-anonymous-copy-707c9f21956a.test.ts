// @kernel @fixes kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-3f0f4bf1b8
/**
 * R3-05 closed loop: a credentialless 2xx of the terminal target with no single host reading (a broker cut, a repeated
 * key) may be the terminal's own representation, so it keeps the `public_or_anon_equivalent_2xx` veto. An anonymous
 * answer that provably is another representation never vetoes.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DR_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dr-unread-anonymous-copy-707c9f21956a.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
// The gate under test (binds this suite's FP pins and TP twins to its boundary).
import { verifyTerminalImpactGate } from '../src/server/kernel/receipts/composite-receipt-6.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-unread-anonymous-copy-707c9f21956a-fp')!
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }
const CUT = { 'x-kovo-truncated': '1' }

type Exchange = CorpusCase['exchanges'][number]
/** The pin with its anonymous read replaced. */
const withAnon = (over: Partial<Exchange>): CorpusCase => ({
  ...pin,
  exchanges: pin.exchanges.map(x => (x.id === 'anon' ? { ...x, ...over } : x)),
})

test('FP pin: a cut anonymous copy of the terminal keeps the public veto', () => {
  assert.equal(typeof verifyTerminalImpactGate, 'function')
  assert.deepEqual(replayCase(pin), REJECTED)
})

test('FP: an anonymous 2xx whose body the host never observed whole keeps the public veto', () => {
  const unrecorded = corpus.find(c => c.id === 'r305-unrecorded-anonymous-body-7ac8b851aa35-fp')!
  assert.deepEqual(replayCase(unrecorded), REJECTED)
  for (const length of ['188', 'x'])
    assert.deepEqual(
      replayCase(withAnon({ body: '', responseHeaders: { 'content-length': length } })),
      REJECTED,
      length,
    )
})

test('TP twin: an anonymous answer that is another representation never vetoes', () => {
  const html = { 'content-type': 'text/html' }
  const json = { 'content-type': 'application/json' }
  const others: Record<string, Partial<Exchange>> = {
    refused: { status: 401, body: '{"error":"unauthorized"}', responseHeaders: json },
    cut_refusal: { status: 401, body: '{"error":"unauth' },
    other_json: { body: '{"session":null}', responseHeaders: json },
    empty: { body: '', responseHeaders: json },
    declared_empty: { body: '', responseHeaders: { ...json, 'content-length': '0' } },
    cut_login_page: { body: '<!doctype html><title>Sign', responseHeaders: { ...html, ...CUT } },
  }
  for (const [label, over] of Object.entries(others)) {
    const v = replayCase(withAnon(over))
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
})

test('FP: family r305_dr_unread_anonymous_copy, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dr_unread_anonymous_copy',
  )
  assert.equal(points.length, R305_DR_VARIANTS.serveUnreadAnonymousCopy.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp' && x.composite))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const v = replayCase(r.mutated.input as CorpusCase)
      assert.equal(v.confirmed, false, `${c.id} ${String(p.variant)}`)
      mutated.add(c.id)
    }
  for (const id of [
    'kernel-singular-doc-substantive-content-tp',
    'role-mutation-protected-effect-tp',
  ])
    assert.ok(mutated.has(id), [...mutated].join())
})
