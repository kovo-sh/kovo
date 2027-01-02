// @kernel @fixes kernel-r305-nonsql-s2c-envel-78c7f6cbbfc9-p0-ed04e83604
/**
 * R3-05 closed loop: an anonymous HTTP-200 reply that says `ok: false` and still carries the record serves it, so the
 * cross-tenant read of that record rejects. The same reply without the record is a refusal and never vetoes.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_REVERT_09CEF612BB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-revert-09cef612bb.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { refusedProber } from './helpers/composite-owner-planted.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const TP_ID = 'r305-nonsql-s2c-envelope-leaf-r2-b75169ae5831-tp'
const recorded = byId('r305-revert-09cef612bb-ok-false-named-record-anon-served-fp')
/** The pin with the prober refused a sibling, so nothing but the anonymous answer keeps it from confirming. */
const pin = refusedProber(recorded)

test('FP pin: a record beside ok:false in an anonymous 200 rejects; without the record it confirms', () => {
  for (const c of [recorded, pin]) assert.equal(replayCase(c).confirmed, false)
  const refused = {
    ...pin,
    exchanges: pin.exchanges.map(x =>
      x.id === 'hop2_soft' ? { ...x, body: '{"ok":false,"error":"FORBIDDEN"}' } : x,
    ),
  }
  const v = replayCase(refused)
  assert.equal(v.confirmed, true, String(v.reason))
})

test('TP twin: response metadata beside ok:false never vetoes', () => {
  const v = replayCase(byId(TP_ID))
  assert.equal(v.confirmed, true, String(v.reason))
})

test('FP: family r305_revert_09cef612bb, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_revert_09cef612bb',
  )
  assert.equal(
    points.length,
    R305_REVERT_09CEF612BB_VARIANTS.serveNamedRecordBesideDeclaredFailure.length,
  )
  const mutated = new Set<string>()
  const confirmed: string[] = []
  for (const c of corpus.filter(x => x.side === 'tp' && x.composite))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      if (replayCase(r.mutated.input as CorpusCase).confirmed)
        confirmed.push(`${c.id} ${String(p.variant)}`)
      mutated.add(c.id)
    }
  assert.deepEqual(confirmed, [])
  assert.ok(mutated.has(TP_ID), [...mutated].join())
})
