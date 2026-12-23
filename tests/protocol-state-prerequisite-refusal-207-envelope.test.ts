/**
 * c60-7ae2b573b2 (bug-hunt 3d455e64d proof 5, `protocol-state-prerequisite.ts` `refusal`): a refusal-run terminal
 * answering a per-item `207 Multi-Status` is never a semantic refusal, whatever top-level failure envelope (`ok: false`,
 * `errors`, `error`) sits beside its items (the P0 925732f11620 / 5aacd09ccb class `isSemanticRefusal` /
 * `isExplicitDenial` already close). The refusal reading asks the family's one typed status reading (`okReading`).
 *
 * Clean-twin positives: the confirming 409 corpus seed, a whole-`200` / `201` failure envelope (a whole refusal), and a
 * `204` refusal terminal that serves no failure envelope still rejects `refusal_effective` (behavior preserved). The
 * rejecting FP pins replay `tests/parity/corpus/r305-c60-7ae2b573b2-prereq-refusal-207-envelope-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'

type Ex = { exchangeId: string; status: number; responseBody: string }
type Subject = { input: { refusal: { terminal: Ex }; transcript: Ex[] } }
type Input = Extract<
  Parameters<typeof evaluateProtocolStateOracle>[0],
  { oracle: 'prerequisite_omission' }
>['input']
interface Counterexample {
  readonly id: string
  readonly input: Input
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}

const seed = loadAllCorpusSeeds().prerequisite.find(s =>
  s.fixture.endsWith('prerequisiteOmission:restricted_transition_premise'),
)!
const corpus = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-c60-7ae2b573b2-prereq-refusal-207-envelope-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly prerequisiteOmissionCounterexamples: readonly Counterexample[]
}

/** The seed with its refusal terminal (cited and transcript copies) answering `status` / `body`. */
const withRefusal = (status: number, body: string) => {
  const sub = structuredClone(seed.subject) as unknown as Subject
  const id = sub.input.refusal.terminal.exchangeId
  for (const x of [sub.input.refusal.terminal, ...sub.input.transcript].filter(
    x => x.exchangeId === id,
  ))
    Object.assign(x, { status, responseBody: body })
  return evaluateFuzzSubject(sub as unknown as typeof seed.subject)
}

const ENVELOPES = [
  '{"ok":false,"results":[{"status":201}]}',
  '{"errors":[{"message":"prerequisite step required"}]}',
  '{"error":"prerequisite step required"}',
] as const

describe('prerequisite_omission: a per-item 207 refusal terminal is never a semantic refusal (@kernel)', () => {
  it('clean twins: the 409 seed and whole-200 / 201 failure envelopes confirm', () => {
    assert.ok(seed, 'confirming restricted_transition_premise prerequisite seed missing')
    assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true)
    for (const status of [200, 201])
      for (const body of ENVELOPES)
        assert.equal(withRefusal(status, body).confirmed, true, `${status} ${body}`)
  })

  it('positive control: a 204 refusal terminal serving no failure envelope rejects refusal_effective', () => {
    const v = withRefusal(204, '')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'prerequisite_omission_refusal_effective')
  })

  for (const body of ENVELOPES)
    it(`207 ${body} rejects refusal_not_semantic`, () => {
      const v = withRefusal(207, body)
      assert.equal(v.confirmed, false, `207 ${body} read as an enforced refusal`)
      assert.equal(v.rejectedBy, 'prerequisite_omission_refusal_not_semantic')
    })

  it('the corpus case is a rejecting FP pin covering every envelope variant', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(corpus.prerequisiteOmissionCounterexamples.length, ENVELOPES.length)
  })

  for (const c of corpus.prerequisiteOmissionCounterexamples)
    it(`corpus ${c.id}: rejects ${c.expected.rejectedBy}`, () => {
      const v = evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input: c.input })
      assert.equal(v.confirmed, false, JSON.stringify(v))
      assert.equal(v.rejectedBy, c.expected.rejectedBy, v.reason)
    })
})
