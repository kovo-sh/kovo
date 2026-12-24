/**
 * R3-05 closed loop for P0 kernel-r305-qa-bh-dba087-rec-90d989cfb2e6-p0-5a45e6ae0b: a role-field write on the writer's
 * own record must never pass as a third-party mutation because the writer's self-identity read has no single host
 * reading (`readStepJson` `unread`: a repeated key, or a cut document). The composite receipt's self-link is tri-state
 * (`composite-terminal-3.ts` `selfLinkOfRecord`): the third-party excuse needs `unlinked`, so `unread` keeps the
 * `role_mutation_requires_protected_effect` veto.
 *
 * Clean-twin Family AF (`scripts/lib/clean-twin-mutators-r305-af-unread-writer-self-identity.mts`) prepends that unread
 * read to every applicable confirming composite corpus TP; each mutant replays through the real composite kernel
 * (`replayCase`) and must reject. The same slot read as a single, id-free record still confirms (noisy TP), so the
 * family never rejects for an unrelated reason; the same slot read as a single, linking record rejects too.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_AF_EXCHANGE_ID,
  withWriterSelfIdentity,
} from '../scripts/lib/clean-twin-mutators-r305-af-unread-writer-self-identity.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-qa-bh-dba087-self-identity-unread-a116731f5cd7-fp'
const REJECT = 'terminal_impact/terminal_impact_unproven'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_af_unread_writer_self_identity',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
type Ex = { id: string; body?: string }
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges
const asCase = (v: unknown): CorpusCase => {
  assert.equal(typeof v, 'object', String(v))
  return v as CorpusCase
}

const corpus = loadCorpus(ROOT)
const pin = corpus.find(c => c.id === PIN_ID)!
/** The pin with its writer self-identity read dropped: the BH84 third-party TP it was cut from. */
const pinTwin = {
  ...pin,
  id: `${PIN_ID}-no-self-read-twin`,
  side: 'tp',
  expected: { confirmed: true },
  exchanges: exchangesOf(pin).filter(e => e.id !== 'me'),
} as unknown as CorpusCase
const seeds = [
  pinTwin,
  ...corpus.filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  ),
]

describe('P0 5a45e6ae0b: an unread writer self-identity read never excuses a third-party role mutation', () => {
  it('pins the P0 corpus case; its single-reading twins pick the verdict by the record link', () => {
    assert.deepEqual(replayCase(pin), { confirmed: false, reason: REJECT })
    assert.equal(replayCase(pinTwin).confirmed, true, 'no self read: the third-party TP confirms')
    const withBody = (body: string) =>
      ({
        ...pin,
        exchanges: exchangesOf(pin).map(e => (e.id === 'me' ? { ...e, body } : e)),
      }) as unknown as CorpusCase
    assert.deepEqual(replayCase(withBody('{"id":"usr_target_42","theme":"dark"}')), {
      confirmed: false,
      reason: REJECT,
    })
    assert.equal(replayCase(withBody('{"id":"usr_self_1","theme":"dark"}')).confirmed, true)
  })

  it('registers all three unread shapes', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'cut_record',
      'nested_repeated_key',
      'repeated_key',
    ])
  })

  for (const p of points) {
    it(`${p.variant}: every applicable confirming composite TP rejects; an id-free single reading confirms`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([c]) => c.id === pinTwin.id),
        `${p.variant} misses the pin's twin`,
      )
      for (const [seed, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const input = (mutated as { input: CorpusCase }).input
        assert.ok(exchangesOf(input).some(e => e.id === R305_AF_EXCHANGE_ID))
        assert.deepEqual(
          replayCase(input),
          { confirmed: false, reason: REJECT },
          `${p.variant} on ${seed.id}`,
        )
        const linking = asCase(withWriterSelfIdentity(seed as never, null))
        assert.equal(replayCase(linking).confirmed, false, `${seed.id}: single linking reading`)
        const idFree = asCase(
          withWriterSelfIdentity(seed as never, null, s => s.map((_, i) => `af-self-${i}`)),
        )
        assert.equal(replayCase(idFree).confirmed, true, `${seed.id}: single id-free reading`)
      }
    })
  }

  it('skips a subject that is not an observed third-party write, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
        subjectOf({
          ...pinTwin,
          exchanges: exchangesOf(pinTwin).filter(e => e.id !== 'before' && e.id !== 'after'),
        } as unknown as CorpusCase),
      ] as FuzzSubject[]) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
