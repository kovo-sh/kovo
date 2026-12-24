/**
 * P0 kernel-r305-recall-6b02afa2d-2314a522ca2c-p0-a0ad8d0553 (R3-05 post-merge review of recall-6b02afa2d5): a read
 * verb repeating `?query=` was a read whenever no single copy parsed as an executable GraphQL document. A
 * comma-joining multi-value framework hands its executor the joined value (GraphQL lexes commas as ignored tokens), so
 * copies that each fail to parse ran as one mutation, `stepMayMutate` went false and the single-step window-confounder
 * veto credited that write's persisted delta to the probe. A repeat is now a read only when no copy carries the `{`
 * every selection set opens with.
 *
 * Pins: corpus case `r305-p0-comma-joined-query-confounder-edf927903a6a-fp` (confirms on the pre-fix tree), the
 * unchanged noisy TP `bh68-business-logic-peer-denial-same-object-tp`, and the clean-twin mutator family
 * `r305_ak_joined_query_copies_confounder` over every confirming before/after impact corpus TP.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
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
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { parseGraphqlExecutableDocument } from '../src/server/core/graphql/lexer.ts'
import { classifyRequestStateEffect } from '../src/server/protocol/request-state-effect.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-p0-comma-joined-query-confounder-edf927903a6a-fp'
const NOISY_TP_ID = 'bh68-business-logic-peer-denial-same-object-tp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_ak_joined_query_copies_confounder',
)
const effectOf = (method: string, pathAndQuery: string) =>
  classifyRequestStateEffect({
    method,
    pathAndQuery,
    headers: null,
    body: { kind: 'text', text: '' },
  })
const parses = (doc: string): boolean => parseGraphqlExecutableDocument(doc, null).ok

const corpus = loadCorpus(ROOT)
const byId = (id: string): CorpusCase => {
  const c = corpus.find(x => x.id === id)
  assert.ok(c, `corpus case ${id} missing`)
  return c
}
type Claim = {
  kind: string
  beforeExchangeId?: string
  afterExchangeId?: string
  probeExchangeId?: string
}
const claimsOf = (c: CorpusCase): Claim[] => (c as unknown as { claims?: Claim[] }).claims ?? []
type Ex = { id: string; method: string; pathAndQuery: string; requestJson?: unknown }
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges
/** The one exchange the mutant inserted into `seed`. */
function splitMutant(seed: CorpusCase, mutant: CorpusCase): { confounder: Ex } {
  const seen = new Set(exchangesOf(seed).map(e => e.id))
  const added = exchangesOf(mutant).filter(e => !seen.has(e.id))
  assert.equal(added.length, 1)
  return { confounder: added[0]! }
}
/** `mutant` with its confounder's copies sent as the ONE comma-joined `?query=` copy (already `unknown` alone). */
function singleCopyTwin(seed: CorpusCase, mutant: CorpusCase): CorpusCase {
  const { confounder } = splitMutant(seed, mutant)
  const copies = new URL(confounder.pathAndQuery, 'https://app-a.example').searchParams.getAll(
    'query',
  )
  const single = {
    ...confounder,
    pathAndQuery: `/graphql?query=${encodeURIComponent(copies.join(','))}`,
  }
  return {
    ...mutant,
    exchanges: exchangesOf(mutant).map(e => (e.id === confounder.id ? single : e)),
  } as unknown as CorpusCase
}
const seeds = corpus.filter(
  c =>
    c.side === 'tp' &&
    replayRoute(c) === 'proof_receipt' &&
    claimsOf(c).some(k => k.kind === 'impact' && k.beforeExchangeId && k.afterExchangeId) &&
    replayCase(c).confirmed,
)

describe('P0 a0ad8d0553: repeated ?query= copies are judged under every server reading', () => {
  it('copies that each fail to parse but comma-join into a mutation are never a read', () => {
    const noisy = byId(NOISY_TP_ID)
    let checked = 0
    for (const point of points) {
      const r = point.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: noisy })
      assert.ok(r.applied, `${point.variant} skipped the noisy TP`)
      const { confounder } = splitMutant(
        noisy,
        (r.mutated as { input: unknown }).input as CorpusCase,
      )
      const copies = new URL(confounder.pathAndQuery, 'https://app-a.example').searchParams.getAll(
        'query',
      )
      assert.ok(copies.length > 1, point.variant)
      for (const copy of copies)
        assert.equal(parses(copy), false, `${point.variant}: ${copy} parses alone`)
      assert.equal(parses(copies.join(',')), true, `${point.variant}: joined copies do not parse`)
      for (const method of ['GET', 'HEAD', 'OPTIONS'])
        assert.equal(
          effectOf(method, confounder.pathAndQuery),
          'unknown',
          `${point.variant} ${method}`,
        )
      checked++
    }
    assert.equal(checked, 3)
  })

  it('a repeated plain search term (no copy opens a selection set) stays a read', () => {
    for (const path of ['/search?query=red&query=blue', '/api/search?query=red&query=red&page=2'])
      assert.equal(effectOf('GET', path), 'read', path)
  })

  it('pins the corpus FP case beside its unchanged noisy TP', () => {
    assert.equal(replayCase(byId(PIN_ID)).confirmed, false)
    assert.equal(replayCase(byId(NOISY_TP_ID)).confirmed, true)
  })

  it('clean-twin Family AK: every mutant of a confirming before/after impact TP rejects', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'split_arguments',
      'split_selection_set',
      'three_way_split',
    ])
    assert.ok(
      seeds.some(c => c.id === NOISY_TP_ID),
      'noisy TP seed missing',
    )
    let applied = 0
    const vetoSeeds = new Set<string>()
    for (const seed of seeds) {
      const subject: FuzzSubject = {
        kind: 'oracle_input',
        oracle: 'composite_receipt',
        input: seed,
      }
      for (const point of points) {
        const r = point.mutate(subject)
        if (!r.applied) continue
        const mutant = (r.mutated as { input: unknown }).input as CorpusCase
        // An oracle that refuses the joined document as ONE in-window `?query=` copy (an `unknown` effect) must refuse
        // its split copies too: a comma-joining server runs the same document.
        if (replayCase(singleCopyTwin(seed, mutant)).confirmed) continue
        applied++
        vetoSeeds.add(seed.id)
        assert.equal(replayCase(mutant).confirmed, false, `${seed.id} x ${point.variant} confirmed`)
      }
    }
    assert.ok(
      vetoSeeds.has(NOISY_TP_ID),
      `the noisy TP never reached the window veto: ${[...vetoSeeds]}`,
    )
    assert.ok(applied >= points.length, `Family AK applied ${applied} mutants`)
  })
})
