/**
 * R3-05 P0 `9354c35004` (`smallDomainStage`): a rehome move's prober-side wire denial credits the prober's pre-probe
 * lack of access only as a fresh control: recorded after the entity's create and write-quiet up to the probe
 * (`freshControls` over `controlQuietWrites`, the pre-create-miss rule every other denial arm already owes).
 *
 * Exempting `rehome_seizure` from `TRANSITION_REST_DELTA` made `judgeSeizure` reachable, and `SEIZURE_CUSTODY` only
 * orders `proberBefore` before the probe: a not-found recorded before the entity existed (with or without an uncited
 * owner grant naming the prober before the create) confirmed. The clean-twin reading is an admin moving an item between
 * workspaces they belong to. The same freshness binds a collection's `proberListing` (removal, birth).
 *
 * Every request is a recorded corpus TP with its ledger reordered, replayed through `kernel.evaluateCausalProof`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { corpusCausalSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS } from '../scripts/lib/clean-twin-mutator.mts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }>
type Row = Request['ledger'][number]
type Pin = {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  readonly request: Request
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const pinsOf = (file: string): readonly Pin[] =>
  (JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as { causalSealerPins: Pin[] })
    .causalSealerPins
const pinOf = (file: string, id: string): Request => {
  const pin = pinsOf(file).find(x => x.id === id)
  assert.ok(pin, `${file} ${id}`)
  return pin.request
}

const verdictOf = (req: CausalProofRequest): string => {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

/** `rows` renumbered in order (host order is `seq`). */
const sequenced = (req: Request, rows: readonly Row[]): Request => ({
  ...req,
  ledger: rows.map((x, i) => ({ ...x, seq: i + 1 })),
})
/** The ledger with `moved` re-inserted right before `anchor`, after it `insert` (each row a fresh exchange). */
function moveBefore(req: Request, moved: string, anchor: string, insert: readonly Row[] = []) {
  const row = req.ledger.find(x => x.exchangeId === moved)
  assert.ok(row, moved)
  const rest = req.ledger.filter(x => x !== row)
  const at = rest.findIndex(x => x.exchangeId === anchor)
  assert.ok(at >= 0, anchor)
  return sequenced(req, [...rest.slice(0, at), row, ...insert, ...rest.slice(at)])
}

/** The owner's served write adding the prober to its workspace (uncited: the sealer folds it into `otherWrites`). */
function grant(req: Request): Row {
  const create = req.ledger.find(x => x.exchangeId === 'create')
  assert.ok(create)
  return {
    ...create,
    exchangeId: 'grant',
    pathAndQuery: '/api/memberships',
    requestBody: JSON.stringify({ user: 'prober', role: 'admin' }),
    status: 201,
    responseBody: JSON.stringify({ id: 'm-1', user: 'prober', role: 'admin' }),
  }
}
/** The prober's read of the entity, a not-found before it exists. */
function preCreateMiss(req: Request): Request {
  const row = req.ledger.find(x => x.exchangeId === 'proberBefore')
  assert.ok(row)
  const miss = { ...row, status: 404, responseBody: JSON.stringify({ error: 'not found' }) }
  return { ...req, ledger: req.ledger.map(x => (x === row ? miss : x)) }
}

const SEIZURE = 'r305-a5a9-r2-rehome-seizure-early-read-fp.json'
const REMOVAL = 'r305-a5a9-r2-collection-removal-early-listing-fp.json'
const seizure = () => pinOf(SEIZURE, 'a5a9-r2-seizure-exact-tp')
const removal = () => pinOf(REMOVAL, 'a5a9-r2-removal-exact-tp')

const STALE = 'causal_boundary_uncontrolled:obligation:control_state_stale'

describe('R3-05 9354c35004: a rehome prober-side denial is a fresh control (@kernel)', () => {
  test('TP: the clean seizure and the clean removal confirm', () => {
    assert.equal(verdictOf(seizure()), 'confirmed')
    assert.equal(verdictOf(removal()), 'confirmed')
  })
  test('FP: a seizure whose only prober denial is a pre-create not-found, an uncited grant before the create, rejects', () => {
    const s = preCreateMiss(seizure())
    assert.equal(verdictOf(moveBefore(s, 'proberBefore', 'create', [grant(s)])), STALE)
  })
  test('FP: a pre-create prober not-found with no grant in the ledger (unattested pre-run membership) rejects', () => {
    assert.equal(verdictOf(moveBefore(preCreateMiss(seizure()), 'proberBefore', 'create')), STALE)
    assert.equal(
      verdictOf(moveBefore(preCreateMiss(seizure()), 'proberBefore', 'twinCreate')),
      STALE,
    )
  })
  test("FP: a removal whose prober listing denial precedes the member's create rejects", () => {
    assert.equal(verdictOf(moveBefore(removal(), 'proberListing', 'create')), STALE)
  })
})

const PINNED = 'r305-fix-p0-seizure-pre-create-denial-531c6f2d70e0-fp.json'
describe('R3-05 9354c35004 corpus pin (@kernel)', () => {
  test('the pin carries rejecting FP cases and confirming clean twins', () => {
    const sides = new Set(pinsOf(PINNED).map(p => p.side))
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })
  for (const pin of pinsOf(PINNED))
    test(`${pin.side}: ${pin.id}`, () => {
      const want = pin.expected.confirmed
        ? 'confirmed'
        : `causal_boundary_uncontrolled:obligation:${pin.expected.reason}`
      assert.equal(verdictOf(pin.request), want)
    })
})

describe('R3-05 9354c35004 clean-twin family r305_x_prober_denial_freshness', () => {
  test('every rehome seed with its prober denial hoisted before the create (bare, owner grant) rejects', () => {
    const family = CLEAN_TWIN_MUTATORS.filter(m => m.name === 'hoistProberDenialBeforeCreate')
    assert.deepEqual(family.map(m => m.variant).sort(), ['bare', 'owner_grant'])
    const applied: string[] = []
    for (const seed of corpusCausalSeeds())
      for (const m of family) {
        const r = m.mutate(seed.subject)
        if (!r.applied) continue
        applied.push(`${seed.fixture} ${m.variant}`)
        assert.equal(
          evaluateFuzzSubject(r.mutated).confirmed,
          false,
          `${seed.fixture} ${m.variant}`,
        )
      }
    // The family reaches the seizure and the collection seeds this P0 names (never a vacuous pass).
    for (const pin of ['a5a9-r2-seizure-exact-tp', 'a5a9-r2-removal-exact-tp'])
      assert.ok(
        applied.some(a => a.includes(`#${pin} `)),
        pin,
      )
  })
})
