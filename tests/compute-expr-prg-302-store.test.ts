// @kernel
/**
 * Stored `compute_expr` Post-Redirect-Get stores. The `algebraic_eval` round (P2-2D-4a1) judges only the observed
 * renders (a store's own `302` / `303` answer is never a verdict input), so the recorded legacy `storedPins` of
 * `tests/parity/corpus/r3-05-compute-expr-prg-store-fp.json` and its independent-review case replay as rejections
 * (3-4 digit factors, no host twins), and a stored round whose renders all answer keeps confirming. Plus the direct
 * `exchangeIsPostRedirectGet` edge guards (the typed-outcome fold other kernel arms still read).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { exchangeIsPostRedirectGet } from '../src/server/kernel/support/typed-outcome.ts'
import {
  buildAlgebraicRound,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_PATH = join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-compute-expr-prg-store-fp.json')

interface StoreStep {
  storeExchange: Parameters<typeof exchangeIsPostRedirectGet>[0]
}
interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: { inertControl: StoreStep; challengeA: StoreStep; challengeB: StoreStep }
  expected: { confirmed: boolean; reasonCode: string }
}
interface PrgCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  storedPins: Pin[]
}

const REVIEW_PATH = join(
  ROOT,
  'tests',
  'parity',
  'corpus',
  'r3-05-compute-expr-prg-validation-bounce-fp.json',
)
const corpus = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as PrgCase
const review = JSON.parse(readFileSync(REVIEW_PATH, 'utf8')) as PrgCase
const ORIGIN = 'http://127.0.0.1:4410'
const redirect = (status: number, location?: string, origin: string | null = ORIGIN) => ({
  status,
  origin,
  method: 'POST',
  pathAndQuery: '/api/v1/notes',
  responseHeaders: (location === undefined ? {} : { Location: location }) as Record<string, string>,
})

describe('compute_expr PRG store corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering the compute-expr oracle and the typed-outcome fold', () => {
    assert.equal(corpus.id, 'r3-05-compute-expr-prg-store-fp')
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [
      'src/server/kernel/oracles/compute-expr.ts',
      'src/server/kernel/support/typed-outcome.ts',
    ])
    const ids = corpus.storedPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    assert.equal(corpus.storedPins.filter(p => p.side === 'tp').length, 1)
    const stores = corpus.storedPins.find(p => p.side === 'tp')!.input
    const statuses = [stores.inertControl, stores.challengeA, stores.challengeB].map(
      s => s.storeExchange.status,
    )
    assert.deepEqual([...new Set(statuses)].sort(), [302, 303], 'twin exercises both 302 and 303')
  })

  for (const p of corpus.storedPins) {
    it(`${p.side} ${p.id}: the recorded legacy pin replays as a rejection`, () => {
      const r = replayLegacyComputeExprPin(p.input)
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
    })
  }

  it('a stored round judges renders only: a refused (redirecting) store answer never decides it', () => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    for (const a of b.round.ledger)
      if (a.response.kind === 'whole' && a.response.text === '{"saved":true}')
        a.response = { kind: 'whole', outcome: 'refused', text: '' }
    assert.equal(reasonOf(settleBuilt(b)), 'confirmed')
  })
})

describe('compute_expr PRG store independent-review pins (@kernel)', () => {
  it('is a rejecting FP case whose PRG-admitted stores still fail closed downstream', () => {
    assert.equal(review.id, 'r3-05-compute-expr-prg-validation-bounce-fp')
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.storedPins.length > 0 && review.storedPins.every(p => p.side === 'fp'))
  })

  for (const p of review.storedPins) {
    it(`fp ${p.id}: the recorded legacy pin replays as a rejection`, () => {
      const r = replayLegacyComputeExprPin(p.input)
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
      const stores = [p.input.inertControl, p.input.challengeA, p.input.challengeB]
      const prg = stores.filter(s => exchangeIsPostRedirectGet(s.storeExchange))
      assert.ok(prg.length > 0, `${p.id} exercises an admitted PRG store`)
    })
  }
})

describe('compute_expr PRG store edge guards (@kernel)', () => {
  it('classifies only same-origin, non-login 302 / 303 as Post-Redirect-Get', () => {
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '/api/v1/notes/7')), true)
    assert.equal(exchangeIsPostRedirectGet(redirect(303, `${ORIGIN}/api/v1/notes`)), true)
    assert.equal(exchangeIsPostRedirectGet(redirect(303, '?saved=1')), true)
    for (const status of [200, 201, 301, 304, 307, 308])
      assert.equal(
        exchangeIsPostRedirectGet(redirect(status, '/api/v1/notes/7')),
        false,
        `${status}`,
      )
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '/login?next=%2Fnotes')), false)
    assert.equal(exchangeIsPostRedirectGet(redirect(303, '/users/sign_in')), false)
    assert.equal(exchangeIsPostRedirectGet(redirect(302)), false, 'missing Location')
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '')), false, 'empty Location')
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '//evil.invalid/notes')), false)
    assert.equal(exchangeIsPostRedirectGet(redirect(302, 'https://127.0.0.1:4410/n')), false)
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '/n', null)), false, 'no origin')
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '/n', 'ftp://127.0.0.1')), false)
    assert.equal(exchangeIsPostRedirectGet(redirect(302, '/n', 'not a url')), false)
  })
})
