// @kernel
/**
 * Stored `compute_expr` Post-Redirect-Get stores: a store (inert control or challenge, never an eval) may answer a
 * same-origin, non-login `302` / `303` only when its own later eval is `2xx` and still renders the inert literal
 * verbatim / both products. Runs every `storedPins` entry of `tests/parity/corpus/r3-05-compute-expr-prg-store-fp.json`
 * (clean PRG twin + rejecting FP pins) plus direct `exchangeIsPostRedirectGet` edge guards.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateComputeExprOracle,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import { exchangeIsPostRedirectGet } from '../src/server/kernel/support/typed-outcome.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_PATH = join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-compute-expr-prg-store-fp.json')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: ComputeExprStoredInput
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
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }
const prgTwin = (): Mutable<ComputeExprStoredInput> => {
  const tp = corpus.storedPins.find(p => p.side === 'tp')
  assert.ok(tp, 'corpus ships a clean PRG twin')
  return structuredClone(tp.input) as Mutable<ComputeExprStoredInput>
}
const run = (fn: (i: Mutable<ComputeExprStoredInput>) => void) => {
  const i = prgTwin()
  fn(i)
  return evaluateComputeExprOracle(i as ComputeExprStoredInput)
}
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
    const statuses = [stores.inertControl!, stores.challengeA, stores.challengeB!].map(
      s => s.storeExchange.status,
    )
    assert.deepEqual([...new Set(statuses)].sort(), [302, 303], 'twin exercises both 302 and 303')
  })

  for (const p of corpus.storedPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateComputeExprOracle(p.input)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      if (p.side === 'tp')
        assert.equal(v.witnessExchangeId, p.input.challengeB?.evalExchange.exchangeId)
      else assert.equal(v.rejectedBy, p.expected.reasonCode)
    })
  }
})

describe('compute_expr PRG store independent-review pins (@kernel)', () => {
  it('is a rejecting FP case whose PRG-admitted stores still fail closed downstream', () => {
    assert.equal(review.id, 'r3-05-compute-expr-prg-validation-bounce-fp')
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.storedPins.length > 0 && review.storedPins.every(p => p.side === 'fp'))
  })

  for (const p of review.storedPins) {
    it(`fp ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateComputeExprOracle(p.input)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, false, p.id)
      const stores = [p.input.inertControl!, p.input.challengeA, p.input.challengeB!]
      const prg = stores.filter(s => exchangeIsPostRedirectGet(s.storeExchange))
      assert.ok(prg.length > 0, `${p.id} exercises an admitted PRG store`)
    })
  }
})

describe('compute_expr PRG store edge guards (@kernel)', () => {
  it('TP: PRG stores confirm only when the inert literal and both products render', () => {
    assert.equal(run(() => {}).reasonCode, 'confirmed')
    const lostLiteral = run(i => {
      i.inertControl!.evalExchange.responseBody = '<p>saved</p>'
    })
    assert.equal(lostLiteral.reasonCode, 'inert_control_missing')
    const oneProduct = run(i => {
      i.challengeB!.evalExchange.responseBody = '<p>saved</p>'
    })
    assert.equal(oneProduct.confirmed, false)
  })

  it('never relaxes the baseline render or any eval to a PRG redirect', () => {
    const base = run(i => {
      Object.assign(i.baselineRender, { status: 303, responseHeaders: { location: '/x' } })
    })
    assert.equal(base.reasonCode, 'control_not_ok')
    for (const status of [302, 303]) {
      const ctlEval = run(i => {
        Object.assign(i.inertControl!.evalExchange, { status, responseHeaders: { location: '/' } })
      })
      assert.equal(ctlEval.reasonCode, 'control_not_ok', `control eval ${status}`)
      const chEval = run(i => {
        Object.assign(i.challengeA.evalExchange, { status, responseHeaders: { location: '/' } })
      })
      assert.equal(chEval.reasonCode, 'probe_not_ok', `challenge eval ${status}`)
    }
  })

  it('rejects 301 / 307 / 308 and non-redirect failures on a store', () => {
    for (const status of [301, 307, 308, 400, 401, 403, 500]) {
      const v = run(i => {
        i.challengeB!.storeExchange.status = status
      })
      assert.equal(v.reasonCode, 'probe_not_ok', `challenge store ${status}`)
      const c = run(i => {
        i.inertControl!.storeExchange.status = status
      })
      assert.equal(c.reasonCode, 'control_not_ok', `control store ${status}`)
    }
  })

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
