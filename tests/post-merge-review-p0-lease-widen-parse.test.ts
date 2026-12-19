/**
 * QA bug-hunt b6536c6c8 (P2): `_LEASE_WIDEN: src/a.ts_` parsed as `src/a.ts_`. parseLeaseWidenRequest strips Markdown
 * code / emphasis delimiters around each path, while a path's own leading underscores survive.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { parseLeaseWidenRequest } from '../scripts/lib/post-merge-review-p0.mts'

const paths = (text: string) => {
  const r = parseLeaseWidenRequest(text)
  return r.kind === 'requested' ? r.paths : []
}

describe('parseLeaseWidenRequest emphasis delimiters', () => {
  it('strips underscore / star emphasis wrapping the whole line', () => {
    assert.deepEqual(paths('_LEASE_WIDEN: src/a.ts_'), ['src/a.ts'])
    assert.deepEqual(paths('__LEASE_WIDEN: src/a.ts__'), ['src/a.ts'])
    assert.deepEqual(paths('*LEASE_WIDEN: src/a.ts*'), ['src/a.ts'])
    assert.deepEqual(paths('- _LEASE_WIDEN: src/a.ts, src/b.ts_'), ['src/a.ts', 'src/b.ts'])
    assert.deepEqual(paths('***LEASE_WIDEN: src/a.ts***'), ['src/a.ts'])
  })

  it('strips emphasis wrapping a single path token', () => {
    assert.deepEqual(paths('**LEASE_WIDEN:** _src/a.ts_ __src/b.ts__ *src/c.ts* `src/d.ts`'), [
      'src/a.ts',
      'src/b.ts',
      'src/c.ts',
      'src/d.ts',
    ])
    assert.deepEqual(paths('LEASE_WIDEN: _`src/a.ts`_'), ['src/a.ts'])
  })

  it("keeps a path's own leading underscores", () => {
    assert.deepEqual(paths('LEASE_WIDEN: src/_app.tsx __tests__/a.test.ts _private/x.ts'), [
      'src/_app.tsx',
      '__tests__/a.test.ts',
      '_private/x.ts',
    ])
    assert.deepEqual(paths('_LEASE_WIDEN: __tests__/a.test.ts_'), ['__tests__/a.test.ts'])
  })
})
