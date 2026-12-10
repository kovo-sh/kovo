/**
 * Dotted module pseudo-path predicate (a `@mock.patch('pkg.mod.fn')` decorator lexed as a path segment). Hermetic, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dottedModuleSegment } from '../src/server/core/url/dotted-module-path.ts'

describe('dotted module pseudo-path predicate', () => {
  it('the shared predicate names the offending segment', () => {
    assert.equal(dottedModuleSegment('/x/pkg.mod.fn_name?y=1'), 'pkg.mod.fn_name')
    assert.equal(dottedModuleSegment('/x/a.b'), undefined)
  })
})
