/**
 * The polyglot sink compiler never turns a dotted module
 * pseudo-path (a `@mock.patch('pkg.mod.fn')` decorator) into an entrypoint. Hermetic, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dottedModuleSegment } from '../src/server/discovery/audit/dotted-module-path.ts'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

describe('dotted module pseudo-path predicate', () => {
  it('the shared predicate names the offending segment', () => {
    assert.equal(dottedModuleSegment('/x/pkg.mod.fn_name?y=1'), 'pkg.mod.fn_name')
    assert.equal(dottedModuleSegment('/x/a.b'), undefined)
  })
})

describe('sink compiler drops dotted module pseudo-path records', () => {
  it('a mock.patch decorator lexed as a PATCH route yields no entrypoint', () => {
    const rec = {
      method: 'PATCH',
      pathTemplate: '/data_import.uploader.validate_upload_url',
      framework: 'fastapi',
      sourceFile: 'tests/test_uploader.py',
      line: 3,
    } as unknown as RouteGuardIRRecord
    const files = new Map([
      ['tests/test_uploader.py', "import mock\n\n@mock.patch('x')\ndef t():\n  pass\n"],
    ])
    assert.deepEqual(expandPolyglotRecord(rec, files), [])
    const real = { ...rec, pathTemplate: '/api/items' } as RouteGuardIRRecord
    assert.deepEqual(expandPolyglotRecord(real, files), [real])
  })
})
