import assert from 'node:assert/strict'
import { test } from 'node:test'

import { SPEC_NAME_RE } from '../src/server/discovery/audit/openapi-yaml-reader.ts'

test('openapi spec-name regex stays linear on separator-heavy names', () => {
  const evil = 'openapi' + '-'.repeat(80)
  const start = performance.now()
  assert.equal(SPEC_NAME_RE.test(evil), false)
  assert.ok(performance.now() - start < 50, 'spec-name match must complete in <50ms')
})

test('openapi spec-name regex matches canonical spec file names', () => {
  for (const name of ['openapi.yaml', 'my-swagger_v2.json', 'api.openapi-3.yml', 'OpenAPI.JSON']) {
    assert.ok(SPEC_NAME_RE.test(name.toLowerCase()), name)
  }
  for (const name of ['openapi.txt', 'myopenapi.yaml', 'openapi--.yaml.bak']) {
    assert.equal(SPEC_NAME_RE.test(name), false, name)
  }
})
