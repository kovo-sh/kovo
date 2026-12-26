import assert from 'node:assert/strict'
import { test } from 'node:test'
import { redactProjectSpecContent } from '../src/server/storage/store-projects-core.ts'

test('spec redaction keeps fields named after Object.prototype members, in order', () => {
  const spec =
    '{"openapi":"3.0.0","properties":{"__proto__":{"type":"string"},"constructor":1,"toString":[{"__proto__":"x"}]}}'
  assert.equal(redactProjectSpecContent(spec), spec)
})
