import assert from 'node:assert/strict'
import { test } from 'node:test'
import { redactProjectSpecContent } from '../src/server/storage/store-projects-core.ts'

test('spec redaction keeps fields named after Object.prototype members, in order', () => {
  const spec =
    '{"openapi":"3.0.0","properties":{"__proto__":{"type":"string"},"constructor":1,"toString":[{"__proto__":"x"}]}}'
  assert.equal(redactProjectSpecContent(spec), spec)
})

const SECRET = `sk-${'a1B2c3D4'.repeat(5)}`

/** A spec whose only secret stands below `depth` containers, by turns objects and arrays. */
const nestedSpec = (depth: number, value: string): string =>
  `${'{"a":['.repeat(depth / 2)}${JSON.stringify(value)}${']}'.repeat(depth / 2)}`

test('spec redaction reaches a secret at any depth', () => {
  const redacted = redactProjectSpecContent(JSON.stringify([SECRET]))
  assert.ok(!redacted.includes(SECRET))
  const [placeholder] = JSON.parse(redacted) as [string]

  for (const depth of [62, 64, 66, 200, 100_000]) {
    assert.equal(
      redactProjectSpecContent(nestedSpec(depth, SECRET)),
      nestedSpec(depth, placeholder),
      `depth ${depth}`,
    )
  }
})

test('a spec with line breaks is redacted at any depth and stays indented where it can be', () => {
  const [placeholder] = JSON.parse(redactProjectSpecContent(JSON.stringify([SECRET]))) as [string]
  assert.equal(
    redactProjectSpecContent(`${nestedSpec(200, SECRET)}\n`),
    JSON.stringify(JSON.parse(nestedSpec(200, placeholder)), null, 2),
  )
  assert.equal(
    redactProjectSpecContent(`${nestedSpec(100_000, SECRET)}\n`),
    nestedSpec(100_000, placeholder),
  )
})
