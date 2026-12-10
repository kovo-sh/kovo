/**
 * Compose parser module split: the `compose-parse.ts` facade stays a drop-in surface over the `core/compose/`
 * sub-modules (same class identity, same limits, same fail-closed behavior), and the js-yaml backed loader keeps
 * parity with the retired hand-rolled YAML subset parser on real Compose constructs.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  COMPOSE_PARSER_LIMITS,
  ComposeParseError,
  parseComposeDocument,
  parseYamlSubset,
  validateOciImageReference,
} from '../src/server/compose-parse.ts'
import {
  MAX_COLLECTION_ITEMS,
  MAX_EXPANDED_NODES,
  MAX_SCALAR_LENGTH,
} from '../src/server/core/compose/compose-parse-limits.ts'
import { validateOciImageReference as subModuleValidateOci } from '../src/server/core/compose/compose-parse-oci.ts'
import { ComposeParseError as SubModuleComposeParseError } from '../src/server/core/compose/compose-parse-types.ts'

test('facade re-exports the sub-module class and validator identities', () => {
  assert.equal(ComposeParseError, SubModuleComposeParseError)
  assert.equal(validateOciImageReference, subModuleValidateOci)
})

test('COMPOSE_PARSER_LIMITS mirrors the shared limits module', () => {
  assert.deepEqual(COMPOSE_PARSER_LIMITS, {
    maxBytes: 262_144,
    maxLines: 4_000,
    maxDepth: 16,
    maxCollectionItems: MAX_COLLECTION_ITEMS,
    maxScalarLength: MAX_SCALAR_LENGTH,
    maxExpandedNodes: MAX_EXPANDED_NODES,
  })
})

test('parses anchors, merge keys, flow collections and interpolation across the split modules', () => {
  const doc = parseComposeDocument(
    [
      'x-base: &base',
      '  image: nginx:1.27',
      '  expose: [80]',
      'services:',
      '  web:',
      '    <<: *base',
      '    environment: { MODE: "${MODE:-dev}" }',
      '    depends_on: [db]',
      '  db:',
      '    image: postgres@sha256:' + 'a'.repeat(64),
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '      interval: 5s',
    ].join('\n'),
    { env: { MODE: 'prod' } },
  )
  const web = doc.services.find(s => s.name === 'web')
  assert.equal(web?.normalized.image, 'nginx:1.27')
  assert.deepEqual(web?.normalized.expose, [80])
  assert.deepEqual(web?.normalized.environment, { MODE: 'prod' })
  assert.deepEqual(web?.normalized.dependsOn, ['db'])
  assert.equal(doc.services.find(s => s.name === 'db')?.normalized.healthcheck?.intervalMs, 5_000)
})

test('parity: scalars, block scalars, chomping, explicit merge precedence and port strings', () => {
  const value = parseYamlSubset(
    [
      'plain: hello world',
      'nums: [0, -12, 1.5, true, False, ~, null]',
      'port: 8080:80',
      'quoted: "a\\tb"',
      "single: 'it''s'",
      'lit: |',
      '  one',
      '  two',
      'fold: >-',
      '  node',
      '  app.js',
      'x-a: &a { k: 1, shared: a }',
      'x-b: &b { shared: b, other: 2 }',
      'merged:',
      '  <<: [*a, *b]',
      '  k: explicit',
    ].join('\n'),
    { env: {} },
  ) as Record<string, unknown>
  assert.equal(value.plain, 'hello world')
  assert.deepEqual(value.nums, [0, -12, 1.5, true, false, null, null])
  assert.equal(value.port, '8080:80')
  assert.equal(value.quoted, 'a\tb')
  assert.equal(value.single, "it's")
  assert.equal(value.lit, 'one\ntwo\n')
  assert.equal(value.fold, 'node app.js')
  assert.deepEqual(value.merged, { k: 'explicit', shared: 'a', other: 2 })
})

test('clean twin: alias reuse inside the node budget parses into independent copies', () => {
  const value = parseYamlSubset('x-a: &a [1, 2]\nb: *a\nc: *a\n', { env: {} }) as Record<
    string,
    unknown[]
  >
  assert.deepEqual(value.b, [1, 2])
  assert.notEqual(
    value.b,
    value.c,
    'post-walk must materialize a fresh tree, not shared alias references',
  )
})

test('__proto__ mapping keys stay own data properties and never rewrite the prototype', () => {
  const value = parseYamlSubset('__proto__: { polluted: true }\n', { env: {} }) as Record<
    string,
    unknown
  >
  assert.equal(Object.getPrototypeOf(value), Object.prototype)
  assert.deepEqual(Object.getOwnPropertyDescriptor(value, '__proto__')?.value, { polluted: true })
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
})

test('fails closed with ComposeParseError from every stage (engine, post-walk, normalization)', () => {
  assert.throws(() => parseYamlSubset(''), ComposeParseError)
  assert.throws(() => parseYamlSubset('# only a comment\n'), /document is empty/)
  assert.throws(() => parseYamlSubset('a: [1, 2'), ComposeParseError)
  assert.throws(() => parseYamlSubset('a: *missing'), ComposeParseError)
  assert.throws(
    () => parseYamlSubset('a: 1\nb: [\n  2\n'),
    (err: unknown) => err instanceof ComposeParseError && typeof err.lineNumber === 'number',
  )
  assert.throws(() => parseYamlSubset('a: !!binary aGVsbG8=\n'), /unknown tag/)
  assert.throws(
    () => parseYamlSubset('a: 2024-01-01T00:00:00Z\nb: !!timestamp 2024-01-01\n'),
    /unknown tag/,
  )
  const tooMany = `a: [${Array.from({ length: MAX_COLLECTION_ITEMS + 1 }, () => '1').join(', ')}]\n`
  assert.throws(() => parseYamlSubset(tooMany), /sequence exceeds/)
  assert.throws(() => parseYamlSubset(`${'['.repeat(40)}${']'.repeat(40)}\n`), /maxDepth|depth/)
  assert.throws(() => parseYamlSubset('a:\n' + '  - x\n'.repeat(4_001)), /lines/)
  assert.throws(
    () => parseComposeDocument('services:\n  web:\n    image: "UPPER/Case"\n'),
    ComposeParseError,
  )
  assert.throws(
    () => parseComposeDocument('services:\n  web:\n    extends: base\n'),
    /unsupported compose service key "extends"/,
  )
  assert.throws(
    () => parseComposeDocument('include: [x.yml]\nservices:\n  web:\n    image: nginx:1\n'),
    /unsupported top-level compose key "include"/,
  )
  assert.equal(validateOciImageReference('bad image').ok, false)
})
