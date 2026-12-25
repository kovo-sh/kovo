/**
 * Route-slot soundness: one shared placeholder grammar (`placeholderName`) names path template params, the canonical
 * route normalizer folds ids by value entropy only (no English static-word list), and retired slot codecs stay deleted.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import test from 'node:test'
import { parseGraphqlExecutableDocument } from '../src/server/core/graphql/lexer.ts'
import { normalizeRouteTemplate, placeholderName } from '../src/server/core/url/route-template.ts'

const ULID = '01HZX3K9QW8Y7V6T5S4R3P2N1M'

test('placeholderName is the single named-placeholder grammar', () => {
  assert.equal(placeholderName(':orgId'), 'orgId')
  assert.equal(placeholderName('{orgId}'), 'orgId')
  assert.equal(placeholderName('[...slug]'), 'slug')
  assert.equal(placeholderName('[[...slug]]'), 'slug')
  assert.equal(placeholderName('<int:user_id>'), 'user_id')
  for (const literal of ['orders', '42', '{{fk}}', '{{id}}', '*', ':', '{}']) {
    assert.equal(placeholderName(literal), undefined, literal)
  }
})

test('route normalizer folds ids by entropy only: pure-alpha snake words stay literal', () => {
  for (const word of [
    'user_feed',
    'rate_limit',
    'health_check',
    'inv_abcd',
    '2fa',
    'sha256',
    'es2020',
    'base64',
  ]) {
    assert.equal(normalizeRouteTemplate(`/api/${word}`), `/api/${word}`, word)
  }
  for (const id of ['inv_abc1', 'usr_123', 'cus_AbCdEf', 'ord12345']) {
    assert.equal(normalizeRouteTemplate(`/api/${id}`), '/api/:id', id)
  }
})

test('the dead request compiler, entity-slot extractor and SlotTree wire codec stay deleted', () => {
  for (const mod of [
    'request-compiler.ts',
    'entity-slot.ts',
    'slot-codec.ts',
    'slot-codec-graphql.ts',
    'slot-codec-framings.ts',
  ])
    assert.equal(existsSync(new URL(`../src/server/protocol/${mod}`, import.meta.url)), false, mod)
})

test('the spec parser accepts executable GraphQL documents only (never prose)', () => {
  const accepts = (doc: string): boolean => parseGraphqlExecutableDocument(doc, null).ok
  assert.equal(accepts(`Mutation (draft) ${ULID}`), false)
  assert.equal(accepts(`fragment F on U{id} query Q{u(id:"${ULID}"){...F}}`), true)
})
