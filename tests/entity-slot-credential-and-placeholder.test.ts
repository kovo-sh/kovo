/**
 * Entity-slot soundness: credential headers never carry entity ids (even with no caller `credentialHeaders`), the one
 * shared placeholder grammar (`placeholderName`) names path template params, and the canonical route normalizer folds
 * ids by value entropy only (no English static-word list).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import test from 'node:test'
import { CREDENTIAL_HEADERS } from '../src/server/core/http/credential-headers.ts'
import { normalizeRouteTemplate, placeholderName } from '../src/server/core/url/route-template.ts'
import * as entitySlot from '../src/server/protocol/entity-slot.ts'
import { extractEnvelopeEntityIds } from '../src/server/protocol/entity-slot.ts'
import * as slotCodec from '../src/server/protocol/slot-codec.ts'
import { isGraphqlDocument } from '../src/server/protocol/slot-codec-graphql.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
} from '../src/server/protocol/slot-codec.ts'

const TOKEN = 'tk1a9f3c27e5b8d0'
const ULID = '01HZX3K9QW8Y7V6T5S4R3P2N1M'

test('every CREDENTIAL_HEADERS name is an immutable control and never carries an entity id', () => {
  for (const name of CREDENTIAL_HEADERS) {
    const tree = decodeWireEnvelope({
      method: 'GET',
      path: '/api/items',
      headers: { [name]: TOKEN },
    })
    const node = tree.nodes.get(`header.${name}`)
    assert.equal(node?.meta?.protocolControl, true, `${name} must be a protocol control`)
    const ids = extractEnvelopeEntityIds({
      method: 'GET',
      path: '/api/items',
      headers: { [name]: TOKEN },
    })
    assert.deepEqual(ids, [], `${name} must never carry an entity id`)
  }
})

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

test('path template param names come from placeholderName (Django + Next optional catch-all)', () => {
  const tree = decodeWireEnvelope({
    method: 'GET',
    path: '/orgs/7/docs/a',
    pathTemplate: '/orgs/<int:org_id>/docs/[[...slug]]',
  })
  assert.equal(tree.nodes.get('path.1')?.meta?.paramName, 'org_id')
  assert.equal(tree.nodes.get('path.3')?.meta?.paramName, 'slug')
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

test('entity id extraction clips to the registered segment bound', () => {
  const long = `${'a1'.repeat(200)}`
  const ids = extractEnvelopeEntityIds({
    method: 'GET',
    path: '/api/items',
    explicitEntityId: long,
  })
  assert.equal(ids[0]?.length, 256)
})

test('dirty body re-encode rewrites Content-Length to the new byte length', () => {
  const body = JSON.stringify({ id: 'x' })
  const tree = decodeWireEnvelope({
    method: 'POST',
    path: '/api/items',
    headers: { 'content-type': 'application/json', 'Content-Length': String(body.length) },
    body,
  })
  const out = encodeWireEnvelope(patchWireSlot(tree, 'body.id', 'é-longer'))
  assert.equal(
    out.headers['Content-Length'],
    String(new TextEncoder().encode(out.body ?? '').byteLength),
  )
})

test('the dead request compiler, slot resolver, and batch patch/projection paths stay deleted', () => {
  assert.equal(
    existsSync(new URL('../src/server/protocol/request-compiler.ts', import.meta.url)),
    false,
  )
  assert.equal('resolveEntitySlots' in entitySlot, false)
  for (const name of ['patchWireSlots', 'projectBatchIndex'])
    assert.equal(name in slotCodec, false, name)
})

test('untyped raw bodies take the GraphQL path only when the spec parser accepts the document', () => {
  const prose = `Mutation (draft) ${ULID}`
  assert.equal(isGraphqlDocument(prose), false)
  assert.deepEqual(extractEnvelopeEntityIds({ method: 'POST', path: '/notes', body: prose }), [])

  const fragmentFirst = `fragment F on U{id} query Q{u(id:"${ULID}"){...F}}`
  assert.equal(isGraphqlDocument(fragmentFirst), true)
  assert.deepEqual(
    extractEnvelopeEntityIds({ method: 'POST', path: '/notes', body: fragmentFirst }),
    [ULID],
  )
})
