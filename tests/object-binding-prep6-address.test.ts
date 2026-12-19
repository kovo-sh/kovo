/**
 * @kernel
 * OB-W2A prep 6: the two address-grammar gaps that vetoed real tenancy TPs as `not_addressed` in the bound-object
 * selector, each with its rejecting clean twin.
 *   1. `decodeAddressPlanes`: a body sent with NO `content-type` reads as JSON only when its bytes are a complete JSON
 *      object / array; a scalar, form-like or free-text undeclared body and a declared non-JSON media type stay gaps.
 *   2. `resolveScopedAddress`: a decimal object key embeds in a sibling slot only as a whole token, never as digits of
 *      another number or token; a genuine sibling embedding, a second slot and any non-decimal substring still reject.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
} from '../src/server/kernel/support/object-address-planes.ts'
import type { AddressRequest } from '../src/server/kernel/support/object-address-planes.ts'
import { resolveScopedAddress } from '../src/server/kernel/support/object-binding-scope.ts'
import type { AttestedObjectId } from '../src/shared/brands.ts'

const req = (
  method: string,
  target: string,
  body: string | null = null,
  headers: Readonly<Record<string, string>> = {},
): AddressRequest => ({
  method,
  target,
  headers: foldRequestHeaders(headers),
  attestedAuthHeaders: [],
  body,
})
const key = (id: string): AttestedObjectId => objectBindingKey(victimPrivateObjectHandle(id))!
const gapOf = (r: AddressRequest): string => {
  const d = decodeAddressPlanes(r, () => true)
  return d.kind === 'undecidable' ? d.gap : 'decoded'
}
const scoped = (r: AddressRequest, node: string): string => {
  const a = resolveScopedAddress(r, key(node), [])
  return a.kind === 'scoped' ? `${a.shape}:${JSON.stringify(a.target)}` : a.detail
}

test('an undeclared JSON object / array body decodes as JSON; every other undeclared body stays a gap', () => {
  const put = (body: string) => req('PUT', '/api/records/rec_8hn3', body)
  const d = decodeAddressPlanes(put('{"body":"kovo_tc_prep6"}'), () => true)
  assert.equal(d.kind, 'decoded')
  if (d.kind !== 'decoded') return
  assert.deepEqual(
    d.slots.filter(s => s.carrier.plane === 'body_json').map(s => [s.exact, s.valueType]),
    [['kovo_tc_prep6', 'json_string']],
  )
  assert.equal(gapOf(put('[{"id":"a"}]')), 'decoded')
  for (const body of ['"rec_8hn3"', '5', 'true', 'title=kovo_tc_prep6', 'free text', '{"a":'])
    assert.equal(gapOf(put(body)), 'unmodeled_envelope', body)
  assert.equal(gapOf(put('{"a":"1","a":"2"}')), 'duplicate_key')
  assert.equal(gapOf(put('{"n":12345678901234567891}')), 'unreadable_plane')
  // A declared non-JSON media type (a content-type lie) is never re-read from the bytes.
  const lie = req('POST', '/items/p_4119/edit', '{"title":"x"}', { 'content-type': 'text/plain' })
  assert.equal(gapOf(lie), 'unmodeled_envelope')
})

test('undeclared JSON writes address their path key; a GraphQL variable is the sole body reference', () => {
  assert.match(
    scoped(req('PATCH', '/api/notes/9093002', '{"title":"kovo_tc_prep6"}'), '9093002'),
    /^direct:\{"plane":"path"/,
  )
  const gql = JSON.stringify({
    query: 'query Item($id: ID!) { item(id: $id) { id secret } }',
    variables: { id: 'item_a1' },
  })
  assert.equal(
    scoped(req('POST', '/graphql', gql), 'item_a1'),
    'reference:{"plane":"body_json","slotPath":"variables.id"}',
  )
  // Clean twin: the undeclared body embeds the path key in another value.
  assert.equal(
    scoped(req('PUT', '/api/records/rec_8hn3', '{"note":"copy of rec_8hn3-old"}'), 'rec_8hn3'),
    'another slot or key embeds the object key',
  )
})

test('a small decimal key is never embedded by the digits of another number or token', () => {
  assert.match(scoped(req('GET', '/api/parents/10265119/children/5'), '5'), /^direct:/)
  assert.match(scoped(req('GET', '/en/123/lead/3/change/'), '3'), /^direct:/)
  assert.match(
    scoped(req('GET', '/api/v1/items/1', null, { 'x-vault': 'pv-a-4f1c9a' }), '1'),
    /^direct:/,
  )
})

test('a genuine sibling embedding, a second slot or a non-decimal substring still rejects', () => {
  const embeds = 'another slot or key embeds the object key'
  assert.equal(scoped(req('GET', '/items/5?ids=5,6'), '5'), embeds)
  assert.equal(scoped(req('GET', '/items/5?ref=item-5'), '5'), embeds)
  assert.equal(scoped(req('GET', '/items/5?f=3.5'), '5'), embeds)
  assert.equal(scoped(req('GET', '/items/5', null, { 'x-ref': 'row 5' }), '5'), embeds)
  assert.equal(
    scoped(req('GET', '/parents/5/children/5'), '5'),
    'object key fills two address slots',
  )
  assert.equal(scoped(req('GET', '/items/ab12?tag=xab12y'), 'ab12'), embeds)
})
