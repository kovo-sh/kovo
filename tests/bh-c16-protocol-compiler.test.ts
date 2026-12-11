/**
 * Bug-hunt C16 protocol compiler: numeric id preservation (BH3-01)
 * and patched header slots on victim-id substitution (BH3-05).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { compileVariant, decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { BidirectionalSlotCodec } from '../src/server/protocol/slot-codec.ts'

// ---- BH3-01: numeric ids keep their wire type -------------------------------------------------------------------

test('BH3-01: tRPC numeric documentId patched with "6" stays a JSON number', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: 5 } },
  })
  const res = compileVariant(tpl, { value: '6', resolve: { originalValue: '5' } })
  assert.ok(res.ok)
  assert.deepEqual(JSON.parse(res.request.body!), { json: { documentId: 6 } })
})

test('BH3-01: GraphQL inline Int arg and numeric variables stay unquoted numbers', () => {
  const inline = decodeTemplate({
    method: 'POST',
    path: '/graphql',
    body: { query: '{ user(id: 42) { name } }' },
  })
  const a = compileVariant(inline, { value: '43', resolve: { originalValue: '42' } })
  assert.ok(a.ok)
  assert.equal(
    (JSON.parse(a.request.body!) as { query: string }).query,
    '{ user(id: 43) { name } }',
  )

  const vars = decodeTemplate({
    method: 'POST',
    path: '/graphql',
    body: { query: 'query Q($id: Int!) { user(id: $id) { name } }', variables: { id: 42 } },
  })
  const b = compileVariant(vars, { value: '43', resolve: { originalValue: '42' } })
  assert.ok(b.ok)
  assert.deepEqual((JSON.parse(b.request.body!) as { variables: unknown }).variables, { id: 43 })
})

test('BH3-01: codec formats a numeric-text replacement over an Int literal as a bare number', () => {
  const codec = new BidirectionalSlotCodec()
  const tree = codec.decode({
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/graphql' },
    body: '{ user(id: 42) { name } }',
  })
  const leaf = tree.leaves.find(l => l.name === 'id')
  assert.ok(leaf, 'raw GraphQL inline arg slot resolved')
  assert.equal(
    codec.encode(codec.patchSlot(tree, leaf.path, '43')).body,
    '{ user(id: 43) { name } }',
  )
  assert.equal(
    codec.encode(codec.patchSlot(tree, leaf.path, 'u-43')).body,
    '{ user(id: "u-43") { name } }',
    'non-numeric text is quoted',
  )
})

test('BH3-01: string ids stay strings and non-numeric victims never coerce', () => {
  const uuid = '550e8400-e29b-41d4-a716-446655440000'
  const strTpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: uuid } },
  })
  const s = compileVariant(strTpl, { value: '123', resolve: { originalValue: uuid } })
  assert.ok(s.ok)
  assert.deepEqual(
    JSON.parse(s.request.body!),
    { json: { documentId: '123' } },
    'string leaf keeps string type',
  )

  const numTpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: 5 } },
  })
  for (const victim of [uuid, '007', '99999999999999999999']) {
    const n = compileVariant(numTpl, { value: victim, resolve: { originalValue: '5' } })
    assert.ok(n.ok)
    assert.deepEqual(
      JSON.parse(n.request.body!),
      { json: { documentId: victim } },
      `${victim} is not a clean safe number`,
    )
  }
})

// ---- BH3-05: header slot substitution returns the patched headers ------------------------------------------------

test('BH3-05: RequestCompiler header & path slot substitution returns updated headers cleanly', () => {
  const hdrTemplate = decodeTemplate({
    method: 'GET',
    path: '/api/v1/surveys',
    headers: { 'x-environment-id': 'env-atk-1', accept: 'application/json' },
    allowHeaderNames: new Set(['x-environment-id']),
  })
  const envSlot = hdrTemplate.tree.leaves.find(
    l => l.location === 'header' && l.path.toLowerCase().includes('x-environment-id'),
  )
  assert.ok(envSlot, 'header leaf decoded for x-environment-id')
  const patchedHdr = compileVariant(hdrTemplate, { slotPath: envSlot.path, value: 'env-vic-2' })
  assert.equal(patchedHdr.ok, true)
  if (patchedHdr.ok) {
    assert.equal(patchedHdr.request.headers['x-environment-id'], 'env-vic-2')
    assert.equal(patchedHdr.request.headers.accept, 'application/json')
  }

  const pathTemplate = decodeTemplate({
    method: 'GET',
    path: '/api/items/item-1',
    headers: {},
  })
  const pathLeaf = pathTemplate.tree.leaves.find(
    l => l.location === 'path' && String(l.value) === 'item-1',
  )
  assert.ok(pathLeaf, 'path leaf decoded for item-1')
  const pathOnly = compileVariant(pathTemplate, { slotPath: pathLeaf.path, value: 'item-2' })
  assert.equal(pathOnly.ok, true)
  if (pathOnly.ok) {
    assert.equal(pathOnly.request.path, '/api/items/item-2')
    assert.deepEqual(
      pathOnly.request.headers,
      {},
      'headers stay empty when no header slot was compiled',
    )
  }
})
