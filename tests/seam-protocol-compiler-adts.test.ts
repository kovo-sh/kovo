/**
 * SEAM-ADT-AUDIT Lens 08 (non-kernel protocol compiler seams): explicit identity vs. control compiles, the
 * readback `entity` ADT (`bind` with no patched slot fails closed), the binary-carrier projection union (an
 * unprojected binary carrier throws), and family-only hypothesis refinement keeping a stated write / delete mode.
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveHypothesisClass } from '../src/server/protocol/hypothesis-registry.ts'
import {
  encodeRequestBody,
  RequestCarrierError,
  type BinaryCarrierProjection,
} from '../src/server/protocol/request-body-encoder.ts'
import {
  ANON_CONTROL_PLACEHOLDER,
  compileControlEnvelope,
  compileIdentityEnvelope,
  compileReadbackEnvelope,
  decodeTemplate,
} from '../src/server/protocol/request-compiler.ts'
import { binaryCarrierBodyOf } from '../src/server/verify/coding-prove/prove-wire-body.ts'

const JSON_CT = { 'content-type': 'application/json' }

test('identity compile re-encodes the template with zero patched slots; control requires every knob', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/notes',
    headers: JSON_CT,
    body: '{"orgId":"org-a","note":"canary-11"}',
  })
  const id = compileIdentityEnvelope(tpl)
  assert.ok(id.ok)
  assert.deepEqual(id.patchedSlotPaths, [])
  assert.deepEqual(JSON.parse(id.request.body ?? '{}'), { orgId: 'org-a', note: 'canary-11' })

  const ctl = compileControlEnvelope(tpl, {
    stripCanaries: ['canary-11'],
    canaryPlaceholder: ANON_CONTROL_PLACEHOLDER,
    tenantRewrite: { from: 'org-a', to: 'org-b' },
    overrides: [],
  })
  assert.ok(ctl.ok)
  assert.deepEqual(JSON.parse(ctl.request.body ?? '{}'), {
    orgId: 'org-b',
    note: ANON_CONTROL_PLACEHOLDER,
  })
})

test('readback entity ADT: `none` compiles bare; `bind` patches a slot or fails closed with no_matching_slot', () => {
  const target = decodeTemplate({ method: 'GET', path: '/api/health' })
  const bare = compileReadbackEnvelope(target, undefined, { kind: 'none' })
  assert.ok(bare.ok)
  assert.deepEqual(bare.patchedSlotPaths, [])

  const unbound = compileReadbackEnvelope(target, undefined, { kind: 'bind', id: 'doc-9' })
  assert.equal(!unbound.ok && unbound.reasonCode, 'no_matching_slot')
  const empty = compileReadbackEnvelope(target, undefined, { kind: 'bind', id: '' })
  assert.equal(!empty.ok && empty.reasonCode, 'no_matching_slot')

  const viaSlot = compileReadbackEnvelope(
    decodeTemplate({ method: 'GET', path: '/api/docs?docId=old-1' }),
    { method: 'GET', readbackPath: '/api/docs?docId=old-1', slotPath: 'query.docId' },
    { kind: 'bind', id: 'doc-9' },
  )
  assert.ok(viaSlot.ok, !viaSlot.ok ? viaSlot.detail : '')
  assert.ok(viaSlot.request.path.includes('docId=doc-9'))
  assert.ok(viaSlot.patchedSlotPaths.length > 0)
})

test('binary projection union: text / wire kinds encode; an unprojected binary carrier throws', () => {
  const textHeaders: Record<string, string> = {}
  const text = encodeRequestBody(
    { bodyBase64: Buffer.from('hi').toString('base64') },
    textHeaders,
    {
      binary: r => binaryCarrierBodyOf(r, false),
      serializeJson: true,
    },
  )
  assert.deepEqual(text, { body: 'hi' })
  assert.equal(textHeaders['content-type'], 'application/octet-stream')

  const wire = encodeRequestBody(
    { bodyBase64: Buffer.from('hi').toString('base64') },
    {},
    {
      binary: r => binaryCarrierBodyOf(r, true),
      serializeJson: true,
    },
  )
  assert.deepEqual(wire, { wire: { bodyBase64: Buffer.from('hi').toString('base64') } })

  const none = (): BinaryCarrierProjection<never> | undefined => undefined
  for (const raw of [
    { multipart: { a: 'b' } },
    { bodyBase64: 'aGk=' },
    { body: new Uint8Array([1, 2, 3]) },
  ]) {
    assert.throws(
      () => encodeRequestBody(raw, {}, { binary: none, serializeJson: true }),
      (err: unknown) =>
        err instanceof RequestCarrierError && /no binary projection/.test(err.message),
    )
  }
  assert.deepEqual(
    encodeRequestBody({ body: 'plain' }, {}, { binary: none, serializeJson: true }),
    {
      body: 'plain',
    },
  )
})

test('family-only hypothesis refinement keeps a stated write / delete mode (never a silent tenancy_read)', () => {
  const family = { kind: 'familyOnly' } as const
  assert.equal(
    resolveHypothesisClass('cross_tenant_write', family)?.hypothesisClass,
    'tenancy_write',
  )
  assert.equal(
    resolveHypothesisClass('cross-tenant-delete', family)?.hypothesisClass,
    'tenancy_delete',
  )
  assert.equal(resolveHypothesisClass('bola', family)?.hypothesisClass, 'tenancy_read')
  assert.equal(resolveHypothesisClass('tenancy_delete', family)?.hypothesisClass, 'tenancy_delete')
  assert.equal(resolveHypothesisClass('not_an_authz_class', family), null)

  const mutation = {
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: '{"query":"mutation { updateDoc(id: \\"d1\\") { id } }"}',
  }
  assert.equal(resolveHypothesisClass('idor', mutation)?.hypothesisClass, 'tenancy_write')
  const query = { ...mutation, body: '{"query":"query { doc(id: \\"d1\\") { id } }"}' }
  assert.equal(resolveHypothesisClass('cross_tenant_write', query)?.hypothesisClass, 'tenancy_read')
})

test('operation refinement takes delete mode from HTTP DELETE or an explicit class, never an RPC op name', () => {
  const rpcDelete = {
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: '{"query":"mutation { deleteDoc(id: \\"d1\\") { id } }"}',
  }
  assert.equal(resolveHypothesisClass('bola', rpcDelete)?.hypothesisClass, 'tenancy_write')
  const trpcRemove = { method: 'POST', path: '/api/trpc/doc.remove', headers: JSON_CT, body: '{}' }
  assert.equal(resolveHypothesisClass('idor', trpcRemove)?.hypothesisClass, 'tenancy_write')
  assert.equal(
    resolveHypothesisClass('tenancy_delete', rpcDelete)?.hypothesisClass,
    'tenancy_delete',
  )
  const httpDelete = { method: 'DELETE', path: '/api/docs/d1' }
  assert.equal(resolveHypothesisClass('bola', httpDelete)?.hypothesisClass, 'tenancy_delete')
})
