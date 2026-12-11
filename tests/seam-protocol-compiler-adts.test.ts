/**
 * SEAM-ADT-AUDIT Lens 08 (non-kernel protocol compiler seams): explicit identity vs. control compiles, the
 * bodiless REST readback, the binary-carrier projection union (an
 * unprojected binary carrier throws). (The hypothesis-registry cases left with the module in DEL-LEGACY W2A-2.)
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  encodeRequestBody,
  RequestCarrierError,
  type BinaryCarrierProjection,
} from '../src/server/protocol/request-body-encoder.ts'
import {
  ANON_CONTROL_PLACEHOLDER,
  compileControlEnvelope,
  compileIdentityEnvelope,
  compileRestReadback,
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

test('REST readback: a bodiless GET of the target path with zero patched slots', () => {
  const target = decodeTemplate({
    method: 'PATCH',
    path: '/api/docs/7?v=2',
    headers: { ...JSON_CT, 'x-trace': 't' },
    body: '{"title":"x"}',
  })
  const rb = compileRestReadback(target)
  assert.ok(rb.ok)
  assert.deepEqual(rb.patchedSlotPaths, [])
  assert.equal(rb.request.method, 'GET')
  assert.equal(rb.request.path, '/api/docs/7?v=2')
  assert.equal(rb.request.body, undefined)
  assert.deepEqual(rb.request.headers, { 'x-trace': 't' })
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
