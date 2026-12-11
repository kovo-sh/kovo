/**
 * SEAM-ADT-AUDIT Lens 08 (non-kernel protocol seams): the binary-carrier projection union (an unprojected binary
 * carrier throws). (The request-compiler identity/control/readback cases left with that module in bl-w5-1.)
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  encodeRequestBody,
  RequestCarrierError,
  type BinaryCarrierProjection,
} from '../src/server/protocol/request-body-encoder.ts'
import { binaryCarrierBodyOf } from '../src/server/verify/coding-prove/prove-wire-body.ts'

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
