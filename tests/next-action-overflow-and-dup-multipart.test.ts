/**
 * QA-9D39-C: a Server Action (`next-action`) body decodes its argument metadata fail-closed, like REST. A JSON argument
 * array past the codec's 32-arg bound (the decoder keeps only the `$0..$31` prefix) and a multipart body repeating a
 * field name (the decoder keeps the first reading; the server may read another) both report `decodeSucceeded: false`,
 * never a truncated or first-wins reading claimed as a full decode. Clean twins still decode. Pure, in-process.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'

const ACTION_ID = '4a7c1e9d03b25f68e1d4c7a9b0f3e2d16c58a4b7'
const B = 'qa9d39cBoundary'
const jsonReq = (args: readonly unknown[]): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/dashboard/notes',
  headers: { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
  body: JSON.stringify(args),
})
const multipartReq = (fields: readonly (readonly [string, string])[]): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/dashboard/notes',
  headers: { 'next-action': ACTION_ID, 'content-type': `multipart/form-data; boundary=${B}` },
  body: `${fields
    .map(([k, v]) => `--${B}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('')}--${B}--\r\n`,
})
const meta = (r: ProtocolRequestInput) => {
  const d = decodeProtocolRequest(r)
  assert.equal(d.transport, 'next-action')
  return decodeRequestArgsMeta(r, d)
}
const args = (n: number) => Array.from({ length: n }, (_, i) => `v${i}`)

test('next-action JSON array within 32 args decodes; 33+ args fail closed', () => {
  for (const n of [0, 1, 31, 32]) assert.equal(meta(jsonReq(args(n))).decodeSucceeded, true, `${n}`)
  for (const n of [33, 40, 64]) {
    const m = meta(jsonReq(args(n)))
    assert.equal(m.decodeSucceeded, false, `${n}`)
    // The decoded prefix never stands in for the full argument list.
    assert.equal(Object.hasOwn(m.args, '$32'), false)
  }
})

test('next-action multipart: distinct field names decode; a repeated name fails closed', () => {
  const clean = meta(
    multipartReq([
      ['note', 'n_51c2'],
      ['title', 'plan'],
    ]),
  )
  assert.equal(clean.decodeSucceeded, true)
  assert.equal(clean.args.note, 'n_51c2')
  for (const fields of [
    [
      ['note', 'n_51c2'],
      ['note', 'n_9f00'],
    ],
    [
      ['note', 'n_9f00'],
      ['title', 'plan'],
      ['note', 'n_51c2'],
    ],
  ] as const)
    assert.equal(meta(multipartReq(fields)).decodeSucceeded, false)
})

test('next-action without a body or with a JSON record still decodes', () => {
  assert.equal(meta({ ...jsonReq([]), body: '' }).decodeSucceeded, true)
  assert.equal(meta({ ...jsonReq([]), body: '{"note":"n_51c2"}' }).decodeSucceeded, true)
})
