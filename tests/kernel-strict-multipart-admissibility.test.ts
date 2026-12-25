/**
 * @kernel cwire-w1-k-multipart: both kernel multipart readers frame through the shared `decodeMultipartEnvelope`, which
 * is laxer than a proof may be. Each spelling the decoder tolerates but servers read apart must stay unread by
 * `decodeAddressPlanes` and `readFormBodyField`, beside the well-formed bodies both keep reading.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  probeBodyCodecOf,
  readFormBodyField,
} from '../src/server/kernel/causal/form-request-body.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
} from '../src/server/kernel/support/object-address-planes.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/codecs/multipart-envelope.ts'

const CT = 'multipart/form-data; boundary=B'
const NAMED = 'Content-Disposition: form-data; name="id"'
const part = (head: string, value = '7') => `--B\r\n${head}\r\n\r\n${value}\r\n`

/** The `form` slot values of a body, or the plane's gap. */
function planeOf(body: string, contentType = CT): readonly string[] | string {
  const planes = decodeAddressPlanes(
    {
      method: 'POST',
      target: '/x',
      headers: foldRequestHeaders({ 'content-type': contentType }),
      attestedAuthHeaders: [],
      body,
    },
    () => false,
  )
  if (planes.kind === 'undecidable') return planes.gap
  return planes.slots.filter(s => s.carrier.plane === 'form').map(s => s.exact)
}

function fieldOf(body: string, contentType = CT): string {
  const codec = probeBodyCodecOf(contentType)
  if (codec === null || codec.kind === 'json') return 'no_form_codec'
  const read = readFormBodyField(codec, body, 'id')
  return read.ok ? `value:${read.value}` : read.reason
}

test('@kernel TP: well-formed text parts read verbatim on both planes', () => {
  for (const value of ['7', '', 'a\n\nb', '\r\n\r\n', 'x --B', 'x --B--']) {
    const body = `${part(NAMED, value)}${part('content-disposition: form-data; name=n\r\nContent-Type: text/plain; charset=utf-8')}--B--\r\n`
    assert.deepEqual(planeOf(body), [value, '7'])
    assert.equal(fieldOf(body), `value:${value}`)
  }
})

test('@kernel FP: framing the shared decoder tolerates is never a reading', () => {
  const ok = part(NAMED)
  const lax: Readonly<Record<string, string>> = {
    'bare LF framing': `${ok}--B--`.replaceAll('\r\n', '\n'),
    'padding after a delimiter': `${ok}--B--`.replace('--B\r\n', '--B \r\n'),
    'a line that only starts with the delimiter': `${part(NAMED, '7\r\n--Bx')}--B--`,
    'a delimiter prefix right after the part headers': `${part(NAMED, '--Bx')}--B--`,
    'a preamble with no line break': `pre${ok}--B--`,
  }
  for (const [label, body] of Object.entries(lax)) {
    assert.notEqual(
      decodeMultipartEnvelope(CT, body),
      null,
      `${label}: the shared decoder reads it`,
    )
    assert.equal(planeOf(body), 'unmodeled_envelope', label)
    assert.equal(fieldOf(body), 'body_undecodable', label)
  }
})

test('@kernel FP: a boundary is only ever the declared one', () => {
  const body = `${part(NAMED)}--B--`
  for (const ct of [
    'multipart/form-data',
    'multipart/form-data; boundary=',
    `${CT}; boundary=B`,
    `${CT};`,
    `${CT}; charset`,
  ]) {
    assert.equal(planeOf(body, ct), 'unmodeled_envelope', ct)
    assert.equal(fieldOf(body, ct), 'no_form_codec', ct)
  }
})

test('@kernel FP: a part header servers read apart leaves the whole body unread', () => {
  for (const head of [
    `${NAMED};`,
    `${NAMED}; x`,
    `${NAMED}; name="other"`,
    `${NAMED}; name*=utf-8''other`,
    `${NAMED}\r\n${NAMED}`,
    `X-A: b\n${NAMED}\r\nContent-Disposition: form-data; name="other"`,
    'Content-Disposition: form-data; name="i\\d"',
    'Content-Disposition : form-data; name="id"; x=',
    'Content-Disposition: attachment; name="id"',
  ]) {
    const body = `${part(head)}--B--`
    assert.equal(planeOf(body), 'unmodeled_envelope', head)
    assert.equal(fieldOf(body), 'body_undecodable', head)
  }
})

test('@kernel each reader keeps its own rule: a file part, a preamble and an epilogue', () => {
  const file = part('Content-Disposition: form-data; name="f"; filename="a;b.txt"', 'bytes')
  for (const body of [
    `${file}${part(NAMED)}--B--`,
    `pre\r\n${part(NAMED)}--B--`,
    `${part(NAMED)}--B--\r\nepilogue`,
  ]) {
    assert.equal(fieldOf(body), 'value:7')
    assert.equal(planeOf(body), 'unmodeled_envelope')
  }
  assert.equal(fieldOf('--B--'), 'field_absent')
  assert.equal(planeOf('--B--'), 'unmodeled_envelope')
})
