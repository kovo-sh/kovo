/**
 * Binary response custody fails closed on compressed containers the archive member scan cannot open: a raw zlib stream,
 * a PDF whose `/FlateDecode` content stream deflates a registered secret, a brotli body, and a ZIP whose local headers
 * sit behind a preamble with no central directory. None carry the secret as raw bytes, so the raw-byte scan cannot see
 * it; inflating the preserved base64 recovers it. Correct custody never preserves such a body (no base64), and the
 * archive scan reports the headless ZIP `unscannable` rather than "no archive". Clean twin: an uncompressed binary
 * resource without the secret stays `preserved`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { brotliCompressSync, deflateSync } from 'node:zlib'
import { projectResponseBodyCustody } from '../src/server/boundary/transport/broker-response-custody.ts'
import { archiveMemberBytes } from '../src/server/core/http/archive-member-bytes.ts'
import { KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { decodedBodyTextsOf } from '../src/server/verify/coding-prove/prove-explore-decoded-body.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'

const SECRET = 'caller-named-secret-value-4e8a21'
const SECRETS = [{ value: SECRET, placeholder: '[secret]' }]
const SECRET_TEXT = Buffer.from(`xx api_key=${SECRET} yy`)

const custodyOf = (bytes: Buffer) => {
  const rawBody = bytes.toString('utf8')
  return projectResponseBodyCustody(bytes, {
    rawBody,
    safeBody: rawBody,
    effectiveSecrets: SECRETS,
    canaries: [],
    clipped: false,
  })
}

function pdfWithFlateStream(content: Buffer): Buffer {
  const stream = deflateSync(content)
  return Buffer.concat([
    Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n', 'latin1'),
    Buffer.from(`<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`),
    stream,
    Buffer.from('\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'),
  ])
}

/** Local headers + data behind a preamble, central directory and EOCD cut off. */
function headlessZipBehindPreamble(): Buffer {
  const zip = zipOf([{ name: 'export.csv', data: SECRET_TEXT, deflate: true }])
  const localsEnd = zip.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]))
  return Buffer.concat([Buffer.from('PREAMBLE\0\x01'), zip.subarray(0, localsEnd)])
}

const BODIES: readonly (readonly [string, Buffer])[] = [
  ['raw zlib stream (78 9C)', deflateSync(SECRET_TEXT)],
  ['PDF with /FlateDecode content stream', pdfWithFlateStream(Buffer.from(`BT (${SECRET}) Tj ET`))],
  ['brotli body', brotliCompressSync(SECRET_TEXT)],
  ['ZIP local headers behind a preamble, no central directory', headlessZipBehindPreamble()],
]

describe('binary custody of compressed containers the member scan cannot open', () => {
  for (const [label, body] of BODIES) {
    test(`${label}: secret absent from raw bytes, custody is not preserved`, () => {
      assert.equal(body.indexOf(SECRET), -1, 'fixture hides the secret from a raw-byte scan')
      const c = custodyOf(body)
      assert.notEqual(
        c.outcome,
        'preserved',
        `${label} preserved base64 that inflates to the secret`,
      )
      assert.ok(!('rawResponseBodyBase64' in c))
    })
  }

  test('a headless ZIP behind a preamble is unscannable, never "no archive"', () => {
    const scan = archiveMemberBytes(
      headlessZipBehindPreamble(),
      KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES,
    )
    assert.equal(scan.kind, 'unscannable')
  })

  test('clean twin: an uncompressed binary resource without the secret stays preserved', () => {
    const blob = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02, 0xff,
    ])
    assert.equal(custodyOf(blob).outcome, 'preserved')
  })

  const scanOf = (b: Buffer) => archiveMemberBytes(b, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  const CLEAN = Buffer.from('id,total\n1,42\n'.repeat(20))
  const streamPdf = (dict: string, data: Buffer) =>
    Buffer.concat([
      Buffer.from(`%PDF-1.4\n1 0 obj\n<< ${dict} >>\nstream\n`),
      data,
      Buffer.from('\nendstream\nendobj\n%%EOF\n'),
    ])

  test('clean twin: the same containers without the secret are opened and stay preserved', () => {
    for (const body of [deflateSync(CLEAN), pdfWithFlateStream(CLEAN), brotliCompressSync(CLEAN)]) {
      const scan = scanOf(body)
      assert.ok(scan.kind === 'members')
      assert.deepEqual(
        scan.views.map(v => Buffer.from(v)),
        [CLEAN],
      )
      assert.equal(custodyOf(body).outcome, 'preserved')
    }
  })

  test('a container known by its format but not readable is unscannable', () => {
    const z = deflateSync(CLEAN)
    const unreadable: Record<string, Buffer> = {
      'cut zlib': z.subarray(0, z.length - 6),
      'PDF, corrupt flate': streamPdf('/Filter /FlateDecode', z.subarray(0, 12)),
      'PDF, LZW': streamPdf('/Filter /LZWDecode', Buffer.from([0x80, 0x0b, 0x60])),
      'PDF, filter chain': streamPdf('/Filter [/ASCII85Decode /FlateDecode]', Buffer.from('GhQ~>')),
      'PDF, filter in another object': streamPdf('/Filter 9 0 R', z),
      'PDF, encrypted': Buffer.concat([pdfWithFlateStream(CLEAN), Buffer.from('/Encrypt 5 0 R')]),
    }
    for (const [label, body] of Object.entries(unreadable))
      assert.equal(scanOf(body).kind, 'unscannable', label)
    for (const body of [deflateSync(CLEAN), brotliCompressSync(CLEAN), pdfWithFlateStream(CLEAN)])
      assert.equal(archiveMemberBytes(body, 16).kind, 'unscannable', 'over budget')
  })

  test('TP twin: a secret is found behind an escaped filter name, in a second stream and in a nested container', () => {
    const z = deflateSync(SECRET_TEXT)
    const zip = zipOf([{ name: 'a.csv', data: SECRET_TEXT, deflate: true }])
    for (const body of [
      streamPdf('/F#69lter [ /Fl ]', z),
      streamPdf('/Length 9', zip),
      Buffer.concat([deflateSync(CLEAN), z]),
      Buffer.concat([brotliCompressSync(CLEAN), z]),
      zipOf([{ name: 'a.pdf', data: pdfWithFlateStream(SECRET_TEXT), deflate: false }]),
    ]) {
      const scan = scanOf(body)
      assert.ok(scan.kind === 'members')
      assert.ok(scan.views.some(v => Buffer.from(v).includes(SECRET)))
      assert.equal(custodyOf(body).outcome, 'secret_scrubbed')
      const custody = { bodyBase64: body.toString('base64'), truncated: false }
      const texts = decodedBodyTextsOf(
        { responseBody: body.toString('utf8'), binaryCustody: custody },
        () => {},
      )
      assert.ok(
        texts.some(t => t.text.includes(SECRET)),
        'the explore canary scan reads it too',
      )
    }
  })

  test('clean twin: plain bytes that only resemble a stream header stay members-free', () => {
    const plain: Record<string, Buffer> = {
      'protobuf varint field': Buffer.from([0x08, 0x1d, 0x12, 0x03, 0x61, 0x62, 0x63]),
      'PDF with a JPEG image': streamPdf('/Filter /DCTDecode', Buffer.from([0xff, 0xd8, 0xff])),
      'uncompressed PDF': streamPdf('/Length 5', Buffer.from('BT ET')),
    }
    for (const [label, body] of Object.entries(plain))
      assert.deepEqual(scanOf(body), { kind: 'members', views: [] }, label)
    const text = scanOf(zipOf([{ name: 'a.txt', data: Buffer.from('x^2 + y^2'), deflate: true }]))
    assert.equal(text.kind, 'members')
  })
})
