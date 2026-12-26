/**
 * W0 Pack 1 broker / archival / kernel-leaf pins (KIS custody + sidecar pins: `wire-byte-custody-and-sidecar-kis.test.ts`).
 *
 * - Broker custody: a binary resource is binary by its bytes (WHATWG "binary data byte"), not by `isUtf8` alone, so a
 *   well-formed-UTF-8 tar / stored ZIP keeps lossless binary custody; a secret inside a deflated ZIP, gzip or tar member
 *   (invisible to a raw-byte scan) and an archive that cannot be read whole fail closed (`secret_scrubbed`, no base64).
 * - Archival: the round HAR 1.2 archives binary custody as `content.encoding: 'base64'` of the scrubbed raw bytes (never
 *   a U+FFFD text decode), and the shared byte scrub writes every untouched octet back verbatim.
 * - Kernel leaves: a cut binary custody prefix never projects leaves (`truncated`: a token past the cut is unseen).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { projectResponseBodyCustody } from '../src/server/boundary/transport/broker-response-custody.ts'
import { responseLeaves } from '../src/server/kernel/support/response-leaves.ts'
import {
  buildRoundHar,
  scrubbedCustodyBytes,
} from '../src/server/verify/coding-prove/prove-devtools-har.ts'
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'

const SECRET = 'caller-named-secret-value-4e8a21'
const SECRETS = [{ value: SECRET, placeholder: '[secret]' }]
const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')
const CSV = Buffer.from('id,name\n1,widget\n'.repeat(16))
const SECRET_CSV = Buffer.from(`id,token\n1,${SECRET}\n`)

/** Broker custody of `bytes` whose text plane is their exact UTF-8 decode (the text redaction found nothing). */
const custodyOf = (bytes: Buffer) => {
  const rawBody = bytes.toString('utf8')
  return projectResponseBodyCustody(bytes, {
    ...{ canaries: [], clipped: false },
    rawBody,
    safeBody: rawBody,
    effectiveSecrets: SECRETS,
  })
}

describe('broker binary custody by media bytes + archive member scan', () => {
  test('a well-formed UTF-8 tar is a binary resource: preserved byte-exact, not a text body', () => {
    const tar = tarOf([{ name: 'report.csv', data: CSV }])
    assert.ok(Buffer.from(tar.toString('utf8'), 'utf8').equals(tar), 'fixture is well-formed UTF-8')
    assert.deepEqual(custodyOf(tar), {
      outcome: 'preserved',
      bodySha256: sha256(tar),
      rawResponseBodyBase64: tar.toString('base64'),
    })
  })

  test('plain text (tabs, newlines, CR) stays a text body', () => {
    const text = Buffer.from('a\tb\r\nc\n')
    assert.deepEqual(custodyOf(text), {
      outcome: 'utf8',
      bodySha256: sha256(text.toString('utf8')),
    })
  })

  test('a secret only inside a deflated ZIP / gzip / tar.gz member fails closed (no base64)', () => {
    const bodies = [
      zipOf([{ name: 'export.csv', data: SECRET_CSV, deflate: true }]),
      gzipSync(SECRET_CSV),
      gzipSync(tarOf([{ name: 'export.csv', data: SECRET_CSV }])),
    ]
    for (const body of bodies) {
      assert.equal(body.indexOf(SECRET), -1, 'secret is invisible in the raw bytes')
      const c = custodyOf(body)
      assert.equal(c.outcome, 'secret_scrubbed')
      assert.equal('rawResponseBodyBase64' in c, false)
    }
  })

  test('a clean deflated ZIP keeps custody; a corrupt ZIP (magic, no directory) fails closed', () => {
    const zip = zipOf([{ name: 'export.csv', data: CSV, deflate: true }])
    assert.equal(custodyOf(zip).outcome, 'preserved')
    const corrupt = Buffer.concat([zip.subarray(0, 40), Buffer.from([0xff, 0x00, 0xfe])])
    assert.equal(custodyOf(corrupt).outcome, 'secret_scrubbed')
  })
})

describe('lossless binary archival (HAR 1.2 base64 + scrubbed raw bytes)', () => {
  const RAW = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xe2, 0xe3, 0xcf, 0xd3, 0x00, 0x0a, 0xff, 0x80])

  test('scrubbedCustodyBytes writes untouched octets verbatim and scrubs a secret run', () => {
    const custody = { bodyBase64: RAW.toString('base64'), truncated: false }
    assert.ok(scrubbedCustodyBytes(custody, t => t).equals(RAW))
    const withSecret = Buffer.concat([RAW, Buffer.from(SECRET), RAW])
    const scrubbed = scrubbedCustodyBytes(
      { bodyBase64: withSecret.toString('base64'), truncated: false },
      t => t.replaceAll(SECRET, '[secret]'),
    )
    assert.ok(scrubbed.equals(Buffer.concat([RAW, Buffer.from('[secret]'), RAW])))
  })

  test('a binary-custody exchange archives as content.encoding base64 of its exact bytes', () => {
    const har = buildRoundHar(
      [
        {
          exchangeId: 'x1',
          actorPersona: 'alice',
          method: 'GET',
          origin: 'http://127.0.0.1:1',
          pathAndQuery: '/files/export',
          status: 200,
          requestBody: undefined,
          responseHeaders: { 'Content-Type': 'application/pdf' },
          responseBody: RAW.toString('utf8'),
          binaryCustody: { bodyBase64: RAW.toString('base64'), truncated: true },
        },
        {
          exchangeId: 'x2',
          actorPersona: 'alice',
          method: 'GET',
          origin: 'http://127.0.0.1:1',
          pathAndQuery: '/ok',
          status: 200,
          requestBody: undefined,
          responseBody: 'plain',
        },
      ],
      'r1',
      'script.js',
      { scrub: t => t, secrets: [] },
      '2026-12-19T00:00:00.000Z',
    )
    const [bin, text] = har.log.entries
    assert.ok(bin && text)
    assert.equal(bin.response.content.encoding, 'base64')
    assert.ok(Buffer.from(bin.response.content.text, 'base64').equals(RAW))
    assert.equal(bin.response.content.size, RAW.length)
    assert.equal(bin.response.content._kovoBodyTruncated, true)
    assert.equal(text.response.content.encoding, undefined)
    assert.equal(text.response.content.text, 'plain')
  })
})

describe('kernel response leaves over binary custody', () => {
  test('a cut custody prefix never projects leaves, a complete clean export does', () => {
    const zip = zipOf([{ name: 'export.csv', data: CSV, deflate: true }])
    const binary = (truncated: boolean) => ({ bodyBase64: zip.toString('base64'), truncated })
    const body = zip.toString('utf8')
    assert.deepEqual(responseLeaves({ body, json: undefined, binary: binary(true) }, 'exact'), {
      kind: 'truncated',
    })
    assert.notEqual(
      responseLeaves({ body, json: undefined, binary: binary(false) }, 'exact').kind,
      'truncated',
    )
  })
})
