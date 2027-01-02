/**
 * @kernel
 * C60-A486F5353B: a signed-URL `unauth_write_mint` write-envelope hint (`method: PUT|POST`, S3 POST-policy `fields`,
 * `*upload_url` key) must be bound to the minted URL it describes. A hint elsewhere in the response never upgrades an
 * unrelated read-only presign to write-capable.
 *
 * Ported from December. Left out: its third case, which read `writeHints`, a field only the December fix added.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const ORIGIN = 'https://upload-app.example.test'
const sig = () => randomBytes(32).toString('hex')
/** GCS V4 presign with host-only signed headers: no protocol write intent of its own. */
const readPresign = (name: string) =>
  `https://storage.googleapis.com/bucket/files/${name}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261215%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261215T000000Z` +
  `&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-Signature=${sig()}`

function mint(responseBody: unknown) {
  const control: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/files/link',
    status: 401,
    requestBody: '{"name":"report.json"}',
    responseBody: '{"error":"unauthorized"}',
  }
  const probe: SignedUrlMintExchange = {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/files/link',
    status: 200,
    requestBody: '{"name":"report.json"}',
    responseBody: JSON.stringify(responseBody),
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

test('C60-A486F5353B: write hints on a different JSON object do not make a read presign write-capable', () => {
  const cases: Array<[string, unknown]> = [
    [
      'sibling-object method PUT',
      { download: { url: readPresign('a.json') }, uploadInstructions: { method: 'PUT' } },
    ],
    [
      'unrelated upload_url (non-signed)',
      {
        url: readPresign('b.json'),
        meta: { upload_url: 'https://docs.example.test/how-to-upload' },
      },
    ],
    [
      'S3 POST-policy fields in another object',
      { file: { url: readPresign('c.json') }, other: { fields: { Policy: 'eyJ4IjoxfQ==' } } },
    ],
    [
      'list of links in another object',
      { downloads: { urls: [readPresign('j.json')] }, actions: [{ href: '/x', method: 'PUT' }] },
    ],
    ['top-level method PUT, URL nested', { method: 'PUT', data: { url: readPresign('d.json') } }],
  ]
  for (const [label, body] of cases) {
    const v = mint(body)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_not_write_capable', label)
  }
})

test('C60-A486F5353B: hints bound to the minted URL still confirm (clean twins)', () => {
  const cases: Array<[string, unknown, string]> = [
    [
      'same-object method PUT',
      { url: readPresign('e.json'), method: 'PUT' },
      'response_method:PUT',
    ],
    [
      'same-object method PUT over its own list of links',
      { method: 'PUT', urls: [readPresign('h.json'), readPresign('i.json')] },
      'response_method:PUT',
    ],
    ['own upload_url key', { upload_url: readPresign('f.json') }, 'response_field:upload_url'],
    [
      'S3 POST-policy fields sibling',
      { url: readPresign('g.json'), fields: { Policy: 'eyJ4IjoxfQ==' } },
      's3_presigned_post_fields',
    ],
  ]
  for (const [label, body, reason] of cases) {
    const v = mint(body)
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
    assert.equal((v.evidence as { writeReason?: string }).writeReason, reason, label)
  }
})

test('C60-A486F5353B: a hint on another signed URL names only that URL as the upload link', () => {
  const uploadUrl = readPresign('upload.json')
  const body = { url: readPresign('read.json'), next: { uploadUrl } }
  const v = mint(body)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.probePathname, new URL(uploadUrl).pathname)
  assert.equal(v.evidence.writeReason, 'response_field:uploadUrl')
})
