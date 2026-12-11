/**
 * BH59 proof: `scanKeyTraversalEscapes` compared a fresh per-request random folder (e.g. a default 21-char nanoid,
 * which no id-shape table matched) literally, so every new mint looked like a parent_prefix_escape. A parent segment
 * that differs between two mints and that neither request named is server-minted per request and must not count as
 * an escape. Real escapes (out of the folder, or into a sibling folder the probe input names) keep confirming.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const origin = 'https://media-app.example.test'
const route = '/api/v1/media/presign'
const sig = (seed: string) => createHash('sha256').update(seed).digest('hex')
const gcs = (key: string, seed: string) =>
  `https://storage.googleapis.com/media-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z` +
  `&X-Goog-Expires=300&X-Goog-SignedHeaders=host&X-Goog-Signature=${sig(seed)}`

const presign = (filename: string, key: string): SignedUrlMintExchange => ({
  origin,
  method: 'POST',
  pathAndQuery: route,
  status: 200,
  actorHandle: 'member_a',
  requestBody: JSON.stringify({ filename }),
  responseBody: JSON.stringify({ uploadUrl: gcs(key, `${filename}:${key}`) }),
})

// Default 21-char nanoid folders: not a UUID, not 16+ hex, not 6+ digits, under 24 chars.
const CTL_DIR = 'V1StGXR8_Z5jdHi6B-myT'
const PRB_DIR = 'Uakgb_J5m9g-0JDMbcJqL'
const ABL_DIR = 'kq3TmQ8pW2xZr7Lc_N4vY'
const control = () => presign('avatar.png', `uploads/${CTL_DIR}/avatar.png`)
const kt = (probe: SignedUrlMintExchange, ablation?: SignedUrlMintExchange) =>
  assessSignedUrlMintDifferential({ control: control(), probe, ablation, variant: 'key_traversal' })

test('BH59 FP: a fresh per-request folder on the probe mint is not a parent_prefix_escape', () => {
  // Server strips the traversal construct and mints under a new random folder.
  const stripped = kt(presign('../../escape.png', `uploads/${PRB_DIR}/escape.png`))
  assert.equal(stripped.confirmed, false, `per-request folder must not escape: ${stripped.reason}`)
  assert.equal(stripped.rejectedBy, 'signed_url_no_prefix_escape')
  // Server keeps the separator under the new random folder.
  const kept = kt(presign('sub/escape.png', `uploads/${PRB_DIR}/sub/escape.png`))
  assert.equal(kept.confirmed, false, `kept separator under new folder: ${kept.reason}`)
  // An in-prefix ablation arm minted under its own random folder neither escapes nor launders the probe.
  const withAbl = kt(
    presign('../../escape.png', `uploads/${PRB_DIR}/escape.png`),
    presign('nested/escape.png', `uploads/${ABL_DIR}/nested/escape.png`),
  )
  assert.equal(withAbl.confirmed, false, withAbl.reason)
  assert.equal(withAbl.rejectedBy, 'signed_url_no_prefix_escape')
})

test('BH59 clean twin: real escapes from a per-request folder still confirm', () => {
  for (const [filename, key] of [
    ['../../escape.png', 'escape.png'], // bucket root
    ['../escape.png', 'uploads/escape.png'], // out of the per-request folder
    ['../../../config/escape.png', 'config/escape.png'], // probe key outside uploads/
    [`../${ABL_DIR}/escape.png`, `uploads/${ABL_DIR}/escape.png`], // sibling folder named by the input
  ] as const) {
    const res = kt(presign(filename, key))
    assert.equal(res.confirmed, true, `${key}: ${res.reason}`)
    assert.equal(res.evidence.escapeKind, 'parent_prefix_escape')
  }
  // With a usable in-prefix ablation arm under its own random folder.
  const abl = kt(
    presign('../../escape.png', 'escape.png'),
    presign('nested/escape.png', `uploads/${ABL_DIR}/nested/escape.png`),
  )
  assert.equal(abl.confirmed, true, abl.reason)
  assert.equal(abl.evidence.ablationVerifiedInPrefix, true)
})

test('BH59 clean twin: a sibling UUID folder named by the probe input is an escape, not an id shape', () => {
  const a = '3f2b8c1e-9d4a-4e6b-8a7c-1b2d3e4f5a6b'
  const b = '7c6d5e4f-3a2b-4c1d-9e8f-0a1b2c3d4e5f'
  const res = assessSignedUrlMintDifferential({
    control: presign('avatar.png', `uploads/${a}/avatar.png`),
    probe: presign(`../${b}/avatar.png`, `uploads/${b}/avatar.png`),
    variant: 'key_traversal',
  })
  assert.equal(res.confirmed, true, res.reason)
})
