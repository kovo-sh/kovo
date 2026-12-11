/**
 * Proof (bug-hunt P1 candidate 30): `scanKeyTraversalEscapes` pairs every non-echoed probe signed URL
 * with every non-echoed control signed URL, unbound to the same object / response field. A presign
 * response that carries two sibling-prefix URLs (uploads/<uid>/ + thumbs/<uid>/) with a server-side
 * sanitized traversal filename must NOT confirm key_traversal: each probe URL stays inside its own
 * control counterpart's prefix. The clean vulnerable twins (single URL, and two URLs where the
 * uploads URL really escapes) must keep confirming.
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

const presign = (filename: string, body: Record<string, string>): SignedUrlMintExchange => ({
  origin,
  method: 'POST',
  pathAndQuery: route,
  status: 200,
  actorHandle: 'member_a',
  requestBody: JSON.stringify({ filename }),
  responseBody: JSON.stringify(body),
})

const control = () =>
  presign('avatar.png', {
    uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl-upload'),
    thumbnailUrl: gcs('thumbs/u-41/avatar.png', 'ctl-thumb'),
  })

test('P1-30 FP: sanitized traversal filename re-signed under the same two sibling prefixes is not key_traversal', () => {
  // Server strips the traversal construct: both probe URLs stay in their own control prefix.
  const probe = presign('../../escape.png', {
    uploadUrl: gcs('uploads/u-41/escape.png', 'prb-upload'),
    thumbnailUrl: gcs('thumbs/u-41/escape.png', 'prb-thumb'),
  })
  const res = assessSignedUrlMintDifferential({
    control: control(),
    probe,
    variant: 'key_traversal',
  })
  assert.equal(
    res.confirmed,
    false,
    `probe uploads/ URL must not be compared against control thumbs/ prefix: ${res.reason}`,
  )
  assert.equal(res.rejectedBy, 'signed_url_no_prefix_escape')

  // Same FP with an in-prefix ablation arm: the ablation reuses the same unbound control URL.
  const ablation = presign('nested/escape.png', {
    uploadUrl: gcs('uploads/u-41/nested/escape.png', 'abl-upload'),
    thumbnailUrl: gcs('thumbs/u-41/nested/escape.png', 'abl-thumb'),
  })
  const withAbl = assessSignedUrlMintDifferential({
    control: control(),
    probe,
    ablation,
    variant: 'key_traversal',
  })
  assert.equal(
    withAbl.confirmed,
    false,
    `ablation arm must not launder the unbound pairing: ${withAbl.reason}`,
  )
})

test('P1-30 clean twin: a real parent-prefix escape still confirms key_traversal', () => {
  // Single-URL vulnerable twin.
  const single = assessSignedUrlMintDifferential({
    control: presign('avatar.png', { uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl-single') }),
    probe: presign('../../escape.png', { uploadUrl: gcs('escape.png', 'prb-single') }),
    variant: 'key_traversal',
  })
  assert.equal(single.confirmed, true, single.reason)
  assert.equal(single.evidence.escapeKind, 'parent_prefix_escape')

  // Two-URL vulnerable twin: the uploads URL really leaves uploads/u-41/ (and thumbs/u-41/).
  const dual = assessSignedUrlMintDifferential({
    control: control(),
    probe: presign('../../escape.png', {
      uploadUrl: gcs('escape.png', 'prb-dual-upload'),
      thumbnailUrl: gcs('thumbs/u-41/escape.png', 'prb-dual-thumb'),
    }),
    variant: 'key_traversal',
  })
  assert.equal(dual.confirmed, true, dual.reason)
  assert.equal(dual.evidence.probePathname, '/media-bucket/escape.png')
})

test('R3-05 FP: an ablation URL in another bucket under the same key prefix does not bind the escape', () => {
  // Virtual-hosted URLs carry the bucket in the host, so the parent dir alone cannot tell the stores apart.
  const vh = (bucket: string, key: string, seed: string) =>
    gcs(key, seed).replace(
      'storage.googleapis.com/media-bucket/',
      `${bucket}.storage.googleapis.com/`,
    )
  const control = presign('avatar.png', {
    uploadUrl: vh('media-bucket', 'uploads/u-41/avatar.png', 'vh-c'),
  })
  const probe = presign('../../escape.png', { uploadUrl: vh('media-bucket', 'escape.png', 'vh-p') })
  const ablation = (bucket: string) =>
    presign('nested/escape.png', {
      uploadUrl: vh(bucket, 'uploads/u-41/nested/escape.png', `vh-a-${bucket}`),
    })
  const cross = assessSignedUrlMintDifferential({
    control,
    probe,
    ablation: ablation('other-bucket'),
    variant: 'key_traversal',
  })
  assert.equal(
    cross.confirmed,
    false,
    `cross-store ablation must not bind the escape: ${cross.reason}`,
  )
  assert.equal(cross.rejectedBy, 'signed_url_ablation_escaped')
  const same = assessSignedUrlMintDifferential({
    control,
    probe,
    ablation: ablation('media-bucket'),
    variant: 'key_traversal',
  })
  assert.equal(same.confirmed, true, same.reason)
})
