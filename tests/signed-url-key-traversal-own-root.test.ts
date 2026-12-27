/**
 * @kernel
 * c60-e7a974aa2b: a `..` the server dropped, or resolved without leaving the caller's own fixed root, confirmed
 * `key_traversal` because the probe key was held to the folder the control itself chose. The boundary is the part of
 * the control key ahead of the control's own parameter value; keys that really leave it keep confirming.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

type Mint = { readonly folder: string; readonly keys: readonly string[] }
const mint = (folder: string, ...keys: string[]): Mint => ({ folder, keys })

const gcs = (key: string, seed: string) =>
  `https://storage.googleapis.com/files-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z` +
  `&X-Goog-Expires=300&X-Goog-SignedHeaders=host` +
  `&X-Goog-Signature=${createHash('sha256').update(seed).digest('hex')}`

const presign = ({ folder, keys }: Mint): SignedUrlMintExchange => ({
  origin: 'https://files-app.example.test',
  method: 'POST',
  pathAndQuery: '/api/v1/files/presign',
  status: 200,
  actorHandle: 'member_a',
  requestBody: JSON.stringify({ folder, name: 'file.txt' }),
  responseBody: JSON.stringify({ urls: keys.map(key => gcs(key, `${folder}:${key}`)) }),
})

const assess = (control: Mint, probe: Mint, ablation?: Mint) =>
  assessSignedUrlMintDifferential({
    control: presign(control),
    probe: presign(probe),
    ablation: ablation && presign(ablation),
    variant: 'key_traversal',
  })

const assertInRoot = (control: Mint, probe: Mint) => {
  const res = assess(control, probe)
  assert.equal(res.confirmed, false, `${probe.folder} -> ${probe.keys}: ${res.reason}`)
  assert.equal(res.rejectedBy, 'signed_url_no_prefix_escape', probe.folder)
}
const assertEscape = (control: Mint, probe: Mint) => {
  const res = assess(control, probe)
  assert.equal(res.confirmed, true, `${probe.folder} -> ${probe.keys}: ${res.reason}`)
  assert.equal(res.rejectedBy, null)
  assert.equal(res.evidence.escapeKind, 'parent_prefix_escape', probe.folder)
}

const OWN = mint('docs', 'u-41/docs/file.txt')
const SHARED = mint('docs', 'uploads/u-41/docs/file.txt')

test('FP: a dropped `..` that stays under the caller root is not an escape', () => {
  assertInRoot(OWN, mint('../u-77/docs', 'u-41/u-77/docs/file.txt'))
  assertInRoot(SHARED, mint('../u-77/docs', 'uploads/u-41/u-77/docs/file.txt'))
})

test('FP: a `..` resolved inside the caller root is not an escape', () => {
  assertInRoot(OWN, mint('docs/../photos', 'u-41/photos/file.txt'))
  assertInRoot(SHARED, mint('docs/../photos', 'uploads/u-41/photos/file.txt'))
  // Resolved to the caller root itself: a shorter key than the control's, still inside it.
  assertInRoot(OWN, mint('docs/..', 'u-41/file.txt'))
})

test('FP: a nested or percent-encoded control folder locates the same root', () => {
  assertInRoot(
    mint('docs/2024', 'u-41/docs/2024/file.txt'),
    mint('docs/../photos', 'u-41/photos/file.txt'),
  )
  assertInRoot(
    mint('my docs', 'u-41/my%20docs/file.txt'),
    mint('../u-77/docs', 'u-41/u-77/docs/file.txt'),
  )
})

test('FP: a fresh per-request folder ahead of the control value is still the same root', () => {
  assertInRoot(
    mint('docs', 'uploads/V1StGXR8_Z5jdHi6B-myT/docs/file.txt'),
    mint('docs/../photos', 'uploads/Uakgb_J5m9g-0JDMbcJqL/photos/file.txt'),
  )
})

test('TP twin: a key in a sibling root confirms', () => {
  assertEscape(OWN, mint('../u-77/docs', 'u-77/docs/file.txt'))
  assertEscape(SHARED, mint('../u-77/docs', 'uploads/u-77/docs/file.txt'))
})

test('TP twin: a key above the caller root confirms', () => {
  assertEscape(SHARED, mint('../../escape.txt', 'uploads/escape.txt'))
  assertEscape(SHARED, mint('../../escape.txt', 'escape.txt'))
})

test('TP twin: a control folder named like the bucket never shortens the root', () => {
  assertEscape(
    mint('files-bucket', 'u-41/files-bucket/file.txt'),
    mint('../u-77/docs', 'u-77/docs/file.txt'),
  )
})

test('TP twin: a control value found twice, or not at all, keeps the whole control folder as the boundary', () => {
  const sibling = mint('../u-77/docs', 'docs/u-77/docs/file.txt')
  assertEscape(mint('docs', 'docs/u-41/docs/file.txt'), sibling)
  const rewritten = mint('../u-77/docs', 'u-77/documents/file.txt')
  assertEscape(mint('docs', 'u-41/documents/file.txt'), rewritten)
})

test('TP twin: a control value at the very start of the key shows no root, so its folder stays the boundary', () => {
  assertEscape(mint('docs', 'docs/file.txt'), mint('../archive', 'archive/file.txt'))
  assertEscape(
    mint('u-41/docs', 'u-41/docs/file.txt'),
    mint('u-41/../u-77/docs', 'u-77/docs/file.txt'),
  )
})

test('TP twin: one escaping URL confirms beside a URL that stays in its own root', () => {
  assertEscape(
    mint('docs', 'uploads/u-41/docs/file.txt', 'thumbs/u-41/docs/file.txt'),
    mint('../u-77/docs', 'uploads/u-77/docs/file.txt', 'thumbs/u-41/u-77/docs/file.txt'),
  )
})

test('ablation: only an arm inside the control folder binds the escape', () => {
  const probe = mint('../u-77/docs', 'u-77/docs/file.txt')
  const bound = assess(OWN, probe, mint('docs/2024', 'u-41/docs/2024/file.txt'))
  assert.equal(bound.confirmed, true, bound.reason)
  assert.equal(bound.evidence.ablationVerifiedInPrefix, true)
  // A benign arm that reproduces the probe's move unbinds it from the traversal construct.
  const laundered = assess(OWN, probe, mint('u-77/docs', 'u-77/docs/file.txt'))
  assert.equal(laundered.confirmed, false, laundered.reason)
  assert.equal(laundered.rejectedBy, 'signed_url_ablation_escaped')
})
