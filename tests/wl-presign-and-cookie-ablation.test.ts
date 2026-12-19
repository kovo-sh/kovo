/**
 * Rung-1 guard: signed-URL handler attestation and authenticating-cookie placement are decided by
 * wire custody / cookie values, never by SDK callee or cookie-name vocabulary.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { attestSignedUrlHandler } from '../src/server/verify/inline/signed-url-handler-witness.ts'

test('custom presign wrapper with a fileSize limit attests; the wire decides the size bound', t => {
  const root = mkdtempSync(join(tmpdir(), 'wl-presign-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(
    join(root, 'src/uploads.ts'),
    [
      "const STORE = 'tenant-blobs'",
      'const limits = { fileSize: 1024 }',
      'export async function issueUploadTicket(key: string) {',
      '  return signTicketV2({ bucketName: STORE, key, limits })',
      '}',
      'export const idle = () => 1',
    ].join('\n'),
  )
  const att = attestSignedUrlHandler(root, 'src/uploads.ts#issueUploadTicket', 'tenant-blobs')
  assert.equal(att.attested, true, JSON.stringify(att))
  if (att.attested) {
    assert.deepEqual(att.witness.allowedBuckets, ['tenant-blobs'])
    assert.equal(att.witness.missingSizeBoundInSource, true)
  }
  assert.deepEqual(attestSignedUrlHandler(root, 'src/uploads.ts#idle', 'tenant-blobs'), {
    attested: false,
    gap: 'custody',
    reason: 'handler_mint_call_not_found',
  })
  assert.equal(
    attestSignedUrlHandler(root, 'src/uploads.ts#missing', 'tenant-blobs').attested,
    false,
  )
})
