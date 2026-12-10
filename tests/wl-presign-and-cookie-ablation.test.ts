/**
 * Rung-1 guard: signed-URL handler attestation and authenticating-cookie placement are decided by
 * wire custody / cookie values, never by SDK callee or cookie-name vocabulary.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import type { WireCredentialProvenance } from '../src/server/boundary/transport/broker.ts'
import { attestSignedUrlHandler } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { buildHostAuthPlacement } from '../src/server/verify/script/verify-support-auth.ts'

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
  const att = attestSignedUrlHandler(root, 'src/uploads.ts#issueUploadTicket')
  assert.equal(att.attested, true, JSON.stringify(att))
  if (att.attested) {
    assert.deepEqual(att.witness.allowedBuckets, ['tenant-blobs'])
    assert.equal(att.witness.missingSizeBoundInSource, true)
  }
  assert.deepEqual(attestSignedUrlHandler(root, 'src/uploads.ts#idle'), {
    attested: false,
    reason: 'handler_mint_call_not_found',
  })
  assert.equal(attestSignedUrlHandler(root, 'src/uploads.ts#missing').attested, false)
})

const wire = (names: string[]): WireCredentialProvenance => ({
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'p',
  session: null,
  headerNames: ['cookie'],
  cookieNames: names,
  vaultCookieNames: names,
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
})

test('non-English cookie name resolves by value strength, not name', () => {
  const names = ['__z9_tok', 'session', 'theme']
  const token = 'q8Zr2LmX0vTn4KpW7yBc1HdF6sJe9GaU'
  const p = buildHostAuthPlacement({
    wireProvenance: wire(names),
    requestHeaders: { Cookie: `session=enabled; theme=dark; __z9_tok=${token}` },
  })
  assert.equal(p.personaAuthKind, 'cookie')
  assert.equal(p.authenticatingCookieName, '__z9_tok')
})

test('lone host-bound cookie binds; redacted or tied values fail closed', () => {
  const lone = buildHostAuthPlacement({ wireProvenance: wire(['__z9_tok']), requestHeaders: null })
  assert.equal(lone.authenticatingCookieName, '__z9_tok')
  const redacted = buildHostAuthPlacement({
    wireProvenance: wire(['__z9_tok', 'sid']),
    requestHeaders: { Cookie: '__z9_tok=[injected]; sid=[injected]' },
  })
  assert.equal(redacted.authenticatingCookieName, null)
  const tied = buildHostAuthPlacement({
    wireProvenance: wire(['a1', 'b2']),
    requestHeaders: {
      Cookie: 'a1=q8Zr2LmX0vTn4KpW7yBc1HdF6sJe9GaU; b2=Hn3Vb8Wq1Lz6Tc0Rk5Yp2Mx9Fd4Gs7Ja',
    },
  })
  assert.equal(tied.authenticatingCookieName, null)
})
