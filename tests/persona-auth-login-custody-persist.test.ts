/**
 * pmr-304b81a13d4e: the credential-login capture manifest (`browserLoginStrategy` -> `session.custodyManifest`)
 * must survive `finishSession` -> `commitPersonaSessionSnapshot` -> `readVerifiedSessionFile`, the path
 * `resolveRunPersonas` reads to feed run custody facts.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { commitPersonaSessionSnapshot } from '../src/server/boundary/custody/session-snapshot-store.ts'
import { readVerifiedSessionFile } from '../src/server/boundary/custody/vault-credential-files.ts'
import type { ObservedCustodyManifest } from '../src/server/boundary/custody/vault-types.ts'

const manifest: ObservedCustodyManifest = {
  v: 1,
  capturedAt: 1_700_000_000_000,
  refreshTuples: [{ origin: 'http://app-a.test:3000', method: 'POST', path: '/api/sign-in' }],
  loginEntryRoutes: [],
  sessionEndRoutes: [],
  truncated: false,
}

test('credential-login custody manifest round-trips through the persona session file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-custody-'))
  try {
    const path = join(dir, 'persona', 'session.json')
    const written = commitPersonaSessionSnapshot(path, {
      headerType: 'cookie',
      value: 'sid=minted-value',
      adapterUsed: 'login',
      custodyManifest: manifest,
    })
    assert.deepEqual(written.custodyManifest, manifest)
    assert.deepEqual(readVerifiedSessionFile(path)?.session.custodyManifest, manifest)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a session minted without a login capture persists no custody manifest', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-custody-'))
  try {
    const path = join(dir, 'persona', 'session.json')
    commitPersonaSessionSnapshot(path, { headerType: 'bearer', value: 'tok', adapterUsed: 'json' })
    assert.equal(readVerifiedSessionFile(path)?.session.custodyManifest, undefined)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
