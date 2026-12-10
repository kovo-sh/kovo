import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  clearGithubPat,
  resolveFreshGithubCredential,
  saveGithubPat,
  saveGithubVaultCredential,
} from '../src/server/github-auth.ts'
import { vaultGithubPatPath } from '../src/server/remediation/github-auth-vault.ts'

const OLD_ACCESS = 'ghu_oldAccessToken000001'
const OLD_REFRESH = 'ghr_oldRefreshToken00001'
const NEW_ACCESS = 'ghu_refreshedAccess00001'
const NEW_REFRESH = 'ghr_refreshedRefresh0001'

function seedExpiringCredential(dataDir: string): void {
  saveGithubVaultCredential(dataDir, {
    accessToken: OLD_ACCESS,
    refreshToken: OLD_REFRESH,
    expiresAt: new Date(Date.now() + 30_000).toISOString(),
    clientId: 'Iv23liCUSTODYTEST01',
    login: 'octo',
    authKind: 'github_app_device',
  })
}

/** Refresh fetch that runs `duringRefresh` while the request is "on the network". */
function gatedRefreshFetch(duringRefresh: () => void): {
  fetchImpl: typeof fetch
  calls: () => number
} {
  let calls = 0
  const fetchImpl: typeof fetch = async () => {
    calls += 1
    await Promise.resolve()
    duringRefresh()
    return new Response(
      JSON.stringify({ access_token: NEW_ACCESS, refresh_token: NEW_REFRESH, expires_in: 28_800 }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )
  }
  return { fetchImpl, calls: () => calls }
}

describe('GitHub token refresh vault custody', () => {
  test('a disconnect during refresh fails closed and is never resurrected', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-custody-'))
    try {
      seedExpiringCredential(dataDir)
      const gate = gatedRefreshFetch(() => assert.equal(clearGithubPat(dataDir).cleared, true))
      await assert.rejects(
        resolveFreshGithubCredential({ dataDir, fetchImpl: gate.fetchImpl }),
        /disconnected during token refresh/,
      )
      assert.equal(gate.calls(), 1)
      assert.equal(existsSync(vaultGithubPatPath(dataDir)), false)
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('a PAT saved during refresh is returned and not clobbered', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-custody-'))
    const newPat = 'github_pat_savedDuringRefresh01'
    try {
      seedExpiringCredential(dataDir)
      const gate = gatedRefreshFetch(() => saveGithubPat(dataDir, newPat))
      const fresh = await resolveFreshGithubCredential({ dataDir, fetchImpl: gate.fetchImpl })
      assert.equal(fresh.accessToken, newPat)
      assert.equal(fresh.authKind, 'pat')
      assert.equal(readFileSync(vaultGithubPatPath(dataDir), 'utf8').trim(), newPat)
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('an unchanged vault persists the refreshed token (clean twin)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-custody-'))
    try {
      seedExpiringCredential(dataDir)
      const gate = gatedRefreshFetch(() => undefined)
      const fresh = await resolveFreshGithubCredential({ dataDir, fetchImpl: gate.fetchImpl })
      assert.equal(fresh.accessToken, NEW_ACCESS)
      const stored = JSON.parse(readFileSync(vaultGithubPatPath(dataDir), 'utf8')) as Record<
        string,
        unknown
      >
      assert.equal(stored.accessToken, NEW_ACCESS)
      assert.equal(stored.refreshToken, NEW_REFRESH)
      assert.equal(stored.login, 'octo')
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
