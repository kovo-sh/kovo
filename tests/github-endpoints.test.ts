import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { githubAppInstallUrl, saveGithubPat } from '../src/server/remediation/github-auth-vault.ts'
import { githubBaseUrl, githubEndpoint } from '../src/server/remediation/github-endpoints.ts'

describe('githubEndpoint', () => {
  test('preserves enterprise /api/v3 prefix and collapses slash runs at the join', () => {
    assert.equal(
      githubEndpoint('https://ghe.test/api/v3///', '/user'),
      'https://ghe.test/api/v3/user',
    )
    assert.equal(githubEndpoint('https://ghe.test/api/v3', 'user'), 'https://ghe.test/api/v3/user')
    assert.equal(
      githubEndpoint('https://ghe.test/api/v3/', '//user/repos?a=1'),
      'https://ghe.test/api/v3/user/repos?a=1',
    )
    assert.equal(githubEndpoint('https://api.github.com', '/user'), 'https://api.github.com/user')
  })

  test('githubBaseUrl strips only trailing slashes', () => {
    assert.equal(githubBaseUrl('https://ghe.test/api/v3///'), 'https://ghe.test/api/v3')
    assert.equal(githubBaseUrl('https://github.com'), 'https://github.com')
  })

  test('app install URL goes through the shared constructor', () => {
    assert.equal(
      githubAppInstallUrl('my-app', 'https://ghe.test//'),
      'https://ghe.test/apps/my-app/installations/new',
    )
  })
})

describe('saveGithubPat token validation', () => {
  test('rejects whitespace/short tokens and trims valid ones', () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-endpoints-'))
    try {
      for (const bad of ['', 'short', 'ghp_aaaa bbbbbbbb', `x${'a'.repeat(600)}`]) {
        assert.throws(
          () => saveGithubPat(dataDir, bad),
          /GitHub PAT must be a single non-empty token/,
        )
      }
      const token = `ghp_${'a'.repeat(36)}`
      assert.equal(saveGithubPat(dataDir, `  ${token}\n`).configured, true)
      assert.equal(readFileSync(join(dataDir, 'credentials', 'github.pat'), 'utf8'), `${token}\n`)
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
