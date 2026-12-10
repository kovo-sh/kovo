import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { GITHUB_REPO_LIST_MAX, GITHUB_SYNC_REPO_MAX } from '../src/shared/github-limits.ts'
import { safeHostname } from '../src/shared/origin-host.ts'

test('safeHostname returns the hostname of absolute URLs and "" otherwise (no hand-rolled fallback parser)', () => {
  assert.equal(safeHostname('https://app.example.com:8443/path?q=1'), 'app.example.com')
  assert.equal(safeHostname('http://localhost:3000'), 'localhost')
  assert.equal(safeHostname(undefined), '')
  assert.equal(safeHostname(''), '')
  assert.equal(safeHostname('app.example.com/path'), '')
})

test('GitHub sync cap is registered once and the new-project form blocks instead of truncating', () => {
  assert.equal(GITHUB_SYNC_REPO_MAX, 20)
  assert.equal(GITHUB_REPO_LIST_MAX, 200)
  const indexSrc = readFileSync(new URL('../src/routes/index.tsx', import.meta.url), 'utf8')
  assert.doesNotMatch(indexSrc, /selectedRepos\.slice\(/)
  assert.match(indexSrc, /selectedRepos\.length > GITHUB_SYNC_REPO_MAX/)
  assert.doesNotMatch(
    indexSrc,
    /loader: \(\) => workspaceData\(\)/,
    'index must read the root loader, not reload workspaceData',
  )
  const sourcesSrc = readFileSync(
    new URL('../src/components/project/ProjectSourcesTab.tsx', import.meta.url),
    'utf8',
  )
  assert.doesNotMatch(sourcesSrc, /maxSyncBatch = \d/)
  assert.doesNotMatch(sourcesSrc, /Showing the \d+ most recently/)
})
