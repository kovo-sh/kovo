import assert from 'node:assert/strict'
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

test('GitHub limits mirror the server sync validator and repo-list defaults', () => {
  assert.equal(GITHUB_SYNC_REPO_MAX, 20)
  assert.equal(GITHUB_REPO_LIST_MAX, 200)
})
