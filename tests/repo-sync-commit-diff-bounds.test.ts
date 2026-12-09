/**
 * Commit-diff history mining keeps oversized commits (bounded, truncated) instead of silently dropping them,
 * reports structured warnings, and only ever returns redacted subjects and snippets.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { readRepoCommitDiffs } from '../src/server/remediation/github-repo-sync-git.ts'

const SECRET = 'ghp_Zq7Lm3Xv9Rt2Wk8Np4Hs6Jd1Fc5Yb0Ga2Ue'
const SECRETS = [{ value: SECRET, placeholder: '[redacted]' }]

function git(cwd: string, args: string[]): string {
  return execFileSync('git', ['-C', cwd, '-c', 'commit.gpgsign=false', ...args], {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@example.test',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@example.test',
    },
  })
}

function hasFragment(out: string): boolean {
  for (let i = 0; i + 4 <= SECRET.length; i += 1)
    if (out.includes(SECRET.slice(i, i + 4))) return true
  return false
}

test('oversized commit diff is mined truncated with a structured warning and redacted snippets', t => {
  const scratchRoot = resolve('.kovo/test-scratch')
  mkdirSync(scratchRoot, { recursive: true })
  const repo = mkdtempSync(join(scratchRoot, 'commit-diff-bounds-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  git(repo, ['init', '-q'])

  writeFileSync(
    join(repo, 'small.ts'),
    `export const r = fetch(apiUrl, { headers: { auth: '${SECRET}' } })\n`,
  )
  git(repo, ['add', '.'])
  git(repo, ['commit', '-q', '-m', `wire client token ${SECRET}`])

  const filler = (from: number, n: number) =>
    Array.from({ length: n }, (_, i) => `export const filler${from + i} = ${i}`).join('\n')
  const sinkLine = `export const s = fetch(apiUrl, { headers: { auth: '${SECRET}' } })`
  // Trailing filler pushes output past the reader's buffer slack so the bounded read hits ENOBUFS.
  writeFileSync(join(repo, 'big.ts'), `${filler(0, 900)}\n${sinkLine}\n${filler(900, 200)}\n`)
  git(repo, ['add', '.'])
  git(repo, ['commit', '-q', '-m', 'add generated constants'])
  const bigSha = git(repo, ['rev-parse', 'HEAD']).trim()

  // Place the byte bound 10 chars into the secret on the big commit's sink line.
  const shown = git(repo, [
    'show',
    '--no-ext-diff',
    '--unified=3',
    '--no-color',
    '--format=',
    bigSha,
  ])
  const maxDiffBytes = shown.lastIndexOf(SECRET) + 10
  assert.ok(maxDiffBytes > 16_384 && maxDiffBytes < shown.length)

  const mined = readRepoCommitDiffs(repo, { maxCommits: 5, maxDiffBytes, secrets: SECRETS })
  assert.equal(mined.available, true)
  assert.equal(mined.commitsScanned, 2)
  assert.deepEqual(
    mined.warnings.map(w => [w.kind, w.commit]),
    [['commit_diff_truncated', bigSha]],
  )
  const big = mined.commitDiffs.find(signal => signal.file === 'big.ts')
  assert.ok(big, 'oversized commit must be kept, not dropped')
  assert.ok(big.sinkKinds.includes('outbound_fetch'))
  const small = mined.commitDiffs.find(signal => signal.file === 'small.ts')
  assert.ok(small)
  assert.ok(small.subject.includes('[redacted]'))
  assert.ok(small.lines.some(line => line.snippet.includes('[redacted]')))
  assert.equal(
    hasFragment(JSON.stringify(mined)),
    false,
    'no full or partial secret in mined history',
  )

  // Without secrets the same history is unredacted, proving the redaction above is load-bearing.
  const raw = readRepoCommitDiffs(repo, { maxCommits: 5, maxDiffBytes })
  assert.equal(hasFragment(JSON.stringify(raw)), true)
})
