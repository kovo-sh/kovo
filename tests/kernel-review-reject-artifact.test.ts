// Canonical R3-05 reject artifacts (COORD-AUTOMATION-PRIMITIVES b): every KERNEL_REVIEW_REJECT is persisted to
// $HOME/.config/kovo/review-rejects/<stream>-<shortSha>.md (0600). (The new-sibling-helper auto-admit this file also
// covered is gone: OPTIMISTIC-GIT-CONCURRENCY lands every non-fence out-of-lease file as SOFT_LEASE_WIDENED.)

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  persistReviewReject,
  reviewRejectsDir,
  type ReviewRejectRecord,
} from '../scripts/lib/kernel-review-reject-log.mts'

const libUrl = (name: string) =>
  pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'lib', name)).href
const tmp = mkdtempSync(join(tmpdir(), 'kovo-review-reject-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

describe('R3-05 reject artifact persistence', () => {
  const rec: ReviewRejectRecord = {
    stream: 'kx/stream',
    branch: 'agents/kx',
    head: '0123456789abcdef0123',
    reviewerModel: 'claude-opus-5-5',
    detail: 'reviewer rejected: KERNEL_REVIEW_REJECT',
    excerpt: 'KERNEL_REVIEW_REJECT\nbounded',
    stdout: 'noise\nKERNEL_REVIEW_REJECT\ncounterexample: anon read of peer row\nmore',
    verdict: {
      kind: 'verdict',
      verdict: {
        verdict: 'reject',
        bypassCaseId: 'r305-kx',
        summary: 's',
        counterexample: 'anon read of peer row',
      },
    },
  }
  const expected = [
    '# KERNEL_REVIEW_REJECT kx/stream',
    '',
    '- stream: kx/stream',
    '- branch: agents/kx',
    '- head: 0123456789abcdef0123',
    '- reviewer: claude-opus-5-5',
    '- bypass case: r305-kx',
    '- detail: reviewer rejected: KERNEL_REVIEW_REJECT',
    '',
    '## Reviewer counterexample',
    '',
    'anon read of peer row',
    '',
    '## Full rejection text',
    '',
    'KERNEL_REVIEW_REJECT\ncounterexample: anon read of peer row\nmore',
    '',
  ].join('\n')

  it('writes the exact artifact (0600 in a 0700 dir) and returns reject_path', () => {
    const dir = join(mkdtempSync(join(tmp, 'state-')), 'review-rejects')
    const lines: string[] = []
    const detail = persistReviewReject(rec, l => lines.push(l), dir)
    const path = join(dir, 'kx_stream-0123456789ab.md')
    assert.equal(detail, `${rec.detail} reject_path=${path}`)
    assert.deepEqual(lines, [
      `[kovo-dispatch] KERNEL_REVIEW_REJECT_PATH job=kx/stream path=${path}`,
    ])
    assert.equal(readFileSync(path, 'utf8'), expected)
    assert.equal(statSync(path).mode & 0o777, 0o600)
    assert.equal(statSync(dirname(path)).mode & 0o777, 0o700)
  })

  it('reports (never throws) a write failure and keeps the plain detail', () => {
    const blocked = join(tmp, 'blocked-state')
    writeFileSync(blocked, 'not a dir')
    const lines: string[] = []
    assert.equal(
      persistReviewReject(rec, l => lines.push(l), join(blocked, 'review-rejects')),
      rec.detail,
    )
    assert.match(
      lines[0]!,
      /^\[kovo-dispatch\] KERNEL_REVIEW_REJECT_PATH_WRITE_FAILED job=kx\/stream error=/,
    )
  })

  const withoutTestContext = () => {
    const { NODE_TEST_CONTEXT: _ctx, KOVO_STATE_DIR: _state, ...env } = process.env
    return env
  }

  it('never writes the real state root inside a node --test run without KOVO_STATE_DIR', () => {
    assert.equal(reviewRejectsDir({ NODE_TEST_CONTEXT: 'child-v8' }), null)
    assert.equal(
      reviewRejectsDir({ NODE_TEST_CONTEXT: 'child-v8', KOVO_STATE_DIR: join(tmp, 'st') }),
      join(tmp, 'st', 'review-rejects'),
    )
    const lines: string[] = []
    assert.equal(
      persistReviewReject(rec, l => lines.push(l), null),
      rec.detail,
    )
    assert.deepEqual(lines, [
      '[kovo-dispatch] KERNEL_REVIEW_REJECT_PATH_SKIPPED job=kx/stream reason=test_context',
    ])
  })

  it('defaults to $HOME/.config/kovo/review-rejects in a real child process', () => {
    const home = mkdtempSync(join(tmp, 'child-home-'))
    const code = [
      `import { persistReviewReject, reviewRejectsDir } from ${JSON.stringify(libUrl('kernel-review-reject-log.mts'))}`,
      `const rec = JSON.parse(process.argv[1])`,
      `const dir = reviewRejectsDir(process.env)`,
      `process.stdout.write(persistReviewReject(rec, l => process.stderr.write(l + '\\n'), dir))`,
    ].join('\n')
    const r = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', code, JSON.stringify(rec)],
      {
        encoding: 'utf8',
        env: { ...withoutTestContext(), HOME: home },
        timeout: 5000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const path = join(home, '.config', 'kovo', 'review-rejects', 'kx_stream-0123456789ab.md')
    assert.equal(r.stdout, `${rec.detail} reject_path=${path}`)
    assert.match(r.stderr, new RegExp(`KERNEL_REVIEW_REJECT_PATH job=kx/stream path=${path}`))
    assert.equal(readFileSync(path, 'utf8'), expected)
    assert.equal(statSync(path).mode & 0o777, 0o600)
  })
})
