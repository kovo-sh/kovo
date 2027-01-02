/**
 * A kernel review rejection saved while git could not resolve the branch head (`<stream>-unknown-head.md`) still
 * reaches the P0 retry brief, exactly like one saved with its head. Real git, writer and reader.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test } from 'node:test'

import { persistReviewReject, reviewRejectsDir } from '../scripts/lib/kernel-review-reject-log.mts'
import { branchHeadSha } from '../scripts/lib/kovo-dispatch-kernel-review-lane.mts'
import { p0Rejections } from '../scripts/lib/post-merge-p0-rejections.mts'
import { p0Stream, p0WidenedStream } from '../scripts/lib/post-merge-p0-superseded.mts'

const ID = 'pmr-00000000000a'
const OTHER = 'pmr-00000000000b'

test('a rejection saved with an unresolved head is quoted for its own finding only', t => {
  const root = mkdtempSync(join(tmpdir(), 'p0-unknown-head-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const notARepo = join(root, 'gone')
  mkdirSync(repo)
  mkdirSync(notARepo)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q')
  const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
  git(...who, 'commit', '-q', '--no-gpg-sign', '--allow-empty', '-m', 'base')
  git('branch', `agents/${p0Stream(ID)}`)

  const env = { KOVO_STATE_DIR: join(root, 'state') }
  const save = (stream: string, from: string, text: string): string => {
    const branch = `agents/${stream}`
    const detail = persistReviewReject(
      {
        stream,
        branch,
        head: branchHeadSha(from, branch, spawnSync),
        reviewerModel: 'reviewer',
        detail: 'reviewer rejected',
        excerpt: text,
        stdout: '',
        verdict: { kind: 'absent' },
      },
      () => {},
      reviewRejectsDir(env),
    )
    return basename(detail.split('reject_path=')[1] ?? '')
  }
  const resolved = save(p0Stream(ID), repo, 'Counterexample one.')
  assert.match(resolved, /-[0-9a-f]{12}\.md$/)
  const unresolved = save(p0Stream(ID), notARepo, 'Counterexample two.')
  assert.equal(unresolved, `${p0Stream(ID)}-unknown-head.md`)
  const widened = save(p0WidenedStream(ID), notARepo, 'Counterexample three.')
  const others = save(p0Stream(OTHER), notARepo, 'Of another finding.')

  const quoted = p0Rejections([ID], [], env)
  assert.deepEqual(quoted.map(r => r.name).sort(), [resolved, unresolved, widened].sort())
  assert.match(quoted.find(r => r.name === unresolved)?.text ?? '', /Counterexample two\./)
  assert.deepEqual(
    p0Rejections([OTHER], [], env).map(r => r.name),
    [others],
  )
})
