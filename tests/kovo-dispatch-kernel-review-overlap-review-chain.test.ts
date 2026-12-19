/**
 * R3-05 kernel review chain attestation for kovo-dispatch: the real `runKernelReviewChain` on a kernel-touching
 * branch accepts a moved head only when every new commit is the reviewer session's own trailer-bearing descendant.
 * Shared harness: `tests/helpers/slow-split-kernel-review-overlap.ts`.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  BRANCH,
  GIT_ENV,
  krv,
  type Repo,
  setup,
  tmp,
} from './helpers/slow-split-kernel-review-overlap.ts'

describe('kovo-dispatch R3-05: the review chain attests only its own reviewer commits', () => {
  /** Real chain on a kernel-touching branch; the reviewer spawn runs `reviewerCommits` in the worktree. */
  function chain(t: TestContext, reviewerCommits: (s: Repo) => void) {
    const s = setup(t, {
      'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/k.ts'] }),
      'src/k.ts': 'export const k = 1\n',
    })
    const env = { ...GIT_ENV, KOVO_GATE_STATE_DIR: tmp(t, 'kovo-ov-state-') }
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      const line = [cmd, ...args].join(' ')
      if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env })
      if (line.includes('kernel-format-equivalence.ts'))
        return { status: 1, stdout: '', stderr: '' }
      if (line.includes('scripts/dispatch-worker.mjs')) reviewerCommits(s)
      return { status: 0, stdout: '', stderr: '' }
    }
    const say: string[] = []
    const job = {
      stream: 'feat',
      branch: BRANCH,
      localWorktree: s.repo,
      baseSha: s.base,
      postJobPool: 'local',
      autoMerge: true,
      kernelLane: true,
    }
    const r = krv.runKernelReviewChain(job, {
      repoRoot: s.repo,
      env,
      say: (l: string) => say.push(l),
      spawnSync: spawn,
      exists: () => true,
    })
    return { r, s, log: say.join('\n') }
  }
  const TRAILERS = 'Reviewed-by: claude-opus-5-5 fp-case\nAuthor-model: claude-opus-5-5'

  test("the reviewer's trailer-bearing descendant commits -> pass with that head", t => {
    let own = ''
    const c = chain(t, s => {
      s.commit(`review: fix\n\n${TRAILERS}`)
      own = s.commit(`review: pin fp case\n\n${TRAILERS}`)
    })
    assert.equal(c.r.ok, true, c.log)
    assert.equal(c.r.head, own)
  })

  const CO_AUTHOR = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
  const MOVED = /KERNEL_REVIEW_FAILED job=feat branch moved during the review: commit\(s\) without/

  test('Author-model followed by a separate Co-Authored-By paragraph still attests -> pass', t => {
    let own = ''
    const c = chain(t, s => {
      own = s.commit(`review: pin fp case\n\n${TRAILERS}\n\n${CO_AUTHOR}`)
    })
    assert.equal(c.r.ok, true, c.log)
    assert.equal(c.r.head, own)
  })

  for (const [name, msg] of [
    [
      'no Author-model (only a Co-Authored-By paragraph)',
      `review: x\n\nReviewed-by: claude-opus-5-5 fp\n\n${CO_AUTHOR}`,
    ],
    ['a different Author-model', `review: x\n\nAuthor-model: claude-sonnet-5-5\n\n${CO_AUTHOR}`],
    [
      'a conflicting second Author-model',
      `review: x\n\n${TRAILERS}\n\nAuthor-model: gpt-x\n${CO_AUTHOR}`,
    ],
    ['Author-model only in body prose', 'review: x\n\nWe set Author-model: claude-opus-5-5 later.'],
    ['Author-model only as the subject', 'Author-model: claude-opus-5-5'],
  ] as const) {
    test(`a reviewer-session commit with ${name} fails the chain closed`, t => {
      const c = chain(t, s => {
        s.commit(msg)
      })
      assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'], c.log)
      assert.match(c.log, MOVED)
    })
  }

  test('a foreign commit landing during the reviewer session fails the chain closed', t => {
    const c = chain(t, s => {
      s.commit('foreign: lands mid-review')
      s.commit(`review: pin fp case\n\n${TRAILERS}`)
    })
    assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'])
    assert.match(
      c.log,
      /KERNEL_REVIEW_FAILED job=feat branch moved during the review: commit\(s\) without/,
    )
  })

  test('a rewritten (non-descendant) head during the reviewer session fails the chain closed', t => {
    const c = chain(t, s => {
      s.git('checkout', '-q', '--detach', s.base)
      const sibling = s.commit(`review: rewritten\n\n${TRAILERS}`)
      s.git('checkout', '-q', '-B', BRANCH, sibling)
    })
    assert.deepEqual([c.r.ok, c.r.detail], [false, 'kernel-review-failed'])
    assert.match(c.log, /branch moved during the review: head \w+ -> \w+ is not a descendant/)
  })
})
