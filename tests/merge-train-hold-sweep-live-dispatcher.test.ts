/**
 * pmr-1f50bf9159ad: a hold's `untilLanded` target cut from main with no commits becomes a strict ancestor of main as
 * soon as anything else lands. While a live `kovo-dispatch` still declares that target, the tick keeps the hold (the
 * held ticket stays queued); with no live dispatcher the same tip still releases it. Real git + the real queue.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)
const hs = await import(new URL('../scripts/lib/merge-train-hold-sweep.mts', import.meta.url).href)

const HELD = 'agents/held-x'
const TARGET = 'agents/fresh-target'

function freshTargetBehindMain(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hold-sweep-live-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  git('branch', TARGET) // cut from main, no commits yet (wt-new.sh / ensureTargetBranch)
  git('commit', '-q', '--allow-empty', '-m', 'an unrelated landing moves main past it')
  const file = join(root, 'merge-train-queue.json')
  q.enqueueBranch({ branch: HELD, sha: 'a'.repeat(40) }, { file })
  q.setHold(HELD, TARGET, 'waits on the fresh target', file)
  return { repo, file }
}

const tick = (file: string, facts: unknown) =>
  q
    .dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts })
    .map((e: { branch: string }) => e.branch)
const holds = (file: string) => (q.readQueue(file).holds ?? []) as unknown[]

test('a fresh target behind a moved main keeps its hold while a live dispatcher declares it', t => {
  const { repo, file } = freshTargetBehindMain(t)
  const tipOnMain = hs.gitTipOnMain(repo)
  assert.equal(tipOnMain(TARGET), true, 'the fixture: the fresh cut is a strict ancestor of main')
  const facts = { nowMs: Date.now(), tipOnMain, liveDispatcher: (b: string) => b === TARGET }
  assert.deepEqual(tick(file, facts), [], 'the held branch is never claimed ahead of its target')
  assert.equal(holds(file).length, 1, 'the hold is kept')
})

test('the same tip with no live dispatcher on the target releases the hold (until_landed)', t => {
  const { repo, file } = freshTargetBehindMain(t)
  const facts = { nowMs: Date.now(), tipOnMain: hs.gitTipOnMain(repo), liveDispatcher: () => false }
  assert.deepEqual(tick(file, facts), [HELD])
  assert.deepEqual(holds(file), [])
})
