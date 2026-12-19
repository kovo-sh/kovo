/**
 * scripts/lib/merge-batch-ticket-landing.mts withCycleLanding: once the head claim fixed the cycle landing, every later
 * claim of the cycle (the speculative train's polls) admits only cycle-compatible tickets at claim time. An
 * incompatible ticket stays queued untouched: it is never claimed and released again on every poll (two queue writes,
 * a consumer wake and an attempts bump/refund per poll for the whole gate). Real queue file + real dequeue. < 1s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createCycleLanding, withCycleLanding } from '../scripts/lib/merge-batch-ticket-landing.mts'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)

const NO_PUSH_LOCAL = { push: 'no-push', remoteGate: 'local', syncWarmFarm: false }
type Claim = { branch: string; sha: string; landing: unknown }

function cycle(t: TestContext, consumer = { push: true, remoteGate: 'auto', syncWarmFarm: false }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cycle-admission-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const releases: string[][] = []
  const qo = { file, claimant: process.ppid } // a live claimant other than this test process
  const io = withCycleLanding(
    {
      runMergeBatch: async () => ({}),
      queue: {
        dequeueReadyBatch: (o: Record<string, unknown>) => q.dequeueReadyBatch(o) as Claim[],
        releaseClaims: (c: readonly Claim[], o: Record<string, unknown>) => (
          releases.push(c.map(x => x.branch)),
          q.releaseClaims(c, o)
        ),
      },
    },
    createCycleLanding(consumer, () => {}, { localCeiling: 1 }),
  )
  const poll = () => io.queue.dequeueReadyBatch(qo).map(c => c.branch)
  const entry = (b: string) =>
    (q.readQueue(file).entries as Record<string, unknown>[]).find(e => e.branch === b)!
  return { file, releases, poll, entry }
}

test('a speculative poll never claims (and releases) a ticket with an incompatible landing', t => {
  const c = cycle(t)
  q.enqueueBranch({ branch: 'agents/a', sha: 'a'.repeat(40) }, { file: c.file })
  q.enqueueBranch(
    { branch: 'agents/b', sha: 'b'.repeat(40), landing: NO_PUSH_LOCAL },
    { file: c.file },
  )
  assert.deepEqual(c.poll(), ['agents/a'], 'head claim: the cycle landing is agents/a’s')
  assert.deepEqual(
    c.releases,
    [['agents/b']],
    'the head claim releases the incompatible ticket once',
  )
  const before = readFileSync(c.file, 'utf8')
  for (let i = 0; i < 3; i += 1) assert.deepEqual(c.poll(), [])
  assert.deepEqual(c.releases, [['agents/b']], 'no claim-then-release churn on later polls')
  assert.equal(readFileSync(c.file, 'utf8'), before, 'later polls never rewrite the queue')
  assert.deepEqual([c.entry('agents/b').state, c.entry('agents/b').attempts], ['queued', 0])
})

test('a compatible ticket that arrives mid-cycle is still claimed; a local cycle claims at most its ceiling', t => {
  const c = cycle(t)
  q.enqueueBranch(
    { branch: 'agents/l1', sha: '1'.repeat(40), landing: NO_PUSH_LOCAL },
    { file: c.file },
  )
  assert.deepEqual(c.poll(), ['agents/l1'])
  q.enqueueBranch(
    { branch: 'agents/l2', sha: '2'.repeat(40), landing: NO_PUSH_LOCAL },
    { file: c.file },
  )
  q.enqueueBranch(
    { branch: 'agents/l3', sha: '3'.repeat(40), landing: NO_PUSH_LOCAL },
    { file: c.file },
  )
  q.enqueueBranch({ branch: 'agents/r', sha: '4'.repeat(40) }, { file: c.file })
  assert.deepEqual(c.poll(), ['agents/l2'], 'compatible, one per local claim')
  assert.deepEqual(c.releases, [], 'nothing claimed only to be returned')
  assert.equal(c.entry('agents/r').state, 'queued')
})
