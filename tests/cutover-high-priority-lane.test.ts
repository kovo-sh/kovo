/**
 * Merge-train cutover lane: tickets are `critical` > `high` > `normal` > `low`. The highest ready lane is claimed
 * first; after a batch, the oldest ticket ranked below that batch's lane gets the next turn, so a steady stream of
 * `high` cutover tickets never starves `normal` / `low` background work. kovo-dispatch's `--merge-priority`
 * accepts every tier, and the real queue CLI round-trips `--priority high`. Hermetic: temp queue file, no git.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergePriority } from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)

interface Claim {
  readonly branch: string
  readonly priority: string
}

const sha = (i: number) => i.toString(16).padStart(40, 'a')

function queueFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-cutover-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let tick = 0
  const file = join(dir, 'merge-train-queue.json')
  const now = () => new Date(Date.UTC(2026, 11, 11, 0, 0, tick++)).toISOString()
  const enqueue = (branch: string, i: number, priority?: string) =>
    q.enqueueBranch({ branch, sha: sha(i), priority, criticalReason: 'merge-infra' }, { file, now })
  const claim = (max = Infinity): string[] =>
    (q.dequeueReadyBatch({ file, soloSlots: 4, max }) as Claim[]).map(c => c.branch)
  const dequeue = (max = Infinity): string[] => claim(max).sort()
  return { dir, enqueue, dequeue, claim }
}

test('a high cutover ticket enqueued after normal and low tickets is claimed first', t => {
  const { enqueue, dequeue, claim } = queueFile(t)
  enqueue('agents/n0', 0)
  enqueue('agents/l0', 1, 'low')
  enqueue('agents/n1', 2, 'normal')
  enqueue('agents/h0', 3, 'high')
  assert.deepEqual(claim(1), ['agents/h0'])
  assert.deepEqual(claim(1), ['agents/n0'], 'oldest ticket below high: normal lane')
  assert.deepEqual(claim(1), ['agents/l0'], 'low follows the normal batch')
  assert.deepEqual(claim(1), ['agents/n1'])
  assert.deepEqual(dequeue(), [])
})

test('E2L-BACKLOG a: the high lead fills its spare slots higher lane first, oldest first', t => {
  const { enqueue, claim } = queueFile(t)
  enqueue('agents/n0', 0)
  enqueue('agents/l0', 1, 'low')
  enqueue('agents/n1', 2, 'normal')
  enqueue('agents/h0', 3, 'high')
  assert.deepEqual(claim(), ['agents/h0', 'agents/n0', 'agents/n1', 'agents/l0'])
  assert.deepEqual(claim(), [])
})

test('critical outranks high; highs then normals fill its spare slots', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/h0', 0, 'high')
  enqueue('agents/n0', 1)
  enqueue('agents/c0', 2, 'critical')
  enqueue('agents/h1', 3, 'high')
  // E2L-NORMAL-STARVE a: the critical is claimed first; highs ride its spare slots, then normals fill the rest.
  assert.deepEqual(dequeue(), ['agents/c0', 'agents/h0', 'agents/h1', 'agents/n0'])
  assert.deepEqual(dequeue(), [])
})

test('a steady stream of high tickets never starves an older low ticket', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/l0', 0, 'low')
  enqueue('agents/h0', 1, 'high')
  assert.deepEqual(dequeue(1), ['agents/h0'])
  enqueue('agents/h1', 2, 'high')
  assert.deepEqual(
    dequeue(1),
    ['agents/l0'],
    'starvation guard: low gets the turn after a high batch',
  )
  assert.deepEqual(dequeue(1), ['agents/h1'])
})

test('--merge-priority accepts every tier and rejects unknown ones', () => {
  for (const p of ['critical', 'high', 'normal', 'low'])
    assert.equal(parseMergePriority(p, '--merge-priority', Error), p)
  assert.throws(
    () => parseMergePriority('urgent', '--merge-priority', Error),
    /must be one of critical\|high\|normal\|low/,
  )
})

test('CLI --priority high round-trips through enqueue and status', t => {
  const { dir } = queueFile(t)
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [LIB, ...args], { cwd: dir, env, encoding: 'utf8' })
  const enq = run(
    'enqueue',
    '--branch',
    'agents/cut',
    '--sha',
    sha(5),
    '--priority',
    'high',
    '--skip-check',
  )
  assert.equal(enq.status, 0, enq.stderr)
  assert.equal(JSON.parse(enq.stdout).priority, 'high')
  const st = run('status')
  assert.equal(st.status, 0, st.stderr)
  assert.match(st.stderr, /^agents\/cut state=queued sha=aaaaaaaaaaaa priority=high$/m)
})
