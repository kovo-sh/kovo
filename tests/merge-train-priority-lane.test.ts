/**
 * scripts/lib/merge-train-queue.mjs priority lane: ready criticals are claimed first as one batch (up to the
 * normal-lane cap; a lone critical is solo), critical and normal batches round-robin, illegal priorities throw, re-enqueue keeps the priority, and the real CLI
 * round-trips `--priority critical`. Hermetic: temp queue file, no git repo, no gate.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)

interface Claim {
  readonly branch: string
  readonly priority: string
}

const sha = (i: number) => i.toString(16).padStart(40, 'a')

function queueFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-prio-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let tick = 0
  const file = join(dir, 'merge-train-queue.json')
  const now = () => new Date(Date.UTC(2026, 11, 9, 0, 0, tick++)).toISOString()
  const enqueue = (branch: string, i: number, priority?: string) =>
    q.enqueueBranch({ branch, sha: sha(i), priority }, { file, now })
  const dequeue = (max = Infinity): string[] =>
    (q.dequeueReadyBatch({ file, soloSlots: 4, max }) as Claim[]).map(c => c.branch).sort()
  return { dir, file, enqueue, dequeue }
}

test('a critical ticket enqueued after 10 normals is dequeued first and alone', t => {
  const { enqueue, dequeue } = queueFile(t)
  for (let i = 0; i < 10; i++) enqueue(`agents/n${i}`, i)
  enqueue('agents/crit', 99, 'critical')
  assert.deepEqual(dequeue(), ['agents/crit'])
  assert.equal(dequeue().length, 8, 'adaptive normal-lane N starts at 8 (ceiling 2 x 4 solo slots)')
  assert.equal(dequeue().length, 2)
  assert.deepEqual(dequeue(), [])
})

test('a waiting true critical always takes the next batch; normals follow once no critical waits', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/n0', 0)
  enqueue('agents/c0', 1, 'critical')
  enqueue('agents/n1', 2)
  enqueue('agents/c1', 3, 'critical')
  assert.deepEqual(dequeue(), ['agents/c0', 'agents/c1'])
  enqueue('agents/c2', 4, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/c2'],
    'rotation never hands a waiting true P0 turn to a lower lane',
  )
  assert.deepEqual(dequeue(), ['agents/n0', 'agents/n1'])
  assert.deepEqual(dequeue(), [])
})

test('three ready criticals with max=4 land together in one critical batch', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/c0', 0, 'critical')
  enqueue('agents/c1', 1, 'critical')
  enqueue('agents/c2', 2, 'critical')
  assert.deepEqual(dequeue(4), ['agents/c0', 'agents/c1', 'agents/c2'])
  assert.deepEqual(dequeue(4), [])
})

test('five ready criticals with max=4 claim the oldest four, then the fifth, then normals', t => {
  const { enqueue, dequeue } = queueFile(t)
  for (let i = 0; i < 5; i++) enqueue(`agents/c${i}`, i, 'critical')
  enqueue('agents/n0', 9)
  assert.deepEqual(dequeue(4), ['agents/c0', 'agents/c1', 'agents/c2', 'agents/c3'])
  assert.deepEqual(dequeue(4), ['agents/c4'])
  assert.deepEqual(dequeue(4), ['agents/n0'])
})

test('an illegal priority throws and never writes a ticket', t => {
  const { file, enqueue } = queueFile(t)
  assert.throws(
    () => enqueue('agents/x', 0, 'urgent'),
    /priority must be one of critical\|high\|normal\|low/,
  )
  assert.equal(q.readQueue(file).entries.length, 0)
})

test('re-enqueue keeps the previous priority unless overridden', t => {
  const { file, enqueue } = queueFile(t)
  const prio = () => (q.readQueue(file).entries as Claim[])[0].priority
  enqueue('agents/b', 1, 'critical')
  enqueue('agents/b', 1) // same head, bare discovery re-enqueue
  assert.equal(prio(), 'critical')
  enqueue('agents/b', 2) // new head
  assert.equal(prio(), 'critical')
  enqueue('agents/b', 2, 'normal')
  assert.equal(prio(), 'normal')
})

test('a lone critical ticket never coalesce-waits', async t => {
  const { file, enqueue } = queueFile(t)
  enqueue('agents/c', 0, 'critical')
  const r = await q.coalesceSingleTicket({ file, windowMs: 60_000, feeders: () => 3 })
  assert.deepEqual(r, { waitedMs: 0, queued: 1, feeders: null, reason: 'critical' })
})

test('CLI --priority critical round-trips through enqueue and status', t => {
  const { dir } = queueFile(t)
  const env = { ...process.env, KOVO_STATE_DIR: dir }
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [LIB, ...args], { cwd: dir, env, encoding: 'utf8' })
  const enq = run(
    'enqueue',
    '--branch',
    'agents/hot',
    '--sha',
    sha(7),
    '--priority',
    'critical',
    '--skip-check',
  )
  assert.equal(enq.status, 0, enq.stderr)
  assert.equal(JSON.parse(enq.stdout).priority, 'critical')
  const bad = run(
    'enqueue',
    '--branch',
    'agents/bad',
    '--sha',
    sha(8),
    '--priority',
    'urgent',
    '--skip-check',
  )
  assert.equal(bad.status, 1)
  assert.match(bad.stderr, /priority must be one of critical\|high\|normal\|low \(got 'urgent'\)/)
  const st = run('status')
  assert.equal(st.status, 0, st.stderr)
  const entries = JSON.parse(st.stdout).entries as Claim[]
  assert.deepEqual(
    entries.map(e => [e.branch, e.priority]),
    [['agents/hot', 'critical']],
  )
  assert.match(st.stderr, /^agents\/hot state=queued sha=aaaaaaaaaaaa priority=critical$/m)
})

test('a held ticket is never claimed until the branch it waits on lands (or the hold is released)', t => {
  const { file, enqueue, dequeue } = queueFile(t)
  enqueue('agents/held', 0, 'critical')
  enqueue('agents/other', 1)
  q.setHold('agents/held', 'agents/p0-fix', 'race fix first', file)
  assert.deepEqual(dequeue(), ['agents/other'], 'the held ticket is skipped even as a critical')
  assert.deepEqual(dequeue(), [])
  assert.equal(q.claimableCount(file), 0, 'a held ticket does not count as claimable work')
  enqueue('agents/p0-fix', 2, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/p0-fix'],
    'still held while the awaited branch is only in flight',
  )
  const doc = q.readQueue(file)
  doc.entries.find((e: Claim & { state: string }) => e.branch === 'agents/p0-fix').state = 'landed'
  writeFileSync(file, `${JSON.stringify(doc)}\n`)
  assert.deepEqual(dequeue(), ['agents/held'], 'auto-released once the awaited branch landed')
  enqueue('agents/held2', 3)
  q.setHold('agents/held2', 'agents/never', '', file)
  assert.deepEqual(dequeue(), [])
  q.setHold('agents/held2', null, '', file)
  assert.deepEqual(dequeue(), ['agents/held2'], 'release frees it')
})
