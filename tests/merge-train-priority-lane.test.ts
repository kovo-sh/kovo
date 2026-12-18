/**
 * scripts/lib/merge-train-queue.mjs priority lane: ready criticals are claimed first as one batch (up to the
 * normal-lane cap; a spare slot carries the oldest normal/high ticket as the rider, NORMAL-LANE-STARVE: a, and the
 * remaining spare slots the oldest normals, E2L-NORMAL-STARVE a), critical and normal batches round-robin, illegal priorities throw, re-enqueue keeps the priority, and the real CLI
 * round-trips `--priority critical`. Hermetic: temp queue file (temp git repos for the train-tooling admission cases), no gate.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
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
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-prio-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let tick = 0
  const file = join(dir, 'merge-train-queue.json')
  const now = () => new Date(Date.UTC(2026, 11, 9, 0, 0, tick++)).toISOString()
  const enqueue = (branch: string, i: number, priority?: string) =>
    q.enqueueBranch({ branch, sha: sha(i), priority, criticalReason: 'merge-infra' }, { file, now })
  const dequeue = (max = Infinity): string[] =>
    (q.dequeueReadyBatch({ file, soloSlots: 4, max }) as Claim[]).map(c => c.branch).sort()
  return { dir, file, enqueue, dequeue }
}

test('a critical ticket enqueued after 10 normals leads a batch whose spare slots fill with the oldest normals', t => {
  const { enqueue, dequeue } = queueFile(t)
  for (let i = 0; i < 10; i++) enqueue(`agents/n${i}`, i)
  enqueue('agents/crit', 99, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/crit', ...Array.from({ length: 7 }, (_, i) => `agents/n${i}`)],
    'adaptive N starts at 8 (ceiling 2 x 4 solo slots): the critical, then the 7 oldest normals',
  )
  assert.deepEqual(dequeue(), ['agents/n7', 'agents/n8', 'agents/n9'])
  assert.deepEqual(dequeue(), [])
})

test('a waiting true critical always takes the next batch; normals follow once no critical waits', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/n0', 0)
  enqueue('agents/c0', 1, 'critical')
  enqueue('agents/n1', 2)
  enqueue('agents/c1', 3, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/c0', 'agents/c1', 'agents/n0', 'agents/n1'],
    'the oldest normal rides; the next fills a spare slot',
  )
  enqueue('agents/c2', 4, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/c2'],
    'rotation never hands a waiting true P0 turn to a lower lane',
  )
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

test('five ready criticals with max=4 claim the oldest four, then the fifth with the normal rider', t => {
  const { enqueue, dequeue } = queueFile(t)
  for (let i = 0; i < 5; i++) enqueue(`agents/c${i}`, i, 'critical')
  enqueue('agents/n0', 9)
  assert.deepEqual(
    dequeue(4),
    ['agents/c0', 'agents/c1', 'agents/c2', 'agents/c3'],
    'no slot for a rider',
  )
  assert.deepEqual(dequeue(4), ['agents/c4', 'agents/n0'])
  assert.deepEqual(dequeue(4), [])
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
  assert.deepEqual(r, { waitedMs: 0, queued: 1, feeders: null, targetBatchSize: 4, reason: 'p0' })
})

test('CLI --priority critical round-trips through enqueue and status', t => {
  const { dir } = queueFile(t)
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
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
    '--critical-reason',
    'merge-infra',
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

/** A temp repo whose `main` carries a kernel manifest; each branch commits the given files on top of it. */
function laneRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mtq-tooling-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = seedThisHostTrainRecord(join(root, 'state'))
  const g = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  mkdirSync(repo)
  g('init', '-q', '-b', 'main')
  put(
    'scripts/kernel-manifest.json',
    JSON.stringify({ files: ['src/server/kernel/k.ts', 'tests/kernel-parity-pin.test.ts'] }),
  )
  g('add', '-A')
  g('commit', '-q', '-m', 'base')
  const branch = (name: string, files: readonly string[]) => {
    g('checkout', '-q', '-b', name, 'main')
    for (const f of files) put(f, `// ${name}\n`)
    g('add', '-A')
    g('commit', '-q', '-m', name)
    g('checkout', '-q', 'main')
  }
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const enqueueCritical = (name: string) => {
    const r = spawnSync(
      process.execPath,
      [LIB, 'enqueue', '--branch', name, '--repo', repo, '--priority', 'critical', '--skip-check'],
      { cwd: repo, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    return { ticket: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}'), stderr: r.stderr }
  }
  return { branch, enqueueCritical }
}

test('a diff wholly inside the merge-train tooling set is admitted critical (train_tooling)', t => {
  const { branch, enqueueCritical } = laneRepo(t)
  branch('agents/fix-impact', ['scripts/lib/test-impact.ts', 'tests/impact-routing.test.ts'])
  const { ticket, stderr } = enqueueCritical('agents/fix-impact')
  assert.equal(ticket.priority, 'critical')
  assert.deepEqual(ticket.laneAdmission.via, { kind: 'train_tooling' })
  assert.match(
    stderr,
    /PRIORITY_ADMITTED branch=agents\/fix-impact to=critical reason=train_tooling/,
  )
})

test('a tooling diff that also touches src/server/ is capped as before', t => {
  const { branch, enqueueCritical } = laneRepo(t)
  branch('agents/fix-mixed', ['scripts/lib/test-impact.ts', 'src/server/x.ts'])
  const { ticket, stderr } = enqueueCritical('agents/fix-mixed')
  assert.equal(ticket.priority, 'high')
  assert.equal(ticket.laneAdmission.reason, 'not_fix_forward')
  assert.match(stderr, /PRIORITY_CAPPED branch=agents\/fix-mixed from=critical to=high/)
})

test('a tooling diff that touches a kernel-manifest file is capped as before', t => {
  const { branch, enqueueCritical } = laneRepo(t)
  branch('agents/fix-kern', ['scripts/lib/test-impact.ts', 'tests/kernel-parity-pin.test.ts'])
  const { ticket } = enqueueCritical('agents/fix-kern')
  assert.equal(ticket.priority, 'high')
  assert.equal(ticket.laneAdmission.kind, 'capped')
  assert.equal(ticket.nonKernel, false)
})

test('a tests-only diff is no train fix: capped', t => {
  const { branch, enqueueCritical } = laneRepo(t)
  branch('agents/tests-only', ['tests/a.test.ts'])
  assert.equal(enqueueCritical('agents/tests-only').ticket.priority, 'high')
})

// RETRO-VELOCITY-FIXES b: inside the critical lane, admission class first (main_red, operator, then train_tooling /
// open_p0), then age; a legacy critical entry with no stored admission counts as open_p0.
const prio = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-priority.mts')).href
)
type Via = 'open_p0' | 'main_red' | 'operator' | 'train_tooling' | 'legacy'
const VIA: Record<Exclude<Via, 'legacy'>, Record<string, string>> = {
  open_p0: { kind: 'open_p0', id: 'PMR-1' },
  main_red: { kind: 'main_red' },
  operator: { kind: 'operator', reason: 'p0' },
  train_tooling: { kind: 'train_tooling' },
}
const admission = (via: Exclude<Via, 'legacy'>) => ({
  kind: 'critical',
  priority: 'critical',
  from: 'critical',
  via: VIA[via],
})
const critTicket = (branch: string, i: number, via: Via) => ({
  branch,
  sha: sha(i),
  priority: 'critical',
  enqueuedAt: new Date(Date.UTC(2026, 11, 9, 0, 0, i)).toISOString(),
  ...(via === 'legacy' ? {} : { laneAdmission: admission(via) }),
})
const pick = (ready: readonly ReturnType<typeof critTicket>[], max: number): string[] =>
  prio
    .selectPriorityBatch(ready, null, max, { boostMs: 0, nowMs: Number.NaN }, null)
    .picked.map((e: { branch: string }) => e.branch)

test('a newer operator critical ticket is picked before 10 older open_p0 tickets', () => {
  const ready = [
    ...Array.from({ length: 10 }, (_, i) =>
      critTicket(`agents/fix-p${i}`, i, i % 2 ? 'legacy' : 'open_p0'),
    ),
    critTicket('agents/sdk-v2', 20, 'operator'),
  ]
  assert.deepEqual(pick(ready, 1), ['agents/sdk-v2'])
  assert.deepEqual(
    pick(ready, 3),
    ['agents/sdk-v2', 'agents/fix-p0', 'agents/fix-p1'],
    'the campaign slot counts against max; open_p0 and legacy tickets follow oldest first',
  )
})

test('main_red beats operator; with batch max 1 the order is main_red, operator, open_p0', () => {
  const ready = [
    critTicket('agents/p0-old', 0, 'open_p0'),
    critTicket('agents/campaign', 1, 'operator'),
    critTicket('agents/tooling', 2, 'train_tooling'),
    critTicket('agents/red-fix', 3, 'main_red'),
  ]
  assert.deepEqual(pick(ready, 4), [
    'agents/red-fix',
    'agents/campaign',
    'agents/p0-old',
    'agents/tooling',
  ])
  const order: string[] = []
  let left = ready
  while (left.length) {
    const [next] = pick(left, 1)
    order.push(next)
    left = left.filter(e => e.branch !== next)
  }
  assert.deepEqual(order, ['agents/red-fix', 'agents/campaign', 'agents/p0-old', 'agents/tooling'])
})

test('the real queue claims a newer operator ticket ahead of older open_p0 fix-forwards', t => {
  const { file, enqueue, dequeue } = queueFile(t)
  for (let i = 0; i < 10; i++) enqueue(`agents/p0-${i}`, i, 'critical')
  enqueue('agents/sdk-v2', 50, 'critical') // operator: --critical-reason merge-infra
  const doc = q.readQueue(file)
  for (const e of doc.entries as { branch: string; laneAdmission: unknown }[])
    if (e.branch !== 'agents/sdk-v2') e.laneAdmission = admission('open_p0')
  writeFileSync(file, `${JSON.stringify(doc)}\n`)
  assert.deepEqual(dequeue(1), ['agents/sdk-v2'])
  assert.deepEqual(dequeue(1), ['agents/p0-0'])
})
