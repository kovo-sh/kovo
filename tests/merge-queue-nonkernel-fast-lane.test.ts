/**
 * scripts/lib/merge-train-queue.mjs non-kernel fast lane (THROUGHPUT-5X-C): inside the chosen lane, ready non-kernel
 * tickets are claimed ahead of normal-priority kernel tickets; after two such sweeps the starvation guard makes the
 * next claim lead with the kernel tickets (counter reset); a kernel ticket enqueued `critical` is never delayed; and the
 * real CLI classifies tickets with `isNonKernelBranch` against a loopback git repo. Hermetic: temp queue + temp repo.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
const prio = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-priority.mts')).href
)

interface Claim {
  readonly branch: string
  readonly nonKernel: boolean
}

const sha = (i: number) => i.toString(16).padStart(40, 'a')

function queueFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-fastlane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let tick = 0
  const file = join(dir, 'merge-train-queue.json')
  const now = () => new Date(Date.UTC(2026, 11, 13, 0, 0, tick++)).toISOString()
  const enqueue = (branch: string, i: number, nonKernel: boolean, priority?: string) =>
    q.enqueueBranch(
      { branch, sha: sha(i), nonKernel, priority, criticalReason: 'merge-infra' },
      { file, now },
    )
  const dequeue = (max = Infinity): string[] =>
    (q.dequeueReadyBatch({ file, soloSlots: 4, max }) as Claim[]).map(c => c.branch).sort()
  const sweeps = (): unknown => JSON.parse(readFileSync(file, 'utf8')).consecutiveNonKernelSweeps
  return { dir, file, now, enqueue, dequeue, sweeps }
}

test('non-kernel tickets coalesce ahead of normal kernel tickets on sweeps 1 and 2; sweep 3 claims the kernel', t => {
  const { enqueue, dequeue, sweeps } = queueFile(t)
  enqueue('agents/k0', 0, false) // oldest: a plain lane order would claim it first
  enqueue('agents/n0', 1, true)
  enqueue('agents/n1', 2, true)
  assert.deepEqual(dequeue(), ['agents/n0', 'agents/n1'], 'sweep 1: the disjoint non-kernel batch')
  assert.equal(sweeps(), 1)
  enqueue('agents/n2', 3, true)
  assert.deepEqual(dequeue(), ['agents/n2'], 'sweep 2: still the fast lane')
  assert.equal(sweeps(), 2)
  enqueue('agents/n3', 4, true)
  enqueue('agents/k1', 5, false)
  assert.deepEqual(
    dequeue(1),
    ['agents/k0'],
    'sweep 3: starvation guard leads with the kernel tickets',
  )
  assert.equal(sweeps(), 0, 'a claim with a kernel ticket resets the counter')
  assert.deepEqual(dequeue(1), ['agents/n3'], 'counter reset: the fast lane resumes')
  assert.equal(sweeps(), 1)
})

test('the forced kernel sweep claims the kernel tickets alone; the non-kernel ones take the next claim', t => {
  const { enqueue, dequeue, sweeps } = queueFile(t)
  enqueue('agents/k0', 0, false)
  enqueue('agents/n0', 1, true)
  assert.deepEqual(dequeue(), ['agents/n0'])
  enqueue('agents/n1', 2, true)
  assert.deepEqual(dequeue(), ['agents/n1'])
  enqueue('agents/k1', 3, false)
  enqueue('agents/n2', 4, true)
  assert.deepEqual(dequeue(), ['agents/k0', 'agents/k1'])
  assert.equal(sweeps(), 0)
  assert.deepEqual(dequeue(), ['agents/n2'])
})

test('a critical kernel ticket is never delayed behind non-kernel fast-lane sweeps', t => {
  const { enqueue, dequeue, sweeps } = queueFile(t)
  enqueue('agents/n0', 0, true, 'critical')
  enqueue('agents/n1', 1, true)
  enqueue('agents/kcrit', 2, false, 'critical')
  assert.deepEqual(
    dequeue(1),
    ['agents/n0'],
    'oldest critical first: plain lane order, no fast-lane reordering',
  )
  enqueue('agents/n2', 3, true, 'critical')
  assert.deepEqual(
    dequeue(1),
    ['agents/kcrit'],
    'the waiting critical kernel ticket is claimed before newer criticals',
  )
  assert.equal(sweeps(), 0)
  assert.deepEqual(
    dequeue(),
    ['agents/n1', 'agents/n2'],
    'the last critical carries the oldest normal as its rider (NORMAL-LANE-STARVE: a)',
  )
  assert.deepEqual(dequeue(), [])
})

test('a critical kernel ticket outranks a normal non-kernel fast lane on its first sweep', t => {
  const { enqueue, dequeue } = queueFile(t)
  enqueue('agents/n0', 0, true)
  enqueue('agents/n1', 1, true)
  enqueue('agents/kcrit', 2, false, 'critical')
  assert.deepEqual(
    dequeue(),
    ['agents/kcrit', 'agents/n0'],
    'the critical leads; the oldest normal rides',
  )
  assert.deepEqual(dequeue(), ['agents/n1'])
})

test('only kernel tickets (or legacy unclassified ones) keep plain oldest-first order and never count a sweep', t => {
  const { file, now, enqueue, dequeue, sweeps } = queueFile(t)
  enqueue('agents/n0', 0, true)
  assert.deepEqual(dequeue(), ['agents/n0'])
  assert.equal(sweeps(), 0, 'no kernel ticket was passed over')
  q.enqueueBranch({ branch: 'agents/legacy', sha: sha(9) }, { file, now })
  assert.equal((JSON.parse(readFileSync(file, 'utf8')).entries as Claim[]).at(-1)?.nonKernel, false)
  assert.throws(
    () => q.enqueueBranch({ branch: 'agents/x', sha: sha(8), nonKernel: 'yes' }, { file }),
    /nonKernel/,
  )
  enqueue('agents/n1', 1, true)
  assert.deepEqual(dequeue(1), ['agents/n1'], 'an unclassified ticket counts as kernel and waits')
  assert.equal(sweeps(), 1)
})

test('queueNonKernelSweeps rejects a corrupt counter (fail closed) and formatClaimLine reports it', () => {
  assert.equal(prio.queueNonKernelSweeps({}), 0)
  assert.equal(prio.queueNonKernelSweeps({ consecutiveNonKernelSweeps: 2 }), 2)
  assert.throws(() => prio.queueNonKernelSweeps({ consecutiveNonKernelSweeps: -1 }), /illegal/)
  assert.throws(() => prio.queueNonKernelSweeps({ consecutiveNonKernelSweeps: '1' }), /illegal/)
  const claimed = [{ branch: 'agents/n0', sha: sha(1), nonKernel: true }]
  const sel = { kind: 'priority', lane: 'normal', picked: claimed, piggybacked: [] }
  const line = prio.formatClaimLine(claimed, sel, 2)
  assert.equal(line, 'claimed agents/n0@aaaaaaaaaaaa non_kernel_sweeps=2')
})

test('CLI enqueue classifies tickets with isNonKernelBranch against a real git repo', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-fastlane-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'qa@example.invalid')
  git('config', 'user.name', 'qa')
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src/k.ts'] }),
  )
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const branch = (name: string, path: string) => {
    git('checkout', '-qb', name, 'main')
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), `${name}\n`)
    git('add', '-A')
    git('commit', '-qm', name)
  }
  branch('agents/docs', 'docs/a.md')
  branch('agents/kern', 'src/k.ts')
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(join(dir, 'state')) }
  const enqueue = (b: string) => {
    const r = spawnSync(
      process.execPath,
      [LIB, 'enqueue', '--repo', repo, '--branch', b, '--skip-check'],
      {
        cwd: dir,
        env,
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as Claim
  }
  assert.equal(enqueue('agents/docs').nonKernel, true)
  assert.equal(enqueue('agents/kern').nonKernel, false)
})
