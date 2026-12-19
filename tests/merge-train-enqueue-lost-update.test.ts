/**
 * QA bug hunt 5f6f7f95e: `enqueueBranch` must run its whole read-modify-write of the queue under the ONE queue
 * flock (`withQueue`), so two enqueues racing from separate processes never lose each other's facts. Real
 * processes: the test holds the queue lock, starts two enqueuer children, waits until BOTH sit blocked in
 * flock(1) (so a read outside the lock would already have happened), then releases. A lost update would keep only
 * the second writer's view. Zero LLM / network (<5s).
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_URL = pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href
const q = (await import(QUEUE_URL)) as Rec

const roots: string[] = []
after(() => {
  roots.forEach(r => rmSync(r, { recursive: true, force: true }))
})
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-enqueue-lost-update-'))
  roots.push(root)
  const env = { ...process.env, KOVO_STATE_DIR: root, KOVO_GATE_STATE_DIR: root }
  return { root, env, file: join(root, 'merge-train-queue.json') }
}

/** One real enqueuer process: prints `ready`, then runs `enqueueBranch(ticket, { file })` and prints the result. */
function enqueuer(t: TestContext, file: string, env: NodeJS.ProcessEnv, ticket: Rec) {
  const src =
    `const q = await import(${JSON.stringify(QUEUE_URL)});` +
    `process.stdout.write('ready\\n');` +
    `const r = q.enqueueBranch(${JSON.stringify(ticket)}, { file: ${JSON.stringify(file)} });` +
    `process.stdout.write(JSON.stringify(r) + '\\n');`
  const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', src], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  let err = ''
  child.stdout!.on('data', c => (out += c))
  child.stderr!.on('data', c => (err += c))
  const done = new Promise<{ code: number | null; out: string; err: string }>(res =>
    child.on('close', code => res({ code, out, err })),
  )
  return { child, ready: () => out.startsWith('ready'), done }
}

/** True once `pid` has a live flock(1) child, i.e. it is blocked waiting for the queue lock. */
const blockedInFlock = (pid: number) =>
  spawnSync('ps', ['-o', 'comm=', '--ppid', String(pid)], { encoding: 'utf8' })
    .stdout.split('\n')
    .some(l => l.trim() === 'flock')

async function until(cond: () => boolean, what: string, ms = 4_000) {
  const end = Date.now() + ms
  while (!cond()) {
    if (Date.now() > end) assert.fail(`timed out waiting for ${what}`)
    await delay(5)
  }
}

/** Runs two enqueues that both start (and would read) while the test holds the lock, then lets them race. */
async function interleave(t: TestContext, f: ReturnType<typeof fixture>, a: Rec, b: Rec) {
  const lock = q.acquireQueueLock(`${f.file}.lock`, 0)
  assert.ok(lock, 'the test holds the queue lock')
  const one = enqueuer(t, f.file, f.env, a)
  const two = enqueuer(t, f.file, f.env, b)
  try {
    await until(() => one.ready() && two.ready(), 'both enqueuers to start')
    await until(
      () => blockedInFlock(one.child.pid!) && blockedInFlock(two.child.pid!),
      'both enqueuers to block on the queue flock',
    )
  } finally {
    lock.release()
  }
  for (const r of await Promise.all([one.done, two.done])) assert.equal(r.code, 0, r.err)
  return q.readQueue(f.file).entries as Rec[]
}

describe('enqueueBranch read-modify-write runs under the queue lock', () => {
  it('two concurrent enqueues of different branches both survive', async t => {
    const f = fixture()
    const entries = await interleave(
      t,
      f,
      { branch: 'agents/one', sha: SHA_A, stream: 'one', lease: ['docs/**'] },
      { branch: 'agents/two', sha: SHA_B, stream: 'two', priority: 'high' },
    )
    const one = entries.find(e => e.branch === 'agents/one')
    const two = entries.find(e => e.branch === 'agents/two')
    assert.equal(entries.length, 2, JSON.stringify(entries))
    assert.deepEqual(one?.lease, { globs: ['docs/**'], allowLedgers: true })
    assert.equal(two?.priority, 'high')
  })

  it('two concurrent same-head enqueues of one branch keep both added facts', async t => {
    const f = fixture()
    q.enqueueBranch(
      { branch: 'agents/same', sha: SHA_A, stream: 'same' },
      { file: f.file, env: f.env },
    )
    const entries = await interleave(
      t,
      f,
      { branch: 'agents/same', sha: SHA_A, stream: 'same', preflightVerified: true },
      { branch: 'agents/same', sha: SHA_A, stream: 'same', lease: ['src/**'], allowLedgers: false },
    )
    assert.equal(entries.length, 1, JSON.stringify(entries))
    assert.equal(entries[0].preflightVerified, true, 'the attestation enqueue survived')
    assert.deepEqual(
      entries[0].lease,
      { globs: ['src/**'], allowLedgers: false },
      'the lease enqueue survived',
    )
  })
})
