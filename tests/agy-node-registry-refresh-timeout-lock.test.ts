/**
 * A timed-out auto refresh (A) is aborted: its late finish never overwrites a newer refresh (B), and the single-flight
 * lock stays held until A actually settles. Clean twin: A finishing in time writes its own result.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  AGY_REFRESH_LOCK_FILE,
  autoRefreshStaleAgyNodes,
} from '../scripts/lib/agy-node-registry-auto-refresh.mts'
import {
  AGY_NODES_FILE,
  refreshAgyNodes,
  setAgyNodeAccount,
} from '../scripts/lib/agy-node-registry.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const A_AT = new Date('2026-03-01T00:00:00.000Z')
const B_AT = new Date('2026-03-02T00:00:00.000Z')
const offline = { code: 255, stdout: '', stderr: 'ssh: connect timed out' }

function fixture() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-agy-refresh-lock-')))
  roots.push(dir)
  writeFileSync(
    join(dir, AGY_NODES_FILE),
    JSON.stringify({ updatedAt: '2026-01-01T00:00:00.000Z', nodes: [] }),
  )
  const env = {
    KOVO_STATE_DIR: dir,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w0', host: 'w0' }]),
  }
  let release = () => {}
  const gate = new Promise<void>(r => (release = r))
  const slowExec = async () => {
    await gate
    return offline
  }
  const updatedAt = () =>
    (JSON.parse(readFileSync(join(dir, AGY_NODES_FILE), 'utf8')) as { updatedAt: string }).updatedAt
  return { dir, env, release, slowExec, updatedAt }
}

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(r => setImmediate(r))
}

test('a timed-out refresh that finishes after a newer refresh wrote leaves the newer result', async () => {
  const f = fixture()
  const lock = join(f.dir, AGY_REFRESH_LOCK_FILE)
  const a = await autoRefreshStaleAgyNodes({
    env: f.env,
    trigger: 'offline',
    now: () => A_AT,
    execCmd: f.slowExec,
    timeoutMs: 50,
  })
  assert.equal(a.status, 'failed')
  assert.match(a.status === 'failed' ? a.error : '', /timed out after 50ms/)
  assert.ok(existsSync(lock), 'the lock stays held while the timed-out refresh still runs')
  const blocked = await autoRefreshStaleAgyNodes({
    env: f.env,
    trigger: 'offline',
    now: () => A_AT, // same clock as A: the lock is live, not a crashed holder's
    execCmd: async () => offline,
    timeoutMs: 50,
  })
  assert.equal(blocked.status, 'in-flight')

  // B: a newer refresh (operator CLI path) writes while A is still pending.
  await refreshAgyNodes({ env: f.env, now: () => B_AT, execCmd: async () => offline })
  assert.equal(f.updatedAt(), B_AT.toISOString())

  f.release() // A finishes late
  await until(() => !existsSync(lock))
  assert.equal(f.updatedAt(), B_AT.toISOString(), "A's late finish never overwrites B")
})

test('clean twin: a refresh that finishes in time writes its result and releases the lock', async () => {
  const f = fixture()
  f.release()
  const a = await autoRefreshStaleAgyNodes({
    env: f.env,
    trigger: 'offline',
    now: () => A_AT,
    execCmd: f.slowExec,
    timeoutMs: 5_000,
  })
  assert.equal(a.status, 'refreshed')
  assert.equal(f.updatedAt(), A_AT.toISOString())
  assert.equal(existsSync(join(f.dir, AGY_REFRESH_LOCK_FILE)), false)
})

test('an operator account set while a refresh probes survives the refresh write', async () => {
  const f = fixture()
  writeFileSync(
    join(f.dir, AGY_NODES_FILE),
    JSON.stringify({
      updatedAt: '2026-01-01T00:00:00.000Z',
      nodes: [
        { node: 'w0', account: 'acct-old', online: false, updatedAt: '2026-01-01T00:00:00.000Z' },
      ],
    }),
  )
  let probing = false
  const refresh = refreshAgyNodes({
    env: f.env,
    now: () => B_AT,
    execCmd: async () => {
      probing = true
      return f.slowExec()
    },
  })
  await until(() => probing)
  setAgyNodeAccount({ env: f.env, node: 'w0', account: 'acct-new' })
  f.release()
  const records = await refresh
  assert.equal(records.find(r => r.node === 'w0')?.account, 'acct-new')
  const doc = JSON.parse(readFileSync(join(f.dir, AGY_NODES_FILE), 'utf8')) as {
    updatedAt: string
    nodes: { node: string; account: string }[]
  }
  assert.equal(doc.updatedAt, B_AT.toISOString())
  assert.equal(doc.nodes.find(r => r.node === 'w0')?.account, 'acct-new')
})

test('clean twin: a pool-configured agy.account still wins over the registry label at refresh', async () => {
  const f = fixture()
  f.release()
  const env = {
    ...f.env,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w0', host: 'w0', agy: { account: 'acct-pool' } }]),
  }
  writeFileSync(
    join(f.dir, AGY_NODES_FILE),
    JSON.stringify({
      updatedAt: null,
      nodes: [{ node: 'w0', account: 'acct-old', online: false }],
    }),
  )
  const records = await refreshAgyNodes({ env, now: () => B_AT, execCmd: f.slowExec })
  assert.equal(records.find(r => r.node === 'w0')?.account, 'acct-pool')
})

test("a crashed holder's stale lock is reclaimed by an atomic move-aside and leaves no aside file", async () => {
  const f = fixture()
  f.release()
  const lock = join(f.dir, AGY_REFRESH_LOCK_FILE)
  writeFileSync(lock, `${JSON.stringify({ pid: 1, at: A_AT.toISOString(), token: 'crashed' })}\n`)
  const b = await autoRefreshStaleAgyNodes({
    env: f.env,
    trigger: 'offline',
    now: () => B_AT, // a day after the crashed holder's lock: stale for a 5s timeout
    execCmd: f.slowExec,
    timeoutMs: 5_000,
  })
  assert.equal(b.status, 'refreshed')
  assert.equal(f.updatedAt(), B_AT.toISOString())
  assert.equal(existsSync(lock), false, 'the reclaimer releases its own lock')
  assert.deepEqual(
    readdirSync(f.dir).filter(n => n.endsWith('.reclaim')),
    [],
    'the moved-aside stale lock is removed',
  )
})
