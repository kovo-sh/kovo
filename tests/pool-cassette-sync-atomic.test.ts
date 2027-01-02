/**
 * Atomic Proof-GT cassette sync, end to end over a loopback pool (tests/helpers/loopback-pool.ts): the real CLI, the
 * real remote shell, judged from the files alone. Pins the content-addressed swap, reader safety while publishes land, and that a digest mismatch,
 * or a torn transfer never reaches an alias. The readers' side is in tests/pre-enqueue-proof-gt-replay.test.ts.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { gzipSync } from 'node:zlib'
import { loopbackPool } from './helpers/loopback-pool.ts'
import { spawnAsync, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SYNC = join(REPO_ROOT, 'scripts/lib/pool-cassette-sync.mts')
const PULSE = join(REPO_ROOT, 'scripts/lib/pulse-proof-gt-bundle.mts')
const ALIAS = 'latest.jsonl.gz'

const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

/** One read through the alias: the digest of the bytes served, and whether it is the digest the file is named after. */
function readThrough(alias: string): { readonly sha256: string; readonly intact: boolean } {
  const path = realpathSync(alias)
  const sha256 = sha256Hex(readFileSync(path))
  const named = basename(path) === `${sha256.slice(0, 16)}.jsonl.gz`
  return { sha256, intact: named && basename(dirname(path)) === 'bundles' }
}

const bundle = (tag: string): Buffer =>
  gzipSync(`${JSON.stringify({ tag, recordedAt: '2026-01-01T00:00:00.000Z' })}\n`)

function setup(t: TestContext, hosts: readonly string[] = ['w-1']) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cassette-sync-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const pool = loopbackPool(root, hosts)
  /** A coordinator: its own `$HOME` cassette dir. */
  const coordinator = (name: string) => {
    const home = join(root, name)
    const dir = join(home, '.cache/kovo/proof-gt-cassettes')
    mkdirSync(dir, { recursive: true })
    return {
      put(alias: string, bytes: Buffer): string {
        const tmp = join(dir, `${alias}.tmp`)
        writeFileSync(tmp, bytes)
        renameSync(tmp, join(dir, alias))
        return sha256Hex(bytes)
      },
      dir,
      sync: (env: Record<string, string> = {}) =>
        spawnAsync(t, process.execPath, [SYNC], {
          cwd: REPO_ROOT,
          signal: t.signal,
          env: { ...process.env, ...pool.env, HOME: home, ...env },
        }),
    }
  }
  const transfers = () =>
    readFileSync(pool.callsLog, 'utf8')
      .split('\n')
      .filter(l => l.startsWith('rsync ')).length
  return { root, pool, coordinator, transfers }
}

/** The host serves exactly `sha` under `alias`, through an immutable bundle, with nothing half-done left behind. */
function assertServes(dir: string, alias: string, sha: string): void {
  assert.equal(readlinkSync(join(dir, alias)), `bundles/${sha.slice(0, 16)}.jsonl.gz`)
  assert.deepEqual(readThrough(join(dir, alias)), { sha256: sha, intact: true })
  assert.deepEqual(
    readdirSync(dir).filter(n => n.startsWith('.incoming-') || n.startsWith('.swap.')),
    [],
  )
}

test('a sync publishes digest-named bundles behind symlinks, replacing a legacy plain file and its sentinel', async t => {
  const { pool, coordinator, transfers } = setup(t, ['w-1', 'w-2'])
  const c = coordinator('coord')
  const latest = c.put(ALIAS, bundle('latest'))
  // Two aliases of one content share one bundle.
  c.put('micro-live.jsonl.gz', bundle('latest'))
  const dir = pool.dir('w-1')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, ALIAS), 'legacy plain file')
  writeFileSync(join(dir, '.kovo-cassette-sync'), 'legacy sentinel')

  const first = await c.sync()
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stdout, /^SYNC_OK w-1 manifest=[0-9a-f]{16}$/m)
  assert.match(first.stdout, /^SYNC_OK w-2 manifest=[0-9a-f]{16}$/m)
  for (const host of ['w-1', 'w-2']) {
    assertServes(pool.dir(host), ALIAS, latest)
    assertServes(pool.dir(host), 'micro-live.jsonl.gz', latest)
    assert.equal(readdirSync(join(pool.dir(host), 'bundles')).length, 1)
  }
  assert.equal(existsSync(join(dir, '.kovo-cassette-sync')), false)
  const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'))
  assert.deepEqual(
    manifest.bundles.map((b: { alias: string; sha256: string }) => [b.alias, b.sha256]),
    [
      [ALIAS, latest],
      ['micro-live.jsonl.gz', latest],
    ],
  )

  const sent = transfers()
  const again = await c.sync()
  assert.match(again.stdout, /^SYNC_OK w-1 manifest=[0-9a-f]{16} \(unchanged\)$/m)
  assert.equal(transfers(), sent, 'an unchanged set transfers nothing')
})

test('change detection reads content: same size + mtime still syncs, a corrupted host copy is repaired', async t => {
  const { pool, coordinator } = setup(t)
  const c = coordinator('coord')
  const stamp = new Date('2026-01-02T03:04:05Z')
  const put = (text: string) => {
    const sha = c.put(ALIAS, Buffer.from(text))
    utimesSync(join(c.dir, ALIAS), stamp, stamp)
    return sha
  }
  put('AAAA')
  assert.equal((await c.sync()).status, 0)
  const next = put('BBBB')
  assert.match((await c.sync()).stdout, /^SYNC_OK w-1 manifest=[0-9a-f]{16}$/m)
  const dir = pool.dir('w-1')
  assertServes(dir, ALIAS, next)

  const pulse = () =>
    spawnAsync(t, process.execPath, [PULSE], {
      cwd: REPO_ROOT,
      signal: t.signal,
      env: { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir },
    })
  appendFileSync(join(dir, ALIAS), 'bitrot')
  const broken = await pulse()
  assert.equal(broken.status, 1)
  assert.match(broken.stdout, /^proof_gt_bundle: BROKEN .*digest mismatch/)
  assert.equal((await c.sync()).status, 0)
  assertServes(dir, ALIAS, next)

  const dated = c.put(ALIAS, bundle('dated'))
  assert.equal((await c.sync()).status, 0)
  const line = `bundle_sha=${dated.slice(0, 16)} immutable=1 age_hours=`
  assert.match((await pulse()).stdout, new RegExp(`^proof_gt_bundle: ${line}[\\d.]+$`, 'm'))
})

test('fail closed: a transfer that does not match the manifest, or dies, swaps nothing on that host', async t => {
  const { pool, coordinator } = setup(t, ['w-1', 'w-2'])
  const c = coordinator('coord')
  const old = c.put(ALIAS, bundle('old'))
  assert.equal((await c.sync()).status, 0)
  const next = c.put(ALIAS, bundle('next'))

  const torn = await c.sync({ SHIM_RSYNC_TRUNCATE: '1' })
  assert.equal(torn.status, 1)
  assert.match(torn.stdout, /^SYNC_FAIL w-1 step=publish exit=65$/m)
  assert.match(torn.stderr, /manifest mismatch: .* is not sha256=/)
  assertServes(pool.dir('w-1'), ALIAS, old)

  const died = await c.sync({ SHIM_RSYNC_DIE: 'w-1' })
  assert.equal(died.status, 1)
  assert.match(died.stdout, /^SYNC_FAIL w-1 step=rsync exit=12$/m)
  assertServes(pool.dir('w-1'), ALIAS, old)
  assertServes(pool.dir('w-2'), ALIAS, next)

  assert.equal((await c.sync()).status, 0)
  assertServes(pool.dir('w-1'), ALIAS, next)
})

test('an exit 0 without the published manifest id is a failure, not a sync', async t => {
  const { root, coordinator } = setup(t)
  const c = coordinator('coord')
  c.put(ALIAS, bundle('a'))
  const mute = join(root, 'mute-ssh')
  writeFileSync(mute, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  mkdirSync(join(root, 'hosts/w-1/.cache/kovo/proof-gt-cassettes'), { recursive: true })
  const r = await c.sync({ KOVO_SSH_BIN: mute })
  assert.equal(r.status, 1)
  assert.match(r.stdout, /^SYNC_FAIL w-1 step=publish exit=unconfirmed$/m)
})

test('concurrent readers only ever see a whole generation while two coordinators publish', async t => {
  const { pool, coordinator } = setup(t)
  const a = coordinator('coord-a')
  const b = coordinator('coord-b')
  const shas = [a.put(ALIAS, bundle('a')), b.put(ALIAS, bundle('b'))]
  assert.equal((await a.sync()).status, 0)
  const alias = join(pool.dir('w-1'), ALIAS)
  let publishing = true
  const reads = new Set<string>()
  const reader = (async () => {
    while (publishing) {
      const seen = readThrough(alias)
      assert.ok(seen.intact, `torn or unnamed read: ${seen.sha256}`)
      reads.add(seen.sha256)
      await new Promise(setImmediate)
    }
  })()
  try {
    for (let round = 0; round < 3; round++) {
      const both = await Promise.all([a.sync(), b.sync()])
      for (const r of both) assert.equal(r.status, 0, r.stdout + r.stderr)
    }
  } finally {
    publishing = false
    await reader
  }
  assert.deepEqual([...reads].sort(), shas.sort())
  // Alias and manifest come from the same publish: the lock never interleaves two.
  const manifest = JSON.parse(readFileSync(join(pool.dir('w-1'), 'manifest.json'), 'utf8'))
  assertServes(pool.dir('w-1'), ALIAS, manifest.bundles[0].sha256)
})

test('a publish waits for the host lock before it swaps anything', async t => {
  const { root, pool, coordinator } = setup(t)
  const c = coordinator('coord')
  const old = c.put(ALIAS, bundle('old'))
  assert.equal((await c.sync()).status, 0)
  const next = c.put(ALIAS, bundle('next'))
  const dir = pool.dir('w-1')
  const until = async (done: () => boolean) => {
    while (!done()) {
      t.signal.throwIfAborted()
      await delay(5)
    }
  }
  const held = join(root, 'held')
  const release = join(root, 'release')
  const wait = `while [ ! -e '${release}' ] && ${THE_TEST_RUNS}; do sleep 0.02; done`
  const hold = `exec 9>.kovo-cassette-sync.lock; flock 9; : > '${held}'; ${wait}`
  const holder = spawnAsync(t, 'sh', ['-c', hold], { cwd: dir, signal: t.signal })
  await until(() => existsSync(held))
  const syncing = c.sync()
  // Bytes staged: only the lock is left between this publish and the swap.
  await until(() => readdirSync(dir).some(n => n.startsWith('.incoming-')))
  await delay(200)
  assert.equal(readThrough(join(dir, ALIAS)).sha256, old)
  writeFileSync(release, '')
  assert.equal((await holder).status, 0)
  assert.equal((await syncing).status, 0)
  assertServes(dir, ALIAS, next)
})

test('the previous two generations outlive a swap, older ones are pruned', async t => {
  const { pool, coordinator } = setup(t)
  const c = coordinator('coord')
  const shas: string[] = []
  for (const tag of ['g0', 'g1', 'g2', 'g3']) {
    shas.push(c.put(ALIAS, bundle(tag)))
    assert.equal((await c.sync()).status, 0)
  }
  assert.deepEqual(
    readdirSync(join(pool.dir('w-1'), 'bundles')).sort(),
    shas
      .slice(1)
      .map(s => `${s.slice(0, 16)}.jsonl.gz`)
      .sort(),
  )
})

test('a producer-managed local alias (symlink) syncs its target; an unusable file name is refused (exit 2)', async t => {
  const { pool, coordinator, root } = setup(t)
  const c = coordinator('coord')
  const bytes = bundle('linked')
  const sha = sha256Hex(bytes)
  mkdirSync(join(c.dir, 'bundles'))
  const name = `${sha.slice(0, 16)}.jsonl.gz`
  writeFileSync(join(c.dir, 'bundles', name), bytes)
  symlinkSync(`bundles/${name}`, join(c.dir, ALIAS))
  assert.equal((await c.sync()).status, 0)
  assertServes(pool.dir('w-1'), ALIAS, sha)
  assert.ok(statSync(join(pool.dir('w-1'), 'bundles', name)).isFile())

  const odd = join(root, 'x$(id).jsonl.gz')
  writeFileSync(odd, bytes)
  const r = await spawnAsync(t, process.execPath, [SYNC, odd], {
    cwd: REPO_ROOT,
    signal: t.signal,
    env: { ...process.env, ...pool.env },
  })
  assert.equal(r.status, 2)
  assert.match(r.stderr, /not a \.jsonl\[\.gz\] cassette bundle name/)
})
