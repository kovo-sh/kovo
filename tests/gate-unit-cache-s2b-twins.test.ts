/**
 * GATE-CACHE-S2b-1 twins, handshakes and verdict hygiene (each a real traced unit root over a synthetic checkout,
 * `tests/helpers/gate-unit-tracer-fixture.ts`): `process.execve`, Worker handshakes (`eval` Workers taint),
 * first-attempt-only recording, the trace-diff falsifier, and kernel-read blob-equality reuse (GATE-CACHE-KERNEL-READS: a).
 *
 * GATE-CACHE-S2 store guards (`scripts/lib/gate-unit-cache-store.mts`, the `remote-gate-memo.mts` unit transport): the
 * coordinator store, its key custody and dispatch ledger, and a seed / pull round trip. Loopback: the coordinator and
 * each gate "node" are separate dirs, and each node gate is a real traced unit (`runTracedUnit`, the unit tracer
 * preloaded) recording into its own store. The generated sh lines run under a real `sh` in tests/remote-gate-memo.test.ts.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'

import { gateToolchain } from '../scripts/lib/gate-toolchain.mts'
import {
  gateUnitCustodyDir,
  gateUnitRoleOfLane,
  lookupReplica,
  openCoordinatorStore,
  producerOf,
  unitIndexDigest,
} from '../scripts/lib/gate-unit-cache-store.mts'
import { readConsultLatch } from '../scripts/lib/gate-unit-cache-latch.mts'
import {
  openGateUnitSession,
  runTracedUnit,
  type ShadowUnit,
} from '../scripts/lib/gate-unit-cache.mts'
import {
  openRemoteGateUnit,
  REMOTE_GATE_UNIT_MARKER,
  takeRemoteGateUnitLine,
} from '../scripts/lib/remote-gate-memo.mts'
import { entries, PATH, twin, writeUnitTracer } from './helpers/gate-unit-tracer-fixture.ts'
import { commitCheckout, plantLatchedHome, pulledBody } from './helpers/gate-unit-store-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s2b-twins-'))
// Every case below runs under a HOME whose default custody dir is latched: one that inherits it fails on any host.
const latchedHome = plantLatchedHome(scratch)
after(() => {
  latchedHome.restore()
  rmSync(scratch, { recursive: true, force: true })
})

test('isolation: a twin re-hits its own entry although HOME/.config/kovo holds a consult latch', () => {
  // Negative control: an env naming no custody dir reads the planted latch.
  assert.deepEqual(readConsultLatch({}), {
    kind: 'latched',
    reason: 'full_sweep_regression',
    where: latchedHome.latch,
  })
  const t = twin(scratch, 'latched-home-twin', '')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
})

test('process.execve: the taint is on disk before the image is replaced (no exit handshake ever comes)', () => {
  const t = twin(scratch, 'execve', `process.execve('/bin/sh', ['sh', '-c', 'exit 0'])\n`)
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'untraced_child:execve:sh' })
  assert.deepEqual(entries(t), [])
})

test('Worker thread: it answers its own handshakes, so a file only the worker read is an input', () => {
  const t = twin(
    scratch,
    'worker',
    `import { Worker } from 'node:worker_threads'\n` +
      `await new Promise(res => new Worker(new URL('./w.mjs', import.meta.url)).on('exit', res))\n`,
    {
      'w.mjs': `import { readFileSync } from 'node:fs'\nreadFileSync('worker-only.txt')\n`,
      'worker-only.txt': '1',
    },
  )
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  writeFileSync(join(t.root, 'worker-only.txt'), '2')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:worker-only.txt' })
})

test('eval Worker: it never runs the tracer preload, so it is an untraced child', () => {
  const t = twin(
    scratch,
    'evalworker',
    `import { Worker } from 'node:worker_threads'
` + `await new Promise(res => new Worker('0', { eval: true }).on('exit', res))\n`,
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'untraced_child:worker:eval' })
})

test('first attempt only: a retry PASS is logged uncacheable and never recorded', () => {
  const t = twin(
    scratch,
    'retry',
    `import { readFileSync } from 'node:fs'\nreadFileSync('r.txt')\n`,
    {
      'r.txt': 'r',
    },
  )
  const spec = {
    name: 'unit',
    argv: ['unit.mjs'],
    env: { PATH },
    tempRoots: [],
    inputs: [],
    runs: [],
  }
  const cmd = {
    tracer: t.tracer,
    execArgv: [],
    script: 'unit.mjs',
    args: [],
    cwd: t.root,
    env: spec.env,
  }
  for (const attempt of [
    'overlap_flake_retry',
    'contended_timeout_retry',
    'warm_fallback_rerun',
  ] as const) {
    const u = t.session().begin(spec)
    // The runner's re-run of a failed file: the same traced root, finished as that attempt.
    const retried: ShadowUnit = { env: u.env, finish: o => u.finish({ ...o, attempt }) }
    const r = runTracedUnit(retried, cmd)
    assert.equal(r.status, 0, t.lines.join('\n'))
    assert.deepEqual(r.lookup, { would: 'uncacheable', reason: `retry_attempt:${attempt}` })
    assert.deepEqual(existsSync(join(t.cache, 'gate-unit-cache')) ? entries(t) : [], [])
  }
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(entries(t).length, 1)
})

test('trace-diff falsifier: a would-hit run reading what its stored trace lacks logs a divergence', () => {
  // `gate.txt` sits in the unit's own temp root (never an input): flipping it changes what the unit reads.
  const own = join(scratch, 'divergence-own')
  mkdirSync(own, { recursive: true })
  const t = twin(
    scratch,
    'divergence',
    `import { readFileSync } from 'node:fs'\n` +
      `if (readFileSync(${JSON.stringify(join(own, 'gate.txt'))}, 'utf8') === 'yes') readFileSync('extra.txt')\n`,
    { 'extra.txt': 'e' },
  )
  writeFileSync(join(own, 'gate.txt'), 'no')
  assert.deepEqual(t.run({}, [own]), { would: 'miss', reason: 'no_entry' })
  writeFileSync(join(own, 'gate.txt'), 'yes')
  assert.equal(t.run({}, [own]).would, 'hit')
  assert.match(
    t.lines.find(l => l.startsWith('GATE_UNIT_SHADOW_TRACE_DIVERGENCE')) ?? '',
    /^GATE_UNIT_SHADOW_TRACE_DIVERGENCE unit=twin:unit entry=[0-9a-f]{64} read=path:extra\.txt$/,
  )
})

// ---- GATE-CACHE-KERNEL-READS: a (shadow reuse when every traced kernel-manifest blob is byte-identical) ----

const KERNEL_UNIT =
  `import { existsSync, readFileSync } from 'node:fs'\n` +
  `if (existsSync('src/server/core/k.ts')) readFileSync('src/server/core/k.ts')\n`
/** A committed checkout whose unit reads one kernel-manifest member (a clean tracked blob). */
function kernelTwin(name: string) {
  const t = twin(scratch, name, KERNEL_UNIT, {
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: ['src/server/core/k.ts'] }),
    'src/server/core/k.ts': 'export {}\n',
  })
  commitCheckout(t.root)
  return t
}
test('kernel positive twin: a byte-identical committed kernel blob is a shadow would-hit (the unit still runs)', () => {
  const t = kernelTwin('kernel-pos')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(entries(t).length, 1)
  assert.equal(t.run().would, 'hit')
  assert.match(t.lines.at(-1)!, / would=hit reason=entry:[0-9a-f]{12} cpu_ms=\d+ kernel_blob_eq=1$/)
  assert.ok(!t.lines.some(l => l.startsWith('GATE_UNIT_SHADOW_UNSOUND')))
})

test('kernel negative twin: a 1-byte kernel blob change (committed) misses, so the unit runs fresh', () => {
  const t = kernelTwin('kernel-neg')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  writeFileSync(join(t.root, 'src/server/core/k.ts'), 'export {};\n')
  commitCheckout(t.root)
  assert.deepEqual(t.run(), { would: 'miss', reason: 'kernel_blob_changed:src/server/core/k.ts' })
  // A deleted (committed) kernel blob is a miss, never a hit on the stale entry.
  rmSync(join(t.root, 'src/server/core/k.ts'))
  commitCheckout(t.root)
  assert.deepEqual(t.run(), { would: 'miss', reason: 'kernel_blob_changed:src/server/core/k.ts' })
  // An added kernel blob (where the entry recorded it absent) is a miss too.
  writeFileSync(join(t.root, 'src/server/core/k.ts'), 'export {}\n')
  commitCheckout(t.root)
  assert.deepEqual(t.run(), { would: 'miss', reason: 'kernel_blob_changed:src/server/core/k.ts' })
  // Negative control: unchanged since that run's own entry, a would-hit.
  assert.equal(t.run().would, 'hit')
  assert.ok(!t.lines.some(l => l.startsWith('GATE_UNIT_SHADOW_UNSOUND')))
})

test('kernel uncommitted twin: a dirty kernel file has no git blob to pin, so it is fresh bedrock and never cached', () => {
  const t = kernelTwin('kernel-dirty')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  const before = entries(t).length
  writeFileSync(join(t.root, 'src/server/core/k.ts'), 'export {};\n')
  assert.deepEqual(t.run(), { would: 'fresh', reason: 'bedrock:kernel_read:src/server/core/k.ts' })
  assert.equal(entries(t).length, before)
  // Reverting to the committed bytes re-derives the original entry.
  writeFileSync(join(t.root, 'src/server/core/k.ts'), 'export {}\n')
  assert.equal(t.run().would, 'hit')
})

test('kernel latch twin: a latched consult never reuses a byte-identical kernel entry (fresh run)', () => {
  const t = kernelTwin('kernel-latch')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
  const latched = {
    KOVO_GATE_UNIT_CACHE: 'shadow',
    KOVO_CACHE_DIR: t.cache,
    KOVO_DATA_DIR: join(scratch, 'kernel-latch-data'),
    KOVO_GATE_UNIT_CONSULT: 'latched',
  }
  const s = openGateUnitSession({
    lane: 'twin',
    root: t.root,
    jobs: 1,
    env: latched,
    log: () => {},
  })
  assert.ok(s)
  const env = { PATH }
  const unit = s.begin({
    name: 'unit',
    argv: ['unit.mjs'],
    env,
    tempRoots: [],
    inputs: [],
    runs: [],
  })
  const r = runTracedUnit(unit, {
    tracer: t.tracer,
    execArgv: [],
    script: 'unit.mjs',
    args: [],
    cwd: t.root,
    env,
  })
  assert.equal(r.status, 0)
  assert.deepEqual(r.lookup, { would: 'miss', reason: 'consult_latched:coordinator' })
})

// ---- GATE-CACHE-S2 coordinator store and unit transport ----

const storeScratch = join(scratch, 'store')
const repo = join(storeScratch, 'repo')
/** The checkout every node gates (`app-a`): the unit tracer (type-stripped once), the unit, its fixture. */
const tracer = writeUnitTracer(join(repo, 'scripts', 'lib'))
const { sha, tree } = commitCheckout(repo, {
  'unit.mjs': `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`,
  'fixture.json': '{"a":1}',
})
const toolchain = gateToolchain(repo)

let n = 0
/** A fresh coordinator: its own data (custody) and cache (store) dirs, outside `repo`. */
function coordinator() {
  const dir = join(storeScratch, `coord-${n++}`)
  const env = {
    KOVO_GATE_UNIT_CACHE: 'enforce',
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_CACHE_DIR: join(dir, 'cache'),
  }
  const lines: string[] = []
  const store = openCoordinatorStore({ env, repoDir: repo, log: l => lines.push(l) })
  return { env, lines, store }
}

const hex = (c: string) => c.repeat(64)
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
/** A node PASS body as a dispatched gate on `repo` @ `sha` records it. */
const body = (producer: Record<string, unknown>, over: Record<string, unknown> = {}) =>
  pulledBody(repo, sha, producer, over)
const harness = (JSON.parse(body({ kind: 'local' })) as { harness: { digest: string } }).harness
  .digest
const nonceOf = (seedLines: readonly string[]) =>
  seedLines.find(l => l.startsWith('GATE_UNIT_NONCE='))!.slice("GATE_UNIT_NONCE='".length, -1)
const framed = (nonce: string, json: string) =>
  `${REMOTE_GATE_UNIT_MARKER}${nonce}:${Buffer.from(json).toString('base64')}`
const merge = (runId: string) => ({ kind: 'dispatched', runId, role: 'merge' })
const records = (root: string) =>
  existsSync(root)
    ? readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(f =>
        /\/[0-9a-f]{64}\.json$/.test(f),
      )
    : []

test('forged MAC: a tampered record is rejected (reason=mac), a corrupt one is unreadable; neither is seeded', () => {
  const c = coordinator()
  c.store.recordDispatch('run-1', 'merge')
  assert.equal(c.store.admit(body(merge('run-1')), sha), 'installed')
  const [rec] = records(c.store.root)
  assert.ok(rec)
  const path = join(c.store.root, rec)
  const signed = readFileSync(path, 'utf8')
  assert.equal(c.store.seedRecords().length, 1)

  writeFileSync(path, signed.replace('"cpuMs":7', '"cpuMs":8'))
  assert.deepEqual(c.store.seedRecords(), [])
  assert.match(c.lines.at(-1)!, /^GATE_UNIT_REJECT reason=mac entry=\S+\.json$/)

  writeFileSync(path, signed.replace(/"mac":"[0-9a-f]{64}"/, `"mac":"${hex('0')}"`))
  assert.deepEqual(c.store.seedRecords(), [])
  assert.match(c.lines.at(-1)!, /^GATE_UNIT_REJECT reason=mac /)

  writeFileSync(path, signed.slice(0, 20))
  assert.deepEqual(c.store.seedRecords(), [])
  assert.match(c.lines.at(-1)!, /^GATE_UNIT_REJECT reason=unreadable /)

  // A signed record moved under another index is not that index's entry.
  writeFileSync(path, signed)
  const moved = join(c.store.root, hex('c'), rec.split('/')[1]!)
  mkdirSync(dirname(moved))
  writeFileSync(moved, signed)
  assert.equal(c.store.seedRecords().length, 1)
  assert.match(c.lines.at(-1)!, /^GATE_UNIT_REJECT reason=misfiled /)
})

test('foreign runId: only a dispatch-ledger run under its ledger role is admitted (fail closed)', () => {
  const c = coordinator()
  c.store.recordDispatch('run-2', 'pre-enqueue')
  assert.equal(c.store.admit(body(merge('run-foreign')), sha), 'producer')
  assert.match(
    c.lines.at(-1)!,
    /^GATE_UNIT_REJECT reason=producer entry=pull run=run-foreign role=merge ledger=absent$/,
  )
  assert.equal(
    c.store.admit(body(merge('run-2')), sha),
    'producer',
    'claimed role differs from the ledger role',
  )
  assert.equal(c.store.admit(body({ kind: 'local' }), sha), 'producer')
  assert.equal(c.store.admit(body(merge('run-2'), { v: 'gate-unit-v1' }), sha), 'unrecognized')
  assert.equal(c.store.admit('{"v":', sha), 'unreadable')
  assert.deepEqual(records(c.store.root), [])
  assert.equal(
    c.store.admit(body({ kind: 'dispatched', runId: 'run-2', role: 'pre-enqueue' }), sha),
    'installed',
  )
  assert.equal(records(c.store.root).length, 1)
  // The stderr hook: only a line carrying the run's nonce is an entry; a bare marker line is a spoof.
  const nonce = 'ab'.repeat(16)
  const json = body(merge('nope'))
  assert.deepEqual(takeRemoteGateUnitLine(framed(nonce, json), nonce), { kind: 'entry', json })
  assert.deepEqual(takeRemoteGateUnitLine(`${REMOTE_GATE_UNIT_MARKER}${json}`, nonce), {
    kind: 'spoofed',
  })
  assert.deepEqual(takeRemoteGateUnitLine('worker-gate: PASS', nonce), { kind: 'other' })
})

test('key custody: mode 0600 outside the repo; a widened key or a key dir inside the repo fails closed', () => {
  const c = coordinator()
  const key = join(gateUnitCustodyDir(c.env), 'hmac.key')
  assert.equal(statSync(key).mode & 0o777, 0o600)
  assert.equal(statSync(dirname(key)).mode & 0o077, 0)
  assert.ok(!c.store.root.startsWith(dirname(key)))
  chmodSync(key, 0o644)
  assert.throws(
    () => openCoordinatorStore({ env: c.env, repoDir: repo, log: () => {} }),
    /must be 0600/,
  )
  const inside = {
    KOVO_GATE_UNIT_CACHE: 'enforce',
    KOVO_DATA_DIR: join(repo, '.data'),
    KOVO_CACHE_DIR: join(storeScratch, 'x'),
  }
  assert.throws(
    () => openCoordinatorStore({ env: inside, repoDir: repo, log: () => {} }),
    /inside the repo/,
  )
  const lines: string[] = []
  const unit = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-3',
    repoDir: repo,
    targetSha: sha,
    env: inside,
    log: l => lines.push(l),
  })
  assert.equal(unit, null)
  assert.match(
    lines[0]!,
    /^GATE_UNIT_STORE_UNAVAILABLE role=merge run=run-3 error=.*inside the repo/,
  )
  assert.throws(() => producerOf({ KOVO_GATE_UNIT_PRODUCER: 'merge:bad id' }), /<role>:<runId>/)
  assert.deepEqual(producerOf({}), { kind: 'local' })
  assert.equal(gateUnitRoleOfLane('landing'), 'merge')
  assert.equal(gateUnitRoleOfLane('advisory'), 'pre-enqueue')
})

test('toolchain skew: a replica recorded under another node reports miss reason=toolchain:node', () => {
  const dir = join(storeScratch, 'replica', hex('b'))
  mkdirSync(dir, { recursive: true })
  const skewed = JSON.parse(body(merge('run-4'), { toolchain: { ...toolchain, node: 'v0.0.0' } }))
  writeFileSync(join(dir, `${hex('d')}.json`), JSON.stringify({ body: skewed, mac: hex('e') }))
  const lines: string[] = []
  const want = { unit: 'test:tests/a.test.ts', key: hex('a'), toolchain, harness }
  assert.deepEqual(
    lookupReplica(dir, want, l => lines.push(l)),
    { kind: 'skew', reason: 'toolchain:node' },
  )
  assert.deepEqual(lines, ['GATE_UNIT miss unit=test:tests/a.test.ts reason=toolchain:node'])
  const fresh = JSON.parse(body(merge('run-4')))
  writeFileSync(join(dir, `${hex('f')}.json`), JSON.stringify({ body: fresh, mac: hex('e') }))
  const hit = lookupReplica(dir, want, () => {})
  assert.equal(hit.kind, 'entries')
  writeFileSync(join(dir, `${hex('9')}.json`), '{')
  lookupReplica(dir, want, l => lines.push(l))
  assert.match(lines.at(-1)!, /^GATE_UNIT_REJECT reason=unreadable /)
})

/** One node gate: a shadow session as the gate script's env sets it (producer, node cache) over one traced unit. */
function runNode(name: string, producer: string) {
  const cache = join(storeScratch, `${name}-cache`)
  const lines: string[] = []
  const env = {
    KOVO_GATE_UNIT_CACHE: 'shadow',
    KOVO_GATE_UNIT_PRODUCER: producer,
    KOVO_CACHE_DIR: cache,
    KOVO_DATA_DIR: join(storeScratch, `${name}-data`),
    KOVO_TMPDIR: storeScratch,
  }
  const session = openGateUnitSession({
    lane: 'rt',
    root: repo,
    jobs: 1,
    env,
    log: l => lines.push(l),
  })
  assert.ok(session)
  const unitEnv = { PATH: process.env.PATH ?? '/usr/bin:/bin' }
  const u = session.begin({
    name: 'unit',
    argv: ['unit.mjs'],
    env: unitEnv,
    tempRoots: [],
    inputs: [],
    runs: [],
  })
  const run = { tracer, execArgv: [], script: 'unit.mjs', args: [], cwd: repo, env: unitEnv }
  const r = runTracedUnit(u, run)
  assert.equal(r.status, 0, lines.join('\n'))
  const store = join(cache, 'gate-unit-cache')
  // What `remoteGateUnitPullLines` prints after the gate is each file nonce-framed (real sh: remote-gate-memo.test.ts).
  const pulled = readdirSync(store)
    .filter(f => /^[0-9a-f]{64}\.json$/.test(f))
    .map(f => readFileSync(join(store, f), 'utf8').trim())
  return { lookup: r.lookup, lines, store, pulled }
}

test('seed / pull round trip: a node PASS rides back signed and is a replica hit on another node', () => {
  const c = coordinator()
  const say: string[] = []
  const open = (role: 'merge' | 'pre-enqueue', runId: string) =>
    openRemoteGateUnit({
      role,
      runId,
      repoDir: repo,
      targetSha: sha,
      env: c.env,
      log: l => say.push(l),
    })
  const first = open('merge', 'run-a')
  assert.ok(first, say.join('\n'))
  assert.ok(first.seedLines.includes('export KOVO_GATE_UNIT_CACHE=enforce'))
  assert.ok(first.seedLines.includes("export KOVO_GATE_UNIT_PRODUCER='merge:run-a'"))
  const a = runNode('node-a', 'merge:run-a')
  assert.deepEqual(a.lookup, { would: 'miss', reason: 'no_entry' })
  assert.equal(a.pulled.length, 1)
  const pass = JSON.parse(a.pulled[0]!)
  assert.deepEqual(pass.producer, { kind: 'dispatched', runId: 'run-a', role: 'merge', tree })
  assert.equal(pass.index, unitIndexDigest('rt:unit', 'unit.mjs', sha256('')))
  assert.deepEqual(pass.toolchain, toolchain)
  assert.equal(pass.runtime.node, process.version, 'the traced root reported its own runtime')
  assert.ok(
    pass.reads.some((r: { kind: string }) => r.kind === 'blob'),
    'tracked reads verify as blobs',
  )
  assert.equal(first.take(framed(nonceOf(first.seedLines), a.pulled[0]!)), true)
  assert.equal(first.take('unrelated'), false)
  assert.equal(
    first.settle(0),
    'GATE_UNIT_TRANSPORT role=merge run=run-a mode=enforce shipped=0 pulled=1',
  )

  const second = open('pre-enqueue', 'run-b')
  assert.ok(second)
  assert.match(second.summary(), /shipped=1 pulled=0$/)
  // What `remoteGateUnitSeedLines` writes on the node: each signed record under <store>/<index>/<digest>.json.
  const [seed] = c.store.seedRecords()
  assert.ok(seed && second.seedLines.some(l => l.includes(`/${seed.index}/${seed.digest}.json`)))
  mkdirSync(join(storeScratch, 'node-b-cache', 'gate-unit-cache', seed.index), { recursive: true })
  writeFileSync(
    join(storeScratch, 'node-b-cache', 'gate-unit-cache', seed.index, `${seed.digest}.json`),
    seed.text,
  )
  const b = runNode('node-b', 'pre-enqueue:run-b')
  assert.equal(b.lookup.would, 'hit', b.lines.join('\n'))
  // node-b re-records the PASS under run-b: admitted under its own ledger role, one more signed record.
  assert.equal(second.take(framed(nonceOf(second.seedLines), b.pulled[0]!)), true)
  // A PASS claiming a run the coordinator never dispatched is rejected, never signed.
  const forged = runNode('node-c', 'merge:run-never-dispatched')
  assert.equal(second.take(framed(nonceOf(second.seedLines), forged.pulled[0]!)), true)
  assert.match(second.settle(0), /pulled=1 rejected=\[producer\]$/)
  assert.equal(records(c.store.root).length, 2)
  assert.match(
    say.at(-1)!,
    /^GATE_UNIT_REJECT reason=producer entry=pull run=run-never-dispatched role=merge ledger=absent$/,
  )
})
