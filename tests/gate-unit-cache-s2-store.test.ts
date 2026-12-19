/**
 * GATE-CACHE-S2 guards (`scripts/lib/gate-unit-cache-store.mts`, the `remote-gate-memo.mts` unit transport): the
 * coordinator store, its key custody and dispatch ledger, and one real seed / pull round trip. Loopback: the
 * coordinator and two gate "nodes" are separate dirs; the generated POSIX sh lines run under a real `sh`, and each
 * node gate is a real traced unit (`runTracedUnit`, the unit tracer preloaded) recording into its own store.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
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
import { stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { gateToolchain } from '../scripts/lib/gate-tree-cache.mts'
import {
  ENTRY_VERSION,
  gateUnitCustodyDir,
  gateUnitRoleOfLane,
  lookupReplica,
  openCoordinatorStore,
  producerOf,
  unitIndexDigest,
} from '../scripts/lib/gate-unit-cache-store.mts'
import {
  openRemoteGateUnit,
  REMOTE_GATE_UNIT_MARKER,
  takeRemoteGateUnitLine,
} from '../scripts/lib/remote-gate-memo.mts'

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'lib')
const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s2-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const repo = join(scratch, 'repo')
mkdirSync(repo)
const toolchain = gateToolchain(repo)

let n = 0
/** A fresh coordinator: its own data (custody) and cache (store) dirs, outside `repo`. */
function coordinator() {
  const dir = join(scratch, `coord-${n++}`)
  const env = { KOVO_DATA_DIR: join(dir, 'data'), KOVO_CACHE_DIR: join(dir, 'cache') }
  const lines: string[] = []
  const store = openCoordinatorStore({ env, repoDir: repo, log: l => lines.push(l) })
  return { env, lines, store }
}

const hex = (c: string) => c.repeat(64)
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
/** A node PASS body as Slice 1 writes it. */
function body(producer: object, over: Record<string, unknown> = {}) {
  return JSON.stringify({
    v: ENTRY_VERSION,
    verdict: 'PASS',
    unit: 'test:tests/a.test.ts',
    key: hex('a'),
    index: hex('b'),
    toolchain,
    producer,
    reads: [{ kind: 'absent', path: 'x.json' }],
    cpuMs: 7,
    recordedAt: '2026-12-19T00:00:00.000Z',
    ...over,
  })
}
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
  assert.equal(c.store.admit(body(merge('run-1'))), 'installed')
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
  assert.equal(c.store.admit(body(merge('run-foreign'))), 'producer')
  assert.match(
    c.lines.at(-1)!,
    /^GATE_UNIT_REJECT reason=producer entry=pull run=run-foreign role=merge ledger=absent$/,
  )
  assert.equal(
    c.store.admit(body(merge('run-2'))),
    'producer',
    'claimed role differs from the ledger role',
  )
  assert.equal(c.store.admit(body({ kind: 'local' })), 'producer')
  assert.equal(c.store.admit(body(merge('run-2'), { v: 'gate-unit-v1' })), 'unrecognized')
  assert.equal(c.store.admit('{"v":'), 'unreadable')
  assert.deepEqual(records(c.store.root), [])
  assert.equal(
    c.store.admit(body({ kind: 'dispatched', runId: 'run-2', role: 'pre-enqueue' })),
    'installed',
  )
  assert.equal(records(c.store.root).length, 1)
  // The stderr hook: a marker line is admitted, any other line is not a unit line.
  assert.equal(
    takeRemoteGateUnitLine(`${REMOTE_GATE_UNIT_MARKER}${body(merge('nope'))}`, c.store),
    'producer',
  )
  assert.equal(takeRemoteGateUnitLine('worker-gate: PASS', c.store), null)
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
  const inside = { KOVO_DATA_DIR: join(repo, '.data'), KOVO_CACHE_DIR: join(scratch, 'x') }
  assert.throws(
    () => openCoordinatorStore({ env: inside, repoDir: repo, log: () => {} }),
    /inside the repo/,
  )
  const lines: string[] = []
  const unit = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-3',
    repoDir: repo,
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
  const dir = join(scratch, 'replica', hex('b'))
  mkdirSync(dir, { recursive: true })
  const skewed = JSON.parse(body(merge('run-4'), { toolchain: { ...toolchain, node: 'v0.0.0' } }))
  writeFileSync(join(dir, `${hex('d')}.json`), JSON.stringify({ body: skewed, mac: hex('e') }))
  const lines: string[] = []
  const want = { unit: 'test:tests/a.test.ts', key: hex('a'), toolchain }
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

/** The checkout every node gates (`app-a`): the unit tracer (type-stripped once), the unit, its fixture. */
const tracer = join(repo, 'scripts', 'lib', 'test-import-trace.mjs')
mkdirSync(dirname(tracer), { recursive: true })
writeFileSync(
  tracer,
  stripTypeScriptTypes(readFileSync(join(LIB, 'test-import-trace.mts'), 'utf8')),
)
writeFileSync(
  join(repo, 'unit.mjs'),
  `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`,
)
writeFileSync(join(repo, 'fixture.json'), '{"a":1}')
/** The node gate: one traced unit in a shadow session that reads its env (producer, cache mode) from the script. */
const gate = join(scratch, 'gate.mjs')
writeFileSync(
  gate,
  `import { openGateUnitSession, runTracedUnit } from ${JSON.stringify(join(LIB, 'gate-unit-cache.mts'))}\n` +
    `const root = process.env.WT\n` +
    `const s = openGateUnitSession({ lane: 'rt', root, jobs: 1 })\n` +
    `const env = { PATH: process.env.PATH }\n` +
    `const u = s.begin({ name: 'unit', argv: ['unit.mjs'], env, tempRoots: [], inputs: [] })\n` +
    `const r = runTracedUnit(u, { tracer: ${JSON.stringify(tracer)}, execArgv: [], script: 'unit.mjs', args: [], cwd: root, env })\n` +
    `process.exit(r.status)\n`,
)

/** One node's gate script slice: seed, gate, pull (REMOTE_TMP / WT as the remote gate script sets them). */
function runNode(name: string, seed: readonly string[], pull: readonly string[]): string[] {
  const tmp = join(scratch, `${name}-tmp`)
  mkdirSync(tmp, { recursive: true })
  const script = ['set -eu', ...seed, `node ${JSON.stringify(gate)}`, ...pull].join('\n')
  const r = spawnSync('sh', ['-c', script], {
    env: {
      PATH: process.env.PATH,
      HOME: join(scratch, `${name}-home`),
      KOVO_CACHE_DIR: join(scratch, `${name}-cache`),
      KOVO_TMPDIR: scratch,
      REMOTE_TMP: tmp,
      WT: repo,
    },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stderr.split('\n').filter(Boolean)
}

test('seed / pull round trip: a node PASS rides back signed and is a replica hit on another node', () => {
  const c = coordinator()
  const say: string[] = []
  const first = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-a',
    repoDir: repo,
    env: c.env,
    log: l => say.push(l),
  })
  assert.ok(first, say.join('\n'))
  assert.ok(first.seedLines.includes('export KOVO_GATE_UNIT_CACHE=shadow'))
  const a = runNode('node-a', first.seedLines, first.pullLines)
  assert.ok(
    a.some(l => /^GATE_UNIT_SHADOW unit=rt:unit would=miss reason=no_entry /.test(l)),
    a.join('\n'),
  )
  const pulled = a.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER))
  assert.equal(pulled.length, 1, a.join('\n'))
  const pass = JSON.parse(pulled[0]!.slice(REMOTE_GATE_UNIT_MARKER.length))
  assert.deepEqual(pass.producer, { kind: 'dispatched', runId: 'run-a', role: 'merge' })
  assert.equal(pass.index, unitIndexDigest('rt:unit', 'unit.mjs', sha256('')))
  assert.equal(first.take(pulled[0]!), true)
  assert.equal(first.take('unrelated'), false)
  assert.equal(first.summary(), 'GATE_UNIT_TRANSPORT role=merge run=run-a shipped=0 pulled=1')

  const second = openRemoteGateUnit({
    role: 'pre-enqueue',
    runId: 'run-b',
    repoDir: repo,
    env: c.env,
    log: l => say.push(l),
  })
  assert.ok(second)
  assert.match(second.summary(), /shipped=1 pulled=0$/)
  const b = runNode('node-b', second.seedLines, second.pullLines)
  assert.ok(
    b.some(l => /^GATE_UNIT_SHADOW unit=rt:unit would=hit /.test(l)),
    b.join('\n'),
  )
  assert.equal(records(join(scratch, 'node-b-cache', 'gate-unit-cache')).length, 1)
  // node-b re-records the same PASS under run-b: admitted under its own ledger role, one more signed record.
  const back = b.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER))
  assert.equal(back.length, 1)
  assert.equal(second.take(back[0]!), true)
  assert.equal(records(c.store.root).length, 2)
  assert.deepEqual(say, [])
})

test('real process: remote-gate refuses an unknown --gate-role; the gate script brackets the gate with seed / pull', async () => {
  const sched = join(LIB, '..', 'pool-scheduler.mjs')
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [sched, ...args], { encoding: 'utf8' })
  const bad = cli('remote-gate', '--host', 'kovo-test-a', '--gate-role', 'post-job')
  assert.equal(bad.status, 2, bad.stderr)
  assert.match(
    bad.stderr,
    /--gate-role must be pre-enqueue\|speculative\|merge\|sweep \(got "post-job"\)/,
  )
  const pick = cli('pick', '--job', 'merge-gate', '--gate-role', 'merge')
  assert.equal(pick.status, 2, pick.stderr)
  assert.match(pick.stderr, /--gate-role applies to remote-gate only/)
  const { buildRemoteGateScript } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
    buildRemoteGateScript: (o: Record<string, unknown>) => string
  }
  const opts = {
    remoteTmp: '/tmp/kovo-rg-1',
    runId: 'r1',
    sha: 'a'.repeat(40),
    nodeName: 'kovo-test-a',
  }
  const gateCmd = 'echo THE-GATE'
  const unit = { seedLines: ['#SEED'], pullLines: ['#PULL'] }
  const lines = buildRemoteGateScript({ ...opts, gateCmd, gateUnit: unit }).split('\n')
  const gateAt = lines.findIndex(l => l.includes('THE-GATE'))
  assert.ok(
    lines.indexOf('#SEED') >= 0 &&
      lines.indexOf('#SEED') < gateAt &&
      gateAt < lines.indexOf('#PULL'),
  )
  const plain = buildRemoteGateScript({ ...opts, gateCmd })
  assert.ok(
    !plain.includes('KOVO_GATE_UNIT'),
    'a remote gate without a role never shadows the unit cache',
  )
})
