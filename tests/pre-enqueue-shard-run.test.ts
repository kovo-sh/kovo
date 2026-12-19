// The pre-enqueue shard engine (scripts/lib/pre-enqueue-shard-run.mts), end to end through real processes:
//  - shard 1's tree CLI (`pre-enqueue-check.mts tree --files <json>`) runs its typecheck beside its suites: a fixture
//    compiler that only finishes once the suite started proves the overlap; a compiler error cancels the suites;
//  - the fanout (`tryPreEnqueueFanout` -> the `pre-enqueue-fanout` CLI -> pool-scheduler `remote-gate` -> an ssh shim)
//    floor-picks busy peers (>= 3 shards), records no merge-gate demand, yields to a fresh demand and to a node running a
//    merge gate, and fails closed when a shard's receipt omits a file it was handed.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { tryPreEnqueueFanout } from '../scripts/lib/pre-enqueue-sharded.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { EMPTY_QUARANTINE_JSON } from './helpers/pre-enqueue-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TREE = join(ROOT, 'scripts/lib/pre-enqueue-check.mts')
const SCRATCH = join(ROOT, '.kovo')

function scratch(t: TestContext, prefix: string): string {
  mkdirSync(SCRATCH, { recursive: true })
  const dir = mkdtempSync(join(SCRATCH, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---------------------------------------------------------------------------------------------------------------
// (b) shard 1 overlaps tsc + statics with its suites.

/** Fixture compiler: waits (bounded) for the suite's start marker, then passes; `src/tsc-error.ts` fails at once. */
const FAKE_TSC = `const { existsSync } = require('node:fs')
if (existsSync('src/tsc-error.ts')) {
  process.stdout.write('src/tsc-error.ts(1,7): error TS2322: fixture type error\\n')
  process.exit(2)
}
const nap = new Int32Array(new SharedArrayBuffer(4))
for (let i = 0; i < 400 && !existsSync('.kovo/suite-started'); i++) Atomics.wait(nap, 0, 0, 25)
if (!existsSync('.kovo/suite-started')) {
  process.stdout.write('src/a.ts(1,1): error TS9999: the suites never started beside tsc\\n')
  process.exit(2)
}
`
const SUITE = `import { writeFileSync } from 'node:fs'
import test from 'node:test'
test('starts beside tsc', async () => {
  writeFileSync(new URL('../.kovo/suite-started', import.meta.url), 'x')
  if (process.env.PEC_SUITE_BLOCK !== '1') return
  await new Promise(r => setTimeout(r, 30_000))
  writeFileSync(new URL('../.kovo/suite-finished', import.meta.url), 'x')
})
`

function treeFixture(t: TestContext, extra: Record<string, string> = {}) {
  const root = scratch(t, 'pec-overlap-')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_GATE_MEMO_DIR: join(root, 'memo'),
    KOVO_NO_TSC_CACHE: '1',
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_FAST_TEST_COMPILE_CACHE: '0',
    FAST_TEST_BATCH_SIZE: '0',
    FAST_TEST_FLAKE_RETRY: '0',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const key of ['NODE_TEST_CONTEXT', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'])
    delete env[key]
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
      cwd: root,
      env,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  symlinkSync(join(ROOT, 'scripts'), join(root, 'scripts'))
  // The real dependency tree, with a fixture compiler in place of typescript.
  const modules = join(root, 'node_modules')
  mkdirSync(join(modules, 'typescript', 'bin'), { recursive: true })
  for (const dep of readdirSync(join(ROOT, 'node_modules')))
    if (dep !== 'typescript') symlinkSync(join(ROOT, 'node_modules', dep), join(modules, dep))
  writeFileSync(join(modules, 'typescript', 'bin', 'tsc'), FAKE_TSC)
  writeFileSync(
    join(modules, 'typescript', 'package.json'),
    '{"name":"typescript","version":"0.0.0-fixture"}\n',
  )
  const files: Record<string, string> = {
    '.gitignore': '/node_modules\n/scripts\n/.kovo\n/tmp\n/state\n/gate\n/memo\n',
    'package.json': '{"type":"module"}\n',
    'tsconfig.json': '{"compilerOptions":{"strict":true},"include":["src"]}\n',
    'tests/QUARANTINE.json': EMPTY_QUARANTINE_JSON,
    'tests/overlap.test.ts': SUITE,
    'src/a.ts': 'export const a = 0\n',
    ...extra,
  }
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'fixture')
  const sha = git('rev-parse', 'HEAD')
  const shard1 = (runEnv: NodeJS.ProcessEnv = {}) => {
    const argv = ['tree', '--main', sha, '--tip', sha, '--files', '["tests/overlap.test.ts"]']
    const r = spawnSync(process.execPath, [TREE, ...argv], {
      cwd: root,
      env: { ...env, ...runEnv },
      encoding: 'utf8',
      timeout: 60_000,
    })
    const line = r.stdout.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
    assert.ok(line, `exit ${r.status}: ${r.stdout}\n${r.stderr}`)
    return { r, receipt: parseTreeResult(line.slice('PRE_ENQUEUE_RESULT '.length)) }
  }
  return { root, shard1 }
}

test('shard 1 runs its typecheck beside its suites, not before them', t => {
  const { r, receipt } = treeFixture(t).shard1()
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  // The fixture compiler passes only once the suite started: a serial check would time it out first.
  assert.ok(receipt?.ok, JSON.stringify(receipt))
  assert.deepEqual([receipt.tsc, receipt.ran], ['ok', ['tests/overlap.test.ts']])
  assert.match(r.stdout, /^PRE_ENQUEUE_CHECKS_PASSED ok$/m)
})

test('a shard-1 typecheck failure cancels its running suites and keeps the compiler diagnostics', t => {
  const fixture = treeFixture(t, { 'src/tsc-error.ts': 'export {}\n' })
  const { r, receipt } = fixture.shard1({ PEC_SUITE_BLOCK: '1' })
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.ok(receipt && !receipt.ok, JSON.stringify(receipt))
  assert.equal(receipt.reason, 'tsc')
  assert.deepEqual(receipt.failedFiles, ['src/tsc-error.ts'])
  assert.match(receipt.firstError, /fixture type error/)
  // The blocked suite only writes its finish marker after its 30s nap: an awaited suite would have left it behind.
  assert.ok(
    !existsSync(join(fixture.root, '.kovo', 'suite-finished')),
    'the blocked suite was cancelled, not awaited',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// (a) (c) (d) the fanout: floor picks, zero merge-gate demand, exact cover.

const TESTS = Array.from({ length: 201 }, (_, i) => `tests/fan-${i}.test.ts`)
const PEERS = ['peer-1', 'peer-2', 'peer-3']
/** A 64-core node whose run queue is full (load1 64). */
const FULL_QUEUE_PROBE = '64.00 0.00 64 268435456 268435456 1 1 1 0'
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})

/** ssh shim: remote-gate preflight, side-ssh batch delivery, and shard runs that stream tail batches; PEC_OMIT=1
 * drops the last file it ran from every receipt. Pool probes come from KOVO_POOL_PROBE_FIXTURE (see `fanout`). */
function shim(dir: string, sha: string): string {
  const path = join(dir, 'ssh.cjs')
  writeFileSync(
    path,
    `#!${process.execPath}
const { appendFileSync, existsSync, mkdirSync, readFileSync } = require('node:fs')
const host = process.argv.at(-2)
const script = process.argv.at(-1) === 'sh -s' ? readFileSync(0, 'utf8') : process.argv.at(-1)
const record = data => appendFileSync(${JSON.stringify(join(dir, 'calls'))}, JSON.stringify({ host, ...data }) + '\\n')
if (script.includes('kovo-gate-ceiling:')) {
  record({ cancelled: true })
} else if (script.includes("cat > '") && script.includes('/.kovo/gate-batches/')) {
  const sh = require('node:child_process').spawnSync('sh', ['-c', script], { input: readFileSync(0) })
  process.exitCode = sh.status ?? 1
} else if (script.includes('__KOVO_PREFLIGHT__=')) {
  console.log('__KOVO_PREFLIGHT__=OK 1 1 ${sha} ${dir}/wire-' + host)
} else {
  const files = JSON.parse(script.match(/\\["tests\\/[^\\n]*?\\]/)[0])
  const testOnly = script.includes('--test-only')
  record({ files, testOnly })
  const token = script.match(/--files-stream ([A-Za-z0-9-]+)/)?.[1]
  if (token) {
    const inbox = ${JSON.stringify(dir)} + '/wire-' + host + '/.kovo/gate-batches/' + token
    mkdirSync(inbox, { recursive: true })
    const nap = new Int32Array(new SharedArrayBuffer(4))
    for (let n = 1; ; n++) {
      console.log('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
      while (!existsSync(inbox + '/' + n)) Atomics.wait(nap, 0, 0, 20)
      const batch = readFileSync(inbox + '/' + n, 'utf8').split('\\n').filter(Boolean)
      if (batch[0] === 'END') break
      record({ batch })
      files.push(...batch)
      console.log('[gate-batch] DONE ' + token + ' ' + n + ' files=' + batch.length + ' rc=0')
    }
  }
  const ran = process.env.PEC_OMIT === '1' ? files.slice(0, -1) : files
  const receipt = { elapsedMs: 1, selected: files.length, deferredBuild: 0, selection: 'wire', ok: true,
    tsc: testOnly ? 'skipped:shard' : 'ok', ran }
  console.log('PRE_ENQUEUE_RESULT ' + JSON.stringify(receipt))
}
`,
    { mode: 0o755 },
  )
  return path
}

function fanout(t: TestContext, o: { saturated: string[]; omit?: boolean; ledger?: object }) {
  const dir = scratch(t, 'pec-fanout-')
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim()
  const leases = join(dir, 'leases.json')
  if (o.ledger) writeFileSync(leases, JSON.stringify(o.ledger))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_COMPUTE_POOL: ['primary', ...PEERS].join(','),
    KOVO_POOL_OFF: '',
    KOVO_POOL_LEASES_OFF: '',
    KOVO_PRE_ENQUEUE_NO_SHARD: '',
    KOVO_SSH_BIN: shim(dir, sha),
    KOVO_NO_TSC_CACHE: '1',
    KOVO_MERGE_GATE_PLACE_WAIT_SEC: '1',
    KOVO_MERGE_GATE_PLACE_POLL_SEC: '1',
    // Saturated peers report a full run queue (load 64 on 64 cores); the rest are idle.
    KOVO_POOL_PROBE_FIXTURE: probeFixture(
      Object.fromEntries(
        ['primary', ...PEERS].map(n => [
          n,
          o.saturated.includes(n) ? FULL_QUEUE_PROBE : IDLE_PROBE,
        ]),
      ),
    ),
    PEC_OMIT: o.omit ? '1' : '',
  }
  delete env.NODE_TEST_CONTEXT
  const log: string[] = []
  const result = tryPreEnqueueFanout(
    { repo: ROOT, main: sha, tip: sha, merged: sha, primary: { node: 'primary', host: 'primary' } },
    stats,
    {
      spawn: (cmd, args, opts) =>
        spawnSync(cmd, args, { ...opts, encoding: 'utf8', timeout: 60_000 }),
      env,
      plan: () => ({ tests: TESTS, selection: 'fixture' }),
      step: (_budget, action) => action(),
      say: line => log.push(line),
    },
  )
  const ledger = JSON.parse(readFileSync(leases, 'utf8')) as {
    gateDemand: { ts: number } | null
    leases: { jobKind: string; node: string }[]
  }
  const calls = existsSync(join(dir, 'calls'))
    ? readFileSync(join(dir, 'calls'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    : []
  const hosts = calls.filter(c => c.files).map(c => c.host as string)
  assert.ok(!readdirSync(env.KOVO_TMPDIR!).some(n => n.startsWith('kovo-pre-enqueue-shards-')))
  return { result, ledger, hosts, log: log.join('\n') }
}

const mergeGateLease = (node: string) => {
  const now = Date.now()
  return {
    id: `pl-${now.toString(36)}-fixture`,
    pid: process.pid,
    caller: 'fixture:merge-gate',
    node,
    host: node,
    local: false,
    jobKind: 'merge-gate',
    cores: 8,
    ramGb: 10,
    containers: 0,
    startedAt: now,
    renewedAt: now,
    ttlMs: 600_000,
    expiresAt: now + 600_000,
  }
}

test('a >200-test check floor-picks busy peers into >= 3 shards and records no merge-gate demand', t => {
  const { result, ledger, hosts, log } = fanout(t, { saturated: ['peer-2', 'peer-3'] })
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.equal(result.value.sharded, 4, log)
  assert.deepEqual(result.value.ran, TESTS)
  assert.match(log, /floor pick peer-2/)
  assert.deepEqual([...new Set(hosts)].sort(), ['peer-1', 'peer-2', 'peer-3', 'primary'])
  assert.equal(ledger.gateDemand, null)
  assert.deepEqual(ledger.leases, [])
})

test('floor picks yield to a fresh merge-gate demand without touching it', t => {
  const demand = { ts: Date.now(), label: 'merge-gate' }
  const { result, ledger, hosts, log } = fanout(t, {
    saturated: ['peer-2', 'peer-3'],
    ledger: { version: 2, lastPlacedAt: {}, gateDemand: demand, leases: [] },
  })
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.equal(result.value.sharded, 2, log) // primary + the one headroom pick
  assert.match(log, /floor pick: none \(gate_priority\)/)
  assert.ok(!hosts.includes('peer-2') && !hosts.includes('peer-3'), log)
  assert.deepEqual(ledger.gateDemand, demand)
})

test('a floor pick never lands on a node running a merge gate', t => {
  const gate = mergeGateLease('peer-2')
  const { result, ledger, hosts, log } = fanout(t, {
    saturated: ['peer-2', 'peer-3'],
    ledger: { version: 2, lastPlacedAt: {}, gateDemand: null, leases: [gate] },
  })
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.equal(result.value.sharded, 3, log)
  assert.ok(!hosts.includes('peer-2'), log)
  assert.equal(ledger.gateDemand, null)
  assert.deepEqual(
    ledger.leases.map(l => [l.jobKind, l.node]),
    [['merge-gate', 'peer-2']],
  )
})

test('a shard receipt that omits a handed file fails closed', t => {
  const { result, log } = fanout(t, { saturated: [], omit: true })
  assert.ok(result?.kind === 'inconclusive', `${JSON.stringify(result)}\n${log}`)
  assert.equal(result.fault, 'no_verdict')
  assert.match(result.detail, /did not attest its complete check/)
})
