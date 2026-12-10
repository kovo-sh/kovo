/**
 * scripts/merge-batch.mjs solo fan-out (scripts/lib/merge-batch-solo-fanout.mts): a red (non-MAIN_RED) batch gates
 * every member solo on the same base in parallel (max in-flight = placement node count), lands all solo passers as
 * ONE combined candidate, and bisects only the passers when that combination fails. Hermetic: real temp git repos,
 * injected gate / pool / base re-run; no network, no worker-gate.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatSoloFanoutLine,
  partitionSolo,
  runSoloFanout,
  soloFanoutSlots,
} from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'fanout-test',
  GIT_AUTHOR_EMAIL: 'fanout@test.local',
  GIT_COMMITTER_NAME: 'fanout-test',
  GIT_COMMITTER_EMAIL: 'fanout@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const FAILING_TEST = 'tests/fanout-red.test.ts'

function setup(t: TestContext, names: string[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-fanout-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-fanout-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, msg: string) => {
    writeFileSync(join(repo, file), `${msg}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    commit(`${name}.txt`, name)
  }
  git('checkout', '-q', 'main')
  const has = (sha: string, name: string) =>
    spawnSync('git', ['cat-file', '-e', `${sha}:${name}.txt`], { cwd: repo, env: GIT_ENV })
      .status === 0
  const members = (sha: string) => names.filter(n => has(sha, n))
  const log = (label: string) => {
    const p = join(stateDir, `${label}.log`)
    mkdirSync(dirname(p), { recursive: true })
    writeFileSync(p, `FAIL ${FAILING_TEST}\n`)
    return p
  }
  return { repo, stateDir, git, members, log }
}

type Env = ReturnType<typeof setup>
type GateReq = { tipSha: string; hint: string; host?: string }
type Row = { branch: string; status: string; sha: string; note: string; logPath?: string }

/** Pool-shaped headless nodes, resolved through the real fan-out placement (pickSoloFanoutNodes). */
const GB = 1024 * 1024
const node = (name: string, extra: object = {}) => ({
  name,
  host: `${name}.internal`,
  online: true,
  nproc: 32,
  load1: 0,
  memTotalKb: 64 * GB,
  memAvailKb: 60 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...extra,
})
const LOCAL = node('local', { local: true, interactive: true })
const POOL = [LOCAL, node('kovo-worker-1'), node('kovo-worker-2'), node('kovo-worker-3')]
const poolHosts = async () => mb.resolveBisectHosts(mb.pickSoloFanoutNodes({ nodes: POOL }), POOL)

/** runMergeBatch with stderr captured (SOLO_FANOUT telemetry) and an injected base re-run. */
async function run(env: Env, branches: string[], deps: Record<string, unknown>) {
  const errLines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    errLines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
      },
      {
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        rerunOnBase: async () => ({ ok: true, failed: [], error: '' }),
        ...deps,
      },
    )
    const row = (b: string): Row => s.results.find((r: Row) => r.branch === b)
    return { s, row, stderr: errLines.join('') }
  } finally {
    process.stderr.write = write
  }
}

describe('merge-batch solo fan-out', () => {
  test('6-member batch, 2 bad: all 6 solo-gated over 3 nodes, 4 passers land in ONE combined gate', async t => {
    const names = ['b1', 'b2', 'b3', 'b4', 'b5', 'b6']
    const env = setup(t, names)
    const bad = new Set(['b3', 'b6'])
    const gated: { members: string[]; host?: string; pass: boolean }[] = []
    let inFlight = 0
    let maxInFlight = 0
    const gate = async ({ tipSha, host }: GateReq) => {
      const members = env.members(tipSha)
      inFlight += 1
      maxInFlight = Math.max(maxInFlight, inFlight)
      await new Promise(r => setTimeout(r, 5))
      inFlight -= 1
      const pass = !members.some(m => bad.has(m))
      gated.push({ members, host, pass })
      return pass
        ? { ok: true, host }
        : { ok: false, host, logPath: env.log(`solo-${members.join('-')}`) }
    }
    const { s, row, stderr } = await run(env, names, { gate, pickSoloFanoutHosts: poolHosts })
    assert.deepEqual(s.merged, ['b1', 'b2', 'b4', 'b5'])
    assert.deepEqual(s.failed, ['b3', 'b6'])
    assert.equal(s.gateCalls, 8, 'batch + 6 solos + 1 combined')
    const solos = gated.filter(g => g.members.length === 1)
    assert.deepEqual(solos.map(g => g.members[0]).sort(), names)
    assert.equal(maxInFlight, 3, 'max in-flight = eligible node count')
    const hosts = new Set(solos.map(g => g.host))
    assert.deepEqual([...hosts].sort(), [
      'kovo-worker-1.internal',
      'kovo-worker-2.internal',
      'kovo-worker-3.internal',
    ])
    const combined = gated.filter(g => g.members.length > 1)
    assert.deepEqual(
      combined.map(g => g.members),
      [names, ['b1', 'b2', 'b4', 'b5']],
    )
    assert.equal(combined[1].pass, true)
    for (const b of ['b3', 'b6']) {
      const r = row(b)
      assert.equal(r.status, 'GATE_FAILED')
      assert.equal(
        r.logPath,
        join(env.stateDir, `solo-${b}.log`),
        'failure record is the exact solo log',
      )
      assert.match(r.note, new RegExp(`solo-${b}\\.log`))
    }
    const main = env.git('rev-parse', 'main')
    assert.deepEqual(env.members(main), ['b1', 'b2', 'b4', 'b5'])
    for (const b of ['b1', 'b2', 'b4', 'b5']) assert.equal(row(b).sha, main)
    assert.match(stderr, /^SOLO_FANOUT batch=6 nodes=3 passed=4 failed=2 wall_ms=\d+$/m)
  })

  test('combined passers gate fails: the binary bisect runs over the passers only', async t => {
    const names = ['a', 'b', 'c', 'd']
    const env = setup(t, names)
    // d is bad alone; a + b are each fine alone but fatal together (semantic conflict).
    const isRed = (m: string[]) => m.includes('d') || (m.includes('a') && m.includes('b'))
    const gated: string[][] = []
    const gate = async ({ tipSha }: GateReq) => {
      const members = env.members(tipSha)
      gated.push(members)
      return isRed(members) ? { ok: false, logPath: env.log(`g-${gated.length}`) } : { ok: true }
    }
    const { s, row } = await run(env, names, { gate })
    const combinedAt = gated.findIndex(m => m.join() === 'a,b,c')
    assert.ok(combinedAt > 0, `combined passers gate ran: ${JSON.stringify(gated)}`)
    for (const m of gated.slice(combinedAt))
      assert.ok(!m.includes('d'), `bisect over passers only: ${m}`)
    assert.deepEqual(s.merged, ['a', 'c'])
    assert.deepEqual(s.failed, ['b', 'd'])
    assert.equal(
      row('d').logPath,
      join(env.stateDir, `g-${gated.findIndex(m => m.join() === 'd') + 1}.log`),
    )
    assert.deepEqual(env.members(env.git('rev-parse', 'main')), ['a', 'c'])
  })

  test('kernel member without an R3-05 PASS stays BLOCKED_KERNEL_REVIEW and is never solo-gated', async t => {
    const env = setup(t, ['k1', 'b1', 'b2'])
    const gated: string[][] = []
    const gate = async ({ tipSha }: GateReq) => {
      const members = env.members(tipSha)
      gated.push(members)
      return members.includes('b2') ? { ok: false, logPath: env.log('b2') } : { ok: true }
    }
    const kernelReview = ({ branch }: { branch: string }) =>
      branch === 'k1'
        ? { ok: false, note: 'kernel review rc=1: R3-05 review missing' }
        : { ok: true }
    const { s, row } = await run(env, ['k1', 'b1', 'b2'], { gate, kernelReview })
    assert.equal(row('k1').status, 'BLOCKED_KERNEL_REVIEW')
    assert.ok(gated.every(m => !m.includes('k1')))
    assert.deepEqual(s.merged, ['b1'])
    assert.deepEqual(s.failed, ['b2'])
  })

  test('MAIN_RED batch failure: no fan-out, one gate, every member MAIN_RED', async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    let gates = 0
    const gate = async () => {
      gates += 1
      return { ok: false, host: 'stub', logPath: env.log('batch') }
    }
    const rerunOnBase = async () => ({ ok: true, failed: [FAILING_TEST], error: '' })
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3'], { gate, rerunOnBase })
    assert.equal(gates, 1)
    assert.equal(s.gateCalls, 1)
    for (const b of ['b1', 'b2', 'b3']) assert.equal(row(b).status, 'MAIN_RED')
    assert.doesNotMatch(stderr, /SOLO_FANOUT/)
  })
})

describe('solo fan-out primitives', () => {
  test('runSoloFanout queues the remainder: in-flight never exceeds the slot count, results keep member order', async () => {
    let inFlight = 0
    let max = 0
    const seen: string[] = []
    const out = await runSoloFanout(
      [1, 2, 3, 4, 5],
      soloFanoutSlots(['w1', 'w2']),
      async (m, slot) => {
        inFlight += 1
        max = Math.max(max, inFlight)
        seen.push(slot.host)
        await new Promise(r => setTimeout(r, m === 1 ? 15 : 2))
        inFlight -= 1
        return m * 10
      },
    )
    assert.deepEqual(out, [10, 20, 30, 40, 50])
    assert.equal(max, 2)
    assert.ok(
      seen.filter(h => h === 'w2').length >= 3,
      'the free node keeps pulling while w1 is busy',
    )
    await assert.rejects(
      runSoloFanout([1], [], async () => 1),
      /no placement slots/,
    )
  })

  test('slots: pool hosts pin one gate each; no eligible remote keeps the legacy remote/local pair', () => {
    assert.deepEqual(soloFanoutSlots(['w1.internal', 'local']), [
      { hint: 'remote', host: 'w1.internal' },
      { hint: 'local', host: 'local' },
    ])
    assert.deepEqual(soloFanoutSlots(null), [
      { hint: 'remote', host: '' },
      { hint: 'local', host: '' },
    ])
  })

  test('fan-out placement takes every eligible remote; bisect keeps the top-2 of the same ranking', () => {
    const busy = node('kovo-worker-1', { load1: 10 })
    const nodes = [
      LOCAL,
      busy,
      node('kovo-worker-2'),
      node('kovo-worker-3'),
      node('kovo-worker-4', { online: false }),
    ]
    assert.deepEqual(mb.pickSoloFanoutNodes({ nodes }), [
      'kovo-worker-2',
      'kovo-worker-3',
      'kovo-worker-1',
    ])
    assert.deepEqual(mb.pickBisectNodes({ nodes }), ['kovo-worker-2', 'kovo-worker-3'])
    assert.deepEqual(mb.pickSoloFanoutNodes([LOCAL, node('kovo-worker-2')]), [
      'kovo-worker-2',
      'local',
    ])
    assert.equal(mb.pickSoloFanoutNodes([LOCAL]), null)
    assert.equal(mb.defaultSoloFanoutHosts.length, 0, 'one production placement path')
  })

  test('partition + telemetry line', () => {
    const r = [
      { group: ['a'], pass: true },
      { group: [], pass: false },
      { group: ['b'], pass: false },
    ]
    const { passed, failed } = partitionSolo(r)
    assert.deepEqual([passed.length, failed.length], [1, 1])
    assert.equal(
      formatSoloFanoutLine({ batch: 3, nodes: 2, passed: 1, failed: 1, wallMs: 42 }),
      'SOLO_FANOUT batch=3 nodes=2 passed=1 failed=1 wall_ms=42',
    )
  })
})
