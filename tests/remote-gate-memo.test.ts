/**
 * GATE-25S-FIX a: gate check memo PASSes cross hosts with the remote gate script (remote-gate-memo.mts). Loopback:
 * the coordinator memo and the "node" memo are two dirs; the generated POSIX sh lines run under a real `sh` against a
 * real checkout. A coordinator PASS for the gated tree lands in the node memo (and hits there); a PASS the node's gate
 * records rides back on stderr and installs in the coordinator memo; an entry for another tree never ships back.
 * GATE-CACHE-S2: the gate unit cache's generated seed / pull lines over the same real `sh`, a real traced unit as the
 * node gate, and the `pool-scheduler.mjs remote-gate --gate-role` CLI surface.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { GATE_TSC_MEMO, openGateMemo, type MemoCheck } from '../scripts/lib/gate-memo.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  openRemoteGateUnit,
  REMOTE_GATE_MEMO_MARKER,
  REMOTE_GATE_UNIT_MARKER,
  remoteGateMemoEntries,
  remoteGateMemoPullLines,
  remoteGateMemoSeedLines,
  takeRemoteGateMemoLine,
} from '../scripts/lib/remote-gate-memo.mts'
import { writeUnitTracer } from './helpers/gate-unit-tracer-fixture.ts'
import { commitCheckout } from './helpers/gate-unit-store-fixture.ts'

const root = mkdtempSync(join(resolveKovoTmpDir(), 'remote-gate-memo-'))
after(() => rmSync(root, { recursive: true, force: true }))
const coordinator = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'coordinator-memo') }
const node = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'node-memo') }
const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    { cwd, encoding: 'utf8' },
  ).trim()

const repo = join(root, 'repo')
mkdirSync(repo)
git(repo, 'init', '--quiet')
writeFileSync(join(repo, 'a.txt'), 'one\n')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'one')
const sha = git(repo, 'rev-parse', 'HEAD')
const STATIC: MemoCheck = { id: 'static:check-x:000000000000', scope: 'tree' }

/** Run sh `lines` as the remote gate script would (REMOTE_TMP + WT set), with the node's memo env. */
function runRemote(lines: readonly string[]) {
  const tmp = join(root, 'remote-tmp')
  mkdirSync(tmp, { recursive: true })
  const r = spawnSync('sh', ['-c', ['set -eu', ...lines].join('\n')], {
    env: { ...node, REMOTE_TMP: tmp, WT: repo },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stderr.split('\n').filter(Boolean)
}

test('ship: a coordinator PASS for the gated tree is a hit on the node', () => {
  openGateMemo(repo, sha, coordinator)!.pass(GATE_TSC_MEMO)
  const entries = remoteGateMemoEntries(repo, sha, coordinator)
  assert.equal(entries.length, 1)
  assert.equal(openGateMemo(repo, sha, node)!.hit(GATE_TSC_MEMO), false)
  runRemote(remoteGateMemoSeedLines(entries))
  assert.equal(openGateMemo(repo, sha, node)!.hit(GATE_TSC_MEMO), true)
})

test("pull: the node gate's new PASS rides back and hits on the coordinator; shipped ones do not echo", () => {
  const seed = remoteGateMemoSeedLines(remoteGateMemoEntries(repo, sha, coordinator))
  // The "gate" in between: the node records one new PASS.
  const lib = join(process.cwd(), 'scripts/lib/gate-memo.mts')
  const record = `m.openGateMemo(process.env.WT, '${sha}', process.env).pass(${JSON.stringify(STATIC)})`
  const gate = `node -e ${JSON.stringify(`import('${lib}').then(m => ${record})`)}`
  const stderr = runRemote([...seed, gate, ...remoteGateMemoPullLines()])
  const pulled = stderr.filter(l => l.startsWith(REMOTE_GATE_MEMO_MARKER))
  assert.equal(pulled.length, 1, stderr.join('\n'))
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), false)
  assert.equal(takeRemoteGateMemoLine(pulled[0]!, coordinator), 'installed')
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), true)
})

test('a malformed pulled line is rejected; any other stderr line is not a memo line', () => {
  assert.equal(
    takeRemoteGateMemoLine(`${REMOTE_GATE_MEMO_MARKER}{"key":1}`, coordinator),
    'malformed',
  )
  assert.equal(takeRemoteGateMemoLine('worker-gate: PASS', coordinator), null)
})

/** A checkout (`app-a`) with the unit tracer (type-stripped), a unit reading one fixture, and a node gate driver. */
const LIB = join(process.cwd(), 'scripts', 'lib')
const unitRepo = join(root, 'unit-repo')
const tracer = writeUnitTracer(join(unitRepo, 'scripts', 'lib'))
writeFileSync(
  join(unitRepo, 'unit.mjs'),
  `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`,
)
writeFileSync(join(unitRepo, 'fixture.json'), '{"a":1}')
const { sha: unitSha } = commitCheckout(unitRepo)
const unitGate = join(root, 'unit-gate.mjs')
writeFileSync(
  unitGate,
  `import { openGateUnitSession, runTracedUnit } from ${JSON.stringify(join(LIB, 'gate-unit-cache.mts'))}\n` +
    `const s = openGateUnitSession({ lane: 'rt', root: process.env.WT, jobs: 1 })\n` +
    `const env = { PATH: process.env.PATH }\n` +
    `const u = s.begin({ name: 'unit', argv: ['unit.mjs'], env, tempRoots: [], inputs: [], runs: [] })\n` +
    `const run = { tracer: ${JSON.stringify(tracer)}, execArgv: [], script: 'unit.mjs', args: [], env }\n` +
    `process.exit(runTracedUnit(u, { ...run, cwd: process.env.WT }).status)\n`,
)

/**
 * One node's gate script slice under a real `sh`: seed lines, the traced unit gate (then `gateTail`, e.g. a unit's
 * spoofed marker line or a red exit, exactly as `remoteGateRunLines` brackets it), pull lines.
 */
function runUnitNode(
  name: string,
  seed: readonly string[],
  pull: readonly string[],
  gateTail = '',
  expectStatus = 0,
): string[] {
  const tmp = join(root, `${name}-tmp`)
  mkdirSync(tmp, { recursive: true })
  const gate = `(node ${JSON.stringify(unitGate)}${gateTail}) || exit $?`
  const r = spawnSync('sh', ['-c', ['set -eu', ...seed, gate, ...pull].join('\n')], {
    env: {
      PATH: process.env.PATH,
      HOME: join(root, `${name}-home`),
      KOVO_CACHE_DIR: join(root, `${name}-cache`),
      KOVO_TMPDIR: root,
      REMOTE_TMP: tmp,
      WT: unitRepo,
    },
    encoding: 'utf8',
  })
  assert.equal(r.status, expectStatus, r.stderr)
  return r.stderr.split('\n').filter(Boolean)
}

test('gate unit seed / pull lines: a node PASS rides back on stderr, signs, and seeds the next node into a hit', () => {
  const env = {
    KOVO_DATA_DIR: join(root, 'unit-data'),
    KOVO_CACHE_DIR: join(root, 'unit-coordinator'),
  }
  const say: string[] = []
  const open = (role: 'merge' | 'pre-enqueue', runId: string) =>
    openRemoteGateUnit({
      role,
      runId,
      repoDir: unitRepo,
      targetSha: unitSha,
      env,
      log: l => say.push(l),
    })
  const first = open('merge', 'run-a')
  assert.ok(first, say.join('\n'))
  const a = runUnitNode('node-a', first.seedLines, first.pullLines)
  assert.ok(
    a.some(l => /^GATE_UNIT_SHADOW unit=rt:unit would=miss reason=no_entry /.test(l)),
    a.join('\n'),
  )
  const pulled = a.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER))
  assert.equal(pulled.length, 1, a.join('\n'))
  assert.ok(pulled.every(l => first.take(l)))
  assert.equal(first.settle(0), 'GATE_UNIT_TRANSPORT role=merge run=run-a shipped=0 pulled=1')

  const second = open('pre-enqueue', 'run-b')
  assert.ok(second)
  const b = runUnitNode('node-b', second.seedLines, second.pullLines)
  assert.ok(
    b.some(l => /^GATE_UNIT_SHADOW unit=rt:unit would=hit /.test(l)),
    b.join('\n'),
  )
  const replica = join(root, 'node-b-cache', 'gate-unit-cache')
  assert.equal(
    readdirSync(replica, { recursive: true, encoding: 'utf8' }).filter(f => f.includes('/')).length,
    1,
  )
  // Only this run's PASSes ride back: node-b's re-record carries run-b, the seeded replica never echoes.
  const back = b.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER))
  assert.equal(back.length, 1)
  const json = Buffer.from(back[0]!.split(':')[1]!, 'base64').toString('utf8')
  assert.match(json, /"runId":"run-b","role":"pre-enqueue"/)
  assert.ok(second.take(back[0]!))
  // The would-hit shadow line stays printed and lands in the consult hit ledger as (tip, unit, entry).
  const hitLine = b.find(l => / would=hit /.test(l))!
  assert.equal(second.take(hitLine), false)
  assert.match(second.settle(0), /shipped=1 pulled=1$/)
  assert.deepEqual(say, [])
  const ledger = readFileSync(
    join(env.KOVO_DATA_DIR, 'gate-unit-cache', 'consult-hits.jsonl'),
    'utf8',
  )
  assert.deepEqual(
    ledger
      .trim()
      .split('\n')
      .map(l => {
        const { tip, unit, run, role } = JSON.parse(l) as Record<string, string>
        return { tip, unit, run, role }
      }),
    [{ tip: unitSha, unit: 'rt:unit', run: 'run-b', role: 'pre-enqueue' }],
  )
})

test('spoofed stderr: a unit-printed marker line (no nonce) is rejected; a red gate signs nothing', () => {
  const env = {
    KOVO_DATA_DIR: join(root, 'spoof-data'),
    KOVO_CACHE_DIR: join(root, 'spoof-coordinator'),
  }
  const say: string[] = []
  const open = (runId: string) =>
    openRemoteGateUnit({
      role: 'merge',
      runId,
      repoDir: unitRepo,
      targetSha: unitSha,
      env,
      log: l => say.push(l),
    })
  assert.ok(
    !open('run-s0')!.seedLines.some(l => l.startsWith('export GATE_UNIT_NONCE')),
    'nonce never exported',
  )
  // A unit on the shared stderr forges a PASS line (with and without a guessed nonce) while the gate runs.
  const forged = Buffer.from('{"v":"gate-unit-v3"}').toString('base64')
  const spoof = open('run-s1')!
  const tail = ` && printf '%s\\n' '${REMOTE_GATE_UNIT_MARKER}{"v":1}' '${REMOTE_GATE_UNIT_MARKER}${'0'.repeat(32)}:${forged}' >&2`
  const lines = runUnitNode('spoof-a', spoof.seedLines, spoof.pullLines, tail)
  const markers = lines.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER))
  assert.equal(markers.length, 3, lines.join('\n'))
  for (const l of markers) spoof.take(l)
  assert.match(spoof.settle(0), /pulled=1 rejected=\[spoofed,spoofed\]$/)
  assert.equal(say.filter(l => l.startsWith('GATE_UNIT_REJECT reason=spoofed')).length, 2)
  // A red gate exits before its pull lines; an entry line buffered before a non-zero exit is dropped, never signed.
  const red = open('run-s2')!
  const redLines = runUnitNode('spoof-b', red.seedLines, red.pullLines, ' && exit 3', 3)
  assert.deepEqual(
    redLines.filter(l => l.startsWith(REMOTE_GATE_UNIT_MARKER)),
    [],
  )
  const late = open('run-s3')!
  const good = runUnitNode('spoof-c', late.seedLines, late.pullLines)
  for (const l of good.filter(x => x.startsWith(REMOTE_GATE_UNIT_MARKER))) late.take(l)
  assert.match(late.settle(1), /pulled=0 dropped=1$/)
  assert.match(say.at(-1)!, /^GATE_UNIT_PULL_DROPPED run=run-s3 gate_exit=1 lines=1$/)
})

test('real process: remote-gate refuses an unknown --gate-role; the gate script brackets the gate with seed / pull', async () => {
  const sched = join(process.cwd(), 'scripts', 'pool-scheduler.mjs')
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
    gateCmd: 'echo THE-GATE',
  }
  const lines = buildRemoteGateScript({
    ...opts,
    gateUnit: { seedLines: ['#SEED'], pullLines: ['#PULL'] },
  }).split('\n')
  const gateAt = lines.findIndex(l => l.includes('THE-GATE'))
  assert.ok(
    lines.indexOf('#SEED') >= 0 &&
      lines.indexOf('#SEED') < gateAt &&
      gateAt < lines.indexOf('#PULL'),
  )
  assert.ok(
    !buildRemoteGateScript(opts).includes('KOVO_GATE_UNIT'),
    'a gate without a role never shadows the unit cache',
  )
})
