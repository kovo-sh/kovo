/**
 * GATE-25S-FIX a: gate check memo PASSes cross hosts with the remote gate script (remote-gate-memo.mts). Loopback:
 * the coordinator memo and the "node" memo are two dirs; the generated POSIX sh lines run under a real `sh` against a
 * real checkout. A coordinator PASS for the gated tree lands in the node memo (and hits there); a PASS the node's gate
 * records rides back on stderr and installs in the coordinator memo; an entry for another tree never ships back.
 * GATE-CACHE-S2: the gate unit cache's generated seed / pull lines over the same real `sh`, a real traced unit as the
 * node gate, and the `pool-scheduler.mjs remote-gate --gate-role` CLI surface, end to end over ssh / scp PATH shims.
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
  assert.equal(entries.length, 2, 'the PASS entry and its toolchain sidecar ship')
  assert.equal(entries.filter(l => JSON.parse(l).kind === 'toolchain').length, 1)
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
  assert.equal(pulled.length, 2, `the new PASS + its toolchain sidecar: ${stderr.join('\n')}`)
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), false)
  for (const line of pulled) assert.equal(takeRemoteGateMemoLine(line, coordinator), 'installed')
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), true)
  const sidecars = readdirSync(join(coordinator.KOVO_GATE_MEMO_DIR, 'toolchains'))
  assert.ok(
    sidecars.every(n => /^[0-9a-f]{64}\.json$/.test(n)),
    sidecars.join(','),
  )
})

/** Run `fn`, returning the lines it wrote to stderr. */
function stderrOf(fn: () => void): string[] {
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(...String(chunk).split('\n').filter(Boolean))
    return true
  }) as typeof process.stderr.write
  try {
    fn()
  } finally {
    process.stderr.write = write
  }
  return lines
}

test('cross-host toolchain sidecar: a peer PASS under another node/ts names memo_key_mismatch on the node', () => {
  const OTHER: MemoCheck = { id: 'static:check-y:000000000000', scope: 'tree' }
  openGateMemo(repo, sha, coordinator)!.pass(OTHER)
  // The coordinator ran another toolchain: its entry key cannot hit on the node, only its sidecar names why.
  const sidecar = remoteGateMemoEntries(repo, sha, coordinator)
    .map(l => JSON.parse(l) as Record<string, unknown>)
    .find(o => o.kind === 'toolchain' && (o.key as { kind: string }).kind === OTHER.id)!
  const peer = JSON.stringify({ ...sidecar, node: 'v0.0.1', ts: '0.0.1' })
  const quiet = stderrOf(() => assert.equal(openGateMemo(repo, sha, node)!.hit(OTHER), false))
  assert.ok(!quiet.some(l => l.includes('memo_key_mismatch')), quiet.join('\n'))
  runRemote(remoteGateMemoSeedLines([peer]))
  const named = stderrOf(() => assert.equal(openGateMemo(repo, sha, node)!.hit(OTHER), false))
  assert.ok(
    named.some(
      l => / reason=toolchain_mismatch memo_key_mismatch=node\|ts$/.test(l) && l.includes(OTHER.id),
    ),
    named.join('\n'),
  )
})

test('sidecar lines install only under their own content address; malformed sidecars are rejected', () => {
  const sidecar = remoteGateMemoEntries(repo, sha, coordinator).find(
    l => JSON.parse(l).kind === 'toolchain',
  )!
  const o = JSON.parse(sidecar) as Record<string, unknown>
  const key = o.key as Record<string, unknown>
  const bad = [
    { ...o, kind: '../../escape' },
    { ...o, key: { ...key, node: 'v1' } },
    { ...o, key: { ...key, tree: '../../etc' } },
    { ...o, ts: 1 },
  ]
  for (const b of bad)
    assert.equal(
      takeRemoteGateMemoLine(`${REMOTE_GATE_MEMO_MARKER}${JSON.stringify(b)}`, coordinator),
      'malformed',
    )
  assert.deepEqual(remoteGateMemoSeedLines(bad.map(b => JSON.stringify(b))).slice(2, -1), [])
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
    KOVO_GATE_UNIT_CACHE: 'enforce',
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
  assert.equal(
    first.settle(0),
    'GATE_UNIT_TRANSPORT role=merge run=run-a mode=enforce shipped=0 pulled=1',
  )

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
  // The would-hit shadow line stays a printed line.
  const hitLine = b.find(l => / would=hit /.test(l))!
  assert.equal(second.take(hitLine), false)
  assert.match(second.settle(0), /shipped=1 pulled=1$/)
  assert.deepEqual(say, [])
})

test('spoofed stderr: a unit-printed marker line (no nonce) is rejected; a red gate signs nothing', () => {
  const env = {
    KOVO_GATE_UNIT_CACHE: 'enforce',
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

/**
 * Real process, end to end: `pool-scheduler.mjs remote-gate --gate-role merge` over `ssh` / `scp` PATH shims that run
 * the "node" side on this host (its own KOVO_CACHE_DIR replica). The role branch writes the dispatch ledger, injects
 * the seed / pull lines, takes the nonce-signed pull line off the ssh stderr stream, admits it on a green gate and
 * prints the transport summary; a red gate signs nothing; a faulting coordinator store never blocks the gate.
 */
function roleGateSandbox() {
  const dir = mkdtempSync(join(root, 'role-gate-'))
  const g = (cwd: string, ...args: string[]) => git(cwd, ...args)
  const local = join(dir, 'local')
  mkdirSync(local)
  g(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'a.txt'), 'base\n')
  g(local, 'add', '-A')
  g(local, 'commit', '-qm', 'base')
  const base = g(local, 'rev-parse', 'HEAD')
  const remote = join(dir, 'remote-repo')
  g(dir, 'clone', '-q', local, remote)
  writeFileSync(join(local, 'b.txt'), 'candidate\n')
  g(local, 'add', '-A')
  g(local, 'commit', '-qm', 'candidate')
  const candidate = g(local, 'rev-parse', 'HEAD')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const nodeCache = join(dir, 'node-cache')
  const ssh = join(bin, 'ssh')
  // ssh <opts> -- <host> <cmd>: run <cmd> here as the node (its own unit cache replica; stdin feeds `sh -s`).
  writeFileSync(
    ssh,
    `#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift 2\nexport KOVO_CACHE_DIR=${JSON.stringify(nodeCache)}\nexec sh -c "$*"\n`,
  )
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec cp "${1#kovo-test-a:}" "${2#kovo-test-a:}"\n',
  )
  for (const f of [ssh, scp]) execFileSync('chmod', ['755', f])
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_CACHE_DIR: join(dir, 'coordinator-cache'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: 'kovo-test-a', repoDir: remote },
      ],
    }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  }
  delete env.NODE_TEST_CONTEXT
  env.KOVO_GATE_UNIT_CACHE = 'enforce'
  const sched = join(process.cwd(), 'scripts', 'pool-scheduler.mjs')
  const run = (gateCmd: string, over: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(
      process.execPath,
      [
        sched,
        'remote-gate',
        '--host',
        'kovo-test-a',
        '--node-name',
        'kovo-test-a',
        '--sha',
        candidate,
        '--base-sha',
        base,
        '--gate-role',
        'merge',
        '--gate-cmd',
        gateCmd,
        '--json',
      ],
      { cwd: local, env: { ...env, ...over }, encoding: 'utf8' },
    )
    const res = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
    return {
      ...r,
      res,
      transport: r.stderr.split('\n').find(l => l.includes('GATE_UNIT_TRANSPORT')),
    }
  }
  return { dir, local, run, ledger: join(dir, 'data', 'gate-unit-cache', 'dispatch') }
}

// A node gate that records one "PASS" for this run (unverifiable body) in its replica and forges an unsigned marker.
const RECORD_GATE = [
  'd="${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/gate-unit-cache"',
  'r="${KOVO_GATE_UNIT_PRODUCER#merge:}"',
  `printf '{"producer":{"runId":"%s","role":"merge"}}' "$r" > "$d/forged.json"`,
  `printf '%s\\n' '${REMOTE_GATE_UNIT_MARKER}{"v":1}' >&2`,
].join('; ')

test('real process: remote-gate --gate-role ledgers the run, pulls back over ssh, admits fail-closed, summarizes', () => {
  const box = roleGateSandbox()
  const green = box.run(RECORD_GATE)
  assert.equal(green.status, 0, green.stderr)
  assert.equal(green.res.reason, 'pass', green.stderr)
  const run =
    /GATE_UNIT_TRANSPORT role=merge run=(\S+) mode=enforce shipped=0 pulled=0 rejected=\[(\S+)\]$/.exec(
      green.transport ?? '',
    )
  assert.ok(run, green.stderr)
  const reasons = run[2]!.split(',')
  assert.equal(
    reasons.length,
    2,
    'the signed pull line was admitted (and rejected) + the forged marker',
  )
  assert.ok(reasons.includes('spoofed') && reasons.some(r => r !== 'spoofed'), run[2])
  assert.match(green.stderr, /GATE_UNIT_REJECT reason=spoofed entry=pull/)
  assert.ok(
    !green.stderr.includes(REMOTE_GATE_UNIT_MARKER),
    'pull lines never reach the printed stderr',
  )
  assert.deepEqual(readdirSync(box.ledger), [`${run[1]}.json`])
  assert.match(readFileSync(join(box.ledger, `${run[1]}.json`), 'utf8'), /"role":"merge"/)

  const red = box.run(`${RECORD_GATE}; exit 3`)
  assert.equal(red.status, 3, red.stderr)
  assert.equal(red.res.reason, 'gate_failed')
  assert.match(red.transport ?? '', /shipped=0 pulled=0 rejected=\[spoofed\]$/, red.stderr)
  assert.equal(readdirSync(box.ledger).length, 2, 'every dispatched run is ledgered')

  // Custody inside the repo is refused: one GATE_UNIT_STORE_UNAVAILABLE line, the gate still runs and passes.
  const blind = box.run('true', { KOVO_DATA_DIR: join(box.local, '.data') })
  assert.equal(blind.status, 0, blind.stderr)
  assert.match(blind.stderr, /GATE_UNIT_STORE_UNAVAILABLE role=merge /)
  assert.equal(blind.transport, undefined)
})
