/**
 * GATE-CACHE Slice 3 guards (loopback: temp dirs + git only; no unit process is spawned):
 *  - enforce: a TEST unit whose first attempt hits a coordinator-seeded replica entry is skipped and logs
 *    `GATE_UNIT test:<file> outcome=hit`; a retry, `shadow`, a latched consult and this host's own unsigned PASS all
 *    still run (negative controls). The merge gate's PASS whose log carries that line is marked SCOPED_GATE (even on
 *    the full lane) and records the skipped file for the post-merge sweep;
 *  - sweep backstop: a sweep failing a skipped unit logs `GATE_UNIT_CACHE_UNSOUND` and latches every consult off until
 *    an operator clears it (a failing file nobody skipped does not; an unreadable tip list latches, fail closed);
 *  - default: a role-dispatched gate ships `shadow` unless the coordinator itself runs with `enforce`;
 *  - the `gate-unit-cache-single-path` invariant holds on this checkout and rejects its violating fixture;
 *  - real process: `run-fast-tests.sh` under `enforce` skips a file whose seeded entry hits (after a shadow run
 *    recorded its PASS and the coordinator's admission is simulated by filing it as a dispatched replica record).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { gateToolchain } from '../scripts/lib/gate-toolchain.mts'
import {
  ENTRY_VERSION,
  HOST_SYSTEM,
  unitIndexDigest,
} from '../scripts/lib/gate-unit-cache-store.mts'
import {
  openGateUnitSession,
  type GateUnitSpec,
  type UnitAttempt,
} from '../scripts/lib/gate-unit-cache.mts'
import { readConsultLatch, releaseSweepStateLatch } from '../scripts/lib/gate-unit-cache-latch.mts'
import { harnessKey, worktreeReader } from '../scripts/lib/gate-unit-cache-tree.mts'
import {
  latchOnSkippedUnitDisagreement,
  markScopedGatePass,
  readSweepMark,
  SCOPED_GATE_LANE,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'
import { openRemoteGateUnit } from '../scripts/lib/remote-gate-memo.mts'
import { invariant } from '../scripts/static-invariants/gate-unit-cache-single-path.mts'
import { commitCheckout, pulledBody } from './helpers/gate-unit-store-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s3-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

const repo = join(scratch, 'repo')
const { sha } = commitCheckout(repo, { 'README.md': 'app-a\n' })
/** The host-owned sweep mark / unit skips dir of every gate in this file (never the real `~/.config/kovo`). */
const GATE_ENV = { KOVO_GATE_STATE_DIR: join(scratch, 'host-gate-state') }
const FILE = 'tests/u.test.ts'
const UNIT = `test:${FILE}`
const spec: GateUnitSpec = {
  name: FILE,
  argv: ['u.mjs'],
  env: {},
  tempRoots: [],
  inputs: [],
  runs: [],
}

let n = 0
/** A gate checkout + store holding one PASS of `UNIT` whose reads re-derive (seeded replica or this host's own). */
function storeWith(where: 'replica' | 'own') {
  const dir = join(scratch, `s-${(n += 1)}`)
  const root = join(dir, 'root')
  mkdirSync(root, { recursive: true })
  writeFileSync(join(root, 'src.ts'), 'export {}\n')
  const env = { KOVO_CACHE_DIR: join(dir, 'cache'), KOVO_DATA_DIR: join(dir, 'data') }
  const toolchain = gateToolchain(root)
  const harness = harnessKey(worktreeReader(root), 'test', env)
  const inputs = sha256('')
  const key = sha256(
    JSON.stringify([ENTRY_VERSION, HOST_SYSTEM, UNIT, 'u.mjs', toolchain, inputs, harness.digest]),
  )
  const index = unitIndexDigest(UNIT, 'u.mjs', inputs)
  const read = { kind: 'untracked', path: 'src.ts', digest: `100644:${sha256('export {}\n')}` }
  const merge = { kind: 'dispatched', runId: 'run-1', role: 'merge' }
  const entry = {
    ...(JSON.parse(pulledBody(repo, sha, merge)) as object),
    unit: UNIT,
    key,
    index,
    toolchain,
    harness,
    reads: [read],
  }
  const store = join(env.KOVO_CACHE_DIR, 'gate-unit-cache')
  if (where === 'replica') {
    mkdirSync(join(store, index), { recursive: true })
    const record = JSON.stringify({ body: entry, mac: 'e'.repeat(64) })
    writeFileSync(join(store, index, `${'d'.repeat(64)}.json`), record)
  } else {
    mkdirSync(store, { recursive: true })
    writeFileSync(join(store, `${key}.json`), JSON.stringify(entry))
  }
  return { root, env, key }
}

function start(
  s: ReturnType<typeof storeWith>,
  extra: Record<string, string>,
  attempt: UnitAttempt = 'first',
) {
  const lines: string[] = []
  const env = { ...s.env, ...extra }
  const session = openGateUnitSession({
    lane: 'test',
    root: s.root,
    jobs: 1,
    env,
    log: l => lines.push(l),
  })
  assert.ok(session)
  const r = session.startTestUnit(spec, attempt)
  // A started unit is finished (its trace dir removed); it never ran, so its trace is uncacheable.
  if (r.kind === 'run') r.unit.finish({ pass: false, wallMs: 1, attempt })
  return { kind: r.kind, lines, summary: session.summary() }
}

test('enforce: a seeded hit skips the test file (outcome=hit); retry / shadow / latch / own PASS still run', () => {
  const seeded = storeWith('replica')
  const hit = start(seeded, { KOVO_GATE_UNIT_CACHE: 'enforce' })
  assert.equal(hit.kind, 'skip')
  const line = hit.lines.find(l => l.startsWith('GATE_UNIT '))
  assert.equal(
    line,
    `GATE_UNIT ${UNIT} outcome=hit entry=${seeded.key.slice(0, 12)} producer=merge/run-1 cpu_ms_saved=7`,
  )
  assert.match(hit.summary, / hit=1 skipped=1 mode=enforce /)

  // Negative controls: each runs the unit (its would-hit is still logged as a shadow line).
  assert.equal(
    start(seeded, { KOVO_GATE_UNIT_CACHE: 'enforce' }, 'overlap_flake_retry').kind,
    'run',
  )
  const shadow = start(seeded, { KOVO_GATE_UNIT_CACHE: 'shadow' })
  assert.equal(shadow.kind, 'run')
  assert.match(shadow.summary, / skipped=0 mode=shadow /)
  const latched = { KOVO_GATE_UNIT_CACHE: 'enforce', KOVO_GATE_UNIT_CONSULT: 'latched' }
  assert.equal(start(seeded, latched).kind, 'run')
  const own = start(storeWith('own'), { KOVO_GATE_UNIT_CACHE: 'enforce' })
  assert.equal(own.kind, 'run', 'an unsigned host-local PASS never skips a unit')
  assert.ok(
    own.lines.some(l => / would=hit /.test(l)),
    'it stays a shadow would-hit',
  )

  // The merge gate's PASS log carries the hit line: SCOPED_GATE even on the full lane, the skipped file recorded.
  const stateDir = join(scratch, 'gate-state')
  const log = join(scratch, 'gate.log')
  writeFileSync(log, `worker-gate: FAST_LANE=full\n${line}\nworker-gate: PASS (9s)\n`)
  const mark = markScopedGatePass({
    repo,
    tipSha: sha,
    baseSha: sha,
    stateDir,
    logPath: log,
    env: GATE_ENV,
  })
  assert.equal(mark.ok, true, mark.line)
  assert.match(mark.line, /GATE_UNIT_SKIPS recorded tip=\w{12} skipped=1 /)
  assert.match(mark.line, /SCOPED_GATE marked tip=\w{12} fast_lane=full,unit_cache_hit /)
  assert.deepEqual(readSweepMark(repo, sha, GATE_ENV), {
    kind: 'mark',
    mark: { lane: SCOPED_GATE_LANE, stateDir, baseSha: sha, fastLane: 'full,unit_cache_hit' },
  })
  const fullRepo = join(scratch, 'full-repo')
  const full = commitCheckout(fullRepo, { 'README.md': 'app-b\n' })
  const fullLog = join(scratch, 'full.log')
  writeFileSync(fullLog, 'worker-gate: FAST_LANE=full\nworker-gate: PASS (9s)\n')
  const at = {
    repo: fullRepo,
    tipSha: full.sha,
    baseSha: full.sha,
    stateDir,
    logPath: fullLog,
    env: GATE_ENV,
  }
  assert.deepEqual(
    markScopedGatePass(at),
    { ok: true, line: '' },
    'a full lane with no skip owes nothing',
  )
  assert.deepEqual(readSweepMark(fullRepo, full.sha, GATE_ENV), { kind: 'none' })
})

test('sweep backstop: failing a skipped unit latches consults off until an operator clears it', () => {
  const tipRepo = join(scratch, 'sweep-repo')
  const tip = commitCheckout(tipRepo, { 'README.md': 'app-a sweep\n' }).sha
  const log = join(scratch, 'sweep-gate.log')
  writeFileSync(
    log,
    `worker-gate: FAST_LANE=graph\nGATE_UNIT ${UNIT} outcome=hit entry=abc producer=merge/r cpu_ms_saved=1\n`,
  )
  const stateDir = join(scratch, 'sweep-state')
  assert.equal(
    markScopedGatePass({
      repo: tipRepo,
      tipSha: tip,
      baseSha: tip,
      stateDir,
      logPath: log,
      env: GATE_ENV,
    }).ok,
    true,
  )

  const env = { ...GATE_ENV, KOVO_DATA_DIR: join(scratch, 'sweep-data') }
  const lines: string[] = []
  const sweep = (failing: string[], tips: () => readonly string[] = () => [tip]) =>
    latchOnSkippedUnitDisagreement({
      repo: tipRepo,
      sha: tip,
      failing,
      tips,
      env,
      log: l => lines.push(l),
    })
  // Negative control: a failing file no gate skipped is a regression for MAIN_RED, not a cache disagreement.
  assert.equal(sweep(['tests/other.test.ts']), false)
  assert.deepEqual(readConsultLatch(env), { kind: 'open' })

  assert.equal(sweep(['tests/other.test.ts', FILE]), true)
  assert.equal(
    lines[0],
    `GATE_UNIT_CACHE_UNSOUND sweep=${tip} skipped_failing=["${FILE}@${tip.slice(0, 12)}"]`,
  )
  assert.match(lines[1]!, /^GATE_UNIT_CACHE_UNSOUND latch=\S+ reason=skipped_unit_disagreement /)
  const latch = readConsultLatch(env)
  assert.ok(latch.kind === 'latched' && latch.reason === 'skipped_unit_disagreement')
  // The sweep coming back on time never releases it: only an operator removes the latch file.
  releaseSweepStateLatch(env, () => {})
  assert.equal(readConsultLatch(env).kind, 'latched')
  // A latched host never skips: the seeded hit runs.
  const seeded = storeWith('replica')
  assert.equal(
    start(seeded, { KOVO_GATE_UNIT_CACHE: 'enforce', KOVO_DATA_DIR: env.KOVO_DATA_DIR }).kind,
    'run',
  )

  const faultEnv = { ...GATE_ENV, KOVO_DATA_DIR: join(scratch, 'fault-data') }
  const faulted = latchOnSkippedUnitDisagreement({
    repo: tipRepo,
    sha: tip,
    failing: ['tests/other.test.ts'],
    tips: () => {
      throw new Error('ledger unreadable')
    },
    env: faultEnv,
    log: () => {},
  })
  assert.equal(faulted, true, 'an unlistable tip set latches (fail closed)')
  assert.equal(readConsultLatch(faultEnv).kind, 'latched')
})

test('default: a dispatched gate ships no unit cache unless the coordinator runs with shadow or enforce', () => {
  const shipped = (mode: string | undefined) => {
    const dir = join(scratch, `coord-${(n += 1)}`)
    const env: NodeJS.ProcessEnv = {
      KOVO_DATA_DIR: join(dir, 'data'),
      KOVO_CACHE_DIR: join(dir, 'cache'),
    }
    if (mode !== undefined) env.KOVO_GATE_UNIT_CACHE = mode
    const u = openRemoteGateUnit({
      role: 'merge',
      runId: 'run-a',
      repoDir: repo,
      targetSha: sha,
      env,
      log: () => {},
    })
    return u === null ? null : u.seedLines.filter(l => l.startsWith('export KOVO_GATE_UNIT_CACHE='))
  }
  assert.equal(shipped(undefined), null)
  assert.equal(shipped(''), null)
  assert.equal(shipped('off'), null)
  assert.deepEqual(shipped('shadow'), ['export KOVO_GATE_UNIT_CACHE=shadow'])
  assert.deepEqual(shipped('enforce'), ['export KOVO_GATE_UNIT_CACHE=enforce'])
})

test('gate-unit-cache-single-path: this checkout holds; the violating fixture names each reintroduction', () => {
  assert.deepEqual(invariant.check(createRepoContext(ROOT)), [])
  const dir = join(scratch, 'inv')
  for (const [rel, text] of Object.entries(invariant.fixtures.violating)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const report = runInvariants([invariant], createRepoContext(dir))
  assert.equal(report.ok, false)
  assert.deepEqual(
    report.rules[0]!.violations.map(v => v.split(': ')[0]),
    [
      'scripts/lib/merge-batch-default-gate.mts:1',
      'scripts/lib/merge-batch-default-gate.mts:2',
      'scripts/lib/merge-batch-default-gate.mts:3',
      'scripts/lib/merge-gate-pass-receipt.mts',
      'scripts/worker-gate.sh:1',
    ],
  )
})

test('real process: run-fast-tests.sh under enforce skips a seeded hit and reports it', () => {
  const dir = join(scratch, 'runner')
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of Object.keys(env)) if (k.startsWith('KOVO_GATE_UNIT_')) delete env[k]
  Object.assign(env, {
    KOVO_CACHE_DIR: join(dir, 'cache'),
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_FAST_TEST_COMPILE_CACHE: '0',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_NO_FLAKE_RETRY: '1',
    KOVO_WARM_POOL: '0',
  })
  // Any small pure suite of this checkout: the unit under test.
  const file = 'tests/kernel-review-tp-twin-gate.test.ts'
  const run = (mode: string) => {
    const argv = [
      'scripts/run-fast-tests.sh',
      '--suites-only',
      '--json',
      '--quarantine',
      'tests/QUARANTINE.json',
    ]
    const r = spawnSync('bash', [...argv, '--file', file], {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...env, KOVO_GATE_UNIT_CACHE: mode },
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const files = (JSON.parse(r.stdout) as { files: { file: string; mode: string; ok: boolean }[] })
      .files
    return { stderr: r.stderr, files }
  }
  const first = run('shadow')
  assert.match(
    first.stderr,
    /GATE_UNIT_SHADOW unit=test:tests\/kernel-review-tp-twin-gate\.test\.ts would=miss /,
  )
  // The coordinator's admission, simulated: the node's own PASS filed as a dispatched gate's seeded replica record.
  const store = join(dir, 'cache', 'gate-unit-cache')
  const own = readdirSync(store).filter(f => /^[0-9a-f]{64}\.json$/.test(f))
  assert.equal(own.length, 1, `one clean PASS recorded: ${first.stderr}`)
  const body = JSON.parse(readFileSync(join(store, own[0]!), 'utf8')) as {
    index: string
    producer: object
  }
  rmSync(join(store, own[0]!))
  const seeded = {
    ...body,
    producer: { ...body.producer, kind: 'dispatched', runId: 'run-1', role: 'merge' },
  }
  mkdirSync(join(store, body.index), { recursive: true })
  writeFileSync(
    join(store, body.index, `${'d'.repeat(64)}.json`),
    JSON.stringify({ body: seeded, mac: 'e'.repeat(64) }),
  )
  const second = run('enforce')
  assert.match(
    second.stderr,
    /^GATE_UNIT test:tests\/kernel-review-tp-twin-gate\.test\.ts outcome=hit entry=[0-9a-f]{12} producer=merge\/run-1 /m,
  )
  assert.deepEqual(
    second.files.map(f => [f.file, f.mode, f.ok]),
    [[file, 'unit-cache-hit', true]],
  )
})
