/**
 * `check-post-merge-review.mts --prove-absent` with the tests really run: the command a pool machine gets, in a checkout
 * of its own per tree, and once the whole script over a stand-in `ssh` and a stand-in reviewer program.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { sha256 } from '../scripts/lib/post-merge-review-absence-proof-trees.mts'
import { readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import {
  CATCHES,
  CONTROL,
  FAULTY,
  GOOD,
  scenario,
  TEST_FILE,
  TESTS,
} from './helpers/absence-proof-rig.ts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
type Scenario = ReturnType<typeof scenario>

const stateOf = (f: Scenario) => ({
  ledger: readFileSync(f.ledger, 'utf8'),
  head: f.git('symbolic-ref', 'HEAD'),
  refs: f.git('for-each-ref'),
  status: f.git('status', '--porcelain'),
  worktrees: f.git('worktree', 'list'),
})

/** A patch file that turns the test file of the fix into `body` (and writes `other`). */
function patchOf(f: Scenario, body: string, other: Record<string, string> = {}): string {
  f.git('checkout', '-q', '--detach', f.fix)
  for (const [path, text] of Object.entries({ [TEST_FILE]: body, ...other }))
    writeFileSync(join(f.repo, path), text)
  const patch = join(f.dir, 'adapted.patch')
  writeFileSync(patch, `${f.git('diff')}\n`)
  f.git('checkout', '-q', '--force', 'main')
  return patch
}

test('the tests of the fix run on the three trees and leave the repository as it was', t => {
  const f = scenario(t)
  const before = stateOf(f)
  const done = f.prove({}, { dryRun: true })
  assert.equal(done.code, 0, done.err)
  const proof = JSON.parse(done.out)
  assert.deepEqual([proof.tests, proof.control], [[CATCHES], CONTROL])
  assert.deepEqual(proof.files, [{ path: TEST_FILE, sha256: sha256(Buffer.from(TESTS)) }])
  assert.deepEqual(stateOf(f), before)
  const short = f.prove({}, { dryRun: true, control: 'one object is itself' })
  assert.equal(JSON.parse(short.out).control, CONTROL, 'a control may be named without its file')
})

test('a release that fails, skips, lacks or cannot load one of the tests is not cleared', t => {
  const cases = [
    [{ 'lib.mjs': FAULTY }, /are two objects is failed/],
    [{ 'skip.txt': '' }, /are two objects is skipped/],
    [{ 'drop.txt': '' }, /are two objects is missing/],
    [{ 'lib.mjs': 'export const other = 1\n' }, /did not load .*are two objects is missing/],
    // It never matches anything: only the control sees that.
    [{ 'lib.mjs': 'export const same = () => false\n' }, /control did not pass on the release/],
  ] as const
  for (const [release, why] of cases) {
    const f = scenario(t, { release })
    const r = f.prove()
    assert.equal(r.code, 1, String(why))
    assert.match(r.err, why)
    assert.deepEqual(readLedger(f.ledger).absenceProofs, [])
  }
})

test('tests that do not catch the fault prove nothing', t => {
  const blind = scenario(t, {
    fix: { [TEST_FILE]: TESTS.replace("org: 'b' }), false", "org: 'a' }), true") },
  })
  assert.match(blind.prove().err, /no test of .* fails without the fix/)
  // A file that cannot load without the fix fails there for a reason of its own.
  const unloaded = scenario(t, {
    fix: { 'pair.mjs': 'export {}\n', [TEST_FILE]: `import '../pair.mjs'\n${TESTS}` },
  })
  assert.match(unloaded.prove().err, /no test of .* fails without the fix/)
  const none = scenario(t, { fix: { [TEST_FILE]: TESTS, 'tests/late.test.mjs': 'void 0\n' } })
  assert.equal(none.prove({}, { dryRun: true }).code, 0, 'a file without tests changes nothing')
})

test('adapted tests: only the test files, and they must still catch the fault', t => {
  const f = scenario(t, {
    release: { 'lib.mjs': GOOD.replace('same', 'equal') },
  })
  assert.match(f.prove().err, /is missing/, 'the release has the function under another name')
  const both = TESTS.replace(
    "import { same } from '../lib.mjs'",
    "import * as lib from '../lib.mjs'\nconst same = lib.same ?? lib.equal",
  )
  const adaptedTests = patchOf(f, both)
  const patch = readFileSync(adaptedTests)
  const done = f.prove({}, { adaptedTests })
  assert.equal(done.code, 0, done.err)
  const [proof] = readLedger(f.ledger).absenceProofs
  assert.equal(proof?.adaptation, sha256(patch))
  assert.deepEqual(proof.files, [{ path: TEST_FILE, sha256: sha256(Buffer.from(both)) }])
  assert.equal(f.check('--commit', f.release).code, 0)

  const before = stateOf(f)
  const refused = (body: string, why: RegExp, other?: Record<string, string>) => {
    const r = f.prove({}, { adaptedTests: patchOf(f, body, other) })
    assert.equal(r.code, 1, String(why))
    assert.match(r.err, why)
  }
  refused(both.replace(/assert\.equal\(same\(.*false\)/, 'assert.ok(true)'), /no test of/)
  refused(both, /touches lib\.mjs/, { 'lib.mjs': `${GOOD}// x\n` })
  writeFileSync(join(f.dir, 'adapted.patch'), 'no patch\n')
  assert.match(f.prove({}, { adaptedTests }).err, /git apply/)
  assert.match(f.prove({}, { adaptedTests: join(f.dir, 'none') }).err, /ENOENT/)
  assert.deepEqual(stateOf(f), before)
})

test('real process: the script runs the tests over ssh, asks the reviewer program and records the proof', t => {
  const f = scenario(t)
  const script = (name: string, body: string) => {
    const path = join(f.dir, name)
    writeFileSync(path, `#!/bin/bash\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }
  const node = join(f.dir, 'node')
  f.git('clone', '-q', f.repo, node)
  mkdirSync(join(node, 'node_modules'))
  // The reviewer is started from the checkout the script runs in.
  symlinkSync(join(ROOT, 'scripts'), join(f.repo, 'scripts'))
  const state = f.env.KOVO_STATE_DIR!
  const asked = join(f.dir, 'asked')
  const agy = (verdict: string) =>
    script(
      'agy',
      `printf '%s' "\${!#}" > '${asked}'
id=$(grep -o 'absence-review-[0-9a-f]*' '${asked}' | head -1)
printf '{"result":"ABSENCE_REVIEW %s {\\\\"verdict\\\\":\\\\"${verdict}\\\\",\\\\"testsCoverFinding\\\\":true,\\\\"releaseMayHoldFault\\\\":false}"}\\n' "$id"`,
    )
  const skip = 'while [ "$1" != -- ]; do shift; done'
  const env = {
    ...f.env,
    KOVO_GATE_STATE_DIR: state,
    KOVO_WORKTREES_DIR: join(f.dir, 'worktrees'),
    KOVO_POOL_LEASES_PATH: join(f.dir, 'leases.json'),
    KOVO_TSC_CACHE_FILE: join(f.dir, 'no-seed'),
    KOVO_STRICT_CACHE_FILE: join(f.dir, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local' }, { name: 'w1', repoDir: node }],
    }),
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify({ local: IDLE_PROBE, w1: IDLE_PROBE }),
    KOVO_SSH_BIN: script('ssh', `${skip}\nshift 2\nexec sh -c "$*"`),
    KOVO_SCP_BIN: script('scp', `${skip}\nshift\nexec cp "\${1#w1:}" "\${2#w1:}"`),
    KOVO_DISPATCH_AGY_BIN: agy('FAIL'),
  }
  const at = ['--root', f.repo, '--state-dir', state, '--commit', f.release]
  const cli = (...args: string[]) => {
    const argv = [join(ROOT, 'scripts/check-post-merge-review.mts'), ...args, ...at]
    const r = spawnSync(process.execPath, argv, { cwd: f.repo, env, encoding: 'utf8' })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const prove = ['--prove-absent', 'p0', '--control', CONTROL]
  const refs = f.git('for-each-ref')

  const outage = cli(...prove)
  assert.equal(outage.code, 1, outage.stderr)
  assert.match(
    outage.stderr,
    /no proof, nothing is recorded: no review: Gemini Neon High cannot run/,
  )
  const signedIn = { online: true, agyVersion: '1.0.0', signedIn: true, geminiRemainingPct: 90 }
  const record = { node: 'local', ...signedIn, updatedAt: new Date().toISOString() }
  writeFileSync(join(state, 'agy-nodes.json'), JSON.stringify({ nodes: [record] }))
  const rejected = cli(...prove)
  assert.equal(rejected.code, 1, rejected.stderr)
  assert.match(rejected.stderr, /the review did not pass it/)
  assert.deepEqual(readLedger(f.ledger).absenceProofs, [])

  agy('PASS')
  const done = cli(...prove)
  assert.equal(done.code, 0, done.stderr)
  assert.match(done.stdout, new RegExp(`^PROVEN_ABSENT p0 from ${f.release} by 1 test`))
  assert.match(readFileSync(asked, 'utf8'), /lib\.mjs forgets org/)
  const [proof] = readLedger(f.ledger).absenceProofs
  assert.deepEqual([proof?.tests, proof?.review.model], [[CATCHES], 'gemini-4-neon-high'])
  assert.equal(f.git('for-each-ref'), refs, 'no branch is left')
  assert.equal(f.git('worktree', 'list').split('\n').length, 1, 'and no worktree')

  const gate = cli('--fail-on-open')
  assert.equal(gate.code, 0, gate.stdout)
  assert.match(gate.stdout, /^EXCLUDED p0 proven absent from release commit .* not by git/m)
})

test('real process: the flags are checked before anything runs', t => {
  const f = scenario(t)
  const cli = (...args: string[]) => {
    const argv = [join(ROOT, 'scripts/check-post-merge-review.mts'), ...args]
    const env = { ...f.env, KOVO_GATE_STATE_DIR: f.env.KOVO_STATE_DIR }
    const r = spawnSync(process.execPath, [...argv, '--root', f.repo], { env, encoding: 'utf8' })
    return [r.status, r.stderr] as const
  }
  const full = ['--prove-absent', 'p0', '--commit', f.release, '--control', CONTROL]
  for (const [args, code, why] of [
    [full.slice(0, 4), 2, /requires --commit <release> and --control/],
    [[...full.slice(0, 2), ...full.slice(4)], 2, /requires --commit <release> and --control/],
    [['--list-open', '--control', 'x'], 2, /require --prove-absent/],
    [['--fail-on-open', '--dry-run'], 2, /--dry-run requires/],
    [[...full.slice(0, 3), 'f'.repeat(40), ...full.slice(4)], 1, /does not resolve to a commit/],
  ] as const) {
    const [status, stderr] = cli(...args)
    assert.equal(status, code, stderr)
    assert.match(stderr, why)
  }
})
