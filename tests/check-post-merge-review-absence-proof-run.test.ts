/**
 * `check-post-merge-review.mts --prove-absent` with the tests really run: the command a pool machine gets, in a checkout
 * of its own per tree, and once the whole script over a stand-in `ssh` and a stand-in reviewer program.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  type AskReviewer,
  opusReviewer,
} from '../scripts/lib/post-merge-review-absence-proof-review.mts'
import { sha256 } from '../scripts/lib/post-merge-review-absence-proof-trees.mts'
import { readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import {
  CATCHES,
  CONTROL,
  FAULTY,
  GOOD,
  passing,
  scenario,
  TEST_FILE,
  TESTS,
} from './helpers/absence-proof-rig.ts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const OPUS = 'claude-opus-5-6'
type Scenario = ReturnType<typeof scenario>

const stateOf = (f: Scenario) => ({
  ledger: readFileSync(f.ledger, 'utf8'),
  head: f.git('symbolic-ref', 'HEAD'),
  refs: f.git('for-each-ref'),
  status: f.git('status', '--porcelain'),
  worktrees: f.git('worktree', 'list', '--porcelain'),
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

test('real process: the script runs the tests over ssh, asks a fresh Opus session and records the proof', t => {
  const f = scenario(t)
  const script = (name: string, body: string, shell = '/bin/bash') => {
    const path = join(f.dir, name)
    writeFileSync(path, `#!${shell}\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }
  const node = join(f.dir, 'node')
  f.git('clone', '-q', f.repo, node)
  mkdirSync(join(node, 'node_modules'))
  // The session's launcher comes from the commit the script runs in, here and on a node.
  const launcher = JSON.stringify(join(ROOT, 'scripts/dispatch-worker.mjs'))
  f.land('main', 'launcher', {
    'scripts/dispatch-worker.mjs': `process.argv[1] = ${launcher}\nawait import(${launcher})\n`,
  })
  const state = f.env.KOVO_STATE_DIR!
  const [asked, says] = [join(f.dir, 'asked.json'), join(f.dir, 'says.json')]
  // Reads its checkout as the real one does, and answers after more prose than a session summary keeps.
  const claude = script(
    'claude',
    `const fs = require('node:fs')
const args = process.argv.slice(2)
const prompt = fs.readFileSync(0, 'utf8')
const { model, answers } = JSON.parse(fs.readFileSync(${JSON.stringify(says)}, 'utf8'))
const read = tree => fs.readFileSync('absence-review/' + tree + '/lib.mjs', 'utf8')
const trees = ['release', 'fault', 'fix'].map(read)
const tests = fs.readFileSync('absence-review/release/${TEST_FILE}', 'utf8')
fs.writeFileSync(${JSON.stringify(asked)}, JSON.stringify({ args, prompt, trees, tests, cwd: process.cwd() }))
const id = /absence-review-[0-9a-f]+/.exec(prompt)[0]
const line = verdict => 'ABSENCE_REVIEW ' + id + ' ' +
  JSON.stringify({ verdict, testsCoverFinding: true, releaseMayHoldFault: false, reason: 'r' })
const prose = Array.from({ length: 60 }, (_, i) => 'looked at ' + i + ' ' + 'x'.repeat(80))
const result = [...prose, ...answers.map(line)].join('\\n')
const say = frame => console.log(JSON.stringify(frame))
say({ type: 'system', subtype: 'init', model })
say({ type: 'result', subtype: 'success', is_error: false, result })`,
    '/usr/bin/env node',
  )
  const answer = (answers: readonly string[], model = OPUS) =>
    writeFileSync(says, JSON.stringify({ model, answers }))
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
    KOVO_DISPATCH_CLAUDE_BIN: claude,
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
  }
  const at = ['--root', f.repo, '--state-dir', state, '--commit', f.release]
  const cli = (...args: string[]) => {
    const argv = [join(ROOT, 'scripts/check-post-merge-review.mts'), ...args, ...at]
    const r = spawnSync(process.execPath, argv, { cwd: f.repo, env, encoding: 'utf8' })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const prove = ['--prove-absent', 'p0', '--control', CONTROL]
  const before = stateOf(f)
  const refused = (r: { code: number | null }, stderr: string, why: RegExp) => {
    assert.equal(r.code, 1, stderr)
    assert.match(stderr, why)
    assert.deepEqual(stateOf(f), before, 'no proof, no branch and no worktree is left')
  }
  const asksHere = (why: RegExp) => {
    const r = f.prove({ askReviewer: opusReviewer(f.repo, env, () => {}) })
    refused(r, r.err, why)
  }
  const fails = (why: RegExp) => {
    const r = cli(...prove)
    refused(r, r.stderr, why)
  }

  answer(['PASS'], 'claude-haiku-5-5')
  asksHere(/no proof, nothing is recorded: no review: the session ended with 42/)
  answer([])
  asksHere(/the review gave no answer line/)
  answer(['FAIL'])
  fails(/kind=kernel-review host=local [^]*the review did not pass it/)

  // The pool serves clones of this repository: with its objects, the session goes to the node.
  const objects = spawnSync('git', ['rev-parse', '--git-path', 'objects'], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  const lent = resolve(ROOT, objects.stdout.trim())
  writeFileSync(join(f.repo, '.git/objects/info/alternates'), `${lent}\n`)
  answer(['PASS', 'FAIL'])
  fails(/kind=kernel-review host=w1 [^]*the review gave more than one answer line/)

  answer(['PASS'])
  const done = cli(...prove)
  assert.equal(done.code, 0, done.stderr)
  assert.match(done.stderr, /kind=kernel-review host=w1 /)
  assert.match(done.stdout, new RegExp(`^PROVEN_ABSENT p0 from ${f.release} by 1 test`))
  const { args, prompt, trees, tests, cwd } = JSON.parse(readFileSync(asked, 'utf8'))
  assert.match(prompt, /lib\.mjs forgets org/)
  assert.deepEqual([trees, tests], [[GOOD, FAULTY, GOOD], TESTS])
  assert.ok(!cwd.startsWith(f.repo), cwd)
  // A new session that can only read, on the pinned model.
  const valueOf = (flag: string) => args[args.indexOf(flag) + 1]
  assert.deepEqual([valueOf('--model'), valueOf('--tools')], [OPUS, 'Read,Grep,Glob'])
  assert.ok(args.includes('--no-session-persistence'))
  for (const flag of [
    '--resume',
    '--continue',
    '--permission-mode',
    '--dangerously-skip-permissions',
  ])
    assert.ok(!args.includes(flag), flag)

  const [proof] = readLedger(f.ledger).absenceProofs
  assert.deepEqual([proof?.tests, proof?.review.model], [[CATCHES], OPUS])
  assert.deepEqual({ ...stateOf(f), ledger: '' }, { ...before, ledger: '' })

  const gate = cli('--fail-on-open')
  assert.equal(gate.code, 0, gate.stdout)
  assert.match(gate.stdout, /^EXCLUDED p0 proven absent from release commit .* not by git/m)
})

test('a recorded proof that Gemini Neon High reviewed stays valid', t => {
  const f = scenario(t)
  const neon: AskReviewer = q => {
    const answer = passing(q)
    return answer.kind === 'answered' ? { ...answer, model: 'gemini-4-neon-high' } : answer
  }
  assert.equal(f.prove({ askReviewer: neon }).code, 0)
  assert.equal(readLedger(f.ledger).absenceProofs[0]?.review.model, 'gemini-4-neon-high')
  assert.equal(f.check('--commit', f.release).code, 0)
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
