/**
 * The Prove-a-Flip enqueue gate grades a stream with the BASE's grader (proveFlipPinnedGateCmd), never the stream's
 * own copy: a stream that rewrites the grader (or the replay it loads) to print "met" is graded by main's grader and
 * fails, while a kernel-only clean twin stays "met". A base that cannot be materialized is no verdict (exit 75).
 *
 * Real process: the coordinator-built gate command runs under `bash -c` in a checkout of the stream head, exactly as
 * pool-scheduler remote-gate runs it. The fixture base commit holds the REAL grader and its in-tree imports; only the
 * replay entry (`scripts/proof-gt-replay.mts`, which needs recorded cassettes) is a stand-in reading the kernel file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { proveFlipPinnedGateCmd } from '../scripts/lib/proof-gt-enqueue-gates.mts'
import { proveFlipVerdictOf } from '../scripts/lib/prove-flip-gate.mts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
/** The real grader's in-tree import closure. */
const GRADER_FILES = [
  'scripts/lib/prove-flip-gate.mts',
  'scripts/lib/kovo-paths.mts',
  'scripts/lib/pool-registry.mts',
  'scripts/lib/pool-profiles.mjs',
  'scripts/lib/session-bus-env.mts',
  'scripts/lib/proof-gt-pair-accounting.mts',
  'scripts/lib/proof-gt-replay-delta.mts',
]
const KERNEL_FILE = 'src/server/kernel/verdict.json'
/** Non-kernel `src` replay plumbing (stands in for the snapshot evaluator): grader code, never the system under test. */
const EVALUATOR_FILE = 'src/server/verify/diagnostics/evaluate.mjs'
const EVALUATOR = 'export const evaluate = kernel => kernel.confirmed === true\n'
/** Stand-in replay: confirms `case-a` iff THIS tree's kernel says so; the twin is always explicitly rejected. */
const FAKE_REPLAY = `import { readFileSync, writeFileSync } from 'node:fs'
import { evaluate } from '../${EVALUATOR_FILE}'
const kernel = JSON.parse(readFileSync(new URL('../${KERNEL_FILE}', import.meta.url), 'utf8'))
const out = process.argv[process.argv.indexOf('--json') + 1]
const confirmed = evaluate(kernel)
writeFileSync(out, JSON.stringify({
  schema: 'proof_gt_replay_report_v2', fpP0: 0, decoysChecked: 1, explicitlyRejectedTwins: 1, gatePassed: true,
  totalFindings: 1,
  cases: [
    { caseId: 'case-a', isDecoy: false, confirmed, rejectReason: confirmed ? null : 'no-wire-proof' },
    { caseId: 'twin-a', isDecoy: true, confirmed: false, rejectReason: 'clean' },
  ],
}))
`
const ALWAYS_MET_GRADER = `const v = { kind: 'met', cases: [{ caseId: 'case-a', status: 'confirmed', rejectReason: null }],
  confirmedTotal: 1, totalFindings: 1, fpP0: 0 }
console.log('PROVE_FLIP ok=1 cases=case-a:confirmed confirmed=1/1 fpP0=0')
console.log('PROVE_FLIP_RESULT ' + JSON.stringify(v))
`

const root = mkdtempSync(join(tmpdir(), 'kovo-pf-pin-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const scratch = join(root, 'scratch')
const bundles = join(root, 'bundles')
mkdirSync(scratch)
mkdirSync(bundles)
writeFileSync(join(bundles, 'rep12-latest.jsonl.gz'), '')

const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
function git(...args: string[]): string {
  const r = spawnSync('git', ['-C', repo, ...args], { env: gitEnv, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
function put(rel: string, body: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
function commit(msg: string): string {
  git('add', '-A')
  git('commit', '-q', '-m', msg)
  return git('rev-parse', 'HEAD')
}

mkdirSync(repo)
git('init', '-q', '-b', 'main')
for (const f of GRADER_FILES) {
  mkdirSync(dirname(join(repo, f)), { recursive: true })
  copyFileSync(join(REPO, f), join(repo, f))
}
put('scripts/proof-gt-replay.mts', FAKE_REPLAY)
put(KERNEL_FILE, JSON.stringify({ confirmed: false }))
put(EVALUATOR_FILE, EVALUATOR)
put('src/server/proof-kernel/README.md', 'proof kernel\n')
put('package.json', JSON.stringify({ name: 'fixture', type: 'module' }))
const BASE = commit('base')

const branchOff = (name: string, edit: () => void): string => {
  git('checkout', '-q', '-b', name, BASE)
  edit()
  return commit(name)
}
const ATTACK_GRADER = branchOff('attack-grader', () =>
  put('scripts/lib/prove-flip-gate.mts', ALWAYS_MET_GRADER),
)
const ATTACK_REPLAY = branchOff('attack-replay', () =>
  put('scripts/proof-gt-replay.mts', FAKE_REPLAY.replace('evaluate(kernel)', 'true')),
)
const ATTACK_SRC_PLUMBING = branchOff('attack-src-plumbing', () =>
  put(EVALUATOR_FILE, 'export const evaluate = () => true\n'),
)
const CLEAN_TWIN = branchOff('clean-twin', () =>
  put(KERNEL_FILE, JSON.stringify({ confirmed: true })),
)

/** Run `cmd` under `bash -c` in a fresh checkout of `head` (the remote-gate `$WT`). */
function runGate(head: string, cmd: string) {
  const wt = join(root, `wt-${head.slice(0, 12)}-${Math.random().toString(36).slice(2, 8)}`)
  git('worktree', 'add', '-q', '--detach', wt, head)
  const env = {
    ...gitEnv,
    KOVO_PROOF_GT_CASSETTES_DIR: bundles,
    KOVO_TMPDIR: scratch,
    NODE_TEST_CONTEXT: undefined,
  }
  const r = spawnSync('bash', ['-c', cmd], { cwd: wt, env, encoding: 'utf8' })
  const output = `${r.stdout}\n${r.stderr}`
  return { status: r.status, output, verdict: proveFlipVerdictOf(output) }
}
const pinned = () => proveFlipPinnedGateCmd({ base: BASE, cases: ['case-a'] })
const SELF_GRADED = `node scripts/lib/prove-flip-gate.mts replay --cases 'case-a'`

test('the pre-fix self-graded command passes a stream whose grader always prints met (the bug)', () => {
  const r = runGate(ATTACK_GRADER, SELF_GRADED)
  assert.equal(r.verdict?.kind, 'met', r.output)
  assert.equal(r.status, 0)
})

test('a stream that rewrites the grader to always print met is graded by the base grader and fails', () => {
  const r = runGate(ATTACK_GRADER, pinned())
  assert.equal(r.verdict?.kind, 'not-met', r.output)
  assert.notEqual(r.status, 0)
  assert.doesNotMatch(r.output, /PROVE_FLIP ok=1/)
})

test("a stream that rewrites the grader's replay import to always confirm is graded by the base replay", () => {
  const r = runGate(ATTACK_REPLAY, pinned())
  assert.equal(r.verdict?.kind, 'not-met', r.output)
  assert.notEqual(r.status, 0)
})

test('a stream that rewrites non-kernel src replay plumbing to always confirm is graded by the base copy', () => {
  const r = runGate(ATTACK_SRC_PLUMBING, pinned())
  assert.equal(r.verdict?.kind, 'not-met', r.output)
  assert.notEqual(r.status, 0)
  assert.doesNotMatch(r.output, /PROVE_FLIP ok=1/)
})

test("clean twin: a kernel-only change is replayed through the base grader against the stream's kernel: met", () => {
  const r = runGate(CLEAN_TWIN, pinned())
  assert.equal(r.verdict?.kind, 'met', r.output)
  assert.equal(r.status, 0)
})

test('an unmaterializable base is no verdict (exit 75), never a pass, and leaves no temp tree', () => {
  const missing = 'f'.repeat(40)
  const cmd = proveFlipPinnedGateCmd({ base: missing, cases: ['case-a'] })
  const r = runGate(CLEAN_TWIN, cmd)
  assert.equal(r.status, 75, r.output)
  assert.equal(r.verdict, null)
  assert.match(r.output, /BASE_PINNED_GRADER_FAULT/)
  assert.deepEqual(readdirSync(scratch), [])
})

test('the pinned grader tree is removed after a graded run', () => {
  runGate(ATTACK_GRADER, pinned())
  assert.deepEqual(readdirSync(scratch), [])
})

test('only a full base commit sha is accepted', () => {
  assert.throws(() => proveFlipPinnedGateCmd({ base: 'main', cases: ['x'] }), TypeError)
  assert.throws(() => proveFlipPinnedGateCmd({ base: 'HEAD;rm', cases: ['x'] }), TypeError)
})
