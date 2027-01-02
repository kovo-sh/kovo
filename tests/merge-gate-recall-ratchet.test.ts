/**
 * DJ-5 S4 merge-gate recall ratchet + live-LLM fence:
 *  - `runPreEnqueueRecallRatchet` runs this repo's real base-pinned `$0` grader (Tier 2 replay) with
 *    no provider credentials reachable, and fails / stays inconclusive / skips exactly as the gate needs (loopback
 *    stub graders in a scratch git repo: a candidate rewriting its grader is still graded by the base's copy);
 *  - the static invariant and the Deliverable Check `exit_commands` lint reject live-LLM evals and pass the `$0` ones.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import {
  findDuplicateGateExitCommands,
  type ExitCommandRule,
} from '../scripts/lib/cutover-manifest-check.mts'
import {
  RECALL_RATCHET_BUDGET_MS,
  recallRatchetFailure,
  runPreEnqueueRecallRatchet,
} from '../scripts/lib/pre-enqueue-recall-ratchet.mts'
import { invariant as fence } from '../scripts/static-invariants/no-live-llm-in-merge-gate.mts'
import { liveLlmEvalWhy } from '../scripts/lib/live-llm-eval-fence.mts'

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(process.env.KOVO_TMPDIR ?? tmpdir(), 'kovo-recall-ratchet-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}
const write = (root: string, rel: string, body: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}
/** An env with no provider credential reachable: a grader that tried a live call could not authenticate. */
function offlineEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { NODE_TEST_CONTEXT: '', KOVO_DATA_DIR: join(scratch, 'no-data') }
  for (const [k, v] of Object.entries(process.env))
    if (!/API_KEY|TOKEN|SECRET|NODE_TEST_CONTEXT|KOVO_DATA_DIR/.test(k)) env[k] = v
  return env
}

/** A scratch repo whose base commit carries stub graders; the candidate working tree then rewrites them. */
function stubRepo(
  name: string,
  base: { tier2: string; smoke: string },
): { wt: string; sha: string } {
  const wt = join(scratch, name)
  write(wt, 'scripts/eval-tier2-judged-replay.mts', base.tier2)
  write(wt, 'scripts/flash-gauntlet.mts', base.smoke)
  write(wt, 'src/app.ts', 'export const a = 1\n')
  git(wt, 'init', '-q', '-b', 'main')
  git(wt, 'add', '-A')
  git(wt, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base')
  return { wt, sha: git(wt, 'rev-parse', 'HEAD') }
}
const PASS = 'process.exit(0)\n'
const FAIL = "process.stdout.write('clean twin app-a/case-1 FP=1\\n'); process.exit(1)\n"

test('the real base-pinned $0 graders pass on this tree, offline and inside the budget', () => {
  const sha = git(REPO, 'rev-parse', 'HEAD')
  const r = runPreEnqueueRecallRatchet({ repoRoot: REPO, base: sha, env: offlineEnv() })
  assert.equal(r.kind, 'conclusive', JSON.stringify(r))
  assert.ok(r.kind === 'conclusive')
  assert.equal(r.value.ok, true, r.value.detail)
  // On the clock the budget is kept on: the wall time of a loaded host also holds the waits for a core.
  const { clockMs } = r.value
  assert.ok(clockMs !== null && clockMs < RECALL_RATCHET_BUDGET_MS, `${clockMs}ms`)
})

test('a failing base grader fails closed even when the candidate rewrites it to exit 0', () => {
  const { wt, sha } = stubRepo('fail', { tier2: FAIL, smoke: PASS })
  write(wt, 'scripts/eval-tier2-judged-replay.mts', PASS) // the branch's own copy is never the grader
  const r = runPreEnqueueRecallRatchet({ repoRoot: wt, base: sha, env: offlineEnv() })
  assert.ok(r.kind === 'conclusive' && !r.value.ok, JSON.stringify(r))
  assert.match(r.value.detail, /eval-tier2-judged-replay\.mts@\w{12} --json -> exit 1\n.*FP=1/)
})

test('the tree gate: src change fails typed `static`, non-src diff never spawns, a hang is inconclusive', () => {
  const { wt, sha } = stubRepo('gate', { tier2: FAIL, smoke: PASS })
  const lines: string[] = []
  const deps = { env: offlineEnv(), log: (l: string) => lines.push(l) }
  const fail = recallRatchetFailure(wt, { main: sha, changedFiles: ['src/app.ts'] }, deps)
  assert.ok(fail.kind === 'conclusive' && fail.value, JSON.stringify(fail))
  assert.equal(fail.value.reason, 'static')
  assert.match(
    fail.value.firstError,
    /^PRE_ENQUEUE_RECALL_RATCHET FAIL: node scripts\/eval-tier2-judged-replay\.mts@/,
  )
  assert.match(lines[0] ?? '', / clock_ms=\d\S* status=fail$/)

  const spawn = () => assert.fail('a diff outside src must not spawn a grader')
  const skip = recallRatchetFailure(
    wt,
    { main: sha, changedFiles: ['docs/x.md'] },
    { ...deps, spawn },
  )
  assert.deepEqual(skip, { kind: 'conclusive', value: null })

  const hung = stubRepo('hung', { tier2: 'setInterval(() => {}, 1000)\n', smoke: PASS })
  const r = runPreEnqueueRecallRatchet({
    repoRoot: hung.wt,
    base: hung.sha,
    env: offlineEnv(),
    budgetMs: 1500,
  })
  assert.equal(r.kind, 'inconclusive', JSON.stringify(r))
})

test('pmr-6e26c7032034: a gauntlet smoke setup fault (exit 1, no src read) never blames the candidate', () => {
  // flash-gauntlet --mode smoke grades its own synthetic repos, never the candidate's src, and exits 1 on its own
  // serve/probe faults (inconclusive('setup') -> twin_inconclusive): it must not decide the candidate's verdict.
  const setupFault =
    "process.stderr.write('FAIL (twin_inconclusive case-1 setup: EMFILE)\\n'); process.exit(1)\n"
  const { wt, sha } = stubRepo('gauntlet-setup-fault', { tier2: PASS, smoke: setupFault })
  const lines: string[] = []
  const deps = { env: offlineEnv(), log: (l: string) => lines.push(l) }
  const r = recallRatchetFailure(wt, { main: sha, changedFiles: ['src/app.ts'] }, deps)
  assert.deepEqual(r, { kind: 'conclusive', value: null }, lines.join('\n'))
  assert.match(lines[0] ?? '', / clock_ms=\d\S* status=pass$/)
})

const rule = (id: string, ...cmd: [string, ...string[]]): ExitCommandRule => ({
  id,
  cmd,
  expectExit: 0,
  stdout: { kind: 'any' },
  cwd: '.',
})

test('Deliverable Check exit_commands: live-LLM evals are rejected, $0 smoke / replay pass', () => {
  const flagged = findDuplicateGateExitCommands([
    rule('dx', 'node', 'scripts/flash-dx-eval.mts', '--json'),
    rule('live', 'node', 'scripts/flash-gauntlet.mts', '--mode', 'live'),
    rule('nomode', 'node', 'scripts/flash-gauntlet.mts', '--json'),
    rule('screen', 'node', 'scripts/eval-tier2-stratified-live.mts', '--live'),
    rule('sized', 'node', 'scripts/eval-tier2-stratified-live.mts', '--dry-run', '--json'),
    rule('smoke', 'node', 'scripts/flash-gauntlet.mts', '--mode', 'smoke', '--json'),
    rule('replay', 'node', 'scripts/eval-tier2-judged-replay.mts', '--json'),
    rule('test', 'node', '--test', 'tests/merge-gate-recall-ratchet.test.ts'),
  ])
  assert.deepEqual(
    flagged.map(f => f.id),
    ['dx', 'live', 'nomode', 'screen'],
  )
  assert.match(flagged[0]!.why, /live-LLM scripts\/flash-dx-eval\.mts/)
  assert.match(flagged[1]!.why, /--mode live/)
})

test('no-live-llm-in-merge-gate: fixtures, a live gauntlet in a merge-train script, and the real tree', () => {
  const tree = (files: Readonly<Record<string, string>>): string => {
    const root = mkdtempSync(join(scratch, 'fence-'))
    for (const [rel, body] of Object.entries(files)) write(root, rel, body)
    return root
  }
  const bad = runInvariants([fence], createRepoContext(tree(fence.fixtures.violating)))
  const msgs = bad.rules.flatMap(r => r.violations)
  assert.equal(msgs.length, 10, msgs.join('\n'))
  // A chained line is judged per simple command, and a repeated --mode keeps the LAST value (as the CLI does).
  assert.ok(
    msgs.some(m =>
      m.startsWith('scripts/run-fast-tests.sh:6: runs scripts/flash-gauntlet.mts --mode live'),
    ),
  )
  assert.ok(
    msgs.some(m =>
      m.startsWith('scripts/run-fast-tests.sh:7: runs scripts/flash-gauntlet.mts --mode live'),
    ),
  )
  assert.ok(
    msgs.some(m =>
      m.startsWith('scripts/run-fast-tests.sh:4: runs scripts/flash-gauntlet.mts --mode live'),
    ),
  )
  for (const at of [
    'scripts/lib/merge-train-fixture-eval.mts:3',
    'scripts/run-fast-tests.sh:8',
    'scripts/run-fast-tests.sh:9',
  ])
    assert.ok(
      msgs.some(m => m.startsWith(`${at}: runs live-LLM scripts/eval-tier2-stratified-live.mts`)),
      at,
    )
  const good = runInvariants([fence], createRepoContext(tree(fence.fixtures.clean)))
  assert.deepEqual(
    good.rules.flatMap(r => r.violations),
    [],
  )
  const real = runInvariants([fence], createRepoContext(REPO))
  assert.deepEqual(
    real.rules.flatMap(r => r.violations),
    [],
  )
})

test('liveLlmEvalWhy reads --mode as flash-gauntlet.mts parseGauntletArgs does: last wins, per invocation', () => {
  const g = 'scripts/flash-gauntlet.mts'
  assert.equal(liveLlmEvalWhy(['node', g, '--mode', 'smoke']), null)
  assert.equal(liveLlmEvalWhy(['node', g, '--mode', 'live', '--mode', 'smoke']), null)
  assert.match(
    liveLlmEvalWhy(['node', g, '--mode', 'smoke', '--mode', 'live']) ?? '',
    /--mode live/,
  )
  assert.match(liveLlmEvalWhy(['node', g, '--mode']) ?? '', /--mode <missing>/)
  assert.match(liveLlmEvalWhy(['--mode', 'smoke', 'node', g]) ?? '', /--mode <missing>/)
  assert.match(
    liveLlmEvalWhy(['node', g, '--mode', 'smoke', 'node', g, '--mode', 'live']) ?? '',
    /--mode live/,
  )
  const bisect = 'scripts/flash-gauntlet-bisect.mts'
  assert.equal(liveLlmEvalWhy(['node', bisect, '--mode', 'smoke']), null)
  assert.match(
    liveLlmEvalWhy(['node', bisect, '--mode', 'live']) ?? '',
    /flash-gauntlet-bisect\.mts --mode live/,
  )
})

test('liveLlmEvalWhy: eval-tier2-stratified-live.mts is $0 only as --dry-run without --live, per invocation', () => {
  const screen = 'scripts/eval-tier2-stratified-live.mts'
  const smoke = ['node', 'scripts/flash-gauntlet.mts', '--mode', 'smoke']
  const dry = ['node', screen, '--dry-run', '--json']
  for (const argv of [dry, [...smoke, ...dry], [...dry, ...smoke]])
    assert.equal(liveLlmEvalWhy(argv), null, argv.join(' '))
  for (const argv of [
    ['node', screen],
    ['node', screen, '--live'],
    [...dry, '--live'],
    ['--dry-run', 'node', screen],
    [...dry, 'node', screen, '--live'],
    [...smoke, 'node', screen, '--live'],
  ])
    assert.match(
      liveLlmEvalWhy(argv) ?? '',
      /live-LLM scripts\/eval-tier2-stratified-live\.mts/,
      argv.join(' '),
    )
})

test('liveLlmEvalWhy: eval-tier2-judged-replay.mts is $0 in every mode but --live', () => {
  const replay = ['node', 'scripts/eval-tier2-judged-replay.mts']
  for (const args of [['--json'], ['--perturbations'], ['--run-dir', 'x', '--diff']])
    assert.equal(liveLlmEvalWhy([...replay, ...args]), null, args.join(' '))
  assert.match(
    liveLlmEvalWhy([...replay, '--json', ...replay, '--run-dir', 'x', '--diff', '--live']) ?? '',
    /live-LLM scripts\/eval-tier2-judged-replay\.mts --live/,
  )
})
