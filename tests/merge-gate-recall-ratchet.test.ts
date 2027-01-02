/**
 * DJ-5 S4 merge-gate recall ratchet + live-LLM fence:
 *  - `runPreEnqueueRecallRatchet` runs this repo's real base-pinned `$0` grader (Tier 2 replay) with
 *    no provider credentials reachable, and fails / stays inconclusive / skips exactly as the gate needs (loopback
 *    stub graders in a scratch git repo: a candidate rewriting its grader is still graded by the base's copy);
 *  - the static invariant and the Deliverable Check `exit_commands` lint reject live-LLM evals and pass the `$0` ones,
 *    by what a script's import closure loads and what its header declares, never by its name;
 *  - no eval CLI is imported by another module, and every child of the pre-enqueue check runs under `KOVO_MERGE_GATE=1`.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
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
import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import {
  LiveProviderRefusedError,
  refuseLiveInMergeGate,
} from '../scripts/lib/open-live-eval-provider.mts'
import { noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import { invariant as crossImports } from '../scripts/static-invariants/no-cli-eval-cross-imports.mts'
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

const tree = (files: Readonly<Record<string, string>>): string => {
  const root = mkdtempSync(join(scratch, 'fence-'))
  for (const [rel, body] of Object.entries(files)) write(root, rel, body)
  return root
}
const violations = (rule: typeof fence, root: string): string[] =>
  runInvariants([rule], createRepoContext(root)).rules.flatMap(r => [...r.violations])

test('no-live-llm-in-merge-gate: fixtures, a live gauntlet in a merge-train script, and the real tree', () => {
  const bad = runInvariants([fence], createRepoContext(tree(fence.fixtures.violating)))
  const msgs = bad.rules.flatMap(r => r.violations)
  assert.equal(msgs.length, 12, msgs.join('\n'))
  const [opaque, loaded] = msgs // the two gates that load a module, before the ten that run a script
  assert.match(opaque!, /^scripts\/lib\/merge-train-fixture-opaque\.mts:1: .*cannot be bounded/)
  assert.match(loaded!, /^scripts\/lib\/fixture-helper\.mts:1: .*loads live provider/)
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

const GATE = 'scripts/lib/pre-enqueue-x.mts'
const PROVIDER = 'src/server/runtime/llm/provider.ts'
const PROVIDER_TREE = { [PROVIDER]: 'export const provider = 1\n' }

test('import-closure fence: every way a gate can load the provider is found, a type-only import is not', () => {
  const up = '../../src/server/runtime/llm/provider.ts'
  const loads: Readonly<Record<string, string>> = {
    static: `import { provider } from '${up}'\nvoid provider\n`,
    'side effect': `import '${up}'\n`,
    're-export': `export * from '${up}'\n`,
    'literal import()': `export const p = () => import('${up}')\n`,
    'folded URL': `export const p = () => import(new URL('${up}', import.meta.url).href)\n`,
    'loader helper':
      'const lib = (rel: string) => import(new URL(rel, import.meta.url).href)\n' +
      `export const p = () => lib('${up}')\n`,
    createRequire:
      "import { createRequire } from 'node:module'\n" +
      `export const p = createRequire(import.meta.url)('${up}')\n`,
  }
  for (const [name, body] of Object.entries(loads)) {
    const direct = violations(fence, tree({ ...PROVIDER_TREE, [GATE]: body }))
    assert.equal(direct.length, 1, `${name}: ${direct.join('\n')}`)
    assert.match(direct[0]!, /^scripts\/lib\/pre-enqueue-x\.mts:\d+: .*provider\.ts/, name)
    // One hop away, in a module no gate name matches.
    const far = {
      ...PROVIDER_TREE,
      [GATE]: "import './helper.mts'\n",
      'scripts/lib/helper.mts': body,
    }
    assert.match(violations(fence, tree(far)).join(), /^scripts\/lib\/helper\.mts:\d+: /, name)
  }
  const typed = `import type { provider } from '${up}'\nexport type P = typeof provider\n`
  assert.deepEqual(violations(fence, tree({ ...PROVIDER_TREE, [GATE]: typed })), [])
})

test('import-closure fence: an import(expr) that cannot be bounded fails closed, without any provider in the tree', () => {
  for (const body of [
    'export const load = (file: string) => import(file)\n',
    'await import(process.env.EVAL_MODULE!)\n',
    'await import(process.argv[2]!)\n',
    "let at = './a.mts'\nexport const set = (to: string) => void (at = to)\nexport const p = () => import(at)\n",
  ]) {
    const found = violations(fence, tree({ [GATE]: body }))
    assert.equal(found.length, 1, `${body}${found.join('\n')}`)
    assert.match(found[0]!, /^scripts\/lib\/pre-enqueue-x\.mts:\d+: .*cannot be bounded/)
  }
  const pkg =
    "export const p = () => import('node:fs')\nexport const q = (v: string) => import(`./a.mts?v=${v}`)\n"
  const bounded = { [GATE]: pkg, 'scripts/lib/a.mts': 'export const a = 1\n' }
  assert.deepEqual(violations(fence, tree(bounded)), [])
})

test('import-closure fence: a script under any name is live by what it loads, and $0 only as its header declares', () => {
  const entry = (header: string): string =>
    `/**\n${header} */\nimport { provider } from '../src/server/runtime/llm/provider.ts'\nvoid provider\n`
  const sh = (args: string): string => `node scripts/brand-new.mts${args}\n`
  const run = (header: string, args: string): string[] =>
    violations(
      fence,
      tree({
        ...PROVIDER_TREE,
        'scripts/brand-new.mts': entry(header),
        'scripts/worker-gate.sh': sh(args),
      }),
    )
  assert.match(run('', ' --dry-run').join(), /declares no \$0 @merge-gate-offline-argv/)
  const dry = ' * @merge-gate-offline-argv --dry-run\n'
  assert.deepEqual(run(dry, ' --dry-run'), [])
  assert.match(run(dry, '').join(), /without --dry-run/)
  assert.match(run(dry, ' --dry-run --live').join(), /--live/)
  assert.equal(
    liveLlmEvalWhy(['node', 'scripts/check-repo-invariants.mts', '--live']),
    null,
    'a script that loads no provider is not this fence business',
  )
})

test('no-cli-eval-cross-imports: each planted import is flagged, the real tree holds none', () => {
  const found = violations(crossImports, tree(crossImports.fixtures.violating))
  assert.deepEqual(found.map(v => v.split(': imports')[0]).sort(), [
    'scripts/eval-alpha.mts:3',
    'scripts/lib/shared.mts:1',
    'scripts/replay-beta.mts:3',
  ])
  assert.deepEqual(violations(crossImports, tree(crossImports.fixtures.clean)), [])
  assert.deepEqual(violations(crossImports, REPO), [])
})

test('pre-enqueue: the typecheck and the suites run under KOVO_MERGE_GATE=1, so no child opens a live provider', () => {
  const wt = tree({ 'tsconfig.json': '{}\n', [TSC_BIN]: '' })
  write(wt, join(dirname(TSC_BIN), '..', 'package.json'), '{"version":"5.9.0"}')
  const envs = new Map<string, NodeJS.ProcessEnv>()
  const spawn = (
    _cmd: string,
    args: string[],
    opts: Record<string, unknown>,
  ): SpawnSyncReturns<string> => {
    envs.set(args.includes(TSC_BIN) ? 'tsc' : args[0]!, opts.env as NodeJS.ProcessEnv)
    const stdout = 'Files: 10\nLines: 2828601\nMemory used: 1000000K\nTotal time: 3s\n'
    return { pid: 1, output: [], stdout, stderr: '', status: 0, signal: null }
  }
  const { KOVO_MERGE_GATE: _gate, ...env } = offlineEnv()
  const stats = (selected: number, deferredBuild: number, selection: string) => ({
    ...{ elapsedMs: 1, selected, deferredBuild, selection },
  })
  const prep = { main: 'a'.repeat(40), changedFiles: [] }
  const deps = {
    git: () => ({ code: 0, stdout: '', stderr: '' }),
    spawnSync: spawn,
    env: { ...env, KOVO_NO_TSC_CACHE: '1' },
    cpuLimitOf: noCpuLimit,
  }
  const checksPassed = (): void => undefined
  checkMergedTree(wt, prep, stats, {
    ...{ ...deps, tests: [], shard: { kind: 'tsc-and-tests', checksPassed } },
  })
  checkMergedTree(wt, prep, stats, { ...deps, tests: ['tests/a.test.ts'], shard: 'tests' })
  assert.deepEqual([...envs.keys()].sort(), ['scripts/run-fast-tests.sh', 'tsc'])
  for (const [child, childEnv] of envs) {
    assert.equal(childEnv.KOVO_MERGE_GATE, '1', child)
    assert.throws(() => refuseLiveInMergeGate(childEnv), LiveProviderRefusedError, child)
  }
})
