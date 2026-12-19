/**
 * Contract: the `--target-branch` preflight fail-fast (`runTargetPreflightGate`) gives a narrow 1–3 test-file
 * `worker-gate.sh --preflight` FAIL exactly ONE bounded repair round (`preflightAutoRepair`), never more, never on a
 * structural / static / kernel-fenced failure, never with kernel edits when `allowKernel` is false, and never when
 * `--no-preflight-repair` is set. The gate runs for real (`KOVO_PREFLIGHT_GATE_CMD` through bash) in a throwaway
 * repo + branch worktree; only the repair session (an LLM) is a stub that commits like one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { classifyPreflightRepairability } from '../scripts/lib/kovo-dispatch-preflight-repair.mts'

type Row = { ok: boolean; detail?: string; reason?: string; head?: string }
const pr = (await import(
  new URL('../scripts/lib/kovo-dispatch-preflight-review.mjs', import.meta.url).href
)) as {
  PREFLIGHT_GATE_FAILED: string
  PREMERGE_FLAGS: Record<string, string>
  premergeJobCtx(job: object, premerge: object | null, opts?: object): Record<string, unknown>
  runTargetPreflightGate(job: object, deps: object): Row
}

const TEST_PHASE = 'fast behavioral suites / quarantine / orphan check'
const failLog = (files: readonly string[], phases = [TEST_PHASE]) =>
  [...files.map(f => `FAIL ${f}`), `worker-gate: FAILED_PHASES=${phases.join('; ')}`].join('\n')
const LEASE = {
  paths: ['src/feature.ts', 'tests/feature.test.ts'],
  allowKernel: false,
  priorRounds: 0,
}

test('1-3 failing test files are repairable with the exact extracted file list', () => {
  const one = classifyPreflightRepairability(failLog(['tests/a.test.ts']), LEASE)
  assert.equal(one.kind, 'repairable')
  assert.deepEqual(one.kind === 'repairable' && one.failingTests, ['tests/a.test.ts'])
  const three = classifyPreflightRepairability(
    `FLAKE_RETRY_FAIL: tests/c.test.ts\n${failLog(['tests/b.test.ts', 'tests/a.test.ts'])}`,
    LEASE,
  )
  assert.deepEqual(three.kind === 'repairable' && three.failingTests, [
    'tests/a.test.ts',
    'tests/b.test.ts',
    'tests/c.test.ts',
  ])
})

test('4+ failing files, a static kernel firewall failure, or an unleased job are not repairable', () => {
  const four = ['a', 'b', 'c', 'd'].map(n => `tests/${n}.test.ts`)
  const many = classifyPreflightRepairability(failLog(four), LEASE)
  assert.match(many.kind === 'not_repairable' ? many.reason : '', /^too_many_failing_tests/)
  const firewall = 'static: kernel EvidenceView TypeChecker firewall (shrink-only pending)'
  const fw = classifyPreflightRepairability(
    failLog(['tests/a.test.ts'], [firewall, TEST_PHASE]),
    LEASE,
  )
  assert.match(fw.kind === 'not_repairable' ? fw.reason : '', /^static_check_failed/)
  const unleased = classifyPreflightRepairability(failLog(['tests/a.test.ts']), {
    ...LEASE,
    paths: null,
  })
  assert.equal(unleased.kind, 'not_repairable')
})

test('a typecheck failure is repairable only inside the lease + the failing test files', () => {
  const tsc = (file: string) =>
    `${file}(3,7): error TS2322: Type 'string' is not assignable.\n${failLog(['tests/a.test.ts'], ['typecheck', TEST_PHASE])}`
  assert.equal(classifyPreflightRepairability(tsc('src/feature.ts'), LEASE).kind, 'repairable')
  const out = classifyPreflightRepairability(tsc('src/other.ts'), LEASE)
  assert.match(out.kind === 'not_repairable' ? out.reason : '', /outside the lease: src\/other\.ts/)
})

test('a kernel-fenced failing test needs allowKernel; a spent round never repairs again', () => {
  const pin = failLog(['tests/kernel-parity-pin.test.ts'])
  assert.equal(classifyPreflightRepairability(pin, LEASE).kind, 'not_repairable')
  assert.equal(
    classifyPreflightRepairability(pin, { ...LEASE, allowKernel: true }).kind,
    'repairable',
  )
  for (const priorRounds of [1, 2]) {
    const spent = classifyPreflightRepairability(failLog(['tests/a.test.ts']), {
      ...LEASE,
      priorRounds,
    })
    assert.match(spent.kind === 'not_repairable' ? spent.reason : '', /^round_budget_exhausted/)
  }
})

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pf-test',
  GIT_AUTHOR_EMAIL: 'pf@test.local',
  GIT_COMMITTER_NAME: 'pf-test',
  GIT_COMMITTER_EMAIL: 'pf@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** Red until `tests/feature.test.ts` holds `fixed`; the FAIL output names that one test file. */
const GATE = `grep -q fixed tests/feature.test.ts && exit 0; printf '%s\\n' '${failLog(['tests/feature.test.ts'])}'; exit 1`

function setup(t: TestContext, job: object = {}) {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'preflight-repair-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, wt, state] = ['repo', 'wt', 'state'].map(d => join(root, d))
  mkdirSync(repo)
  mkdirSync(state)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (dir: string, rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', '{"files":["src/server/kernel/verdict.ts"]}\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  write(wt, 'src/feature.ts', 'export const x = 1\n')
  write(wt, 'tests/feature.test.ts', 'red\n')
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feature')
  const env = {
    ...GIT_ENV,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_PREFLIGHT_GATE_CMD: GATE,
  }
  const lines: string[] = []
  const prompts: string[] = []
  /** The stub repair session: commits `edits` on the branch worktree, like a real one. */
  const repairWith = (edits: Record<string, string>) => (a: { prompt: string }) => {
    prompts.push(a.prompt)
    for (const [rel, body] of Object.entries(edits)) write(wt, rel, body)
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '--allow-empty', '-m', 'repair')
    return { ok: true, infra: null, exit: 0 }
  }
  const ctx = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: base,
    localWorktree: wt,
    targetPreflight: true,
    lease: ['src/feature.ts', 'tests/feature.test.ts'],
    allowKernel: false,
    ...job,
  }
  const run = (edits: Record<string, string>) =>
    pr.runTargetPreflightGate(ctx, {
      repoRoot: repo,
      env,
      say: (l: string) => lines.push(l),
      runRepair: repairWith(edits),
    })
  const telemetry = () => lines.filter(l => l.includes('PREFLIGHT_AUTO_REPAIR '))
  return { run, lines, prompts, telemetry, head: () => git(repo, 'rev-parse', 'agents/feat') }
}

test('a repairable FAIL gets one repair round, then the re-run gate passes on the new head', t => {
  const s = setup(t)
  const out = s.run({ 'tests/feature.test.ts': 'fixed\n' })
  assert.equal(out.ok, true, s.lines.join('\n'))
  assert.equal(out.head, s.head(), 'the result binds the repaired head (R3-05 re-attests it)')
  assert.equal(s.prompts.length, 1)
  assert.match(s.prompts[0]!, /tests\/feature\.test\.ts/)
  assert.deepEqual(s.telemetry(), [
    '[kovo-dispatch] PREFLIGHT_AUTO_REPAIR job=feat tests=1 outcome=ok',
  ])
})

test('the 1-round cap: a repair that does not fix the gate is never retried', t => {
  const s = setup(t)
  const out = s.run({ 'src/feature.ts': 'export const x = 2\n' })
  assert.deepEqual([out.ok, out.detail], [false, pr.PREFLIGHT_GATE_FAILED])
  assert.match(String(out.reason), /round_budget_exhausted/)
  assert.equal(s.prompts.length, 1)
  assert.deepEqual(s.telemetry(), [
    '[kovo-dispatch] PREFLIGHT_AUTO_REPAIR job=feat tests=1 outcome=fail',
  ])
})

test('without allowKernel a repair that edits a kernel file fails closed', t => {
  const s = setup(t, { lease: ['src/**', 'tests/feature.test.ts'] })
  const out = s.run({ 'tests/feature.test.ts': 'fixed\n', 'src/server/kernel/verdict.ts': 'x\n' })
  assert.deepEqual([out.ok, out.detail], [false, pr.PREFLIGHT_GATE_FAILED])
  assert.match(
    String(out.reason),
    /kernel files without allowKernel: src\/server\/kernel\/verdict\.ts/,
  )
  assert.deepEqual(s.telemetry(), [
    '[kovo-dispatch] PREFLIGHT_AUTO_REPAIR job=feat tests=1 outcome=fail',
  ])
})

test('a repair outside the lease fails closed; --no-preflight-repair never starts a round', t => {
  const s = setup(t)
  const out = s.run({ 'tests/feature.test.ts': 'fixed\n', 'README.md': 'x\n' })
  assert.match(String(out.reason), /outside the lease: README\.md/)
  assert.equal(pr.PREMERGE_FLAGS['--no-preflight-repair'], 'noPreflightRepair')
  const ctx = pr.premergeJobCtx(
    { mode: 'implement', targetMerge: { into: 'agents/x-int' } },
    null,
    { noPreflightRepair: true },
  )
  assert.equal(ctx.noPreflightRepair, true)
  const off = setup(t, { noPreflightRepair: true })
  assert.equal(off.run({ 'tests/feature.test.ts': 'fixed\n' }).detail, pr.PREFLIGHT_GATE_FAILED)
  assert.deepEqual([off.prompts.length, off.telemetry().length], [0, 0])
})
