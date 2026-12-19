/**
 * Proof (365d135ed): the worker-side preflight gate (`kovo-dispatch-preflight-review.mjs`) must not blame the branch
 * for a gate that never named a verdict: exit 75 (worker-gate INFRA_FAULT), a timeout kill, a signal or a spawn
 * error. Such a run is `infra`: no self-repair turn, no PREFLIGHT_REVIEW_FAILED rejection, no PREFLIGHT_GATE_FAILED
 * row; the job fails closed as `preflight-infra-fault`. A gate that exited 1 still fails the branch.
 * The gate runs for real (`KOVO_PREFLIGHT_GATE_CMD` through bash) in a throwaway repo + branch worktree.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

type Gate = { ok: boolean; tail: string; infra: string | null }
type Row = { ok: boolean; detail?: string }
const pr = (await import(
  new URL('../scripts/lib/kovo-dispatch-preflight-review.mjs', import.meta.url).href
)) as {
  PREFLIGHT_GATE_FAILED: string
  PREFLIGHT_REVIEW_FAILED: string
  runPreflightGate(o: object): Gate
  runPreflightReviewChain(job: object, deps: object): Row
  runTargetPreflightGate(job: object, deps: object): Row
}
const { PREFLIGHT_GATE_FAILED, PREFLIGHT_REVIEW_FAILED, runPreflightGate } = pr
const { runPreflightReviewChain, runTargetPreflightGate } = pr

const INFRA = 'preflight-infra-fault'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pf-test',
  GIT_AUTHOR_EMAIL: 'pf@test.local',
  GIT_COMMITTER_NAME: 'pf-test',
  GIT_COMMITTER_EMAIL: 'pf@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, gateCmd: string) {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'preflight-infra-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, wt, state] = ['repo', 'wt', 'state'].map(d => join(root, d))
  mkdirSync(repo)
  mkdirSync(state)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  writeFileSync(join(wt, 'feature.mjs'), 'export const x = 1\n')
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feature')
  const env = {
    ...GIT_ENV,
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_PREFLIGHT_GATE_CMD: gateCmd,
  }
  const lines: string[] = []
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: base,
    localWorktree: wt,
  }
  const deps = { repoRoot: repo, env, say: (l: string) => lines.push(l) }
  const rejections = () => existsSync(join(state, 'dispatch-rejections.jsonl'))
  return { wt, base, env, job, deps, lines, rejections }
}

const gate = (s: ReturnType<typeof setup>, spawn?: typeof spawnSync) =>
  runPreflightGate({
    worktree: s.wt,
    base: s.base,
    env: s.env,
    ...(spawn ? { spawnSync: spawn } : {}),
  })

test('a gate that ran names the verdict: exit 0 passes, exit 1 fails the branch', t => {
  assert.deepEqual(gate(setup(t, 'exit 0')).ok, true)
  const red = gate(setup(t, 'echo TS2322 >&2; exit 1'))
  assert.deepEqual([red.ok, red.infra], [false, null])
  assert.match(red.tail, /TS2322/)
})

for (const [why, cmd] of [
  ['exit 75 (INFRA_FAULT)', 'exit 75'],
  ['killed by SIGTERM', 'kill -TERM $$'],
  ['killed by SIGKILL', 'kill -KILL $$'],
  ['coreutils timeout 124', 'exit 124'],
  ['command not found 127', 'exit 127'],
] as const) {
  test(`a gate fault (${why}) is infra, never a FAIL on the branch`, t => {
    const r = gate(setup(t, cmd))
    assert.equal(r.ok, false)
    assert.ok(r.infra, `expected an infra fault, got ${JSON.stringify(r)}`)
  })
}

test('a timeout kill and a spawn error are infra too', t => {
  const s = setup(t, 'sleep 5')
  const short = (c: string, a: readonly string[], o: SpawnSyncOptions) =>
    spawnSync(c, a, { ...o, timeout: 150 })
  const timedOut = gate(s, short as typeof spawnSync)
  assert.equal(timedOut.ok, false)
  assert.match(String(timedOut.infra), /timed out/)
  const noBash = runPreflightGate({
    worktree: s.wt,
    base: s.base,
    env: { ...s.env, PATH: '/nonexistent' },
  })
  assert.equal(noBash.ok, false)
  assert.match(String(noBash.infra), /spawn failed/)
})

test('the target fail-fast gate: exit 75 is preflight-infra-fault, exit 1 stays PREFLIGHT_GATE_FAILED', t => {
  const s = setup(t, 'exit 75')
  const out = runTargetPreflightGate(s.job, s.deps)
  assert.deepEqual([out.ok, out.detail], [false, INFRA], s.lines.join('\n'))
  assert.ok(s.lines.some(l => l.includes('PREFLIGHT_INFRA_FAULT job=feat')))
  const red = setup(t, 'exit 1')
  assert.equal(runTargetPreflightGate(red.job, red.deps).detail, PREFLIGHT_GATE_FAILED)
})

test('the review chain: a gate fault earns no repair turn and records no rejection', t => {
  const s = setup(t, 'exit 75')
  const repairs: string[] = []
  const runners = {
    runReview: () => ({ verdict: 'PASS', findings: [] }),
    runRepair: ({ prompt }: { prompt: string }) => (repairs.push(prompt), { ok: true, exit: 0 }),
  }
  const out = runPreflightReviewChain(s.job, { ...s.deps, ...runners })
  assert.deepEqual([out.ok, out.detail], [false, INFRA], s.lines.join('\n'))
  assert.deepEqual(repairs, [])
  assert.equal(s.rejections(), false, 'an infra fault is not a dispatch rejection of the branch')
  // Control: a real gate failure still spends the repair turns and blames the branch.
  const red = setup(t, 'exit 1')
  const blamed = runPreflightReviewChain(red.job, { ...red.deps, ...runners })
  assert.deepEqual([blamed.ok, blamed.detail], [false, PREFLIGHT_REVIEW_FAILED])
  assert.ok(red.rejections())
})

test('the review chain: a killed self-repair session is infra, not a branch rejection', t => {
  const s = setup(t, 'exit 1')
  const out = runPreflightReviewChain(s.job, {
    ...s.deps,
    runReview: () => ({ verdict: 'PASS', findings: [] }),
    runRepair: () => ({ ok: false, exit: null, infra: 'self-repair session: killed by SIGKILL' }),
  })
  assert.deepEqual([out.ok, out.detail], [false, INFRA], s.lines.join('\n'))
  assert.equal(s.rejections(), false)
})
