/**
 * Base re-run with `local` disabled in the pool registry: rerunTestsOnBase (makeRerunTestsOnBase) places the scoped
 * re-run on one pool node through post-job-remote-offload `runOnPoolNodeAtRef` (`pick` + `remote-exec --base-ref
 * <base>`, job kind `worker-gate`) instead of refusing, so a merge-train classify settles a real verdict. The pool
 * scheduler is injected (no ssh); the fixture's own `scripts/run-fast-tests.sh` logs every local run to a marker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { makeRerunTestsOnBase } from '../scripts/lib/merge-batch-main-red.mts'
import { BASE_RERUN_SENTINEL } from '../scripts/lib/merge-batch-remote-rerun.mts'
import type { RunResult, SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'

const X = 'tests/x.test.ts'
const NEW = 'tests/added-by-batch.test.ts'
const NODE = 'kovo-worker-1'
const LOCAL_DISABLED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] })

function withEnv(t: TestContext, vars: Record<string, string | undefined>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  const set = (k: string, v: string | undefined) => {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  for (const [k, v] of Object.entries(vars)) set(k, v)
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) set(k, v)
  })
}

/** Temp repo (X on base) whose local runner fails X and logs each local run to a marker file. */
function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-base-rerun-pool-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const marker = join(root, 'local-runs.log')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
  withEnv(t, {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(state, 'tmp'),
    KOVO_STATE_DIR: state,
    KOVO_COMPUTE_POOL: LOCAL_DISABLED,
    CI: undefined,
    KOVO_POOL_OFF: undefined,
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const runner = `#!/usr/bin/env bash\necho "$2" >> ${JSON.stringify(marker)}\nexit 1\n`
  for (const [f, body] of Object.entries({ 'scripts/run-fast-tests.sh': runner, [X]: '// x\n' })) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  const localRuns = () =>
    existsSync(marker) ? readFileSync(marker, 'utf8').split('\n').filter(Boolean) : []
  const worktrees = () =>
    git('worktree', 'list', '--porcelain')
      .split('\n')
      .filter(l => l.startsWith('worktree '))
  return { repo, base, localRuns, worktrees }
}

const ok = (stdout: string, stderr = ''): RunResult => ({ status: 0, stdout, stderr })
const PLACED = ok(
  `${JSON.stringify({ action: 'place', node: NODE, host: NODE, leaseId: 'lease-1' })}\n`,
)

/** A scripted pool-scheduler: `pick` / `remote-exec` answers by subcommand; every call is recorded. */
function scheduler(answers: { pick: RunResult; exec?: RunResult }) {
  const calls: (readonly string[])[] = []
  const spawn: SchedulerSpawn = args => {
    calls.push(args)
    if (args[0] === 'pick') return answers.pick
    if (args[0] === 'remote-exec' && answers.exec) return answers.exec
    if (args[0] === 'release') return ok('{"released":true}\n')
    throw new Error(`unexpected scheduler call ${args.join(' ')}`)
  }
  const rerun = makeRerunTestsOnBase({ scheduler: async () => spawn, say: () => {} })
  return { calls, rerun, kinds: () => calls.map(a => a[0]) }
}

/** `remote-exec --json`: the remote command's output on stderr, the result JSON last on stdout. */
const remoteRun = (output: string): RunResult =>
  ok(`${JSON.stringify({ ok: true, exitCode: 0, fallbackLocal: false })}\n`, output)

const argAfter = (args: readonly string[], flag: string) => args[args.indexOf(flag) + 1]

test('local disabled: a passing scoped run on a pool node is conclusive clean (branch blame)', async t => {
  const f = fixture(t)
  const s = scheduler({
    pick: PLACED,
    exec: remoteRun(`PASS ${X}: 1 test(s)\n${BASE_RERUN_SENTINEL}0\n`),
  })
  const r = await s.rerun({
    repo: f.repo,
    baseSha: f.base,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: {} })
  assert.deepEqual(s.kinds(), ['pick', 'remote-exec', 'release'])
  const pick = s.calls[0] as readonly string[]
  assert.equal(argAfter(pick, '--exclude-node'), 'local')
  assert.equal(argAfter(pick, '--job'), 'worker-gate')
  const exec = s.calls[1] as readonly string[]
  assert.equal(argAfter(exec, '--base-ref'), f.base, 'the re-run runs at the base SHA itself')
  assert.equal(argAfter(exec, '--host'), NODE)
  assert.equal(argAfter(exec, '--job-kind'), 'worker-gate')
  assert.match(argAfter(exec, '--cmd') ?? '', /run-fast-tests\.sh --files .*tests\/x\.test\.ts/)
  assert.deepEqual(f.localRuns(), [])
  assert.equal(f.worktrees().length, 1, 'no local base worktree')
})

test('local disabled: a failing scoped run on a pool node is reproduced with its cases', async t => {
  const f = fixture(t)
  const out = `TEST_FAIL ${X}: 1 of 1 test(s) failed: boom\n${BASE_RERUN_SENTINEL}1\n`
  const s = scheduler({ pick: PLACED, exec: remoteRun(out) })
  const r = await s.rerun({
    repo: f.repo,
    baseSha: f.base,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: { [X]: ['boom'] } })
  assert.deepEqual(f.localRuns(), [])
})

test('local disabled: pool saturated (pick exit 3) / unreachable (exit 75) / no sentinel -> inconclusive, zero local runs', async t => {
  const f = fixture(t)
  const req = {
    repo: f.repo,
    baseSha: f.base,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  }
  const wait = { status: 3, stdout: '{"action":"wait","reason":"pool_saturated"}\n', stderr: '' }
  const saturated = scheduler({ pick: wait })
  const r0 = await saturated.rerun(req)
  assert.ok(r0.kind === 'inconclusive' && r0.fault === 'remote', JSON.stringify(r0))
  assert.match(r0.detail, /local node disabled.*pool_saturated/)
  assert.deepEqual(saturated.kinds(), ['pick'])
  const down = {
    status: 75,
    stdout: `${JSON.stringify({ ok: false, exitCode: 75, fallbackLocal: true, reason: 'ssh_unreachable' })}\n`,
    stderr: '',
  }
  const unreachable = scheduler({ pick: PLACED, exec: down })
  const r1 = await unreachable.rerun(req)
  assert.ok(r1.kind === 'inconclusive' && r1.fault === 'remote', JSON.stringify(r1))
  assert.deepEqual(unreachable.kinds(), ['pick', 'remote-exec', 'release'], 'the lease is released')
  const killed = scheduler({
    pick: PLACED,
    exec: remoteRun(`TEST_FAIL ${X}: 1 of 1 test(s) failed: boom\n`),
  })
  const r2 = await killed.rerun(req)
  assert.ok(r2.kind === 'inconclusive' && r2.fault === 'no_verdict', JSON.stringify(r2))
  const faulted = scheduler({
    pick: PLACED,
    exec: { status: 1, stdout: '', stderr: 'bundle failed' },
  })
  const r3 = await faulted.rerun(req)
  assert.ok(r3.kind === 'inconclusive' && r3.fault === 'crash', JSON.stringify(r3))
  assert.deepEqual(f.localRuns(), [])
  assert.equal(f.worktrees().length, 1)
})

test('a failing file absent on base is conclusive clean with no scheduler call; an unknown base is inconclusive', async t => {
  const f = fixture(t)
  const s = scheduler({ pick: PLACED })
  const r = await s.rerun({
    repo: f.repo,
    baseSha: f.base,
    files: [NEW],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: {} })
  assert.deepEqual(s.calls, [])
  const missing = await s.rerun({
    repo: f.repo,
    baseSha: '0'.repeat(40),
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.ok(missing.kind === 'inconclusive' && missing.fault === 'setup', JSON.stringify(missing))
  assert.deepEqual(s.calls, [], 'an unresolvable base never reaches the pool')
  assert.deepEqual(f.localRuns(), [])
})

test('only base-present files are shipped to the pool node', async t => {
  const f = fixture(t)
  const s = scheduler({
    pick: PLACED,
    exec: remoteRun(`PASS ${X}: 1 test(s)\n${BASE_RERUN_SENTINEL}0\n`),
  })
  const r = await s.rerun({
    repo: f.repo,
    baseSha: f.base,
    files: [NEW, X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: {} })
  const cmd = argAfter(s.calls[1] as readonly string[], '--cmd') ?? ''
  assert.ok(cmd.includes(X) && !cmd.includes(NEW), cmd)
})
