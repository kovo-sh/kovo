/**
 * scripts/merge-batch.mjs re-gates (scripts/lib/merge-batch-regate.mts): every re-gate logs one `REGATE reason=...`
 * line and its earlier gate run lands in LANDING_TIMING `regate`; a re-gate whose only change since the PASS is an
 * external base move selects fast suites over the moved range ∪ group files through worker-gate.sh's own scope planner
 * (KOVO_GATE_SELECT_BASE_REF), while range-wide static checks keep KOVO_GATE_BASE_REF = the new real base; a moved
 * range touching merge-train / gate tooling re-gates full.
 *
 * Hermetic, real processes: the actual merge-batch.mjs on a temp repo, its gate a PATH shim that pushes an external
 * commit onto main during the first gate, records each gate's env, and runs the real `worker-gate.sh --print-plan`
 * in the gate worktree.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { planRegate } from '../scripts/lib/merge-batch-regate.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_BATCH = join(REPO_ROOT, 'scripts', 'merge-batch.mjs')
const WORKER_GATE = join(REPO_ROOT, 'scripts', 'worker-gate.sh')
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'regate-test',
  GIT_AUTHOR_EMAIL: 'regate@test.local',
  GIT_COMMITTER_NAME: 'regate-test',
  GIT_COMMITTER_EMAIL: 'regate@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const SHIM = `#!/usr/bin/env bash
set -eu
n=$(find "$SHIM_DIR" -name 'call-*' | wc -l)
printf 'BASE=%s\\nSELECT=%s\\nFULL=%s\\n' "\${KOVO_GATE_BASE_REF:-}" "\${KOVO_GATE_SELECT_BASE_REF:-}" \\
  "\${KOVO_GATE_FULL:-}" >"$SHIM_DIR/call-$n"
bash "$SHIM_WORKER_GATE" --print-plan >"$SHIM_DIR/plan-$n.json"
if [ "$n" = 0 ]; then sleep 0.3; git -C "$SHIM_REPO" update-ref refs/heads/main refs/heads/ext; fi
echo 'worker-gate: PASS (0s)'
`

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main <- b1 (src/b1.ts); ext = main + the external commit writing `movedFile`. */
function setup(t: TestContext, movedFile: string) {
  const repo = tmp(t, 'kovo-regate-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (branch: string, file: string) => {
    git('checkout', '-q', '-b', branch, 'main')
    mkdirSync(join(repo, dirname(file)), { recursive: true })
    writeFileSync(join(repo, file), `// ${branch}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `feat: ${branch}`)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  commit('b1', 'src/b1.ts')
  commit('ext', movedFile)
  git('checkout', '-q', 'main')
  return { repo, git, oldBase: git('rev-parse', 'main'), ext: git('rev-parse', 'ext') }
}

/** Async spawn (the real-process cases run concurrently; group-killed at teardown); resolves its exit + output. */
function run(
  t: TestContext,
  cmd: string,
  args: readonly string[],
  o: { cwd: string; env: NodeJS.ProcessEnv },
) {
  return new Promise<{ status: number | null; stdout: string; stderr: string }>((done, fail) => {
    const { child: c } = spawnDisposable(t, cmd, args, {
      ...o,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
    })
    let stdout = ''
    let stderr = ''
    c.stdout?.on('data', d => (stdout += d))
    c.stderr?.on('data', d => (stderr += d))
    c.on('error', fail)
    c.on('close', status => done({ status, stdout, stderr }))
  })
}

async function runBatch(t: TestContext, repo: string) {
  const shimDir = tmp(t, 'kovo-regate-shim-')
  const bin = join(shimDir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'kovo-regate-gate-shim'), SHIM)
  chmodSync(join(bin, 'kovo-regate-gate-shim'), 0o755)
  const stateDir = tmp(t, 'kovo-regate-state-')
  const r = await run(
    t,
    process.execPath,
    [MERGE_BATCH, 'b1', '--remote-gate', 'off', '--no-opus-review', '--json'],
    {
      cwd: repo,
      env: {
        ...GIT_ENV,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_MERGE_BATCH_GATE_CMD: 'kovo-regate-gate-shim',
        KOVO_GATE_STATE_DIR: stateDir,
        KOVO_MERGE_LOCK_DIR: join(stateDir, 'merge.lock'),
        KOVO_POOL_LEASES_OFF: '1',
        SHIM_DIR: shimDir,
        SHIM_REPO: repo,
        SHIM_WORKER_GATE: WORKER_GATE,
      },
    },
  )
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const call = (n: number) =>
    Object.fromEntries(
      readFileSync(join(shimDir, `call-${n}`), 'utf8')
        .trim()
        .split('\n')
        .map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
    )
  const plan = (n: number) => JSON.parse(readFileSync(join(shimDir, `plan-${n}.json`), 'utf8'))
  return { r, summary: JSON.parse(r.stdout), call, plan }
}

const phasesOf = (stderr: string) => {
  const m = /^LANDING_TIMING .* phases=(\S+) /m.exec(stderr)
  assert.ok(m, `LANDING_TIMING line:\n${stderr}`)
  return Object.fromEntries(m[1].split(',').map(p => [p.split(':')[0], Number(p.split(':')[1])]))
}

/** The real scope planner on `head` of `repo` (no merge-batch): the merge gate env + optional selection base. */
function printPlan(repo: string, env: Record<string, string>) {
  const p = spawnSync('bash', [WORKER_GATE, '--print-plan'], {
    cwd: repo,
    encoding: 'utf8',
    env: { ...GIT_ENV, ...env },
  })
  assert.equal(p.status, 0, p.stderr)
  return JSON.parse(p.stdout)
}

describe('merge-batch re-gate after an external base move', { concurrency: true }, () => {
  test('incremental: REGATE line, selection over moved ∪ group files, static base = new real base, regate phase', async t => {
    const env = setup(t, 'moved/m.ts')
    const { r, summary, call, plan } = await runBatch(t, env.repo)
    assert.deepEqual(summary.merged, ['b1'])
    assert.equal(summary.gateCalls, 2)
    const line = `REGATE reason=external_base_move from=${env.oldBase.slice(0, 8)} to=${env.ext.slice(0, 8)} moved=1 mode=incremental mover=- lane=other`
    assert.match(r.stderr, new RegExp(`^${line}$`, 'm'))
    assert.equal(r.stderr.match(/^REGATE /gm)?.length, 1)

    assert.deepEqual(call(0), { BASE: env.oldBase, SELECT: '', FULL: '' })
    assert.deepEqual(call(1), { BASE: env.ext, SELECT: env.oldBase, FULL: '' })
    assert.deepEqual(plan(0).changedFiles, ['src/b1.ts'])
    // The second gate's own planner selected over the moved range ∪ the group, on the exact re-gated tip...
    assert.deepEqual(plan(1).changedFiles, ['moved/m.ts', 'src/b1.ts'])
    assert.equal(plan(1).selectBaseRef, env.oldBase)
    // ...while SCOPE_BASE (range-wide static checks) stays the new real base, never the widened one.
    assert.equal(plan(1).baseRef, env.ext)

    const ph = phasesOf(r.stderr)
    assert.ok(ph.regate >= 0.3, `regate carries the first gate run: ${JSON.stringify(ph)}`)
    assert.ok(ph.other < ph.regate, `the earlier gate is no longer 'other': ${JSON.stringify(ph)}`)
    assert.equal(env.git('rev-parse', 'main'), summary.results[0].sha)
  })

  test('a moved range touching merge-train tooling re-gates full', async t => {
    const env = setup(t, 'scripts/merge-batch.mjs')
    const { r, summary, call, plan } = await runBatch(t, env.repo)
    assert.deepEqual(summary.merged, ['b1'])
    assert.match(
      r.stderr,
      /^REGATE reason=external_base_move from=\S+ to=\S+ moved=1 mode=full tooling=scripts\/merge-batch\.mjs mover=- lane=other$/m,
    )
    assert.deepEqual(call(1), { BASE: env.ext, SELECT: '', FULL: '1' })
    assert.equal(plan(1).fastTestMode, 'full')
    assert.match(plan(1).reason, /forced full gate/)
  })

  test('the scope planner itself selects full when the moved range touches a package manifest', t => {
    const env = setup(t, 'package.json')
    env.git('checkout', '-q', '--detach', 'b1')
    env.git('merge', '-q', '--no-edit', 'ext')
    const p = printPlan(env.repo, {
      KOVO_GATE_BASE_REF: env.ext,
      KOVO_GATE_SELECT_BASE_REF: env.oldBase,
    })
    assert.equal(p.fastTestMode, 'full')
    assert.match(p.reason, /package\.json \(hard-protected\)/)
    assert.equal(p.baseRef, env.ext, 'static base stays the real base')
    const narrow = printPlan(env.repo, { KOVO_GATE_BASE_REF: env.ext })
    assert.deepEqual(narrow.changedFiles, ['src/b1.ts'], 'without the knob: the group files only')
  })
})

describe('REGATE mover attribution (mover=<branch> lane=<critical|head|other>)', () => {
  const plan = (t: TestContext, tickets: (ext: string) => readonly object[]) => {
    const env = setup(t, 'moved/m.ts')
    const lines: string[] = []
    planRegate({
      reason: 'external_base_move',
      from: env.oldBase,
      to: env.ext,
      sameGroup: true,
      priorMs: 0,
      git: args => {
        const r = spawnSync('git', args, { cwd: env.repo, encoding: 'utf8', env: GIT_ENV })
        return { ok: r.status === 0, out: r.stdout.trim() }
      },
      tickets: (() => tickets(env.ext)) as never,
      say: l => lines.push(l),
    })
    assert.equal(lines.length, 1)
    return { line: lines[0] }
  }
  test('a landed critical ticket in the moved range is the critical-lane mover', t => {
    const { line } = plan(t, ext => [
      { branch: 'agents/old', priority: 'normal', landedSha: 'f'.repeat(40) },
      { branch: 'agents/fix', priority: 'critical', landedSha: ext },
    ])
    assert.match(line, / mode=incremental mover=agents\/fix lane=critical$/)
  })
  test('a landed normal ticket is a head-lane mover; an unknown push is other', t => {
    const head = plan(t, ext => [{ branch: 'agents/b', landedSha: ext }])
    assert.match(head.line, / mover=agents\/b lane=head$/)
    assert.match(plan(t, () => []).line, / mover=- lane=other$/)
  })
  test('an unreadable queue is reported on the line, never thrown out of the re-gate', t => {
    const { line } = plan(t, () => {
      throw new Error('corrupt queue')
    })
    assert.match(line, / mover=\? lane=\? attribution_error="corrupt queue"$/)
  })
})

describe('own_sibling re-gates (a sibling of the same batch landed first)', () => {
  const regate = (t: TestContext, movedFile: string, sameGroup = true) => {
    const env = setup(t, movedFile)
    const lines: string[] = []
    const r = planRegate({
      reason: 'own_sibling',
      from: env.oldBase,
      to: env.ext,
      sameGroup,
      priorMs: 0,
      git: args => {
        const g = spawnSync('git', args, { cwd: env.repo, encoding: 'utf8', env: GIT_ENV })
        return { ok: g.status === 0, out: g.stdout.trim() }
      },
      tickets: () => [],
      say: l => lines.push(l),
    })
    return { env, r, line: lines[0] ?? '' }
  }
  test('incremental over the moved range, through the same rule as the other base moves', t => {
    const { env, r, line } = regate(t, 'moved/m.ts')
    assert.deepEqual(r.request, { kind: 'select_base', selectBaseRef: env.oldBase })
    assert.match(
      line,
      /^REGATE reason=own_sibling from=\S+ to=\S+ moved=1 mode=incremental mover=- lane=other$/,
    )
  })
  test('a sibling range touching gate tooling stays full; a changed group stays fresh', t => {
    const full = regate(t, 'scripts/lib/merge-batch-regate.mts')
    assert.deepEqual(full.r.request, { kind: 'full' })
    assert.match(full.line, / mode=full tooling=scripts\/lib\/merge-batch-regate\.mts /)
    assert.deepEqual(regate(t, 'moved/m.ts', false).r.request, { kind: 'default' })
  })
})
