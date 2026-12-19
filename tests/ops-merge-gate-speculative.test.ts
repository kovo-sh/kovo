/**
 * Merge-gate throughput guards (hermetic, < 3s):
 *  1. worker-gate all-green run: per-phase summary, the tsc heap reaching the typecheck process, and the
 *     low-CPU job cap reaching the fast suites.
 *  2. worker-gate parallel phase failure propagation: a failing concurrent phase exits non-zero and is
 *     named in `worker-gate: FAILED_PHASES=` with its log tail, right before the final status line.
 *  3. merge-stream speculative pre-gate: an inherited (lease-handed) merge lock lands without waiting, and a
 *     base-moved re-merge is re-gated UNDER the carried lock (never lands ungated).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WORKER_GATE_SH = join(REPO_ROOT, 'scripts/worker-gate.sh')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')

const GATE_CHECK_STUBS = [
  'check-agent-docs-author.mts',
  'check-v8-contamination.ts',
  'check-fixture-contamination.ts',
  'check-direct-db-writes.ts',
  'check-run-scoped-state.ts',
  'check-clones.ts',
  'check-function-growth.ts',
  'check-test-shape.ts',
  'check-security-optional.ts',
  'check-empty-catch.ts',
  'check-handle-teardown.ts',
  'check-exhaustive.ts',
  'check-kernel-purity.ts',
  'check-layer-boundaries.ts',
  'check-boundaries-fast.ts',
  'check-no-prose-regex.ts',
  'check-extension-footprint.ts',
  'check-prod-deps.ts',
  'check-contract-change.ts',
  'check-verdict-flip.ts',
  'check-fix-provenance.ts',
  'check-unwired.ts',
] as const

type TestCtx = { after: (fn: () => void) => void }
interface RunResult {
  status: number | null
  stdout: string
  stderr: string
  out: string
}

function makeTempDir(t: TestCtx, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(cwd: string) {
  return (...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

function initRepo(t: TestCtx, prefix: string) {
  const repo = makeTempDir(t, prefix)
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'ops-gate-test@example.invalid')
  git('config', 'user.name', 'Ops Gate Tester')
  git('config', 'commit.gpgsign', 'false')
  return { repo, git }
}

/** Async spawn so `{ concurrency: true }` describes really overlap. */
function run(
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeout = 30_000,
): Promise<RunResult> {
  return new Promise((done, reject) => {
    const child = spawn(cmd, args, { cwd, env, timeout, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => {
      stdout += d
    })
    child.stderr.setEncoding('utf8').on('data', (d: string) => {
      stderr += d
    })
    child.on('error', reject)
    child.on('close', status => done({ status, stdout, stderr, out: `${stdout}\n${stderr}` }))
  })
}

function gateEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FIXTURE_REPO: '1',
    KOVO_TSC_INCREMENTAL: '0',
    FAST_SLEEP_S: '0',
    ...extra,
  }
  for (const k of [
    'KOVO_GATE_FULL',
    'KOVO_GATE_BASE_REF',
    'KOVO_CONTRACT_BASE',
    'NODE_OPTIONS',
    'CI',
    'KOVO_FAST_TEST_JOBS',
  ]) {
    if (!(k in extra)) delete env[k]
  }
  return env
}

/** Mini repo carrying the REAL worker-gate.sh plus stub checks (`STUB_FAIL=<script>` makes one fail). */
function createGateRepo(t: TestCtx, typecheckBody = 'process.exit(0)') {
  const { repo, git } = initRepo(t, 'ops-gate-')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  copyFileSync(WORKER_GATE_SH, join(repo, 'scripts/worker-gate.sh'))
  writeFileSync(join(repo, '.gitignore'), '/.kovo/\n/node_modules/\n')
  shipGateTscHelper(repo)
  writeStubTypescript(join(repo, 'node_modules'), typecheckBody)
  writeFileSync(
    join(repo, 'package.json'),
    JSON.stringify({ name: 'ops-gate', private: true, type: 'module' }) + '\n',
  )
  for (const name of GATE_CHECK_STUBS) {
    writeFileSync(
      join(repo, 'scripts', name),
      `const me = ${JSON.stringify(name)}\n` +
        `if (process.env.STUB_FAIL === me) { console.log('STUB_FAILURE: ' + me); console.log('detail line for ' + me); process.exit(1) }\n` +
        `console.log('PASS: ' + me)\n`,
    )
  }
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    '#!/usr/bin/env bash\nsleep "${FAST_SLEEP_S:-0}"\necho "FAST_SUITES_DONE jobs=${KOVO_FAST_TEST_JOBS:-unset}"\n',
  )
  chmodSync(join(repo, 'scripts/run-fast-tests.sh'), 0o755)
  writeFileSync(
    join(repo, 'src/server/execution.ts'),
    'export function evaluateDispatchStop() {}\nexport function planMultiTrialExpansion() {}\n',
  )
  writeFileSync(
    join(repo, 'src/server/store.ts'),
    "export const a = 'invariant.confirmation_evidence'\nexport const b = 'findings_confirmation_evidence_insert'\nexport function enforceConfirmationEvidence() {}\n",
  )
  git('add', '.')
  git('commit', '-q', '-m', 'mini gate repo')
  return { repo, git }
}

const lastLine = (s: string) => s.trimEnd().split('\n').at(-1) ?? ''

describe(
  'worker-gate.sh: syntax, parallelism plan, phase failure propagation',
  { concurrency: true },
  () => {
    test('all-green: per-phase summary rows, tsc heap reaches the typecheck, low-CPU job cap reaches the suites', async t => {
      const { repo } = createGateRepo(
        t,
        "console.log('TSC_NODE_OPTIONS=' + (process.env.NODE_OPTIONS ?? ''))",
      )
      const res = await run(
        'bash',
        ['scripts/worker-gate.sh'],
        repo,
        gateEnv({ KOVO_GATE_CPUS: '2', KOVO_GATE_MEM_MB: '7000', KOVO_TSC_HEAP_MB: '5000' }),
      )
      assert.equal(res.status, 0, res.out)
      assert.match(res.out, /TSC_NODE_OPTIONS=.*--max-old-space-size=5000/)
      assert.match(res.out, /FAST_SUITES_DONE jobs=2/)
      assert.match(
        res.out,
        /parallelism: cpus=2 .*low_cpu=1 fast_jobs=2 \(low-cpu-guard\) tsc_heap=5000MB \(env\)/,
      )
      assert.match(res.out, /== phase summary\n(?:.*\n)*\s+PASS\s+[\d.]+s\s+typecheck\n/)
      assert.match(res.out, /\s+PASS\s+(?:[\d.]+|-)s\s+static checks \(\d+\/\d+\)/)
      assert.match(res.out, /\s+PASS\s+[\d.]+s\s+fast behavioral suites/)
      assert.doesNotMatch(res.out, /FAILED_PHASES/)
      assert.match(lastLine(res.stdout), /^worker-gate: PASS \(\d+s\)$/)
    })

    test('a failing concurrent phase exits non-zero and is named with its log tail before the final line', async t => {
      const { repo } = createGateRepo(t)
      const [unwired, statik] = await Promise.all([
        run(
          'bash',
          ['scripts/worker-gate.sh'],
          repo,
          gateEnv({ STUB_FAIL: 'check-unwired.ts', FAST_SLEEP_S: '5' }),
        ),
        run(
          'bash',
          ['scripts/worker-gate.sh', '--preflight'],
          repo,
          gateEnv({ STUB_FAIL: 'check-clones.ts' }),
        ),
      ])
      assert.notEqual(unwired.status, 0, unwired.out)
      assert.match(
        unwired.out,
        /worker-gate: FAILED_PHASES=unwired-export ratchet; fast behavioral suites \(fail-fast after 'unwired-export ratchet'\)/,
      )
      assert.match(
        unwired.out,
        /-- FAIL unwired-export ratchet \(last 12 log lines\)\n\s+\| STUB_FAILURE: check-unwired\.ts\n\s+\| detail line for check-unwired\.ts/,
      )
      assert.match(unwired.out, /\s+KILLED\s+-s\s+fast behavioral suites/)
      assert.match(lastLine(unwired.stdout), /^worker-gate: FAIL \(\d+s\)$/)

      assert.notEqual(statik.status, 0, statik.out)
      assert.match(
        statik.out,
        /worker-gate: FAILED_PHASES=static: clone & safety-primitive dedup ratchet\n/,
      )
      assert.match(
        statik.out,
        /-- FAIL static: clone & safety-primitive dedup ratchet \(last 12 log lines\)\n\s+\| STUB_FAILURE: check-clones\.ts/,
      )
      assert.doesNotMatch(
        statik.out,
        /\s+PASS\s+\S+\s+static checks \(/,
        'no aggregate static PASS row when one check failed',
      )
      assert.match(lastLine(statik.stdout), /^worker-gate: PREFLIGHT FAIL /)
    })
  },
)

// ================================================================================================
// merge-stream.sh speculative pre-gate
// ================================================================================================

function createMergeRepo(t: TestCtx) {
  const { repo, git } = initRepo(t, 'ops-merge-')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'initial main')
  const baseSha = git('rev-parse', 'main')
  git('checkout', '-q', '-b', 'feat/x')
  writeFileSync(join(repo, 'x.txt'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'x: add x.txt')
  git('checkout', '-q', '-b', 'feat/sibling', 'main')
  writeFileSync(join(repo, 'sibling.txt'), 'sibling\n')
  git('add', '.')
  git('commit', '-q', '-m', 'sibling: lands while the gate runs')
  git('checkout', '-q', '--detach', 'main')
  const dir = makeTempDir(t, 'ops-merge-state-')
  const lockDir = join(dir, 'merge.lock')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_MERGE_STREAM_VERBOSE: '1',
    KOVO_TSC_CACHE_FILE: join(dir, 'seed.tsbuildinfo'),
    KOVO_MERGE_LOCK_DIR: lockDir,
    KOVO_SERIALIZE_MAIN_GATE: '0',
    GATE_TRACE: join(dir, 'gate-trace'),
  }
  delete env.KOVO_GATE_FULL
  delete env.KOVO_MERGE_LOCK_TOKEN
  delete env.KOVO_MAIN_GUARD_OVERRIDE
  const trace = () =>
    existsSync(env.GATE_TRACE!) ? readFileSync(env.GATE_TRACE!, 'utf8').trim().split('\n') : []
  // Every gate run records whether the merge lock was held while it ran.
  const traceGate =
    'if [ -d "$KOVO_MERGE_LOCK_DIR" ]; then echo locked >> "$GATE_TRACE"; else echo unlocked >> "$GATE_TRACE"; fi'
  return {
    repo,
    git,
    baseSha,
    env,
    lockDir,
    trace,
    traceGate,
    sibling: git('rev-parse', 'feat/sibling'),
  }
}

const MS_ARGS = ['feat/x', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--json']

function writeLock(lockDir: string, pid: number) {
  mkdirSync(lockDir)
  writeFileSync(
    join(lockDir, 'owner.json'),
    JSON.stringify({ pid, host: hostname(), at: new Date().toISOString(), nonce: randomUUID() }),
  )
}

describe('merge-stream.sh speculative pre-gate + merge lock', { concurrency: true }, () => {
  test('base moved: re-merge onto CURR_BASE and re-gate UNDER the carried lock; never lands ungated', async t => {
    const { repo, git, env, lockDir, trace, traceGate, sibling, baseSha } = createMergeRepo(t)
    const mark = join(env.KOVO_GATE_STATE_DIR!, 'raced')
    const gate = `${traceGate}; if [ ! -e "${mark}" ]; then : > "${mark}"; git -C "${repo}" update-ref refs/heads/main ${sibling} ${baseSha}; fi`
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', gate], repo, env)
    assert.equal(res.status, 0, res.out)
    assert.match(res.stderr, /BASE_MOVED retry 1\/1/)
    assert.deepEqual(
      trace(),
      ['unlocked', 'locked'],
      'speculative pass lock-free; base-moved re-gate under the lock',
    )
    const parsed = JSON.parse(lastLine(res.stdout)) as {
      status: string
      oldSha: string
      newSha: string
    }
    assert.equal(parsed.status, 'PASS')
    assert.equal(parsed.oldSha, sibling)
    assert.equal(git('rev-parse', 'main'), parsed.newSha)
    assert.equal(git('show', 'main:sibling.txt'), 'sibling')
    assert.equal(git('show', 'main:x.txt'), 'x')
    assert.equal(existsSync(lockDir), false, 'carried lock released after the retry landed')
  })

  test('lock lease handed by its holder is inherited, never awaited or released', async t => {
    const { repo, git, env, lockDir, traceGate } = createMergeRepo(t)
    writeLock(lockDir, process.pid)
    const nonce = (
      JSON.parse(readFileSync(join(lockDir, 'owner.json'), 'utf8')) as { nonce: string }
    ).nonce
    const lease = JSON.stringify({ lockDir: realpathSync(lockDir), pid: process.pid, nonce })
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', traceGate], repo, {
      ...env,
      KOVO_MERGE_LOCK_WAIT_SEC: '1',
      KOVO_MERGE_LOCK_TOKEN: lease,
    })
    assert.equal(res.status, 0, res.out)
    assert.match(res.stderr, /merge lock: inherited/)
    assert.equal(
      git('rev-parse', 'main'),
      (JSON.parse(lastLine(res.stdout)) as { newSha: string }).newSha,
    )
    assert.equal(existsSync(join(lockDir, 'owner.json')), true, "caller's lock left in place")
  })
})
