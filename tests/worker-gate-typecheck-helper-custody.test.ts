/**
 * worker-gate.sh has one typecheck path: scripts/lib/incremental-tsc.mts beside the gate script. A gate copied
 * without that helper fails the typecheck phase closed instead of falling back to a second in-script tsc chain.
 * That same compiler run's `--diagnostics` block is judged against CI's tsc budget (scripts/check-tsc-budget.ts):
 * the gate fails with CI's verdict line when `Memory used` crosses the ceiling, without a second typecheck.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { TSC_BUDGET_BASELINE, tscMemoryCeilingKb } from '../scripts/check-tsc-budget.ts'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

function write(path: string, content: string, mode?: number) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, mode === undefined ? undefined : { mode })
}

function fixture(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, 'gate-tsc-custody-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=Gate', '-c', 'user.email=gate@example.test', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  write(join(repo, 'tsconfig.json'), JSON.stringify({ files: ['source.ts'] }))
  write(join(repo, 'package-lock.json'), '{"lockfileVersion":3}')
  write(join(repo, 'source.ts'), 'export const value = 1\n')
  write(join(repo, '.gitignore'), 'node_modules\n.kovo\nbin\n')
  git('add', '.')
  git('commit', '-q', '-m', 'fixture')
  mkdirSync(join(repo, 'scripts'))
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  // A compiler that would pass if any in-script fallback invoked it directly.
  write(join(repo, 'node_modules/.bin/tsc'), '#!/usr/bin/env bash\nexit 0\n', 0o755)
  write(
    join(repo, 'bin/node'),
    '#!/usr/bin/env bash\ncase "$1" in scripts/check-*) exit 0;; esac\nexec "$GATE_TEST_NODE" "$@"\n',
    0o755,
  )
  const {
    NODE_TEST_CONTEXT,
    KOVO_GATE_BASE_REF,
    KOVO_MERGE_STREAM_BASE,
    KOVO_GATE_TSC_CACHE,
    KOVO_TSC_CACHE_FILE,
    KOVO_NO_TSC_CACHE,
    KOVO_TSC_INCREMENTAL,
    ...inherited
  } = process.env
  const env: NodeJS.ProcessEnv = {
    ...inherited,
    HOME: join(dir, 'home'),
    PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
    GATE_TEST_NODE: process.execPath,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TSC_CACHE_DIR: join(dir, 'tsc-cache'),
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_GATE_FIXTURE_REPO: '1',
    KOVO_GATE_FULL: '1',
    KOVO_GATE_PRIORITY_SET: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_PREFLIGHT_SKIP_TESTS: '1',
    // Native memory ceilings scale with the checker count: pin it so the ceiling is host-independent.
    KOVO_TSC_CHECKERS: '32',
  }
  const gate = () =>
    spawnAsync(t, 'bash', ['scripts/worker-gate.sh', '--preflight'], {
      cwd: repo,
      env,
      signal: t.signal,
    })
  return { repo, gate, head: git('rev-parse', 'HEAD') }
}

test('a copied gate without its typecheck helper fails the typecheck phase closed', async t => {
  const fx = fixture(t)
  const res = await fx.gate()
  const output = res.stdout + res.stderr
  assert.notEqual(res.status, 0, output)
  assert.match(output, /typecheck: missing .*scripts\/lib\/incremental-tsc\.mts/)
  assert.match(output, /FAILED_PHASES=[^\n]*typecheck/)
  assert.doesNotMatch(output, /PASS: typecheck/)
})

test('a shipped helper runs the one typecheck path and writes the HEAD-stamped transport', async t => {
  const fx = fixture(t)
  shipGateTscHelper(fx.repo)
  const seen = join(fx.repo, 'compiler-args.json')
  writeStubTypescript(
    join(fx.repo, 'node_modules'),
    [
      'const fs = require("node:fs")',
      `fs.writeFileSync(${JSON.stringify(seen)}, JSON.stringify(args))`,
      'const out = args[args.indexOf("--tsBuildInfoFile") + 1]',
      'fs.writeFileSync(out, JSON.stringify({ version: "5.9.3", fileNames: ["../source.ts"] }))',
    ].join('\n'),
  )
  const res = await fx.gate()
  const output = res.stdout + res.stderr
  assert.equal(res.status, 0, output)
  assert.match(output, /typecheck: seed=cold tree=[0-9a-f]{12}/)
  assert.match(output, /PASS: typecheck/)
  const args = JSON.parse(readFileSync(seen, 'utf8')) as string[]
  assert.ok(args.includes('--incremental') && args.includes('--diagnostics'), args.join(' '))
  assert.equal(readFileSync(join(fx.repo, '.kovo/tsc.tsbuildinfo.sha'), 'utf8').trim(), fx.head)
})

test('the typecheck phase fails on tsc memory above the CI ceiling and passes under it', async t => {
  // At 32 checkers the native ceiling carries the per-checker allowance above the reference count.
  const ceiling = tscMemoryCeilingKb({ kind: 'native', checkers: 32 }, TSC_BUDGET_BASELINE)!
  assert.ok(ceiling > TSC_BUDGET_BASELINE.maxMemoryUsedKb)
  const runs: Array<{ status: number | null; output: string; compilerRuns: number }> = []
  for (const memoryUsedKb of [ceiling + 1, ceiling]) {
    const fx = fixture(t)
    shipGateTscHelper(fx.repo)
    const calls = join(fx.repo, 'compiler-calls.log')
    writeStubTypescript(
      join(fx.repo, 'node_modules'),
      `require("node:fs").appendFileSync(${JSON.stringify(calls)}, "x")`,
      '7.1.1-rc',
      memoryUsedKb,
    )
    const res = await fx.gate()
    const compilerRuns = readFileSync(calls, 'utf8').length
    runs.push({ status: res.status, output: res.stdout + res.stderr, compilerRuns })
  }
  const [over, under] = runs
  assert.notEqual(over!.status, 0, over!.output)
  assert.match(
    over!.output,
    new RegExp(
      `check-tsc-budget: FAIL — tsc memoryUsedKb=${ceiling + 1}K .*exceeds ceiling ${ceiling}K .*@ 32 checkers`,
    ),
  )
  assert.match(over!.output, /FAILED: typecheck \(tsc --noEmit \+ check-tsc-budget\.ts ceilings\)/)
  assert.match(over!.output, /FAILED_PHASES=[^\n]*typecheck/)
  assert.equal(under!.status, 0, under!.output)
  assert.match(
    under!.output,
    new RegExp(
      `check-tsc-budget: PASS \\(memory=${ceiling}K <= ceiling 4\\.9 GiB \\(${ceiling}K\\) @ 32 checkers`,
    ),
  )
  assert.match(under!.output, /PASS: typecheck/)
  for (const run of runs) assert.equal(run.compilerRuns, 1, 'the budget reuses the gate run')
})
