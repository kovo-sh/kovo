/**
 * Gate shard roles (scripts/lib/worker-gate-roles.sh), real worker-gate.sh processes in a fixture repo, < 5s:
 *  1. `--shard 0/K` is the check-only role: static checks + tsc + unwired run, no fast suite starts;
 *  2. `--shard k/K --shard-role tests` (k >= 1, incl. shard 1) runs only its fast suites: no tsc / static / unwired;
 *  3. so a gate laid out as 0/K + k/K --shard-role tests runs every check exactly once;
 *  4. test-shard roles reserve no typecheck cores on a headless gate node (`--print-parallelism`);
 *  5. bad role combos fail closed (exit 2).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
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
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const WORKER_GATE_SH = join(ROOT, 'scripts/worker-gate.sh')

function write(path: string, content: string, mode?: number) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, mode === undefined ? undefined : { mode })
}

function scratch(t: TestContext): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, 'gate-check-lane-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Fixture repo: the real gate + role table + typecheck helper; stub tsc / fast runner / `node scripts/check-*`. */
function roleRepo(t: TestContext) {
  const dir = scratch(t)
  const repo = join(dir, 'repo')
  writeStubTypescript(join(repo, 'node_modules'), 'require("node:fs").writeFileSync("tsc-ran", "")')
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, encoding: 'utf8' })
  git('init', '-q', '-b', 'main')
  write(
    join(repo, '.gitignore'),
    '/node_modules/\n/bin/\n/tsc-ran\n/fast-argv.txt\n/checks-ran.txt\n',
  )
  write(join(repo, 'tsconfig.json'), JSON.stringify({ files: ['source.ts'] }))
  write(join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n')
  write(join(repo, 'source.ts'), 'export const value = 1\n')
  write(join(repo, 'tests/a.test.ts'), 'export {}\n')
  write(
    join(repo, 'scripts/run-fast-tests.sh'),
    'echo "$*" >> fast-argv.txt\nn=$(grep -o -- "--file " <<<"$* " | wc -l)\n' +
      'echo "Fast-test summary (0.1s): $n/$n files passed, 0 failed (1/1 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)"\n',
  )
  copyFileSync(WORKER_GATE_SH, join(repo, 'scripts/worker-gate.sh'))
  write(
    join(repo, 'scripts/lib/worker-gate-roles.sh'),
    readFileSync(join(ROOT, 'scripts/lib/worker-gate-roles.sh'), 'utf8'),
  )
  git('add', '-A')
  git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', 'x')
  shipGateTscHelper(repo)
  // Every repo check script is a stub that records its own name (the gate's check registry is what is under test).
  write(
    join(repo, 'bin/node'),
    'case "$1" in scripts/check-*) echo "$1" >> checks-ran.txt ;; *) exec "$GATE_TEST_NODE" "$@" ;; esac\n',
    0o755,
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: join(dir, 'home'),
    PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_TSC_CACHE_DIR: join(dir, 'tsc-cache'),
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_FIXTURE_REPO: '1',
    KOVO_GATE_NO_MEMO: '1',
    KOVO_GATE_BASE_REF: 'HEAD',
    GATE_TEST_NODE: process.execPath,
  }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'KOVO_MERGE_STREAM_BASE',
    'KOVO_GATE_SKIP_PREBUILD',
    'KOVO_GATE_HOST_ID',
  ])
    delete env[k]
  const read = (name: string) =>
    existsSync(join(repo, name)) ? readFileSync(join(repo, name), 'utf8') : ''
  const run = (args: string[]) => {
    for (const f of ['tsc-ran', 'fast-argv.txt', 'checks-ran.txt'])
      rmSync(join(repo, f), { force: true })
    const r = spawnSync('bash', ['scripts/worker-gate.sh', ...args], {
      cwd: repo,
      env,
      timeout: 15_000,
      encoding: 'utf8',
    })
    if (r.error) throw r.error
    return {
      status: r.status,
      output: `${r.stdout}${r.stderr}`,
      tscRan: existsSync(join(repo, 'tsc-ran')),
      fastArgv: read('fast-argv.txt'),
      checks: read('checks-ran.txt').split('\n').filter(Boolean),
    }
  }
  return { run }
}

test('a 0/K check shard + k/K --shard-role tests shards run every check exactly once and every suite on a test shard', t => {
  const { run } = roleRepo(t)
  const checks = run(['--shard', '0/2'])
  assert.equal(checks.status, 0, checks.output)
  assert.match(checks.output, /^worker-gate shard: 0\/2 role=checks /m)
  assert.ok(checks.tscRan, 'the check-only role runs the typecheck')
  assert.ok(checks.checks.includes('scripts/check-unwired.ts'), checks.checks.join(','))
  assert.ok(checks.checks.length > 5, `static ratchets ran: ${checks.checks.join(',')}`)
  assert.equal(checks.fastArgv, '', 'the check-only role starts no fast suite')
  assert.match(
    checks.output,
    /fast-tests: SKIPPED \(check-only gate shard: fast suites run on shards 1\.\.K\)/,
  )
  assert.match(checks.output, /^worker-gate: PASS \(\d+s\)$/m)

  const tests = run(['--shard', '1/2', '--shard-role', 'tests', '--shard-files', 'tests/a.test.ts'])
  assert.equal(tests.status, 0, tests.output)
  assert.match(
    tests.output,
    /^worker-gate shard: 1\/2 role=tests \(checks owned by the check-only gate shard 0\)/m,
  )
  assert.equal(tests.tscRan, false, 'a tests-role shard 1 never typechecks')
  assert.deepEqual(tests.checks, [], 'a tests-role shard 1 runs no static / unwired check')
  assert.match(tests.output, /static checks\s*\nSKIPPED \(owned by the check-only gate shard 0\)/)
  assert.match(tests.fastArgv, /--file tests\/a\.test\.ts/)

  // Union over the two roles == the lead layout's work: same checks, same suites, nothing twice.
  const lead = run(['--shard', '1/2', '--shard-files', 'tests/a.test.ts'])
  assert.equal(lead.status, 0, lead.output)
  assert.ok(lead.tscRan)
  assert.deepEqual([...checks.checks].sort(), [...lead.checks].sort())
  assert.equal(tests.fastArgv, lead.fastArgv)
})

test('shard roles fail closed on contradictory flags', t => {
  const { run } = roleRepo(t)
  const cases: [string[], RegExp][] = [
    [
      ['--shard', '0/2', '--shard-files', 'tests/a.test.ts'],
      /check-only role \(0 tests\): no --shard-files/,
    ],
    [
      ['--shard', '0/2', '--shard-role', 'tests'],
      /--shard-role tests needs --shard k\/n with k >= 1/,
    ],
    [['--shard', '1/2', '--shard-role', 'checks'], /--shard-role supports only 'tests'/],
    [['--shard-role', 'tests'], /--shard-role needs --shard/],
    [['--shard', '3/2'], /--shard needs <k>\/<n> \(0 <= k <= n/],
  ]
  for (const [args, why] of cases) {
    const r = run(args)
    assert.equal(r.status, 2, `${args.join(' ')}: ${r.output}`)
    assert.match(r.output, why)
    assert.equal(r.tscRan, false)
  }
})

test('test-shard roles reserve no typecheck cores on a headless gate node; check-running roles keep the reserve', () => {
  const plan = (args: string[], cpus: number, extra: Record<string, string> = {}) => {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_GATE_CPUS: String(cpus),
      KOVO_GATE_MEM_MB: '128000',
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: 'merge-gate',
      ...extra,
    }
    for (const k of ['KOVO_FAST_TEST_JOBS', 'CI']) if (!(k in extra)) delete env[k]
    const r = spawnSync('bash', [WORKER_GATE_SH, ...args, '--print-parallelism'], {
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { fastTestJobs: number; fastTestJobsSource: string }
  }
  // 16 cores: a check-running role keeps max(4, 16/4) + 2 = 6 cores for tsc + strict-scope; a test shard keeps none.
  assert.equal(plan([], 16).fastTestJobs, 10)
  assert.equal(plan(['--shard', '1/3'], 16).fastTestJobs, 10)
  assert.equal(plan(['--shard', '0/3'], 16).fastTestJobs, 10)
  assert.equal(plan(['--shard', '2/3'], 16).fastTestJobs, 16)
  assert.equal(plan(['--shard', '1/3', '--shard-role', 'tests'], 16).fastTestJobs, 16)
  assert.equal(plan(['--shard', '2/3'], 32).fastTestJobs, 24, 'still the 24-job ceiling')
  assert.equal(
    plan(['--shard', '2/3'], 32, { KOVO_GATE_MEM_MB: '12000' }).fastTestJobs,
    7,
    '<= 1 job / 1.5 GiB',
  )
  // Low-CPU guard (4 cores): max(1, cpus/4) reserve only where a typecheck runs.
  assert.equal(plan([], 4, { KOVO_POOL_REMOTE: '0' }).fastTestJobs, 3)
  assert.equal(plan(['--shard', '2/2'], 4, { KOVO_POOL_REMOTE: '0' }).fastTestJobs, 4)
  assert.equal(
    plan(['--shard', '2/2'], 4, { KOVO_POOL_REMOTE: '0' }).fastTestJobsSource,
    'low-cpu-guard',
  )
})
