import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

function gateFixture(t: TestContext) {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'gate-test-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'fixture')
  const head = git(
    '-c',
    'user.name=Gate fixture',
    '-c',
    'user.email=gate@example.com',
    'commit-tree',
    git('write-tree'),
    '-m',
    'fixture',
  )
  git('update-ref', 'HEAD', head)
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  mkdirSync(join(repo, 'bin'))
  copyFileSync(
    new URL('../scripts/worker-gate.sh', import.meta.url),
    join(repo, 'scripts/worker-gate.sh'),
  )
  // The one typecheck path with a passing stub compiler: only the static guards decide the outcome.
  shipGateTscHelper(repo)
  writeStubTypescript(join(repo, 'node_modules'))
  writeFileSync(
    join(repo, 'scripts/run-static-checks.ts'),
    'throw new Error("serial runner must not run")\n',
  )
  writeFileSync(
    join(repo, 'bin/node'),
    `#!/usr/bin/env bash
case "$1" in
  scripts/check-v8-contamination.ts|scripts/check-fixture-contamination.ts)
    if [[ "$GATE_TEST_FAIL" == 1 ]]; then
      check="$(basename "$1")"
      touch "$check.started"
      for ((i=0; i<100; i++)); do
        [[ -f check-v8-contamination.ts.started && -f check-fixture-contamination.ts.started ]] && break
        sleep 0.01
      done
      (( i < 100 )) || { echo "sibling static guard never started"; exit 99; }
      echo "$check saw both guards running"
      for ((i=0; i<20; i++)); do echo "diagnostic $i"; done
      if [[ "$check" == check-v8-contamination.ts ]]; then exit 7; else exit 9; fi
    fi
    ;;
  scripts/check-*.ts|scripts/check-agent-docs-author.mts) ;;
  *) exec "$GATE_TEST_NODE" "$@" ;;
esac
`,
    { mode: 0o755 },
  )
  const home = join(repo, 'home')
  const scratchTmp = join(repo, 'scratch')
  const run = (env: NodeJS.ProcessEnv = {}) => {
    const result = spawnSync('bash', ['scripts/worker-gate.sh', '--preflight'], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 4_000,
      env: {
        ...process.env,
        KOVO_GATE_FIXTURE_REPO: '1',
        HOME: home,
        PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
        KOVO_TMPDIR: scratchTmp,
        KOVO_GATE_FULL: '1',
        KOVO_GATE_SHARD_NODES: '0',
        GATE_TEST_NODE: process.execPath,
        ...env,
      },
    })
    assert.ifError(result.error)
    assert.deepEqual(
      readdirSync(scratchTmp).filter(entry => entry.startsWith('kovo-worker-gate-')),
      [],
      'per-run logs are cleaned up',
    )
    return { status: result.status, output: result.stdout + result.stderr }
  }
  return { run }
}

test('preflight overlaps static checks and reports both failures in full', t => {
  const { run } = gateFixture(t)
  const { status, output } = run({ GATE_TEST_FAIL: '1' })
  assert.equal(status, 1, output)
  assert.match(
    output,
    /v8-contamination\.ts saw both guards running\ndiagnostic 0[\s\S]*diagnostic 19/,
  )
  assert.match(
    output,
    /fixture-contamination\.ts saw both guards running\ndiagnostic 0[\s\S]*diagnostic 19/,
  )
  assert.match(output, /FAILED: v8 anti-contamination lint \(exit 7\)/)
  assert.match(output, /FAILED: fixture-contamination ratchet lint \(exit 9\)/)
  assert.match(output, /worker-gate: PREFLIGHT FAIL/)
})
