import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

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
  mkdirSync(join(repo, 'scripts'))
  mkdirSync(join(repo, 'bin'))
  mkdirSync(join(repo, 'node_modules/.bin'), { recursive: true })
  copyFileSync(
    new URL('../scripts/worker-gate.sh', import.meta.url),
    join(repo, 'scripts/worker-gate.sh'),
  )
  writeFileSync(
    join(repo, 'scripts/run-static-checks.ts'),
    'throw new Error("serial runner must not run")\n',
  )
  writeFileSync(
    join(repo, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: { lib: ['es5'], types: [] },
      files: ['source.ts'],
    }),
  )
  const source = join(repo, 'source.ts')
  writeFileSync(source, 'export const value: number = 1\n')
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
  writeFileSync(
    join(repo, 'node_modules/.bin/tsc'),
    `#!/usr/bin/env bash
[[ "$*" == '--noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo --pretty false' ]] || exit 64
if [[ -f .kovo/tsc.tsbuildinfo ]]; then
  echo warm >> compiler-attempts
  if grep -q gateFixtureCorrupt .kovo/tsc.tsbuildinfo; then
    echo 'compiler rejected the seeded buildinfo' >&2
    exit 6
  fi
else
  echo cold >> compiler-attempts
fi
exec "$GATE_TEST_NODE" "$GATE_TEST_TSC" "$@"
`,
    { mode: 0o755 },
  )
  const home = join(repo, 'home')
  const cacheDir = join(repo, 'cache', 'nested')
  const cache = join(cacheDir, 'gate-tsc.tsbuildinfo')
  const local = join(repo, '.kovo/tsc.tsbuildinfo')
  const run = (env: NodeJS.ProcessEnv = {}) => {
    const result = spawnSync('bash', ['scripts/worker-gate.sh', '--preflight'], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 4_000,
      env: {
        ...process.env,
        HOME: home,
        PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
        KOVO_TMPDIR: join(repo, 'scratch'),
        KOVO_GATE_FULL: '1',
        KOVO_GATE_SHARD_NODES: '0',
        KOVO_GATE_TSC_CACHE: cache,
        KOVO_TSC_CACHE_FILE: join(repo, 'absent-legacy.tsbuildinfo'),
        KOVO_TSC_INCREMENTAL: '1',
        GATE_TEST_NODE: process.execPath,
        GATE_TEST_TSC: fileURLToPath(
          new URL('../node_modules/typescript/bin/tsc', import.meta.url),
        ),
        ...env,
      },
    })
    assert.ifError(result.error)
    assert.deepEqual(
      readdirSync(join(home, '.cache', 'kovo', 'tmp')),
      [],
      'per-run logs are cleaned up',
    )
    return { status: result.status, output: result.stdout + result.stderr }
  }
  return {
    cache,
    cacheDir,
    head,
    local,
    source,
    run,
    attempts: () => readFileSync(join(repo, 'compiler-attempts'), 'utf8'),
  }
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

test('preflight seeds from the shared cache, retries cold, and only publishes a green buildinfo', t => {
  const { cache, cacheDir, head, local, source, run, attempts } = gateFixture(t)
  const initial = run()
  assert.equal(initial.status, 0, initial.output)
  const good = readFileSync(cache, 'utf8')
  assert.equal(good, readFileSync(local, 'utf8'))
  assert.equal(attempts(), 'cold\n')

  rmSync(local)
  writeFileSync(cache, JSON.stringify({ ...JSON.parse(good), gateFixtureCorrupt: true }))
  const corruptInode = statSync(cache).ino
  const recovered = run()
  assert.equal(recovered.status, 0, recovered.output)
  assert.match(
    recovered.output,
    /compiler rejected the seeded buildinfo\n.*retrying once with a cold cache/,
  )
  assert.equal(attempts(), 'cold\nwarm\ncold\n')
  assert.notEqual(statSync(cache).ino, corruptInode, 'refresh replaces the cache by rename')
  assert.equal(readFileSync(cache, 'utf8'), good)
  assert.deepEqual(readdirSync(cacheDir), ['gate-tsc.tsbuildinfo'])

  assert.equal(readFileSync(`${local}.sha`, 'utf8').trim(), head)
  writeFileSync(cache, JSON.stringify({ ...JSON.parse(good), gateFixtureCorrupt: true }))
  const localWarm = run()
  assert.equal(localWarm.status, 0, localWarm.output)
  assert.doesNotMatch(localWarm.output, /rejected the seeded buildinfo|retrying once/)
  assert.equal(attempts(), 'cold\nwarm\ncold\nwarm\n')
  assert.equal(readFileSync(cache, 'utf8'), good)

  writeFileSync(source, 'export const value: number = "wrong"\n')
  const greenInode = statSync(cache).ino
  const failed = run()
  assert.equal(failed.status, 1, failed.output)
  assert.match(failed.output, /error TS2322:/)
  assert.doesNotMatch(failed.output, /retrying once/)
  assert.equal(attempts(), 'cold\nwarm\ncold\nwarm\nwarm\n')
  assert.equal(statSync(cache).ino, greenInode, 'a failed typecheck leaves the shared cache alone')
  assert.equal(readFileSync(cache, 'utf8'), good)
})
