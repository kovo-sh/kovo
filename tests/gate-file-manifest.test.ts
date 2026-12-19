/**
 * Per-file verdict manifest (`GATE_FILE_PLAN` / `GATE_FILE_VERDICT`) of `scripts/run-fast-tests.sh`, read back by
 * `readGateFileManifest` (scripts/lib/gate-file-manifest.mts): planned − settled is computable from any gate log,
 * including a lane fail-fast killed mid-run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createGateFileManifest,
  installGateFileManifestTeardown,
  readGateFileManifest,
} from '../scripts/lib/gate-file-manifest.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** A log written by the real producer (`createGateFileManifest`), interleaved with ordinary runner lines. */
function producerLog(drive: (m: ReturnType<typeof createGateFileManifest>) => void): string {
  const lines: string[] = ['Discovered 3 test files (fast zero-LLM, 0 excluded; concurrency=2)']
  drive(createGateFileManifest(line => lines.push(line)))
  lines.push('run-fast-tests: done')
  return `${lines.join('\n')}\n`
}

describe('readGateFileManifest over producer-written logs', () => {
  test('full pass: every planned file settles pass, nothing unrun', () => {
    const log = producerLog(m => {
      m.plan(['tests/b.test.ts', 'tests/a.test.ts'])
      m.settle('tests/a.test.ts', 'pass')
      m.settle('tests/b.test.ts', 'pass')
      m.abortUnsettled()
    })
    assert.deepEqual(readGateFileManifest(log), {
      planned: ['tests/a.test.ts', 'tests/b.test.ts'],
      pass: ['tests/a.test.ts', 'tests/b.test.ts'],
      fail: [],
      timeout: [],
      aborted: [],
      unrun: [],
    })
  })

  test('one failure and one timeout; a flake retry that passed later wins (last verdict per file)', () => {
    const log = producerLog(m => {
      m.plan(['tests/a.test.ts', 'tests/f.test.ts', 'tests/h.test.ts', 'tests/r.test.ts'])
      m.settle('tests/a.test.ts', 'pass')
      m.settle('tests/f.test.ts', 'fail')
      m.settle('tests/h.test.ts', 'timeout')
      m.settle('tests/r.test.ts', 'fail')
      m.settle('tests/r.test.ts', 'pass')
    })
    const got = readGateFileManifest(log)
    assert.deepEqual(got.pass, ['tests/a.test.ts', 'tests/r.test.ts'])
    assert.deepEqual(got.fail, ['tests/f.test.ts'])
    assert.deepEqual(got.timeout, ['tests/h.test.ts'])
    assert.deepEqual([got.aborted, got.unrun], [[], []])
  })

  test('fail-fast kill: teardown-written files read aborted; a SIGKILLed lane leaves planned files unrun', () => {
    const terminated = producerLog(m => {
      m.plan(['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'])
      m.settle('tests/a.test.ts', 'pass')
      m.abortUnsettled()
      m.abortUnsettled() // idempotent: exit after the signal teardown never re-writes
    })
    assert.equal(terminated.match(/GATE_FILE_VERDICT .*"aborted"/g)?.length, 2)
    const killed = producerLog(m => {
      m.plan(['tests/d.test.ts', 'tests/e.test.ts'])
      m.settle('tests/d.test.ts', 'fail')
    })
    const got = readGateFileManifest(`${terminated}${killed}`)
    assert.deepEqual(got.pass, ['tests/a.test.ts'])
    assert.deepEqual(got.fail, ['tests/d.test.ts'])
    assert.deepEqual(got.aborted, ['tests/b.test.ts', 'tests/c.test.ts'])
    assert.deepEqual(got.unrun, ['tests/e.test.ts'])
  })

  test('shard log: plans of several shards union, ANSI-colored lines still read', () => {
    const shard1 = producerLog(m => {
      m.plan(['tests/a.test.ts'])
      m.settle('tests/a.test.ts', 'pass')
    })
    const shard2 = producerLog(m => {
      m.plan(['tests/b.test.ts', 'tests/c.test.ts'])
      m.plan(['tests/s.test.ts']) // a streamed batch admitted mid-run
      m.settle('tests/b.test.ts', 'pass')
      m.settle('tests/s.test.ts', 'fail')
    })
    const colored = shard2.replace(
      'GATE_FILE_VERDICT {"file":"tests/b',
      '\x1b[0mGATE_FILE_VERDICT {"file":"tests/b',
    )
    const got = readGateFileManifest(`${shard1}${colored}`)
    assert.deepEqual(got.planned, [
      'tests/a.test.ts',
      'tests/b.test.ts',
      'tests/c.test.ts',
      'tests/s.test.ts',
    ])
    assert.deepEqual(got.pass, ['tests/a.test.ts', 'tests/b.test.ts'])
    assert.deepEqual(got.fail, ['tests/s.test.ts'])
    assert.deepEqual(got.unrun, ['tests/c.test.ts'])
  })

  test('fails closed on a truncated or malformed manifest line; indented mentions are not manifest lines', () => {
    const truncated = 'GATE_FILE_PLAN {"files":["tests/a.test.ts","tests/b.te\n'
    assert.throws(() => readGateFileManifest(truncated), /line 1: unparseable GATE_FILE_PLAN/)
    assert.throws(
      () =>
        readGateFileManifest('GATE_FILE_VERDICT {"file":"tests/a.test.ts","verdict":"maybe"}\n'),
      /GATE_FILE_VERDICT without a file/,
    )
    const quoted = '      GATE_FILE_VERDICT {"file":"tests/x.test.ts","verdict":"fail"}\n'
    assert.deepEqual(readGateFileManifest(quoted).fail, [])
  })
})

test('teardown: a signal writes aborted for unsettled files, then re-raises the same signal', () => {
  const lines: string[] = []
  const manifest = createGateFileManifest(line => lines.push(line))
  manifest.plan(['tests/a.test.ts', 'tests/b.test.ts'])
  manifest.settle('tests/a.test.ts', 'pass')
  const handlers = new Map<string, () => void>()
  const kills: Array<[number, string]> = []
  installGateFileManifestTeardown(manifest, {
    pid: 4242,
    on: (event, fn) => handlers.set(event, fn),
    once: (event, fn) => handlers.set(event, fn),
    kill: (pid, signal) => kills.push([pid, signal]),
  })
  handlers.get('SIGTERM')?.()
  handlers.get('exit')?.()
  assert.deepEqual(kills, [[4242, 'SIGTERM']])
  assert.deepEqual(readGateFileManifest(lines.join('\n')).aborted, ['tests/b.test.ts'])
  assert.equal(lines.filter(l => l.includes('"aborted"')).length, 1)
})

describe('run-fast-tests.sh writes the manifest (real process)', () => {
  const HDR = ['@', 'isolated'].join('')
  const PASS_SRC = `// ${HDR}\nimport { test } from 'node:test'\ntest('ok', () => {})\n`
  const FAIL_SRC = `// ${HDR}\nimport assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('red', () => assert.equal(1, 2))\n`

  function fixture(t: { after: (fn: () => void) => void }, files: Record<string, string>) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-manifest-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const root = join(dir, 'root')
    const testsDir = join(root, 'tests')
    mkdirSync(testsDir, { recursive: true })
    symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    for (const [name, src] of Object.entries(files))
      writeFileSync(join(testsDir, name), src.replaceAll('__DIR__', dir))
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const env = {
      ...process.env,
      ...suiteStateEnv(join(dir, 'state')),
      KOVO_CACHE_DIR: join(dir, 'cache'), // private test-slot dir: never waits on this host's other gates
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_GATE_SHARD_CHILD: '',
    }
    const args = (...extra: string[]) => [
      join(root, 'scripts/run-fast-tests.sh'),
      ...['--suites-only', '--jobs', '1', '--tests-dir', testsDir, '--quarantine', qPath, ...extra],
    ]
    return { dir, root, env, args }
  }

  test('one failure: plan names every file, verdicts pass/fail; existing summary lines unchanged', t => {
    const fx = fixture(t, { 'a.test.ts': PASS_SRC, 'f.test.ts': FAIL_SRC })
    const r = spawnSync('bash', fx.args(), {
      cwd: fx.root,
      env: fx.env,
      encoding: 'utf8',
      timeout: 90_000,
    })
    assert.equal(r.status, 1, r.stderr.slice(-2000))
    const got = readGateFileManifest(`${r.stdout}\n${r.stderr}`)
    assert.deepEqual(got.planned, ['tests/a.test.ts', 'tests/f.test.ts'])
    assert.deepEqual(
      [got.pass, got.fail, got.aborted, got.unrun],
      [['tests/a.test.ts'], ['tests/f.test.ts'], [], []],
    )
    assert.match(r.stdout, /^ {2}FAIL tests\/f\.test\.ts \(1 unlisted \//m)
    assert.match(r.stdout, /^GATE_FILE_MS \{/m)
  })

  test('shard log: two --shard runs, one log, every file planned exactly once and passed', t => {
    const fx = fixture(t, { 'a.test.ts': PASS_SRC, 'b.test.ts': PASS_SRC, 'c.test.ts': PASS_SRC })
    let log = ''
    const plans: string[][] = []
    for (const shard of ['1/2', '2/2']) {
      const r = spawnSync('bash', fx.args('--json', '--shard', shard), {
        cwd: fx.root,
        env: fx.env,
        encoding: 'utf8',
        timeout: 90_000,
      })
      assert.equal(r.status, 0, r.stderr.slice(-2000))
      assert.equal(JSON.parse(r.stdout).ok, true, '--json stdout stays one parseable report')
      plans.push([...readGateFileManifest(r.stderr).planned])
      log += r.stderr
    }
    assert.deepEqual(plans.flat().sort(), ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'])
    const got = readGateFileManifest(log)
    assert.deepEqual(got.pass, ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'])
    assert.deepEqual([got.fail, got.timeout, got.aborted, got.unrun], [[], [], [], []])
  })

  test('fail-fast SIGTERM on the lane process group: unsettled files are written aborted by the teardown', t => {
    const HANG_SRC = [
      `// ${HDR}`,
      "import { writeFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      "test('hangs', async () => {",
      "  writeFileSync('__DIR__/hang.pid', String(process.pid))",
      '  await new Promise(r => setTimeout(r, 20_000))',
      '})',
    ].join('\n')
    const fx = fixture(t, { 'a.test.ts': PASS_SRC, 'b.test.ts': HANG_SRC, 'c.test.ts': PASS_SRC })
    // worker-gate.sh bg_launch / kill_group: the lane runs in its own process group (`set -m`); fail-fast sends
    // `kill -TERM -- -<pgid>` once the hanging file is in flight (b started, c still queued at --jobs 1).
    const lane = [
      'set -m',
      `bash ${fx
        .args()
        .map(a => `'${a}'`)
        .join(' ')} >"$D/lane.log" 2>&1 &`,
      'pg=$!',
      'set +m',
      'for _ in $(seq 1200); do [ -s "$D/hang.pid" ] && break; sleep 0.05; done',
      'kill -TERM -- "-$pg"',
      'wait "$pg"; echo "lane_rc=$?"',
      'kill -KILL "$(cat "$D/hang.pid")" 2>/dev/null || true',
    ].join('\n')
    const r = spawnSync('bash', ['-c', lane], {
      cwd: fx.root,
      env: { ...fx.env, D: fx.dir },
      encoding: 'utf8',
      timeout: 90_000,
    })
    const out = readFileSync(join(fx.dir, 'lane.log'), 'utf8')
    assert.match(r.stdout, /lane_rc=143/, `${r.stdout}${r.stderr}\n${out.slice(-2000)}`)
    const got = readGateFileManifest(out)
    assert.deepEqual(got.planned, ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'])
    assert.deepEqual(got.pass, ['tests/a.test.ts'])
    assert.deepEqual(got.aborted, ['tests/b.test.ts', 'tests/c.test.ts'])
    assert.deepEqual([got.fail, got.unrun], [[], []])
  })
})
