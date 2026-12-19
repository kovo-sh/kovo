import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { delimiter, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = fileURLToPath(new URL('../', import.meta.url))
const helper = join(root, 'scripts/lib/incremental-tsc.mts')
const preEnqueue = join(root, 'scripts/lib/pre-enqueue-check.mts')
const gate = join(root, 'scripts/worker-gate.sh')
const config = JSON.stringify({
  compilerOptions: { strict: true, lib: ['es5'], types: [], skipLibCheck: true },
  files: ['source.ts'],
})

function project(t: TestContext, state?: string) {
  const disk = join(root, '.kovo')
  mkdirSync(disk, { recursive: true })
  const cwd = mkdtempSync(join(disk, 'incremental-tsc-test-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const {
    NODE_TEST_CONTEXT,
    KOVO_GATE_BASE_REF,
    KOVO_MERGE_STREAM_BASE,
    KOVO_TSC_CACHE_DIR,
    KOVO_TSC_CACHE_FILE,
    KOVO_GATE_TSC_CACHE,
    KOVO_NO_TSC_CACHE,
    KOVO_TSC_INCREMENTAL,
    ...inherited
  } = process.env
  const env: NodeJS.ProcessEnv & { KOVO_STATE_DIR: string } = {
    ...inherited,
    HOME: cwd,
    KOVO_STATE_DIR: state ?? join(cwd, 'state'),
    KOVO_TMPDIR: join(cwd, 'scratch'),
  }
  const cache = join(env.KOVO_STATE_DIR, 'tsc-cache')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.test', ...args], {
      cwd,
      env,
      encoding: 'utf8',
    }).trim()
  const write = (file: string, data: string) => writeFileSync(join(cwd, file), data)
  const commit = (parent?: string) => {
    git('add', 'source.ts', 'tsconfig.json', 'package-lock.json')
    const sha = git(
      'commit-tree',
      git('write-tree'),
      ...(parent ? ['-p', parent] : []),
      '-m',
      'fixture',
    )
    git('update-ref', 'HEAD', sha)
    return sha
  }
  git('init', '-q', '-b', 'main')
  write('tsconfig.json', config)
  write('package-lock.json', '{"lockfileVersion":3}')
  write('source.ts', 'export const value: number = 1\n')
  symlinkSync(join(root, 'node_modules'), join(cwd, 'node_modules'))
  const base = commit()
  const run = (extraEnv: NodeJS.ProcessEnv = {}) =>
    spawnAsync(t, process.execPath, [helper], {
      cwd,
      env: { ...env, ...extraEnv },
      signal: t.signal,
    })
  const entries = () => (existsSync(cache) ? readdirSync(cache) : [])
  return { cwd, env, cache, git, write, commit, base, run, entries }
}

describe('incremental typecheck cache', { concurrency: true }, () => {
  test('keys include config, lockfile, and merge-base tree', async t => {
    const fx = project(t)
    const cold = await fx.run()
    assert.equal(cold.status, 0, cold.stderr)
    assert.match(cold.stderr, /seed=cold/)
    assert.equal(fx.entries().length, 1)

    fx.write('tsconfig.json', `${config}\n`)
    assert.equal((await fx.run()).status, 0)
    assert.equal(fx.entries().length, 2)
    fx.write('package-lock.json', '{"lockfileVersion":3,"name":"changed"}')
    assert.equal((await fx.run()).status, 0)
    assert.equal(fx.entries().length, 3)

    fx.write('source.ts', 'export const value: number = 2\n')
    assert.equal((await fx.run()).status, 0)
    assert.equal(fx.entries().length, 3, 'source edits keep the base key')
    fx.commit(fx.base)
    assert.equal((await fx.run()).status, 0)
    assert.equal(fx.entries().length, 4, 'advancing the base changes the key')
  })

  test('gate and pre-enqueue tree checks share a snapshot and preserve real diagnostics', async t => {
    const worker = project(t)
    const bin = join(worker.cwd, 'bin')
    mkdirSync(bin)
    writeFileSync(
      join(bin, 'node'),
      `#!/usr/bin/env bash
case "$1" in scripts/check-*) exit 0;; esac
exec "$TSC_TEST_NODE" "$@"
`,
      { mode: 0o755 },
    )
    const gateRun = await spawnAsync(t, 'bash', [gate, '--preflight'], {
      cwd: worker.cwd,
      env: {
        ...worker.env,
        PATH: [bin, worker.env.PATH].join(delimiter),
        TSC_TEST_NODE: process.execPath,
        KOVO_GATE_FIXTURE_REPO: '1',
        KOVO_GATE_FULL: '1',
        KOVO_GATE_PRIORITY_SET: '1',
        KOVO_PREFLIGHT_SKIP_TESTS: '1',
      },
      signal: t.signal,
    })
    assert.equal(gateRun.status, 0, gateRun.stdout + gateRun.stderr)
    assert.match(gateRun.stdout, /typecheck: seed=cold/)
    assert.equal(
      readFileSync(join(worker.cwd, '.kovo/tsc.tsbuildinfo.sha'), 'utf8').trim(),
      worker.base,
    )

    const remote = project(t, worker.env.KOVO_STATE_DIR)
    remote.git('symbolic-ref', 'HEAD', 'refs/heads/topic')
    remote.write('source.ts', 'export const value: number = "bad"\n')
    const tip = remote.commit(remote.base)
    const run = (head = tip) =>
      spawnAsync(t, process.execPath, [preEnqueue, 'tree', '--main', remote.base, '--tip', head], {
        cwd: remote.cwd,
        env: remote.env,
        signal: t.signal,
      })
    const entry = join(remote.cache, remote.entries()[0]!)
    const green = readFileSync(entry, 'utf8')
    const warm = await run()
    assert.equal(warm.status, 1)
    assert.match(warm.stderr, /seed=base-cache/)
    assert.match(warm.stdout, /PRE_ENQUEUE_RESULT .*"reason":"tsc".*error TS2322:/)
    assert.equal(readFileSync(entry, 'utf8'), green, 'errors never replace the green snapshot')

    // A parseable snapshot with an intact checksum whose builder state the real compiler rejects: the native
    // (TS 7) reader ignores malformed top-level fields but panics on an out-of-range file id.
    const { raw, origin } = JSON.parse(green)
    const damaged = JSON.stringify({ ...JSON.parse(raw), affectedFilesPendingEmit: [9999] })
    const sha256 = createHash('sha256').update(damaged).digest('hex')
    writeFileSync(
      entry,
      JSON.stringify({ raw: damaged, origin: JSON.stringify({ ...JSON.parse(origin), sha256 }) }),
    )
    const fallback = await run()
    assert.equal(fallback.status, 1)
    assert.match(fallback.stderr, /compiler rejected its buildinfo[\s\S]*running clean tsc/)
    assert.match(fallback.stdout, /PRE_ENQUEUE_RESULT .*"reason":"tsc".*error TS2322:/)
    assert.deepEqual(remote.entries(), [])

    writeFileSync(entry, '{truncated')
    remote.write('source.ts', 'export const value: number = 3\n')
    const bypass = await remote.run({ KOVO_NO_TSC_CACHE: '1' })
    assert.equal(bypass.status, 0, bypass.stderr)
    assert.equal(readFileSync(entry, 'utf8'), '{truncated', 'opt-out does not access the cache')
    const recovered = await remote.run()
    assert.equal(recovered.status, 0, recovered.stderr)
    assert.match(recovered.stderr, /cache unavailable .*running clean tsc/)
    assert.deepEqual(remote.entries(), [])
    assert.deepEqual(readdirSync(join(remote.cwd, '.kovo')), [])

    rmSync(join(remote.cwd, 'tsconfig.json'))
    const removedConfig = remote.commit(tip)
    const removed = await run(removedConfig)
    assert.equal(removed.status, 1)
    assert.match(removed.stdout, /PRE_ENQUEUE_RESULT .*"reason":"tsc"/)

    remote.write('tsconfig.json', config)
    rmSync(join(remote.cwd, 'node_modules'))
    const missingCompiler = await run(remote.commit(removedConfig))
    assert.equal(missingCompiler.status, 1)
    assert.match(missingCompiler.stdout, /PRE_ENQUEUE_RESULT .*"reason":"tsc".*Cannot find module/)
  })

  test('concurrent refreshes replace the cache atomically and retain the most recent entries', async t => {
    const fx = project(t)
    assert.equal((await fx.run()).status, 0)
    const file = join(fx.cache, fx.entries()[0]!)
    const before = statSync(file).ino
    const fd = openSync(file, 'r')
    try {
      // Populate enough older keys to force eviction without compiling the same project eight times.
      const snapshot = readFileSync(file, 'utf8')
      const others = Array.from({ length: 7 }, (_, i) =>
        join(fx.cache, `${i}`.repeat(64) + '.tsbuildinfo'),
      )
      for (const [i, entry] of others.entries()) {
        writeFileSync(entry, snapshot)
        utimesSync(entry, i + 1, i + 1)
      }
      utimesSync(file, 1, 1)
      const runs = await Promise.all([fx.run(), fx.run()])
      for (const run of runs) {
        assert.equal(run.status, 0, run.stderr)
        assert.match(run.stderr, /seed=base-cache/)
      }
      assert.notEqual(statSync(file).ino, before)
      assert.equal(readFileSync(fd, 'utf8'), snapshot, 'the old reader keeps its original snapshot')
      assert.deepEqual(
        fx
          .entries()
          .map(entry => join(fx.cache, entry))
          .sort(),
        [...others.slice(-5), file].sort(),
      )
      assert.deepEqual(readdirSync(join(fx.cwd, '.kovo')), [])
    } finally {
      closeSync(fd)
    }
  })

  test('terminating the compiler process group cleans scratch without publishing', async t => {
    const fx = project(t)
    fx.write(
      'pause.cjs',
      `
if (process.argv[1]?.endsWith('typescript/bin/tsc')) {
  const file = process.argv[process.argv.indexOf('--tsBuildInfoFile') + 1]
  require('node:fs').writeFileSync(file, 'partial')
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0)
}
`,
    )
    const { child, killGroup } = spawnDisposable(t, process.execPath, [helper], {
      cwd: fx.cwd,
      env: { ...fx.env, NODE_OPTIONS: `--require=${join(fx.cwd, 'pause.cjs')}` },
      stdio: 'ignore',
    })
    const closed = once(child, 'close')
    await delay(1_000)
    assert.ok(readdirSync(join(fx.cwd, '.kovo')).some(file => file.endsWith('.tsbuildinfo')))
    await killGroup('SIGTERM')
    const [status, signal] = await closed
    assert.ok(signal === 'SIGTERM' || status === 143)
    assert.deepEqual(fx.entries(), [])
    assert.deepEqual(readdirSync(join(fx.cwd, '.kovo')), [])
  })
})
