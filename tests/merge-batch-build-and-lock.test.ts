/**
 * merge-batch build/ promotion + repo-wide merge-lock coordination (scripts/lib/merge-batch-build-cache.mts).
 * Hermetic: temp git repos, the real default local gate with a shell gate command, real lock-holder processes.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'merge-batch.mjs')
const LOCK_LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-dispatch-merge-lock.mjs')).href
const CACHE_LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-batch-build-cache.mts')).href
const mb = await import(pathToFileURL(SCRIPT).href)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
// Fresh gate builds a complete bundle; a gate that sees the shared build/ symlink records the reuse instead.
const GATE_CMD =
  'if [ -L build ]; then echo linked >> "$KOVO_GATE_STATE_DIR/reuse.log"; ' +
  'else mkdir -p build/server build/client && echo ok > build/server/server.js; fi'

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mbl-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-mbl-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const branch = (name: string, file: string) => {
    git('checkout', '-q', '-b', name, 'main')
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), name)
    git('add', '-A')
    git('commit', '-q', '-m', name)
    git('checkout', '-q', 'main')
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  writeFileSync(join(repo, '.gitignore'), '/build/\n/.kovo/\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  return { repo, stateDir, git, branch }
}

function withEnv(t: TestContext, vars: Record<string, string>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prev))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

const run = (
  env: ReturnType<typeof setup>,
  branches: string[],
  deps: Record<string, unknown> = {},
) =>
  mb.runMergeBatch(
    {
      repo: env.repo,
      branches,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      opusReview: false,
    },
    {
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true }),
      skipSync: true,
      ...deps,
    },
  )

const stamp = (repo: string) => readFileSync(join(repo, 'build', '.kovo-build-sha'), 'utf8').trim()

test('a landed green gate promotes its stamped build/; the next non-UI gate reuses it', async t => {
  const env = setup(t)
  withEnv(t, {
    KOVO_MERGE_BATCH_GATE_CMD: GATE_CMD,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_GATE_STATE_DIR: env.stateDir,
  })
  env.branch('srv', 'scripts/a.mjs')
  mkdirSync(join(env.repo, 'build'))
  writeFileSync(join(env.repo, 'build', 'stale.txt'), 'old')
  const s1 = await run(env, ['srv'])
  assert.deepEqual(s1.merged, ['srv'])
  const tip1 = env.git('rev-parse', 'main')
  assert.equal(stamp(env.repo), tip1)
  assert.ok(
    lstatSync(join(env.repo, 'build')).isDirectory() &&
      existsSync(join(env.repo, 'build', 'server', 'server.js')),
  )
  assert.equal(existsSync(join(env.repo, 'build', 'stale.txt')), false, 'old build/ swapped out')
  assert.equal(
    existsSync(join(env.repo, '.kovo', 'merge-batch-build', String(process.pid))),
    false,
    'stage disposed',
  )

  env.branch('srv2', 'scripts/b.mjs')
  env.branch('ui', 'src/components/x.tsx')
  assert.deepEqual(mb.buildReusable(env.repo, tip1, env.git('rev-parse', 'srv2')), {
    ok: true,
    reason: '',
  })
  assert.equal(mb.buildReusable(env.repo, tip1, env.git('rev-parse', 'ui')).ok, false)
  const s2 = await run(env, ['srv2'])
  assert.deepEqual(s2.merged, ['srv2'])
  assert.equal(
    readFileSync(join(env.stateDir, 'reuse.log'), 'utf8').trim(),
    'linked',
    'second gate hit the shared build/',
  )
  // Stamp stays at its ancestor: still reusable for the new base (merge-stream build_stamp_matches parity).
  assert.equal(stamp(env.repo), tip1)
  env.branch('srv3', 'scripts/c.mjs')
  assert.equal(
    mb.buildReusable(env.repo, env.git('rev-parse', 'main'), env.git('rev-parse', 'srv3')).ok,
    true,
  )
})

test('a green gate whose tip never lands promotes nothing and leaves no stage behind', async t => {
  const env = setup(t)
  withEnv(t, {
    KOVO_MERGE_BATCH_GATE_CMD: GATE_CMD,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_GATE_STATE_DIR: env.stateDir,
  })
  env.branch('srv', 'scripts/a.mjs')
  const s = await run(env, ['srv'], {
    landingChecks: async () => ({ ok: false, fault: 'lane', reason: 'boundary', logPath: '' }),
  })
  assert.equal(s.results[0].status, 'GATE_FAILED')
  assert.equal(existsSync(join(env.repo, 'build')), false)
  assert.equal(existsSync(join(env.repo, '.kovo', 'merge-batch-build', String(process.pid))), false)
})

/** A separate process holding the merge lock for `holdMs` (-1: until killed); resolves once it owns the lock. */
async function holdLock(t: TestContext, lockDir: string, holdMs: number) {
  const code = `const { withMergeLock } = await import(${JSON.stringify(LOCK_LIB)})
    await withMergeLock(${JSON.stringify(lockDir)}, async () => { console.log('held')
      await new Promise(r => setTimeout(r, ${holdMs < 0 ? 60_000 : holdMs})); console.log('released') })`
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  t.after(() => child.kill('SIGKILL'))
  const events: Record<string, number> = {}
  await new Promise<void>((done, fail) => {
    child.stdout.on('data', (c: Buffer) => {
      for (const l of String(c).split('\n').filter(Boolean)) {
        events[l] = Date.now()
        if (l === 'held') done()
      }
    })
    child.on('exit', () => fail(new Error('lock holder exited early')))
  })
  return events
}

const lockDirOf = (repo: string) => join(repo, '.git', 'kovo-dispatch-merge.lock')

test('merge-batch waits for a concurrent merge-lock holder, then gates and lands', async t => {
  const env = setup(t)
  env.branch('b1', 'b1.txt')
  const holder = await holdLock(t, lockDirOf(env.repo), 400)
  let gateAt = 0
  const s = await run(env, ['b1'], {
    gate: async () => {
      gateAt = Date.now()
      return { ok: true, host: 'stub' }
    },
  })
  assert.deepEqual(s.merged, ['b1'])
  assert.ok(
    holder.released && gateAt >= holder.released,
    'gate ran only after the holder released the lock',
  )
  assert.equal(existsSync(lockDirOf(env.repo)), false, 'lock released in finally')
})

test('CLI: a held merge lock past the bounded wait reports GATE_UNAVAILABLE without gating or moving main', async t => {
  const env = setup(t)
  env.branch('b1', 'b1.txt')
  await holdLock(t, lockDirOf(env.repo), -1)
  const base = env.git('rev-parse', 'main')
  const r = spawnSync(process.execPath, [SCRIPT, 'b1', '--remote-gate', 'off', '--json'], {
    cwd: env.repo,
    encoding: 'utf8',
    timeout: 5000,
    env: {
      ...GIT_ENV,
      KOVO_TMPDIR: env.stateDir,
      KOVO_GATE_STATE_DIR: env.stateDir,
      KOVO_GATE_CACHE_BYPASS: '1',
      KOVO_MERGE_BATCH_GATE_CMD: 'touch "$KOVO_GATE_STATE_DIR/gated"',
      KOVO_NO_OPUS_REVIEW: '1',
      KOVO_MERGE_LOCK_WAIT_SEC: '0',
    },
  })
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /merge lock not acquired \(merge lock \S+kovo-dispatch-merge\.lock still held/,
  )
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, parsed.ok ? '' : parsed.reason)
  assert.deepEqual(
    parsed.value.results.map(row => [row.branch, row.status]),
    [['b1', 'GATE_UNAVAILABLE']],
  )
  assert.equal(parsed.value.gateCalls, 0)
  assert.equal(existsSync(join(env.stateDir, 'gated')), false)
  assert.equal(env.git('rev-parse', 'main'), base)
})

test('a child spawned under an ancestor merge-lock holder inherits the lock instead of deadlocking', async t => {
  const env = setup(t)
  const lockDir = lockDirOf(env.repo)
  const childCode = `const { withBatchMergeLock } = await import(${JSON.stringify(CACHE_LIB)})
    const r = await withBatchMergeLock(${JSON.stringify(env.repo)}, async () => 'inner', () => {})
    console.log(JSON.stringify(r))`
  const parentCode = `const { withMergeLock } = await import(${JSON.stringify(LOCK_LIB)})
    const { spawnSync } = await import('node:child_process')
    await withMergeLock(${JSON.stringify(lockDir)}, async () => {
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', ${JSON.stringify(childCode)}],
        { encoding: 'utf8', env: { ...process.env, KOVO_MERGE_LOCK_WAIT_SEC: '0' } })
      process.stdout.write(r.stdout) })`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', parentCode], {
    encoding: 'utf8',
    timeout: 5000,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout.trim()), { acquired: true, value: 'inner' })
  assert.equal(existsSync(lockDir), false)
})
