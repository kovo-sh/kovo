/**
 * Merge-train velocity: warm incremental-tsc seed persistence (worker-gate.sh seed chain + merge-batch.mjs
 * promotion into KOVO_TSC_CACHE_DIR), lone-ticket coalescing while feeder pool leases are live
 * (scripts/lib/merge-train-queue.mjs via merge-queue-daemon.mjs), and headless-first merge-gate placement.
 * Hermetic: temp repos, temp pool-lease ledgers, stub tsc/node; no network, no SSH, no real worker-gate.
 */
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync, spawn, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { describe, test as nodeTest, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = fileURLToPath(new URL('../scripts/', import.meta.url))
const q = await import(pathToFileURL(join(SCRIPTS, 'lib/merge-train-queue.mjs')).href)
const mb = await import(pathToFileURL(join(SCRIPTS, 'merge-batch.mjs')).href)
const seeds = await import(pathToFileURL(join(SCRIPTS, 'lib/tsc-seed.mts')).href)
const treeCache = await import(pathToFileURL(join(SCRIPTS, 'lib/gate-tree-cache.mts')).href)
const pl = await import(pathToFileURL(join(SCRIPTS, 'lib/pool-leases.mjs')).href)
const sched = await import(pathToFileURL(join(SCRIPTS, 'pool-scheduler.mjs')).href)
const ph = await import(pathToFileURL(join(SCRIPTS, 'lib/pool-headroom.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'coalesce-test',
  GIT_AUTHOR_EMAIL: 'coalesce@test.local',
  GIT_COMMITTER_NAME: 'coalesce-test',
  GIT_COMMITTER_EMAIL: 'coalesce@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const buildinfo = (marker: string) =>
  JSON.stringify({ version: '5.9.3', fileNames: ['../source.ts'], marker })
const markerOf = (file: string) => JSON.parse(readFileSync(file, 'utf8')).marker as string

// The cases are independent (own temp dirs / ledgers / repos): registered below, run concurrently (<5s Rung-1 file).
const cases: [string, (t: TestContext) => void | Promise<void>][] = []
const test = (name: string, fn: (t: TestContext) => void | Promise<void>) =>
  void cases.push([name, fn])
// ------------------------------------------------------------------------------------------------
// Warm tsbuildinfo: worker-gate.sh seed chain (real process) + merge-batch promotion
// ------------------------------------------------------------------------------------------------

function gateFixture(t: TestContext) {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'coalesce-gate-'))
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
  for (const d of ['scripts/lib', 'bin', 'node_modules/.bin', 'node_modules/typescript'])
    mkdirSync(join(repo, d), { recursive: true })
  copyFileSync(join(SCRIPTS, 'worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  symlinkSync(join(SCRIPTS, 'lib/tsc-seed.mts'), join(repo, 'scripts/lib/tsc-seed.mts'))
  writeFileSync(join(repo, 'node_modules/typescript/package.json'), '{"version":"5.9.3"}\n')
  writeFileSync(
    join(repo, 'scripts/run-static-checks.ts'),
    'throw new Error("serial runner must not run")\n',
  )
  writeFileSync(join(repo, 'tsconfig.json'), JSON.stringify({ files: ['source.ts'] }))
  writeFileSync(join(repo, 'source.ts'), 'export const value = 1\n')
  writeFileSync(
    join(repo, 'bin/node'),
    `#!/usr/bin/env bash
case "$1" in
  scripts/check-*.ts|scripts/check-*.mts) ;;
  *) exec "$GATE_TEST_NODE" "$@" ;;
esac
`,
    { mode: 0o755 },
  )
  // Stub compiler: logs whether it started warm (and from which seed marker), then writes a green buildinfo.
  writeFileSync(
    join(repo, 'node_modules/.bin/tsc'),
    `#!/usr/bin/env bash
[[ "$*" == '--noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo --pretty false --diagnostics' ]] || exit 64
if [[ -f .kovo/tsc.tsbuildinfo ]]; then
  echo "warm:$(grep -o '"marker":"[a-z-]*"' .kovo/tsc.tsbuildinfo | cut -d'"' -f4)" >> compiler-attempts
else
  echo cold >> compiler-attempts
fi
printf '%s' '${buildinfo('green')}' > .kovo/tsc.tsbuildinfo
`,
    { mode: 0o755 },
  )
  const cacheDir = join(repo, 'tsc-cache')
  mkdirSync(cacheDir)
  const local = join(repo, '.kovo/tsc.tsbuildinfo')
  const run = () => {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_GATE_FIXTURE_REPO: '1',
      HOME: join(repo, 'home'),
      PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
      KOVO_TMPDIR: join(repo, 'scratch'),
      KOVO_GATE_FULL: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_TSC_CACHE_DIR: cacheDir,
      KOVO_TSC_INCREMENTAL: '1',
      GATE_TEST_NODE: process.execPath,
    }
    delete env.KOVO_GATE_TSC_CACHE
    delete env.KOVO_TSC_CACHE_FILE
    // Async (not spawnSync) so the concurrently running cases keep their event loop.
    const child = spawn('bash', ['scripts/worker-gate.sh', '--preflight'], {
      cwd: repo,
      env,
      timeout: 4_000,
    })
    let output = ''
    child.stdout.on('data', c => (output += c))
    child.stderr.on('data', c => (output += c))
    return new Promise<{ status: number | null; output: string }>((resolveRun, reject) => {
      child.on('error', reject)
      child.on('close', status => resolveRun({ status, output }))
    })
  }
  const attempts = () => readFileSync(join(repo, 'compiler-attempts'), 'utf8').trim().split('\n')
  const resetLocal = () => rmSync(join(repo, '.kovo'), { recursive: true, force: true })
  /** Publish `marker` as a host seed (+ `.origin.json`) the way a green gate in this checkout would. */
  const publishSeed = (file: string, marker: string) => {
    const real = realpathSync(repo)
    const paths = {
      dir: `${real}/.kovo`,
      rootReal: real,
      nmReal: `${real}/node_modules`,
      wnmReal: null,
    }
    assert.ok(seeds.publishRaw(buildinfo(marker), file, paths, null).ok)
  }
  return { cacheDir, local, run, attempts, resetLocal, publishSeed }
}

test('worker-gate seeds a fresh worktree from KOVO_TSC_CACHE_DIR, falls through stale seeds, publishes atomically', async t => {
  const { cacheDir, local, run, attempts, resetLocal, publishSeed } = gateFixture(t)
  const mainSeed = join(cacheDir, 'main.tsbuildinfo')
  const gateCache = join(cacheDir, 'gate-tsc.tsbuildinfo')
  publishSeed(mainSeed, 'main-seed')

  // Fresh worktree, no gate cache yet: warm from the main seed; the green buildinfo lands in the SAME dir.
  const first = await run()
  assert.equal(first.status, 0, first.output)
  assert.deepEqual(attempts(), ['warm:main-seed'])
  assert.equal(markerOf(gateCache), 'green', 'gate cache honours KOVO_TSC_CACHE_DIR')
  assert.equal(readFileSync(gateCache, 'utf8'), readFileSync(local, 'utf8'))
  assert.deepEqual(
    readdirSync(cacheDir).sort(),
    [
      'gate-tsc.tsbuildinfo',
      'gate-tsc.tsbuildinfo.origin.json',
      'gate-tsc.tsbuildinfo.sha',
      'main.tsbuildinfo',
      'main.tsbuildinfo.origin.json',
    ],
    'no tmp leftovers; every published seed carries its origin sidecar',
  )

  // Fresh worktree + corrupt gate cache: falls through to the main seed (not cold), then republishes by rename.
  resetLocal()
  writeFileSync(gateCache, '{"version":')
  const corruptIno = statSync(gateCache).ino
  const second = await run()
  assert.equal(second.status, 0, second.output)
  assert.match(second.output, /gate cache rejected \(stale\/corrupt\); trying the main seed/)
  assert.deepEqual(attempts(), ['warm:main-seed', 'warm:main-seed'])
  assert.notEqual(statSync(gateCache).ino, corruptIno, 'cache replaced atomically (rename)')
  assert.equal(markerOf(gateCache), 'green')

  // Both seeds degenerate: a clean cold typecheck, still green, still publishes.
  resetLocal()
  writeFileSync(gateCache, JSON.stringify({ version: '5.9.3', fileNames: [] }))
  writeFileSync(mainSeed, 'not json')
  const third = await run()
  assert.equal(third.status, 0, third.output)
  assert.match(third.output, /typecheck: seed=cold distance=-1 tree=-/)
  assert.deepEqual(attempts(), ['warm:main-seed', 'warm:main-seed', 'cold'])
  assert.equal(markerOf(gateCache), 'green')
})

test('promoteMainSeed promotes only a real green gate buildinfo into the host seed, stamped with the tip', t => {
  const wt = tmp(t, 'kovo-coalesce-wt-')
  const cacheDir = join(tmp(t, 'kovo-coalesce-cache-'), 'nested')
  const env = { KOVO_TSC_CACHE_DIR: cacheDir }
  const seed = join(cacheDir, 'main.tsbuildinfo')
  const tip = 'c'.repeat(40)
  const src = { root: wt, from: join(wt, '.kovo/tsc.tsbuildinfo') }
  assert.deepEqual(seeds.promoteMainSeed(src, tip, 'main', env), {
    promoted: false,
    reason: 'no_buildinfo',
    file: seed,
  })
  mkdirSync(join(wt, '.kovo'))
  writeFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), buildinfo('tip'))
  assert.deepEqual(seeds.promoteMainSeed(src, tip, 'main', env), {
    promoted: true,
    reason: '',
    file: seed,
  })
  assert.equal(markerOf(seed), 'tip')
  assert.equal(readFileSync(`${seed}.sha`, 'utf8').trim(), tip)
  assert.equal(JSON.parse(readFileSync(`${seed}.origin.json`, 'utf8')).rootReal, realpathSync(wt))
  assert.deepEqual(readdirSync(cacheDir).sort(), [
    'main.tsbuildinfo',
    'main.tsbuildinfo.origin.json',
    'main.tsbuildinfo.sha',
  ])

  writeFileSync(
    join(wt, '.kovo/tsc.tsbuildinfo'),
    JSON.stringify({ version: '5.9.3', fileNames: [] }),
  )
  assert.equal(
    seeds.promoteMainSeed(src, 'd'.repeat(40), 'main', env).reason,
    'degenerate_buildinfo:empty_file_names',
  )
  assert.equal(markerOf(seed), 'tip', 'a degenerate buildinfo never clobbers the seed')
  assert.equal(seeds.promoteMainSeed(src, tip, 'dev', env).reason, 'non_main_base')
})

test('gate PASS cache key binds the installed dependency lockfiles; a host npm ci invalidates the PASS', t => {
  const repo = tmp(t, 'kovo-gate-cache-deps-')
  const notes = new Map<string, string>()
  // Injected git port: fixed trees, blob ids and an in-memory refs/notes/gate-cache.
  const git = (_cwd: string, args: string[]) => {
    if (args[0] === 'notes' && args.includes('show')) {
      const note = notes.get(args.at(-1)!)
      return note === undefined ? { ok: false, out: '' } : { ok: true, out: note }
    }
    if (args[0] === 'notes') {
      notes.set(args.at(-1)!, args[args.indexOf('-m') + 1]!)
      return { ok: true, out: '' }
    }
    const ref = String(args.at(-1))
    return { ok: true, out: (ref.startsWith('base') ? 'b' : 'a').repeat(40) }
  }
  const req = { baseSha: 'base', tipSha: 'tip', gateCmd: 'bash scripts/worker-gate.sh' }
  const lock = (rel: string, body: string) => {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  lock('node_modules/.package-lock.json', '{"packages":{"a":"1"}}')
  const key = treeCache.gateCacheKey(git, repo, req)
  assert.ok(treeCache.recordGatePass(git, repo, key))
  assert.equal(
    treeCache.lookupGateCache(git, repo, treeCache.gateCacheKey(git, repo, req), {}).hit,
    true,
  )
  assert.match(notes.get('a'.repeat(40))!, new RegExp(` deps=${key.deps} host=local `))
  lock('worker/node_modules/.package-lock.json', '{"packages":{}}')
  assert.equal(
    treeCache.lookupGateCache(git, repo, treeCache.gateCacheKey(git, repo, req), {}).hit,
    false,
  )
  rmSync(join(repo, 'worker'), { recursive: true })
  lock('node_modules/.package-lock.json', '{"packages":{"a":"2"}}')
  const reinstalled = treeCache.gateCacheKey(git, repo, req)
  assert.notEqual(reinstalled.deps, key.deps)
  assert.equal(treeCache.lookupGateCache(git, repo, reinstalled, {}).hit, false)
})

// ------------------------------------------------------------------------------------------------
// Coalescing
// ------------------------------------------------------------------------------------------------

const fakeSha = (i: number) => i.toString(16).padStart(40, 'a')

test('coalesce window: env parsing, guards, and a lone ticket collecting late arrivals into one batch', async t => {
  assert.equal(q.coalesceWindowMs({}), 15_000)
  assert.equal(q.coalesceWindowMs({ NODE_TEST_CONTEXT: 'child-v8' }), 0)
  assert.equal(
    q.coalesceWindowMs({ NODE_TEST_CONTEXT: 'child-v8', KOVO_MERGE_COALESCE_MS: '250' }),
    250,
  )
  assert.throws(() => q.coalesceWindowMs({ KOVO_MERGE_COALESCE_MS: '-1' }), /non-negative/)

  const file = join(tmp(t, 'kovo-coalesce-q-'), 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/a', sha: fakeSha(1) }, { file })
  let clock = 0
  const now = () => clock
  const base = { file, windowMs: 10_000, pollMs: 1_000, now }
  const sleepBy = (ms: number) => {
    clock += ms
    return Promise.resolve()
  }

  assert.equal(
    (await q.coalesceSingleTicket({ ...base, windowMs: 0, feeders: () => 3 })).reason,
    'disabled',
  )
  assert.equal(
    (await q.coalesceSingleTicket({ ...base, feeders: () => 0, sleep: sleepBy })).reason,
    'no_feeders',
  )
  const broken = await q.coalesceSingleTicket({
    ...base,
    feeders: () => {
      throw new Error('ledger locked')
    },
  })
  assert.equal(broken.reason, 'lease_ledger_error')
  const elapsed = await q.coalesceSingleTicket({ ...base, feeders: () => 1, sleep: sleepBy })
  assert.deepEqual(
    [elapsed.reason, elapsed.waitedMs, elapsed.queued],
    ['window_elapsed', 10_000, 1],
  )
  assert.equal(clock, 10_000, 'the wait is bounded by the window')

  // Two feeder workers finish during the window: their tickets join the lone one, then the wait ends early.
  const feederCounts = [2, 1, 0]
  const arrivals = ['agents/b', 'agents/c']
  let i = 2
  const r = await q.coalesceSingleTicket({
    ...base,
    feeders: () => feederCounts.shift() ?? 0,
    sleep: async (ms: number) => {
      clock += ms
      const b = arrivals.shift()
      if (b) q.enqueueBranch({ branch: b, sha: fakeSha(i++) }, { file })
    },
  })
  assert.deepEqual([r.reason, r.queued, r.feeders], ['feeders_done', 3, 0])
  assert.equal(r.waitedMs, 2_000)
  assert.equal((await q.coalesceSingleTicket({ ...base, feeders: () => 5 })).reason, 'not_single')
  assert.deepEqual(
    q.dequeueReadyBatch({ file }).map((e: { branch: string }) => e.branch),
    ['agents/a', 'agents/b', 'agents/c'],
    'one claim = one batch',
  )
})

function liveOwner(t: TestContext): ChildProcess {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' })
  t.after(() => child.kill('SIGKILL'))
  return child
}

function recordLease(ledger: string, pid: number, jobKind: string, caller: string | null = null) {
  return pl.transactPlacement({
    path: ledger,
    jobKind,
    select: () => ({ action: 'place', node: 'kovo-worker-1', local: false, host: 'kovo-worker-1' }),
    lease: () => ({ jobKind, pid, caller, ttlMs: 60_000, cores: 1, ramGb: 1 }),
  }).lease
}

test('feeder leases: live coding-worker / worker-gate leases count; cooldown and merge-gate leases do not', t => {
  const ledger = join(tmp(t, 'kovo-coalesce-ledger-'), 'pool-leases.json')
  const owner = liveOwner(t)
  recordLease(ledger, owner.pid!, 'coding-worker')
  recordLease(ledger, owner.pid!, 'worker-gate')
  recordLease(ledger, owner.pid!, 'coding-worker', 'kovo-dispatch:cooldown')
  recordLease(ledger, owner.pid!, 'merge-gate')
  assert.equal(q.countFeederLeases({ path: ledger }), 2)
})

/** Hermetic train repo: stub merge-batch gate (GATE_TRACE), isolated queue state + pool-lease ledger. */
function trainRepo(t: TestContext, prefix: string) {
  const root = tmp(t, prefix)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const ledger = join(root, 'pool-leases.json')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...GIT_ENV,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_MERGE_BATCH_GATE_CMD: 'echo gate >> "$GATE_TRACE"',
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_NO_OPUS_REVIEW: '1',
    GATE_TRACE: join(root, 'gates'),
  }
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ version: 1, files: ['src/k.ts'] }),
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  const queueFile = join(state, 'merge-train-queue.json')
  /** Create agents/<name> (one new src/waves file) off base; `enqueue` also tickets it directly. */
  const branch = (name: string, enqueue = true) => {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], `export const ${name} = 1\n`)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/waves/${name}.ts`])
    const sha = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, sha])
    git(['read-tree', base])
    if (enqueue)
      q.enqueueBranch(
        { branch: `agents/${name}`, sha, skipPreflightReview: true },
        { file: queueFile },
      )
  }
  const landed = (name: string) =>
    spawnSync('git', ['merge-base', '--is-ancestor', `agents/${name}`, 'main'], { cwd: repo })
      .status === 0
  return {
    root,
    repo,
    env,
    ledger,
    queueFile,
    branch,
    landed,
    gates: () => readFileSync(env.GATE_TRACE!, 'utf8'),
  }
}

test('merge-queue-daemon holds a lone ticket while a feeder lease is live and gates 3 branches as ONE batch', async t => {
  const { repo, env, ledger, branch, landed } = trainRepo(t, 'kovo-coalesce-e2e-')
  branch('a')
  const owner = liveOwner(t)
  recordLease(ledger, owner.pid!, 'coding-worker')

  const daemon = spawn(
    process.execPath,
    [
      join(SCRIPTS, 'merge-queue-daemon.mjs'),
      '--once',
      '--queued-only',
      '--json',
      '--coalesce-ms',
      '4000',
    ],
    { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  t.after(() => daemon.kill('SIGKILL'))
  let stdout = ''
  let stderr = ''
  daemon.stdout.on('data', c => (stdout += c))
  daemon.stderr.on('data', c => (stderr += c))
  const exited = new Promise<number | null>(r => daemon.on('close', r))
  for (let i = 0; i < 100 && !/coalesce: 1 queued ticket/.test(stderr); i++) await delay(20)
  assert.match(stderr, /coalesce: 1 queued ticket; waiting up to 4000ms for 1 active feeder lease/)

  // Two more workers finish inside the window; the last feeder lease goes away -> the wait ends early.
  branch('b')
  branch('c')
  const reaped = new Promise(r => owner.once('exit', r))
  owner.kill('SIGKILL')
  await reaped
  const code = await exited
  assert.equal(code, 0, `${stdout}\n${stderr}`)
  const summary = JSON.parse(stdout.trim().split('\n').pop()!)
  assert.equal(summary.status, 'DRAINED', stdout)
  assert.equal(summary.cycles.length, 1, 'one merge-batch cycle, not three serial gates')
  assert.equal(summary.cycles[0].dequeued, 3)
  assert.equal(summary.cycles[0].coalesce.reason, 'feeders_done')
  assert.equal(summary.cycles[0].gateCalls, 1)
  assert.equal(readFileSync(env.GATE_TRACE!, 'utf8'), 'gate\n')
  for (const b of ['a', 'b', 'c']) assert.ok(landed(b), b)
})

// ------------------------------------------------------------------------------------------------
// merge-stream.sh <branch> onto main: ONE coalescing train path (scripts/lib/merge-train-land.mts)
// ------------------------------------------------------------------------------------------------

const MERGE_STREAM = join(SCRIPTS, 'merge-stream.sh')

function mergeStream(repo: string, env: Record<string, string | undefined>, args: string[]) {
  const t0 = Date.now()
  return new Promise<{ code: number | null; stdout: string; stderr: string; ms: number }>(done => {
    const child = spawn('bash', [MERGE_STREAM, ...args], {
      cwd: repo,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => (stderr += c))
    child.on('close', code => done({ code, stdout, stderr, ms: Date.now() - t0 }))
  })
}

test('merge-stream.sh <branch>: 0 feeder leases -> lands via the train at once (0ms of a 15s window)', async t => {
  const { repo, env, branch, landed, gates, queueFile } = trainRepo(t, 'kovo-ms-train-')
  branch('solo', false)
  const r = await mergeStream(repo, { ...env, KOVO_MERGE_COALESCE_MS: '15000' }, ['agents/solo'])
  assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stdout,
    /^merge-stream: MERGED \(base=main, stream=agents\/solo, via=merge-train, /m,
  )
  assert.ok(r.ms < 5_000, `no coalesce wait with zero other workers (took ${r.ms}ms)`)
  assert.doesNotMatch(r.stderr, /coalesce: 1 queued ticket/)
  assert.equal(gates(), 'gate\n')
  assert.ok(landed('solo'))
  const [ticket] = q.readQueue(queueFile).entries
  assert.deepEqual(
    [ticket.branch, ticket.state, ticket.status],
    ['agents/solo', 'landed', 'MERGED'],
  )
})

test('merge-stream.sh <branch>: a live feeder lease holds the lone ticket for the short window, then lands', async t => {
  const { repo, env, ledger, branch, landed } = trainRepo(t, 'kovo-ms-train-feeder-')
  branch('held', false)
  const owner = liveOwner(t)
  recordLease(ledger, owner.pid!, 'coding-worker')
  const r = await mergeStream(repo, { ...env, KOVO_MERGE_COALESCE_MS: '600' }, [
    'agents/held',
    '--json',
  ])
  assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /coalesce: 1 queued ticket; waiting up to 600ms for 1 active feeder lease/)
  assert.match(r.stderr, /coalesce: window_elapsed after \d+ms/)
  assert.ok(r.ms >= 600, `the window was honored (${r.ms}ms)`)
  const summary = JSON.parse(r.stdout.trim().split('\n').pop()!)
  assert.deepEqual([summary.ok, summary.status, summary.via], [true, 'MERGED', 'merge-train'])
  assert.ok(landed('held'))
})

test('merge-stream.sh enqueues by default; red-main recovery, KOVO_MERGE_STREAM_DIRECT=1 and gate knobs run in place', async t => {
  const root = tmp(t, 'kovo-ms-route-')
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  const trace = join(root, 'land')
  mkdirSync(bin)
  spawnSync('git', ['init', '-q', '-b', 'main', repo])
  spawnSync('git', ['commit', '-q', '--allow-empty', '-m', 'base'], { cwd: repo, env: GIT_ENV })
  // PATH shim: record (never run) the train landing; every other node call is the real node.
  const shim = `#!/bin/sh\ncase "$1" in *merge-train-land.mts) shift; echo "$*" >> "$LAND_TRACE"; exit 0;; esac\nexec "$REAL_NODE" "$@"\n`
  writeFileSync(join(bin, 'node'), shim, { mode: 0o755 })
  const env = {
    ...GIT_ENV,
    PATH: `${bin}${delimiter}${process.env.PATH}`,
    REAL_NODE: process.execPath,
    LAND_TRACE: trace,
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_STATE_DIR: join(root, 'state'),
  }
  const lands = () => readFileSync(trace, 'utf8').trim().split('\n')
  const ok = await mergeStream(repo, env, ['agents/x', '--push', '--sync-warm-farm', '--json'])
  assert.equal(ok.code, 0, ok.stderr)
  assert.deepEqual(lands(), ['agents/x --remote-gate local --push --sync-warm-farm --json'])
  const direct: [string[], Record<string, string>][] = [
    [['agents/x'], { KOVO_MERGE_STREAM_DIRECT: '1' }],
    [['agents/x', '--clear-red-lock'], {}],
    [['agents/x', '--dry-run'], {}],
    [['agents/x', '--base', 'dev'], {}],
    [['agents/x', '--gate-cmd', 'true'], {}],
    [['--train', 'agents/x', 'agents/y'], {}],
  ]
  for (const [args, extra] of direct) {
    const r = await mergeStream(repo, { ...env, ...extra }, args)
    assert.notEqual(r.code, 0, `${args.join(' ')} ran in place (fixture refs are missing)`)
    assert.match(r.stdout + r.stderr, /not found|TRAIN_/, args.join(' '))
  }
  assert.equal(lands().length, 1, 'only the plain <branch> onto main enqueued')
})

// ------------------------------------------------------------------------------------------------
// Headless-first merge-gate placement
// ------------------------------------------------------------------------------------------------

const GB = 1024 * 1024
const poolNode = (name: string, o: Record<string, unknown> = {}) => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: local ? 32 : 96,
    memTotalKb: (local ? 92 : 128) * GB,
    memAvailKb: (local ? 80 : 120) * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: !local,
    heavyProcs: { total: 0 },
    ...o,
  }
}

test('headless rescue: a 5-15% headless node beats an idle local that the scheduler would pick', t => {
  const busy = poolNode('kovo-worker-1', { load1: 72, load5: 72 })
  const ratio = ph.computeHeadroom(busy).effectiveFreeRatio
  assert.ok(ratio >= mb.HEADLESS_RESCUE_MIN_RATIO && ratio < 0.15, `fixture headroom ${ratio}`)
  const nodes = [poolNode('local'), busy, poolNode('kovo-worker-2', { online: false })]
  assert.equal(
    sched.selectNode(nodes, 'merge-gate').node,
    'local',
    'scheduler alone keeps the gate local',
  )
  const rescue = mb.selectHeadlessRescue(nodes)
  assert.deepEqual([rescue.action, rescue.node, rescue.local], ['place', 'kovo-worker-1', false])
  const busier = [poolNode('local'), poolNode('kovo-worker-1', { load1: 76, load5: 76 })]
  const busierRatio = ph.computeHeadroom(busier[1]).effectiveFreeRatio
  assert.ok(busierRatio >= 0.05 && busierRatio < 0.1, `fixture headroom ${busierRatio}`)
  assert.equal(
    mb.selectHeadlessRescue(busier).node,
    'kovo-worker-1',
    '5-10% headless still beats local',
  )
  const saturated = [poolNode('local'), poolNode('kovo-worker-1', { load1: 80, load5: 80 })]
  assert.equal(
    mb.selectHeadlessRescue(saturated).action,
    'wait',
    'below 5% headroom local still wins',
  )

  // The rescue is a real leased placement in the pool-leases ledger.
  const ledger = join(tmp(t, 'kovo-rescue-ledger-'), 'pool-leases.json')
  return mb
    .placeHeadlessRescue({
      loadNodes: () => nodes,
      probe: async ({ nodes: n }: { nodes: unknown[] }) => ({ nodes: n }),
      transact: (o: Record<string, unknown>) => pl.transactPlacement({ ...o, path: ledger }),
    })
    .then((d: { action: string; host: string; leaseId: string }) => {
      assert.deepEqual([d.action, d.host], ['place', 'kovo-worker-1'])
      const [lease] = pl.readLeaseSnapshot({ path: ledger }).leases
      assert.deepEqual(
        [lease.id, lease.jobKind, lease.caller],
        [d.leaseId, 'merge-gate', 'merge-batch:headless-rescue'],
      )
    })
})

test('merge-batch --remote-gate auto runs a gate the scheduler placed on local on the rescued headless node', async t => {
  const repo = tmp(t, 'kovo-rescue-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env: GIT_ENV, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'tip')
  const tipSha = git('rev-parse', 'HEAD')
  const released: string[] = []
  const spawnSyncStub = (_bin: string, argv: string[]) => {
    if (argv[1] === 'pick')
      return {
        status: 0,
        stdout: `${JSON.stringify({ action: 'place', local: true, node: 'local', leaseId: 'L-local' })}\n`,
      }
    if (argv[1] === 'release') {
      released.push(argv[argv.indexOf('--lease-id') + 1])
      return { status: 0, stdout: '' }
    }
    throw new Error(`unexpected pool-scheduler call: ${argv.join(' ')}`)
  }
  // dryRun: a fresh repo has no gate-cache note and a PASS records none, so every call really gates.
  const opts = {
    repo,
    base: 'main',
    remoteGate: 'auto',
    stateDir: join(repo, '.state'),
    dryRun: true,
  }
  const hosts: string[] = []
  const runLogged = async (_cmd: string, args: string[]) => {
    hosts.push(args.includes('remote-gate') ? args[args.indexOf('--host') + 1] : 'local')
    return 0
  }
  const rescued = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncStub,
    runLogged,
    headlessRescue: async () => ({
      action: 'place',
      host: 'kovo-worker-1',
      node: 'kovo-worker-1',
      leaseId: 'L-rescue',
    }),
  })
  const r = await rescued({ baseSha, tipSha, label: 'lbl', hint: 'any' })
  assert.deepEqual([r.ok, r.host], [true, 'kovo-worker-1'])
  assert.deepEqual(hosts, ['kovo-worker-1'])
  assert.deepEqual(
    released.sort(),
    ['L-local', 'L-rescue'],
    'local pick lease dropped; rescue lease released',
  )

  // No headless node >= 10%: the scheduler's local lease covers the local gate.
  released.length = 0
  const local = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncStub,
    runLogged,
    headlessRescue: async () => ({
      action: 'wait',
      host: '',
      node: '',
      leaseId: '',
      reason: 'pool_saturated',
    }),
  })
  const l = await local({ baseSha, tipSha, label: 'lbl', hint: 'any' })
  assert.deepEqual([l.ok, l.host], [true, 'local'])
  assert.deepEqual(hosts, ['kovo-worker-1', 'local'])
  assert.deepEqual(released, ['L-local'])
})

describe('merge-train coalescing + warm tsc seed', { concurrency: true }, () => {
  for (const [name, fn] of cases) nodeTest(name, fn)
})
