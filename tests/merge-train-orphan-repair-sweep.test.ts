/**
 * scripts/lib/merge-train-orphan-sweep.mts — a failed (GATE_FAILED / CONFLICT_DEFERRED) merge-train entry with no
 * live owner gets exactly one detached repair dispatch per (branch, sha); owned / DROPPED / HELD entries never do.
 * Real-process case: real /proc table, real flock repair claim, real git kernel diff, a PATH-free shim
 * `scripts/kovo-dispatch.mjs` spawned detached end to end.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const sweep = await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)
const claimLib = join(LIB, 'kovo-dispatch-repair-claim.mts')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'orphan-test',
  GIT_AUTHOR_EMAIL: 'orphan@test.local',
  GIT_COMMITTER_NAME: 'orphan-test',
  GIT_COMMITTER_EMAIL: 'orphan@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const MINUTE = 60_000
const later = () => Date.now() + 2 * MINUTE
const fakeSha = (i: number) => i.toString(16).padStart(40, 'b')
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

const roots: string[] = []
const bgPids: number[] = []
after(() => {
  for (const pid of bgPids) {
    try {
      process.kill(pid, 'SIGKILL')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
  }
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

/** Detached background node process (no async child handle): `sh -c 'cd <cwd> && node -e <src> <args> &'`. */
function background(cwd: string, src: string, args: string[]): number {
  const r = spawnSync(
    'sh',
    [
      '-c',
      'cd "$1" || exit 1; shift; "$@" >/dev/null 2>&1 & echo $!',
      'sh',
      cwd,
      process.execPath,
      '--input-type=module',
      '-e',
      src,
      ...args,
    ],
    { encoding: 'utf8' },
  )
  const pid = Number(r.stdout.trim())
  assert.ok(pid > 0, r.stderr)
  bgPids.push(pid)
  return pid
}

async function waitFor(path: string) {
  for (let i = 0; i < 500 && !existsSync(path); i++) await sleep(10)
  assert.ok(existsSync(path), `timed out waiting for ${path}`)
}

function failEntry(file: string, branch: string, sha: string, status: string) {
  q.enqueueBranch({ branch, sha }, { file })
  q.markFailed(branch, sha, { file, status, reason: `${status} reason`, mainSha: fakeSha(99) })
}

/** The one-node `--dag` job list an orphan repair dispatches. */
const dagJob = (args: string[]) => {
  assert.equal(args[0], '--dag')
  const m = JSON.parse(readFileSync(args[1], 'utf8'))
  assert.equal(m.jobs.length, 1)
  return m.jobs[0]
}

/** Injected-deps sweep over a temp queue; returns { launched, says, file }. */
function injectedSweep(opts: {
  entries: [string, string][]
  table?: { pid: number; argv: string[]; cwd: string }[]
  claimed?: string[]
  kernel?: Record<string, string[] | null>
}) {
  const state = tmp('kovo-orphan-unit-')
  const file = join(state, 'merge-train-queue.json')
  opts.entries.forEach(([stream, status], i) =>
    failEntry(file, `agents/${stream}`, fakeSha(i + 1), status),
  )
  const launched: { args: string[] }[] = []
  const says: string[] = []
  const run = () =>
    sweep.sweepOrphanRepairs({
      file,
      env: { KOVO_STATE_DIR: state },
      repo: state,
      intervalMs: MINUTE,
      now: later,
      say: (l: string) => says.push(l),
      processTable: () => opts.table ?? [],
      acquireClaim: (s: string) => (opts.claimed?.includes(s) ? null : { release() {} }),
      kernelDiff: (b: string) => (opts.kernel && b in opts.kernel ? opts.kernel[b] : []),
      spawnDispatch: (job: { args: string[] }) => {
        launched.push(job)
        return 4242
      },
    })
  return { run, launched, says, file }
}

describe('merge-train orphan repair sweep', () => {
  test('unowned GATE_FAILED orphan -> one sol/local dispatch carrying the failure record', () => {
    const s = injectedSweep({ entries: [['lonely', 'GATE_FAILED']] })
    const out = s.run()
    assert.equal(out.length, 1)
    const args = s.launched[0].args
    const job = dagJob(args)
    assert.deepEqual(
      [job.stream, job.model, job.allowKernel, job.lease],
      ['lonely', 'sol', undefined, undefined],
    )
    for (const f of ['--auto-merge', '--pool', 'local']) assert.ok(args.includes(f), f)
    assert.equal(args[args.indexOf('--auto-repair') + 1], '1')
    assert.ok(!args.includes('--kernel-review'))
    const brief = readFileSync(job.promptFile, 'utf8')
    assert.match(brief, /GATE_FAILED reason/)
    assert.ok(s.says.some(l => l.includes('ORPHAN_REPAIR stream=lonely')))
    const e = q.readQueue(s.file).entries[0]
    assert.equal(e.orphanRepairSha, e.sha)
    assert.ok(e.orphanRepairAt)
  })

  test('an explicit agents/<x> stream is keyed <x>: brief flat in orphan-repairs/, dispatchable job', () => {
    const state = tmp('kovo-orphan-slash-')
    const file = join(state, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/slashy', stream: 'agents/slashy', sha: fakeSha(7) }, { file })
    q.markFailed('agents/slashy', fakeSha(7), {
      file,
      status: 'GATE_FAILED',
      reason: 'r',
      mainSha: fakeSha(99),
    })
    const launched: { args: string[] }[] = []
    const says: string[] = []
    sweep.sweepOrphanRepairs({
      file,
      env: { KOVO_STATE_DIR: state },
      repo: state,
      intervalMs: MINUTE,
      now: later,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (job: { args: string[] }) => (launched.push(job), 4242),
    })
    assert.ok(!says.some(l => l.includes('ORPHAN_REPAIR_FAILED')), says.join('\n'))
    assert.equal(launched.length, 1)
    const p = dagJob(launched[0].args).promptFile
    assert.equal(dirname(p), join(state, 'orphan-repairs'))
    assert.match(basename(p), /^slashy-/)
    assert.equal(dagJob(launched[0].args).stream, 'slashy')
    assert.ok(existsSync(p))
  })

  test('second sweep at the same sha dispatches nothing', () => {
    const s = injectedSweep({ entries: [['again', 'CONFLICT_DEFERRED']] })
    assert.equal(s.run().length, 1)
    assert.equal(s.run().length, 0)
    assert.equal(s.launched.length, 1)
  })

  test('DROPPED / HELD_DECISION / MAIN_RED / BLOCKED_KERNEL_REVIEW never dispatch', () => {
    const statuses = ['DROPPED', 'HELD_DECISION', 'MAIN_RED', 'BLOCKED_KERNEL_REVIEW']
    const s = injectedSweep({ entries: statuses.map((st, i) => [`held${i}`, st]) })
    assert.equal(s.run().length, 0)
  })

  test('owned by a claim holder, a live --stream dispatcher, or a live --dag job list -> none', () => {
    const dagDir = tmp('kovo-orphan-dag-')
    writeFileSync(join(dagDir, 'w.json'), JSON.stringify({ jobs: [{ stream: 'dagowned' }] }))
    const s = injectedSweep({
      entries: [
        ['claimed', 'GATE_FAILED'],
        ['streamed', 'GATE_FAILED'],
        ['dagowned', 'GATE_FAILED'],
      ],
      claimed: ['claimed'],
      table: [
        { pid: 11, argv: ['node', 'scripts/kovo-dispatch.mjs', '--stream=streamed'], cwd: '/' },
        { pid: 12, argv: ['node', '/r/scripts/kovo-dispatch.mjs', '--dag', 'w.json'], cwd: dagDir },
      ],
    })
    assert.equal(s.run().length, 0)
  })

  test('an unreadable live --dag manifest defers the whole sweep (fail closed)', () => {
    const s = injectedSweep({
      entries: [['maybe', 'GATE_FAILED']],
      table: [
        { pid: 13, argv: ['node', 'kovo-dispatch.mjs', '--dag', 'gone.json'], cwd: '/nonexistent' },
      ],
    })
    assert.equal(s.run().length, 0)
    assert.ok(s.says.some(l => l.includes('ORPHAN_REPAIR_DEFERRED')))
  })

  test('kernel diff (or unknown diff) -> opus + --allow-kernel --kernel-review', () => {
    const s = injectedSweep({
      entries: [
        ['kern', 'GATE_FAILED'],
        ['nodiff', 'GATE_FAILED'],
      ],
      kernel: { 'agents/kern': ['core/kernel/example.ts'], 'agents/nodiff': null },
    })
    const out = s.run()
    assert.equal(out.length, 2)
    for (const { args } of s.launched) {
      const job = dagJob(args)
      assert.deepEqual([job.model, job.allowKernel], ['opus', true])
      assert.ok(args.includes('--kernel-review'))
    }
  })

  test('kernelDiff routes by the kernel lane: new src/server/kernel/ file or manifest-only diff', () => {
    const repo = tmp('kovo-orphan-lane-')
    const git = (...a: string[]) => {
      const r = spawnSync('git', a, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${a.join(' ')}: ${r.stderr}`)
    }
    const put = (f: string, body: string) => {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('init', '-q', '-b', 'main')
    put('scripts/kernel-manifest.json', '{"files":["core/kernel/example.ts"]}\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const branch = (name: string, f: string, body: string) => {
      git('checkout', '-q', '-b', name, 'main')
      put(f, body)
      git('add', '-A')
      git('commit', '-q', '-m', name)
    }
    branch('agents/newkernel', 'src/server/kernel/x.ts', 'export const x = 1\n')
    branch(
      'agents/manifest',
      'scripts/kernel-manifest.json',
      '{"files":["core/kernel/other.ts"]}\n',
    )
    branch('agents/plain', 'plain.txt', 'p\n')
    git('checkout', '-q', 'main')
    assert.deepEqual(sweep.kernelDiff(repo, 'agents/newkernel'), ['src/server/kernel/x.ts'])
    assert.deepEqual(sweep.kernelDiff(repo, 'agents/manifest'), ['scripts/kernel-manifest.json'])
    assert.deepEqual(sweep.kernelDiff(repo, 'agents/plain'), [])
    assert.equal(sweep.kernelDiff(repo, 'agents/absent'), null)
  })

  test('fresh failures (younger than the sweep interval) wait', () => {
    const s = injectedSweep({ entries: [['fresh', 'GATE_FAILED']] })
    const out = sweep.sweepOrphanRepairs({
      file: s.file,
      repo: '/',
      intervalMs: MINUTE,
      processTable: () => [],
      spawnDispatch: () => assert.fail('must not dispatch'),
    })
    assert.equal(out.length, 0)
  })

  test('drainRollingTrain runs the orphan sweep each cycle', async () => {
    const state = tmp('kovo-orphan-drain-')
    let swept = 0
    const r = await q.drainRollingTrain(
      { repo: state },
      {
        file: join(state, 'merge-train-queue.json'),
        lockPath: join(state, 'consumer.lock'),
        redLock: join(state, 'main-red.lock'),
        stopped: () => false,
        coalesce: async () => null,
        sweepOrphans: async () => {
          swept += 1
        },
        runCycle: async () => ({ dequeued: 0 }),
      },
    )
    assert.equal(r.status, 'IDLE')
    assert.equal(swept, 1)
  })

  test('real process: /proc owners + flock claim + git kernel diff + detached shim dispatch', async () => {
    const repo = tmp('kovo-orphan-repo-')
    const state = tmp('kovo-orphan-state-')
    const git = (...a: string[]) => {
      const r = spawnSync('git', a, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${a.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    const put = (f: string, body: string) => {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('init', '-q', '-b', 'main')
    put('scripts/kernel-manifest.json', '{"files":["core/kernel/example.ts"]}\n')
    put(
      'scripts/kovo-dispatch.mjs',
      "import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'\n" +
        'const a = process.argv.slice(2)\n' +
        "const [job] = JSON.parse(readFileSync(a[a.indexOf('--dag') + 1], 'utf8')).jobs\n" +
        "mkdirSync('.dispatched', { recursive: true })\n" +
        'writeFileSync(`.dispatched/${job.stream}.json`, JSON.stringify({ args: a, job }))\n',
    )
    put('.gitignore', '.dispatched/\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const branches: Record<string, string> = {
      plain: 'plain.txt',
      kern: 'core/kernel/example.ts',
      owned: 'owned.txt',
      dagowned: 'dagowned.txt',
      claimed: 'claimed.txt',
      dropped: 'dropped.txt',
    }
    const file = join(state, 'merge-train-queue.json')
    for (const [stream, touched] of Object.entries(branches)) {
      git('checkout', '-q', '-b', `agents/${stream}`, 'main')
      put(touched, `${stream}\n`)
      git('add', '-A')
      git('commit', '-q', '-m', stream)
      const status = stream === 'dropped' ? 'DROPPED' : 'GATE_FAILED'
      failEntry(file, `agents/${stream}`, git('rev-parse', 'HEAD'), status)
    }
    git('checkout', '-q', 'main')
    const idle = 'setInterval(() => {}, 1000)'
    background(repo, idle, [join(repo, 'scripts/kovo-dispatch.mjs'), '--stream', 'owned'])
    writeFileSync(join(state, 'wave.json'), JSON.stringify([{ stream: 'dagowned' }]))
    background(state, idle, ['scripts/kovo-dispatch.mjs', '--dag', 'wave.json'])
    const ready = join(state, 'claim-ready')
    const holder = `
      const m = await import(${JSON.stringify(pathToFileURL(claimLib).href)})
      const fs = await import('node:fs')
      const c = m.acquireRepairClaim('claimed', { env: { KOVO_STATE_DIR: ${JSON.stringify(state)} } })
      fs.writeFileSync(${JSON.stringify(ready)}, c ? 'held' : 'busy')
      ${idle}`
    background(state, holder, [])
    await waitFor(ready)
    assert.equal(readFileSync(ready, 'utf8'), 'held')
    const says: string[] = []
    const run = () =>
      sweep.sweepOrphanRepairs({
        file,
        env: { KOVO_STATE_DIR: state },
        repo,
        intervalMs: MINUTE,
        now: later,
        say: (l: string) => says.push(l),
      })
    const out = run()
    assert.deepEqual(out.map((o: { stream: string }) => o.stream).sort(), ['kern', 'plain'])
    await waitFor(join(repo, '.dispatched', 'plain.json'))
    await waitFor(join(repo, '.dispatched', 'kern.json'))
    const argsOf = (s: string) =>
      JSON.parse(readFileSync(join(repo, '.dispatched', `${s}.json`), 'utf8'))
    const kern = argsOf('kern')
    assert.ok(kern.args.includes('--kernel-review') && kern.job.allowKernel === true)
    assert.equal(kern.job.model, 'opus')
    const plain = argsOf('plain')
    assert.equal(plain.job.model, 'sol')
    assert.equal(plain.args[plain.args.indexOf('--pool') + 1], 'local')
    assert.equal(run().length, 0, 'second sweep at the same sha must not re-dispatch')
    assert.equal(says.filter(l => l.includes('ORPHAN_REPAIR stream=')).length, 2)
  })
})
