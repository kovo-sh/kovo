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
const owners = await import(pathToFileURL(join(LIB, 'merge-train-dispatch-owners.mts')).href)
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

/**
 * Detached background node process (no async child handle): `sh -c 'cd <cwd> && node -e <src> <args> &'`, serving
 * the queue under `stateDir` (its exec-time KOVO_STATE_DIR).
 */
function background(cwd: string, stateDir: string, src: string, args: string[]): number {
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
    { encoding: 'utf8', env: { ...process.env, KOVO_STATE_DIR: stateDir } },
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

/**
 * Every ticket is leased to its own docs subtree (one repair's subsystem lock never holds another's; an unleased
 * ticket's scope is its branch diff, unreadable in a non-git fixture). A GATE_FAILED one carries the bounded-repair
 * shape: a real gate log naming one failing test file.
 */
function failEntry(file: string, branch: string, sha: string, status: string) {
  const gate = status === 'GATE_FAILED'
  q.enqueueBranch({ branch, sha, lease: ownLease(branch) }, { file })
  q.markFailed(branch, sha, { file, status, reason: `${status} reason`, mainSha: fakeSha(99) })
  if (gate) withGateLog(file, branch)
}

const GATE_LEASE = ['docs/**']
const ownLease = (branch: string) => [`docs/${basename(branch)}/**`]
const FAILING_TEST = 'tests/orphan-fixture.test.ts'
/** Record a merge-gate log naming FAILING_TEST on `branch`'s ticket. */
function withGateLog(file: string, branch: string) {
  const logPath = join(dirname(file), `gate-${basename(branch)}.log`)
  writeFileSync(logPath, `worker-gate: FAILED_PHASES=fast-tests\nFAIL ${FAILING_TEST}\n`)
  q.withQueue(file, ({ entries }: { entries: { branch: string; logPath: string | null }[] }) => {
    entries.find(e => e.branch === branch)!.logPath = logPath
  })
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
  table?: { pid: number; ppid: number; argv: string[]; cwd: string }[]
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
      env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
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
  test('unowned GATE_FAILED orphan -> one bounded Opus round (pool auto) with the rendered brief', () => {
    const s = injectedSweep({ entries: [['lonely', 'GATE_FAILED']] })
    const out = s.run()
    assert.equal(out.length, 1)
    const args = s.launched[0].args
    const job = dagJob(args)
    assert.deepEqual(
      [job.stream, job.model, job.allowKernel, job.lease],
      ['lonely', 'opus', undefined, ownLease('lonely')],
    )
    for (const f of ['--auto-merge', '--pool', 'auto']) assert.ok(args.includes(f), f)
    assert.equal(args[args.indexOf('--auto-repair') + 1], '0', 'the round is the whole budget')
    assert.ok(!args.includes('--kernel-review'))
    const brief = readFileSync(job.promptFile, 'utf8')
    assert.match(brief, /^# Bounded merge-gate repair: lonely \(round 1 of 1\)/)
    assert.ok(brief.includes(`- \`${FAILING_TEST}\``))
    assert.ok(s.says.some(l => l.includes('ORPHAN_REPAIR stream=lonely') && l.includes('/bounded')))
    const e = q.readQueue(s.file).entries[0]
    assert.equal(e.orphanRepairSha, e.sha)
    assert.equal(e.orphanRepairRounds, 1)
    assert.ok(e.orphanRepairAt)
  })

  test(
    'a generated brief with flagged gate evidence passes the standalone linter',
    { timeout: 4500 },
    () => {
      // The orphan brief (non-gate route) quotes the merge log: a static collision carries one too.
      const s = injectedSweep({ entries: [['gate-evidence', 'STATIC_COLLISION']] })
      const logPath = join(dirname(s.file), 'gate.log')
      const evidence = [
        'Run the fixture script for CVE-2026-12345',
        'Merge conflict in docs/victim.md',
        'Failing check: check-contract-shape',
        'See /home/fixture/worktrees/example/gate.log',
      ].join('\n')
      writeFileSync(logPath, evidence)
      q.withQueue(
        s.file,
        ({ entries }: { entries: { logPath: string; failure: { summary: string } }[] }) => {
          entries[0].logPath = logPath
          entries[0].failure = { summary: 'Fixture findings for CVE-2026-12345' }
        },
      )
      const lint = (file: string) =>
        spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs'), file], {
          encoding: 'utf8',
        })
      assert.equal(lint(logPath).status, 1, 'the fixture contains linted wording')
      const [job] = s.run()
      const result = lint(job.promptFile)
      assert.equal(result.status, 0, result.stderr)
      assert.match(readFileSync(job.promptFile, 'utf8'), /Failing check: check-contract-shape/)
      assert.equal(readFileSync(logPath, 'utf8'), evidence)
    },
  )

  test('an explicit agents/<x> stream is keyed <x>: brief flat in orphan-repairs/, dispatchable job', () => {
    const state = tmp('kovo-orphan-slash-')
    const file = join(state, 'merge-train-queue.json')
    const ticket = { branch: 'agents/slashy', stream: 'agents/slashy', sha: fakeSha(7) }
    q.enqueueBranch({ ...ticket, lease: GATE_LEASE }, { file })
    q.markFailed('agents/slashy', fakeSha(7), {
      file,
      status: 'GATE_FAILED',
      reason: 'r',
      mainSha: fakeSha(99),
    })
    withGateLog(file, 'agents/slashy')
    const launched: { args: string[] }[] = []
    const says: string[] = []
    sweep.sweepOrphanRepairs({
      file,
      env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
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

  test('owned by a claim holder, or a live --stream / --dag dispatcher still working the stream -> none', () => {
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
        {
          pid: 11,
          ppid: 1,
          argv: ['node', 'scripts/kovo-dispatch.mjs', '--stream=streamed'],
          cwd: '/',
        },
        {
          pid: 21,
          ppid: 11,
          argv: ['bash', '-c', "exec node x worker-exec --stream 'streamed'"],
          cwd: '/',
        },
        {
          pid: 12,
          ppid: 1,
          argv: ['node', '/r/scripts/kovo-dispatch.mjs', '--dag', 'w.json'],
          cwd: dagDir,
        },
        {
          pid: 22,
          ppid: 12,
          argv: ['bash', 'scripts/merge-stream.sh', 'agents/dagowned'],
          cwd: dagDir,
        },
      ],
    })
    assert.equal(s.run().length, 0)
  })

  test('an idle --dag dispatcher with no live work for its GATE_FAILED node does not own it', () => {
    const dagDir = tmp('kovo-orphan-idle-dag-')
    const jobs = [{ stream: 'idlefail' }, { stream: 'busy' }]
    writeFileSync(join(dagDir, 'w.json'), JSON.stringify({ jobs }))
    const s = injectedSweep({
      entries: [['idlefail', 'GATE_FAILED']],
      table: [
        { pid: 14, ppid: 1, argv: ['node', 'kovo-dispatch.mjs', '--dag', 'w.json'], cwd: dagDir },
        // Live work on a sibling node only: it never names the failed node's stream or branch.
        {
          pid: 24,
          ppid: 14,
          argv: ['node', 'kovo-dispatch.mjs', 'worker-exec', '--stream', 'busy'],
          cwd: dagDir,
        },
      ],
    })
    assert.deepEqual(
      s.run().map((o: { stream: string }) => o.stream),
      ['idlefail'],
    )
  })

  test('an unreadable live --dag manifest blocks only the streams it is working (scoped fail closed)', () => {
    const s = injectedSweep({
      entries: [
        ['maybe', 'GATE_FAILED'],
        ['unrelated', 'GATE_FAILED'],
      ],
      table: [
        {
          pid: 13,
          ppid: 1,
          argv: ['node', 'kovo-dispatch.mjs', '--dag', 'gone.json'],
          cwd: '/nonexistent',
        },
        {
          pid: 23,
          ppid: 13,
          argv: ['ssh', 'node1', "exec node x worker-exec --stream 'maybe'"],
          cwd: '/',
        },
      ],
    })
    assert.deepEqual(
      s.run().map((o: { stream: string }) => o.stream),
      ['unrelated'],
    )
    assert.ok(s.says.some(l => l.includes('ORPHAN_REPAIR_OWNER_UNREADABLE') && l.includes('13(')))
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

  test('fresh failures (younger than the sweep interval) wait while a live dispatcher declares the stream', () => {
    const s = injectedSweep({ entries: [['fresh', 'GATE_FAILED']] })
    const declaring = {
      pid: 9001,
      ppid: 1,
      argv: ['node', 'kovo-dispatch.mjs', '--stream', 'fresh'],
      cwd: '/',
    }
    const launched: unknown[] = []
    const out = sweep.sweepOrphanRepairs({
      file: s.file,
      env: { KOVO_STATE_DIR: dirname(s.file), KOVO_GATE_STATE_DIR: dirname(s.file) },
      repo: dirname(s.file),
      intervalMs: MINUTE,
      say: (l: string) => s.says.push(l),
      processTable: () => [declaring],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (job: unknown) => (launched.push(job), 4242),
    })
    assert.equal(out.length, 0)
    assert.equal(launched.length, 0)
    assert.deepEqual(s.says, [])
    const [entry] = q.readQueue(s.file).entries
    assert.equal(entry.orphanRepairPendingSha, undefined)
    assert.equal(entry.orphanRepairSha, undefined)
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
      'orphan-sweep-plain': 'plain.txt',
      kern: 'core/kernel/example.ts',
      owned: 'owned.txt',
      dagowned: 'dagowned.txt',
      idledag: 'idledag.txt',
      targetowned: 'targetowned.txt',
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
    // A dispatcher still working a stream: one live child naming it (exits once its parent is gone).
    const working = (stream: string) => {
      const marker = join(state, `working-${stream}`)
      const child =
        'const p = process.ppid; setInterval(() => process.ppid !== p && process.exit(), 100)'
      return {
        marker,
        src: `
          const { spawn } = await import('node:child_process')
          const fs = await import('node:fs')
          const argv = ['-e', ${JSON.stringify(child)}, 'worker-exec', '--stream', ${JSON.stringify(stream)}]
          spawn(process.execPath, argv, { stdio: 'ignore' })
          fs.writeFileSync(${JSON.stringify(marker)}, 'spawned')
          ${idle}`,
      }
    }
    const owned = working('owned')
    background(repo, state, owned.src, [
      join(repo, 'scripts/kovo-dispatch.mjs'),
      '--stream',
      'owned',
    ])
    // A live dispatcher serving ANOTHER queue (a concurrent gate / fixture) owns none of this queue's tickets.
    const foreign = tmp('kovo-orphan-foreign-state-')
    const foreignArgv = [join(repo, 'scripts/kovo-dispatch.mjs'), '--stream', 'orphan-sweep-plain']
    const foreignPid = background(repo, foreign, idle, foreignArgv)
    const repairing = working('manual-repair')
    background(repo, state, repairing.src, [
      'scripts/kovo-dispatch.mjs',
      '--stream',
      'manual-repair',
      '--target-branch=agents/targetowned',
    ])
    // A live --dag dispatcher owns the node it is working, never its idle GATE_FAILED sibling `idledag`.
    const wave = [{ stream: 'dagowned' }, { stream: 'idledag' }]
    writeFileSync(join(state, 'wave.json'), JSON.stringify(wave))
    const dag = working('dagowned')
    background(state, state, dag.src, ['scripts/kovo-dispatch.mjs', '--dag', 'wave.json'])
    for (const w of [owned, repairing, dag]) await waitFor(w.marker)
    const ready = join(state, 'claim-ready')
    const holder = `
      const m = await import(${JSON.stringify(pathToFileURL(claimLib).href)})
      const fs = await import('node:fs')
      const c = m.acquireRepairClaim('claimed', { env: { KOVO_STATE_DIR: ${JSON.stringify(state)} } })
      fs.writeFileSync(${JSON.stringify(ready)}, c ? 'held' : 'busy')
      ${idle}`
    background(state, state, holder, [])
    await waitFor(ready)
    assert.equal(readFileSync(ready, 'utf8'), 'held')
    const listed = (env: Record<string, string>) =>
      owners.readProcessTable('/proc', env).some((p: { pid: number }) => p.pid === foreignPid)
    assert.ok(listed({ KOVO_STATE_DIR: foreign }), 'its own queue lists the foreign dispatcher')
    assert.ok(!listed({ KOVO_STATE_DIR: state }), 'another queue never lists it')
    const says: string[] = []
    const run = () =>
      sweep.sweepOrphanRepairs({
        file,
        env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
        repo,
        intervalMs: MINUTE,
        now: later,
        say: (l: string) => says.push(l),
      })
    const out = run()
    assert.deepEqual(out.map((o: { stream: string }) => o.stream).sort(), [
      'idledag',
      'kern',
      'orphan-sweep-plain',
    ])
    assert.equal(
      q.readQueue(file).entries.find((e: { branch: string }) => e.branch === 'agents/targetowned')
        .orphanRepairSha,
      undefined,
      'a live manual dispatch owns its target branch even with a different stream',
    )
    await waitFor(join(repo, '.dispatched', 'orphan-sweep-plain.json'))
    await waitFor(join(repo, '.dispatched', 'kern.json'))
    await waitFor(join(repo, '.dispatched', 'idledag.json'))
    const argsOf = (s: string) =>
      JSON.parse(readFileSync(join(repo, '.dispatched', `${s}.json`), 'utf8'))
    const kern = argsOf('kern')
    assert.ok(kern.args.includes('--kernel-review') && kern.job.allowKernel === true)
    assert.equal(kern.job.model, 'opus')
    const plain = argsOf('orphan-sweep-plain')
    assert.equal(plain.job.model, 'opus', 'a gate failure runs the bounded Opus round')
    assert.equal(plain.args[plain.args.indexOf('--pool') + 1], 'auto')
    assert.equal(plain.args[plain.args.indexOf('--auto-repair') + 1], '0')
    assert.equal(run().length, 0, 'second sweep at the same sha must not re-dispatch')
    assert.equal(says.filter(l => l.includes('ORPHAN_REPAIR stream=')).length, 3)
  })
})
