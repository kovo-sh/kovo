/**
 * scripts/merge-batch.mjs per-landing push (scripts/lib/merge-batch-publish.mts): with --push every landing (rolling
 * group, lone passer, plain pass) reaches origin as it lands, not after the slowest solo gate; a rejected push
 * (origin moved) re-gates on origin's tip; tickets settle `landed` at their push and the cycle-end settle is a
 * no-op for them. Hermetic: real temp git repo + real bare `origin`, injected gates on a virtual clock, a temp
 * queue file; one real-process run of the actual script.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)
const pub = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-publish.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'push-test',
  GIT_AUTHOR_EMAIL: 'push@test.local',
  GIT_COMMITTER_NAME: 'push-test',
  GIT_COMMITTER_EMAIL: 'push@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const SEC = 1000

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext, names: readonly string[]) {
  const repo = tmp(t, 'kovo-push-repo-')
  const stateDir = tmp(t, 'kovo-push-state-')
  const origin = join(tmp(t, 'kovo-push-origin-'), 'origin.git')
  const gitIn =
    (cwd: string) =>
    (...args: string[]) => {
      const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', name)
  }
  git('checkout', '-q', 'main')
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const originMain = () => gitIn(origin)('rev-parse', 'main')
  const files = (sha: string) => new Set(git('ls-tree', '--name-only', sha).split('\n'))
  /** Another writer lands `file` on origin/main from its own clone. */
  const foreignLanding = (file: string) => {
    const other = tmp(t, 'kovo-push-other-')
    assert.equal(
      spawnSync('git', ['clone', '-q', '-b', 'main', origin, other], { env: GIT_ENV }).status,
      0,
    )
    const og = gitIn(other)
    writeFileSync(join(other, file), 'foreign\n')
    og('add', '-A')
    og('commit', '-q', '-m', `foreign ${file}`)
    og('push', '-q', 'origin', 'HEAD:main')
    return og('rev-parse', 'HEAD')
  }
  const file = join(stateDir, 'merge-train-queue.json')
  return { repo, stateDir, origin, git, originMain, files, foreignLanding, file }
}

/** Deterministic virtual clock: gates sleep on it; the driver advances to the next timer once the run is idle. */
function virtualClock() {
  let t = 0
  let seq = 0
  const timers: { at: number; seq: number; fire: () => void }[] = []
  const idle = () => new Promise(r => setImmediate(r))
  return {
    now: () => t,
    sleep: (ms: number) =>
      new Promise<void>(fire => {
        timers.push({ at: t + ms, seq: seq++, fire })
      }),
    async drive<T>(run: Promise<T>): Promise<T> {
      let done = false
      run.then(
        () => (done = true),
        () => (done = true),
      )
      for (let spins = 0; ;) {
        for (let i = 0; i < 4; i++) await idle()
        if (done) return run
        if (!timers.length) {
          assert.ok(++spins < 400, 'virtual clock: run is stuck with no pending gate')
          await new Promise(r => setTimeout(r, 1))
          continue
        }
        timers.sort((a, b) => a.at - b.at || a.seq - b.seq)
        const next = timers.shift()!
        t = next.at
        next.fire()
      }
    },
  }
}

async function captureStderr<T>(fn: () => Promise<T>) {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: await fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

type Env = ReturnType<typeof setup>
type GateReq = { baseSha: string; tipSha: string; branches: string[] }
type Summary = { merged: string[]; results: unknown[]; hooks?: Record<string, string> }
type Entry = { branch: string; state: string }

/** runHook seam: real git (push / fetch against the bare origin), every push recorded with its virtual time. */
function recordingHook(env: Env, now: () => number) {
  const pushes: { at: number; args: string[] }[] = []
  const runHook = (cmd: string, args: string[], o: { cwd: string }) => {
    if (cmd === 'git' && args[0] === 'push') pushes.push({ at: now(), args })
    return spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: GIT_ENV })
  }
  return { pushes, runHook }
}

const batchOpts = (env: Env, extra: Record<string, unknown> = {}) => ({
  repo: env.repo,
  base: 'main',
  remoteGate: 'off',
  stateDir: env.stateDir,
  opusReview: false,
  ...extra,
})
const commonDeps = (clock: ReturnType<typeof virtualClock>) => ({
  now: clock.now,
  kernelReview: () => ({ ok: true }),
  landingChecks: async () => ({ ok: true }),
  rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
  pickSoloFanoutHosts: async () => ['w1', 'w2', 'w3'],
  pickBisectHosts: async () => ['w1', 'w2'],
})

describe('merge-batch per-landing push', () => {
  test('6 solos, rolling groups: each group pushes + settles before the slowest solo ends; cycle-end settle is a no-op', async t => {
    const names = ['p1', 'p2', 'p3', 'p4', 'p5', 'p6']
    const env = setup(t, names)
    const startBase = env.git('rev-parse', 'main')
    for (const b of names)
      q.enqueueBranch(
        { branch: b, sha: env.git('rev-parse', b), mainSha: startBase },
        { file: env.file },
      )
    const clock = virtualClock()
    const { pushes, runHook } = recordingHook(env, clock.now)
    const soloMs: Record<string, number> = { p1: 100, p2: 120, p3: 140, p4: 160, p5: 180, p6: 900 }
    let slowestEnd = -1
    let queueAtSlowestEnd: Record<string, string> = {}
    const soloed = new Set<string>() // a branch's first single-branch gate is its solo; later ones are rolling re-gates
    const gate = async ({ tipSha, branches }: GateReq) => {
      const solo = branches.length === 1 && !soloed.has(branches[0])
      if (solo) soloed.add(branches[0])
      await clock.sleep((solo ? soloMs[branches[0]] : 60) * SEC)
      if (solo && branches[0] === 'p6') {
        slowestEnd = clock.now()
        const entries = q.readQueue(env.file).entries as { branch: string; state: string }[]
        queueAtSlowestEnd = Object.fromEntries(entries.map(e => [e.branch, e.state]))
      }
      const pass = !env.files(tipSha).has('p6.txt')
      if (pass) return { ok: true, host: 'mock' }
      const logPath = join(env.stateDir, `gate-${clock.now()}.log`)
      writeFileSync(logPath, 'FAIL tests/p6.test.ts\n')
      return { ok: false, host: 'mock', logPath }
    }
    let syncs = 0
    type CycleEnd = { before: Entry[]; after: Entry[]; settled: { landed: string[] } }
    const cycleEnds: CycleEnd[] = []
    const dequeueSlots: (number | undefined)[] = [] // the probed pool (3 hosts) sizes the batch ceiling
    const queue = {
      claimableCount: q.claimableCount,
      // Speculation polls this whenever the critical lane is free (timing-dependent), so the stub must carry it.
      criticalClaimable: q.criticalClaimable,
      dequeueReadyBatch: (o: { soloSlots?: number }) => {
        dequeueSlots.push(o.soloSlots)
        return q.dequeueReadyBatch(o)
      },
      releaseClaims: q.releaseClaims,
      applyBatchResults: (claims: unknown, results: unknown, o: unknown) => {
        const before = q.readQueue(env.file).entries
        const settled = q.applyBatchResults(claims, results, o)
        cycleEnds.push({ before, after: q.readQueue(env.file).entries, settled })
        return settled
      },
    }
    const { value: s, stderr } = await captureStderr(() =>
      clock.drive<Summary>(
        mb.runQueuedBatch(
          batchOpts(env, { push: true }),
          {
            ...commonDeps(clock),
            gate,
            runHook,
            startSync: () => syncs++,
            speculative: { queue, sleep: () => new Promise(() => {}) },
          },
          { file: env.file },
        ),
      ),
    )
    assert.deepEqual([...s.merged].sort(), ['p1', 'p2', 'p3', 'p4', 'p5'])
    assert.ok(
      dequeueSlots.length > 0 && dequeueSlots.every(n => n === 3),
      `soloSlots ${dequeueSlots}`,
    )
    assert.ok(slowestEnd > 0, 'the slow solo ran')
    const pushed = [
      ...stderr.matchAll(/LANDING_PUSHED group=(\d+) sha=([0-9a-f]{40}) ms_since_pass=(\d+)/g),
    ]
    assert.ok(pushed.length >= 2, `rolling groups pushed separately:\n${stderr}`)
    assert.equal(pushes.length, pushed.length, 'one push per landing; no end-of-run catch-up push')
    for (const p of pushes)
      assert.ok(p.at < slowestEnd, `push at ${p.at} before the slowest solo end ${slowestEnd}`)
    for (const m of pushed) assert.equal(Number(m[3]), 0, 'pushed right at the gate pass')
    assert.equal(env.originMain(), env.git('rev-parse', 'main'), 'origin == local main')
    assert.equal(pushed.at(-1)![2], env.originMain())
    assert.equal(syncs, pushed.length, 'one pool sync per pushed landing; none at end of run')
    for (const b of ['p1', 'p2', 'p3', 'p4', 'p5'])
      assert.equal(
        queueAtSlowestEnd[b],
        'landed',
        `${b} settled landed while the slowest solo still ran`,
      )
    assert.notEqual(queueAtSlowestEnd.p6, 'landed')
    assert.equal(cycleEnds.length, 1)
    const { before, after, settled } = cycleEnds[0]
    const pick = (xs: Entry[], b: string) => xs.find(e => e.branch === b)
    for (const b of ['p1', 'p2', 'p3', 'p4', 'p5']) {
      assert.deepEqual(pick(after, b), pick(before, b), `cycle-end settle leaves ${b} untouched`)
      assert.ok(settled.landed.includes(b))
    }
    assert.equal(pick(after, 'p6')?.state, 'failed')
  })

  test('a rejected push (origin moved) re-gates on the new origin tip and pushes; never a local-only landing', async t => {
    const env = setup(t, ['b1'])
    const clock = virtualClock()
    const { pushes, runHook } = recordingHook(env, clock.now)
    const gated: { baseSha: string; files: Set<string> }[] = []
    let foreign = ''
    const gate = async ({ baseSha, tipSha }: GateReq) => {
      await clock.sleep(30 * SEC)
      gated.push({ baseSha, files: env.files(tipSha) })
      if (!foreign) foreign = env.foreignLanding('foreign.txt') // another writer lands while we gate
      return { ok: true, host: 'mock' }
    }
    const localBefore = env.git('rev-parse', 'main')
    const landed: { branches: string[]; sha: string }[] = []
    const { value: s, stderr } = await captureStderr(() =>
      clock.drive<Summary>(
        mb.runMergeBatch(batchOpts(env, { branches: ['b1'], push: true }), {
          ...commonDeps(clock),
          gate,
          runHook,
          skipSync: true,
          onLanded: (l: { branches: string[]; sha: string }) => landed.push(l),
        }),
      ),
    )
    assert.deepEqual(s.merged, ['b1'])
    assert.match(stderr, /LANDING_PUSH_REJECTED group=1 /)
    assert.equal(gated.length, 2, 're-gated once on the moved origin')
    assert.ok(!gated[0].files.has('foreign.txt') && gated[1].files.has('foreign.txt'))
    assert.ok(gated[1].files.has('b1.txt'))
    assert.equal(pushes.length, 2)
    const main = env.git('rev-parse', 'main')
    assert.notEqual(main, localBefore)
    assert.equal(env.originMain(), main, 'the re-gated landing reached origin and local main')
    assert.equal(
      spawnSync('git', ['merge-base', '--is-ancestor', foreign, main], { cwd: env.repo }).status,
      0,
    )
    assert.deepEqual(landed, [{ branches: ['b1'], sha: main }], 'settled once, for the ticket only')
    assert.equal(s.results.length, 1, 'origin carry never shows up as a summary row')
  })

  test('without --push nothing is pushed; landings still settle; one end-of-run pool sync', async t => {
    const env = setup(t, ['b1', 'b2'])
    const originBefore = env.originMain()
    const clock = virtualClock()
    const { pushes, runHook } = recordingHook(env, clock.now)
    let syncs = 0
    const landed: string[][] = []
    const { value: s, stderr } = await captureStderr(() =>
      clock.drive<Summary>(
        mb.runMergeBatch(batchOpts(env, { branches: ['b1', 'b2'] }), {
          ...commonDeps(clock),
          gate: async () => {
            await clock.sleep(SEC)
            return { ok: true, host: 'mock' }
          },
          runHook,
          startSync: () => syncs++,
          onLanded: (l: { branches: string[] }) => landed.push(l.branches),
        }),
      ),
    )
    assert.deepEqual(s.merged, ['b1', 'b2'])
    assert.equal(pushes.length, 0)
    assert.doesNotMatch(stderr, /LANDING_PUSHED/)
    assert.equal(env.originMain(), originBefore)
    assert.equal(s.hooks, undefined)
    assert.equal(syncs, 1)
    assert.deepEqual(landed, [['b1', 'b2']])
  })

  test('real process: merge-batch.mjs --push lands and pushes against a bare origin', t => {
    const env = setup(t, ['b1'])
    const lockDir = tmp(t, 'kovo-push-lock-')
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
        'b1',
        '--push',
        '--remote-gate',
        'off',
        '--no-opus-review',
        '--json',
      ],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 20_000,
        env: {
          ...GIT_ENV,
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_MERGE_LOCK_DIR: join(lockDir, 'merge.lock'),
          KOVO_MERGE_NO_PUSH: '',
        },
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const s = JSON.parse(r.stdout)
    assert.deepEqual(s.merged, ['b1'])
    assert.deepEqual(s.hooks, { push: 'ok' })
    const main = env.git('rev-parse', 'main')
    assert.equal(env.originMain(), main)
    assert.match(r.stderr, new RegExp(`LANDING_PUSHED group=1 sha=${main} ms_since_pass=\\d+`))
  })
})

describe('merge-batch push ordering: every fail-closed landing check runs before origin moves', () => {
  test('a red lock that appears while the landing is pushed never splits origin from local', async t => {
    const env = setup(t, ['b1'])
    const clock = virtualClock()
    const lock = join(env.stateDir, 'main-red.lock')
    const pushes: string[][] = []
    const runHook = (cmd: string, args: string[], o: { cwd: string }) => {
      const r = spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: GIT_ENV })
      if (cmd === 'git' && args[0] === 'push') {
        pushes.push(args)
        writeFileSync(lock, JSON.stringify({ reason: 'ci-auto-heal raced the push' })) // red lock lands mid-push
      }
      return r
    }
    const landed: { branches: string[]; sha: string }[] = []
    const { value: s } = await captureStderr(() =>
      clock.drive<Summary>(
        mb.runMergeBatch(batchOpts(env, { branches: ['b1'], push: true }), {
          ...commonDeps(clock),
          gate: async () => ({ ok: true, host: 'mock' }),
          runHook,
          skipSync: true,
          onLanded: (l: { branches: string[]; sha: string }) => landed.push(l),
        }),
      ),
    )
    assert.equal(pushes.length, 1)
    const main = env.git('rev-parse', 'main')
    assert.equal(env.originMain(), main, 'local <base> follows the published landing')
    assert.deepEqual(s.merged, ['b1'])
    assert.match(
      env.git('notes', '--ref=refs/notes/merge-gate', 'show', main),
      /^merge-gate: PASS /,
    )
    assert.deepEqual(landed, [{ branches: ['b1'], sha: main }])
  })

  test('real process: a base worktree that blocks the fast-forward refuses BEFORE the push', t => {
    const env = setup(t, ['b1'])
    const before = env.git('rev-parse', 'main')
    writeFileSync(join(env.repo, 'b1.txt'), 'local scratch\n') // untracked: `merge --ff-only` would refuse
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
        'b1',
        '--push',
        '--remote-gate',
        'off',
        '--no-opus-review',
        '--json',
      ],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 20_000,
        env: {
          ...GIT_ENV,
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_MERGE_LOCK_DIR: join(tmp(t, 'kovo-push-lock-'), 'merge.lock'),
          KOVO_MERGE_NO_PUSH: '',
        },
      },
    )
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    const s = JSON.parse(r.stdout)
    assert.equal(s.results[0].status, 'FF_FAILED')
    // pmr-7556a6f2243b: git's own refusal (the untracked file it would overwrite) reaches the note, never swallowed.
    assert.match(s.results[0].note, /blocks the fast-forward: .*b1\.txt/, s.results[0].note)
    assert.equal(env.originMain(), before, 'origin never moved')
    assert.equal(env.git('rev-parse', 'main'), before)
    assert.doesNotMatch(r.stderr, /LANDING_PUSHED/)
  })
})

describe('landing publisher sequencing', () => {
  const harness = (pushStatus: number) => {
    const calls: string[] = []
    const settled: string[] = []
    const publisher = pub.createLandingPublisher({
      repo: '/nonexistent',
      stateDir: '/nonexistent',
      base: 'main',
      push: true,
      now: () => 0,
      say: () => {},
      warn: (m: string) => calls.push(`warn:${m}`),
      run: (_cmd: string, args: string[]) => {
        calls.push(`git:${args[0]}`)
        return { status: args[0] === 'push' ? pushStatus : 0, stderr: '' }
      },
      revParse: () => '',
      isAncestor: () => true,
      startSync: () => {},
      onLanded: (l: { sha: string }) => settled.push(l.sha),
    })
    return { calls, settled, publisher }
  }
  const landing = { group: 1, sha: 'a'.repeat(40), branches: ['b1'], passedAt: 0 }

  test('a refused prepare never pushes', () => {
    const { calls, publisher } = harness(0)
    const out = publisher.land(landing, (stage: string) => {
      calls.push(`ff:${stage}`)
      return { ok: false, status: 'BLOCKED_RED_MAIN', reason: 'red' }
    })
    assert.equal(out.kind, 'refused')
    assert.deepEqual(calls, ['ff:prepare'])
  })

  test('a published landing whose local follow fails is landed; finish skips the catch-up push', () => {
    const { calls, settled, publisher } = harness(0)
    const out = publisher.land(landing, (stage: string) => {
      calls.push(`ff:${stage}`)
      return stage === 'prepare' ? { ok: true } : { ok: false, status: 'FF_FAILED', reason: 'busy' }
    })
    assert.deepEqual(out, { kind: 'landed', localLag: 'busy' })
    assert.deepEqual(calls.slice(0, 3), ['ff:prepare', 'git:push', 'ff:follow'])
    assert.deepEqual(settled, [landing.sha])
    const before = calls.length
    assert.deepEqual(publisher.finish('b'.repeat(40), { repo: '/nonexistent', base: 'main' }, {}), {
      push: 'ok',
    })
    assert.equal(calls.slice(before).filter(c => c === 'git:push').length, 0)
  })
})
