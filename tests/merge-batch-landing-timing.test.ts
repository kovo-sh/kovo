/**
 * scripts/merge-batch.mjs landing telemetry (scripts/lib/merge-batch-landing-timing.mts): ONE `LANDING_TIMING` line
 * per landing (stderr + the landing group's gate log beside its `GATE_TIMING`), whose `phases` partition the
 * claim -> land wall time; the landing-tip R3-05 review and the merge-stream parity landing checks run
 * concurrently (post_gate = the slower of the two, not their sum); the report CLI harvests both lines.
 *
 * Hermetic: real temp git repos. The first case is a real-process run of the actual merge-batch.mjs (local custom
 * gate command, real landing-tip kernel review + real landing checks) followed by the real report CLI.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createLandingTiming } from '../scripts/lib/merge-batch-landing-timing.mts'
import { createTipPlans } from '../scripts/lib/merge-tip-plan.mts'
/** A sharded-gate stub paired with its own tip plans (makeDefaultGate `io.planned`). */
const plannedGate = <G>(shardedGate: G) => ({
  shardedGate,
  tipPlans: createTipPlans(),
})

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_BATCH = join(REPO_ROOT, 'scripts', 'merge-batch.mjs')
const REPORT = join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-landing-timing.mts')
const mb = await import(pathToFileURL(MERGE_BATCH).href)
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'landing-timing-test',
  GIT_AUTHOR_EMAIL: 'timing@test.local',
  GIT_COMMITTER_NAME: 'landing-timing-test',
  GIT_COMMITTER_EMAIL: 'timing@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** The original eleven phases: names and order never change (new phases append after `other`). */
const LEGACY_PHASES = [
  'claim',
  'pipeline_wait',
  'lock',
  'preflight',
  'compose',
  'gate',
  'quarantine',
  'post_gate',
  'publish',
  'regate',
  'other',
]
const PHASES = [...LEGACY_PHASES, 'spec_gate', 'startup', 'split_gate', 'sibling_land']
const DETAIL = [
  'preflight_review',
  'gate_place',
  'kernel_review',
  'landing_checks',
  'ff',
  'queue_write',
  'push',
]
const LINE_RE =
  /^LANDING_TIMING group=(\d+) sha=([0-9a-f]{40}) total=(\d+\.\d) phases=(\S+) detail=(\S+) branches=(\S+)$/m

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext, branches: readonly string[]) {
  const repo = tmp(t, 'kovo-landing-timing-repo-')
  const stateDir = tmp(t, 'kovo-landing-timing-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const b of branches) {
    git('checkout', '-q', '-b', b, 'main')
    mkdirSync(join(repo, 'src'), { recursive: true })
    writeFileSync(join(repo, 'src', `${b.replace('/', '-')}.ts`), `export const x = 1\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `feat: ${b}`)
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}

/** Run `fn` with process.stderr captured (restored even when it throws). */
async function captureStderr<T>(fn: () => Promise<T>): Promise<{ value: T; lines: string }> {
  const chunks: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: await fn(), lines: chunks.join('') }
  } finally {
    process.stderr.write = write
  }
}

const kv = (field: string) =>
  Object.fromEntries(field.split(',').map(p => [p.split(':')[0], Number(p.split(':')[1])]))

describe('merge-batch LANDING_TIMING', () => {
  test('real process: one LANDING_TIMING line per landing with every phase, beside GATE_TIMING; report harvests both', t => {
    const env = setup(t, ['b1', 'b2'])
    const lockDir = tmp(t, 'kovo-landing-timing-lock-')
    const r = spawnSync(
      process.execPath,
      [MERGE_BATCH, 'b1', 'b2', '--remote-gate', 'off', '--no-opus-review', '--json'],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...GIT_ENV,
          KOVO_MERGE_BATCH_GATE_CMD:
            "printf 'GATE_TIMING phases=typecheck:4.0,fast:9.0 selected=2/2 shards=-\\nworker-gate: PASS (0s)\\n'",
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_MERGE_LOCK_DIR: join(lockDir, 'merge.lock'),
          KOVO_POOL_LEASES_OFF: '1',
        },
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const s = JSON.parse(r.stdout)
    assert.deepEqual(s.merged, ['b1', 'b2'])
    const m = LINE_RE.exec(r.stderr)
    assert.ok(m, `LANDING_TIMING line on stderr:\n${r.stderr}`)
    const [, group, sha, total, phases, detail, branches] = m
    assert.equal(group, '1')
    assert.equal(sha, env.git('rev-parse', 'main'))
    assert.equal(branches, 'b1,b2')
    const ph = kv(phases)
    assert.deepEqual(Object.keys(ph), PHASES)
    assert.deepEqual(Object.keys(ph).slice(0, LEGACY_PHASES.length), LEGACY_PHASES)
    assert.deepEqual(Object.keys(kv(detail)), DETAIL)
    assert.equal(ph.claim, 0, 'a direct CLI run has no queue claim')
    // phases partition total (each is rounded to 0.1s)
    const sum = PHASES.reduce((a, p) => a + ph[p], 0)
    assert.ok(Math.abs(sum - Number(total)) <= 0.1 * PHASES.length, `${sum} vs ${total}`)
    assert.equal(r.stderr.match(/^LANDING_TIMING /gm)?.length, 1, 'one landing, one line')

    const logs = join(env.stateDir, 'merge-logs')
    const gateLog = readdirSync(logs)
      .map(n => readFileSync(join(logs, n), 'utf8'))
      .find(text => /^GATE_TIMING /m.test(text))
    assert.ok(gateLog, 'the gate log exists')
    assert.match(gateLog, LINE_RE, 'LANDING_TIMING is appended to the landed group gate log')

    const rep = spawnSync(process.execPath, [REPORT, '--dir', logs, '--last', '20', '--json'], {
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(rep.status, 0, rep.stderr)
    const j = JSON.parse(rep.stdout)
    assert.equal(j.landings, 1)
    assert.equal(j.gateLogs, 1)
    for (const p of ['total', ...PHASES, ...DETAIL, 'gate_run', 'gate_ship'])
      assert.ok(p in j.landing, p)
    assert.equal(j.landing.gate_run.p50, 0, "gate_run = the log's worker-gate wall")
    assert.deepEqual(j.gate.typecheck, { p50: 4, p90: 4 })
    const human = spawnSync(process.execPath, [REPORT, '--dir', logs], {
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(human.status, 0, human.stderr)
    assert.match(human.stdout, /^LANDING_TIMING over 1 landing\(s\) in /m)
    assert.match(human.stdout, /^ {2}post_gate +p50=\d+(\.\d)?s p90=/m)
    const bad = spawnSync(process.execPath, [REPORT, '--dir', logs, '--last', '0'], {
      encoding: 'utf8',
    })
    assert.equal(bad.status, 2)
    const empty = spawnSync(
      process.execPath,
      [REPORT, '--dir', tmp(t, 'kovo-landing-timing-empty-')],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(empty.status, 1, 'no landings in the dir -> exit 1')

    // The daemon's own stderr log echoes the same LANDING_TIMING line (newer mtime, no GATE_TIMING):
    // the landing counts once and the gate breakdown still comes from the landing group's log.
    writeFileSync(
      join(logs, 'merge-queue-daemon-standing.log'),
      `noise\n${gateLog.match(LINE_RE)?.[0]}\n`,
    )
    const dup = spawnSync(process.execPath, [REPORT, '--dir', logs, '--last', '1', '--json'], {
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(dup.status, 0, dup.stderr)
    const dj = JSON.parse(dup.stdout)
    assert.equal(dj.landings, 1, 'one landing, counted once across logs')
    assert.equal(dj.gateLogs, 1, 'the gate breakdown is not starved by the daemon log')
    assert.deepEqual(dj.gate.typecheck, { p50: 4, p90: 4 })
  })

  test('post-gate checks run beside the gate (off the critical path); claim time comes from the merge-train claim', async t => {
    const env = setup(t, ['b1'])
    const sleep = (ms: number) => new Promise(res => setTimeout(res, ms))
    /** The real checker is a blocking spawnSync: block the event loop the same way. */
    const block = (ms: number) => {
      const end = Date.now() + ms
      while (Date.now() < end);
    }
    let checksStarted = false
    let gateStarted = false
    const out = await captureStderr(() =>
      mb.runMergeBatch(
        {
          repo: env.repo,
          base: 'main',
          remoteGate: 'off',
          stateDir: env.stateDir,
          branches: ['b1'],
          opusReview: false,
        },
        {
          claimedAt: { b1: Date.now() - 7_000 },
          gate: async ({ onStarted }: { onStarted: () => void }) => {
            gateStarted = true
            setImmediate(onStarted) // the default gate signals once its child process runs
            await sleep(900)
            return { ok: true, logPath: '' }
          },
          kernelReview: ({ worktree }: { worktree: string }) => {
            if (!worktree.includes('kovo-merge-batch-land-')) return { ok: true } // preflight review
            // Started after the gate and the async landing-check lane, so the blocking checker overlaps both.
            const ok = gateStarted && checksStarted
            block(400)
            return ok
              ? { ok: true }
              : { ok: false, note: 'landing review ran before the gate / landing checks started' }
          },
          landingChecks: async () => {
            checksStarted = true
            await sleep(400)
            return { ok: true, reason: '' }
          },
          rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
          postMergeReview: () => ({ started: false, skipped: 'test' }),
          skipSync: true,
        },
      ),
    )
    const s = out.value as { merged: string[]; results: unknown[] }
    assert.deepEqual(s.merged, ['b1'], JSON.stringify(s.results))
    const m = LINE_RE.exec(out.lines)
    assert.ok(m, out.lines)
    const ph = kv(m[4])
    const det = kv(m[5])
    assert.ok(ph.claim >= 7, `claim ${ph.claim}s spans merge-train claim -> merge-batch start`)
    assert.ok(Number(m[3]) >= 7.9, `total ${m[3]}s runs from the claim`)
    assert.ok(ph.gate >= 0.9, m[4])
    assert.ok(det.kernel_review >= 0.4 && det.landing_checks >= 0.4, m[5])
    assert.ok(
      ph.post_gate <= 0.1,
      `post_gate ${ph.post_gate}s: both checks finished inside the gate (${m[5]})`,
    )
    // A gate without a gate log (gate-cache hit) gets its own merge-batch-landing-*.log.
    const own = readdirSync(join(env.stateDir, 'merge-logs')).filter(n =>
      n.startsWith('merge-batch-landing-'),
    )
    assert.equal(own.length, 1)
  })

  test('a gate that never signals start runs its checks after it; a different landing SHA re-runs them', async t => {
    const env = setup(t, ['b1'])
    const reviewed: string[] = []
    const checked: string[] = []
    let gatedTip = ''
    let gateSettled = false
    const checkedAfterGate: boolean[] = []
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        branches: ['b1'],
        opusReview: false,
      },
      {
        gate: async ({ baseSha, tipSha }: { baseSha: string; tipSha: string }) => {
          // Same base + tree, different commit: what a reused speculative verdict lands.
          gatedTip = env.git(
            'commit-tree',
            `${tipSha}^{tree}`,
            '-p',
            baseSha,
            '-m',
            'speculative tip',
          )
          await new Promise(res => setTimeout(res, 50))
          gateSettled = true
          return { ok: true, logPath: '', gatedTip }
        },
        kernelReview: ({ worktree }: { worktree: string }) => {
          if (worktree.includes('kovo-merge-batch-land-'))
            reviewed.push(
              spawnSync('git', ['-C', worktree, 'rev-parse', 'HEAD'], {
                encoding: 'utf8',
              }).stdout.trim(),
            )
          return { ok: true }
        },
        landingChecks: async ({ tipSha }: { tipSha: string }) => {
          checked.push(tipSha)
          checkedAfterGate.push(gateSettled)
          return { ok: true, reason: '' }
        },
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        postMergeReview: () => ({ started: false, skipped: 'test' }),
        skipSync: true,
      },
    )
    assert.deepEqual(s.merged, ['b1'])
    assert.equal(env.git('rev-parse', 'main'), gatedTip)
    assert.equal(reviewed.length, 2, 'pre-checked built tip, then the landed commit')
    assert.equal(reviewed[1], gatedTip)
    assert.equal(checked.length, 2)
    assert.equal(checked[1], gatedTip)
    assert.notEqual(checked[0], gatedTip)
    assert.deepEqual(
      checkedAfterGate,
      [true, true],
      'no start signal: checks never run before the gate settles',
    )
  })

  test('merge-train consumer: the queue claim time feeds the claim phase of the landing line', async t => {
    const env = setup(t, ['agents/a'])
    const file = join(env.stateDir, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/a', sha: env.git('rev-parse', 'agents/a') }, { file })
    let ticks = 0
    const now = () => 1_000_000 + 1_000 * ticks++ // every clock read advances 1s
    const out = await captureStderr(() =>
      mb.runQueuedBatch(
        { repo: env.repo, stateDir: env.stateDir, remoteGate: 'off' },
        {
          now,
          gate: async () => ({ ok: true, logPath: '' }),
          kernelReview: () => ({ ok: true }),
          landingChecks: async () => ({ ok: true, reason: '' }),
          postMergeReview: () => ({ started: false, skipped: 'test' }),
          skipSync: true,
        },
        { file },
      ),
    )
    const s = out.value as { merged: string[] }
    assert.deepEqual(s.merged, ['agents/a'], out.lines)
    const m = LINE_RE.exec(out.lines)
    assert.ok(m, out.lines)
    assert.equal(m[6], 'agents/a')
    assert.ok(
      kv(m[4]).claim >= 1,
      `claim ${kv(m[4]).claim}s: queue claim precedes merge-batch start`,
    )
  })

  test('makeDefaultGate signals onStarted: as a sharded attempt begins, and once a single-node gate child runs', async t => {
    for (const [k, v] of [
      ['KOVO_GATE_CACHE_BYPASS', '1'],
      ['KOVO_MERGE_BATCH_GATE_CMD', undefined],
    ] as const) {
      const prev = process.env[k]
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
      t.after(() => (prev === undefined ? delete process.env[k] : (process.env[k] = prev)))
    }
    const env = setup(t, ['b1'])
    const req = {
      baseSha: env.git('rev-parse', 'main'),
      tipSha: env.git('rev-parse', 'b1'),
      label: 'lbl',
      hint: 'any',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
    }
    const opts = {
      repo: env.repo,
      base: 'main',
      remoteGate: 'auto',
      stateDir: env.stateDir,
      dryRun: true,
    }
    const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
    const spawnSyncFake = (_cmd: string, argv: string[]) =>
      argv[1] === 'pick'
        ? { status: 0, stdout: `${JSON.stringify(pick)}\n` }
        : { status: 0, stdout: '' }
    const events: string[] = []
    const onStarted = () => events.push('started')
    const sharded = mb.makeDefaultGate(opts, {
      spawnSync: spawnSyncFake,
      runLogged: async () => 0,
      renewLease: () => {},
      planned: plannedGate(async (r: { logPath: string }) => {
        await new Promise(res => setTimeout(res, 30))
        events.push('sharded:done')
        return { ok: true, host: 'sharded:a+b', rc: 0, logPath: r.logPath }
      }),
    })
    const rs = await sharded({ ...req, onStarted })
    assert.equal(rs.host, 'sharded:a+b')
    assert.deepEqual(
      events,
      ['started', 'sharded:done'],
      'checks may start while the shards are placed',
    )
    assert.equal(rs.placeMs, 0, 'a sharded gate has no single-node placement wait')

    events.length = 0
    const single = mb.makeDefaultGate(opts, {
      spawnSync: spawnSyncFake,
      renewLease: () => {},
      runLogged: async () => {
        events.push('gate:spawned')
        await new Promise(res => setTimeout(res, 30))
        return 0
      },
      planned: plannedGate(async () => null),
    })
    const r1 = await single({ ...req, onStarted })
    assert.equal(r1.host, 'w9')
    assert.equal(
      events[0],
      'gate:spawned',
      'a single-node gate child spawns before any start signal fires',
    )
    assert.ok(events.includes('started'), events.join(','))
    assert.equal(typeof r1.placeMs, 'number')
  })
})

/** A landing clock over a hand-driven clock (`at(ms)` sets it): phases are exact, never timer-dependent. */
function clockedTiming(
  t: TestContext,
  o: {
    startedAt: number
    claimedAt: Record<string, number>
    claimWindow: Parameters<typeof createLandingTiming>[0]['claimWindow']
  },
) {
  let clock = o.startedAt
  const lines: string[] = []
  const timing = createLandingTiming({
    ...o,
    now: () => clock,
    logDir: tmp(t, 'kovo-landing-timing-unit-'),
    say: l => lines.push(l),
  })
  const at = (ms: number) => {
    clock = ms
  }
  /** Record `phase` of `rec` as the wall interval [from, to]. */
  const span = (
    rec: Record<string, number>,
    phase: 'compose' | 'gate' | 'post_gate' | 'publish',
    from: number,
    to: number,
  ) => {
    at(from)
    timing.time(rec, phase, () => at(to))
  }
  const land = (rec: Record<string, number>, branches: string[]) => {
    const line = timing.landed({
      group: 1,
      sha: 'a'.repeat(40),
      branches,
      phases: rec,
      logPath: '',
    })
    const m = LINE_RE.exec(line)
    assert.ok(m, line)
    const ph = kv(m[4])
    assert.deepEqual(
      Object.keys(ph).slice(0, LEGACY_PHASES.length),
      LEGACY_PHASES,
      'existing names + order',
    )
    const sum = PHASES.reduce((a, p) => a + ph[p], 0)
    assert.ok(
      Math.abs(sum - Number(m[3])) < 0.05 * PHASES.length,
      `phases sum to total: ${m[4]} vs ${m[3]}`,
    )
    return { ph, total: Number(m[3]) }
  }
  return { timing, at, span, land }
}

describe('LANDING_TIMING phase attribution (createLandingTiming)', () => {
  test('a speculative batch waiting on its parent: claim / spec_gate / pipeline_wait / startup, never other', t => {
    // claim 0s -> spec gate spawn 2s -> its PASS 10s -> the head settled 15s -> this pass starts 16s.
    const c = clockedTiming(t, {
      startedAt: 16_000,
      claimedAt: { b: 0 },
      claimWindow: {
        kind: 'speculative',
        gateStartedAt: 2_000,
        gateSettledAt: 10_000,
        headSettledAt: 15_000,
      },
    })
    c.timing.shared.lock = 0
    c.timing.shared.preflight = 1_000
    const rec = {}
    c.span(rec, 'compose', 17_000, 17_500)
    c.span(rec, 'gate', 17_500, 18_000) // the reused verdict
    c.span(rec, 'publish', 18_000, 19_000)
    const { ph, total } = c.land(rec, ['b'])
    assert.equal(total, 19)
    assert.deepEqual(
      [ph.claim, ph.spec_gate, ph.pipeline_wait, ph.startup, ph.other],
      [2, 8, 5, 1, 0],
    )
  })

  test('a speculative gate outlasting the head: spec_gate up to the head settle, its remainder in gate', t => {
    const c = clockedTiming(t, {
      startedAt: 15_500,
      claimedAt: { b: 1_000 },
      claimWindow: {
        kind: 'speculative',
        gateStartedAt: 3_000,
        gateSettledAt: null,
        headSettledAt: 15_000,
      },
    })
    c.timing.shared.lock = 0
    c.timing.shared.preflight = 0
    const rec = {}
    c.span(rec, 'gate', 15_500, 20_000)
    c.span(rec, 'publish', 20_000, 20_500)
    const { ph } = c.land(rec, ['b'])
    assert.deepEqual(
      [ph.claim, ph.spec_gate, ph.pipeline_wait, ph.startup, ph.gate, ph.other],
      [2, 12, 0, 0.5, 4.5, 0],
    )
  })

  test('a head pass keeps the whole claim window in claim (spec phases 0)', t => {
    const c = clockedTiming(t, {
      startedAt: 3_000,
      claimedAt: { b: 0 },
      claimWindow: { kind: 'head' },
    })
    const rec = {}
    c.span(rec, 'gate', 3_000, 4_000)
    const { ph } = c.land(rec, ['b'])
    assert.deepEqual([ph.claim, ph.spec_gate, ph.pipeline_wait, ph.startup], [3, 0, 0, 0])
  })

  test('group 2 after a red batch gate + solo fan-out: split_gate and sibling_land, other keeps only the gaps', t => {
    const c = clockedTiming(t, { startedAt: 0, claimedAt: {}, claimWindow: { kind: 'head' } })
    c.timing.shared.lock = 0
    c.timing.shared.preflight = 1_000
    const red = {}
    c.span(red, 'compose', 1_000, 2_000)
    c.span(red, 'gate', 2_000, 10_000) // the red batch gate
    // 10s -> 12s: MAIN_RED base re-run (untimed) -> solo fan-out of a and b in parallel
    const a = {}
    const b = {}
    c.span(a, 'gate', 12_000, 20_000)
    c.span(b, 'gate', 12_000, 22_000)
    c.span(a, 'post_gate', 20_000, 21_000) // overlaps b's own gate: not a wait of b
    c.span(a, 'publish', 21_000, 25_000) // 22s -> 25s: b waits for a's landing
    c.span(b, 'publish', 25_000, 26_000)
    const { ph, total } = c.land(b, ['b'])
    assert.equal(total, 26)
    assert.deepEqual(
      [ph.preflight, ph.gate, ph.publish, ph.split_gate, ph.sibling_land, ph.other],
      [1, 10, 1, 9, 3, 2],
    )
  })

  test('a re-gated group: its earlier gate run counts once, under regate (never again as split_gate)', t => {
    const c = clockedTiming(t, { startedAt: 0, claimedAt: {}, claimWindow: { kind: 'head' } })
    const first = {}
    c.span(first, 'gate', 0, 5_000)
    const again = { regate: 5_000 }
    c.span(again, 'gate', 5_000, 9_000)
    const { ph } = c.land(again, ['b'])
    assert.deepEqual([ph.regate, ph.gate, ph.split_gate, ph.other], [5, 4, 0, 0])
  })
})
