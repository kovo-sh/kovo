/**
 * The landing checks begun beside an early (speculative) gate that found no machine are the landing's own checks once
 * the same base, tip and members are the head: awaited when they still run, read when they settled, never started twice
 * (merge-batch-spec-checks.mts `noMachine`, `handOver`). They stop as soon as that tip cannot land any more: a moved
 * base, a dropped or re-composed candidate, a gate that failed or died. Checks that settled without a verdict run again.
 *
 * The real queue, train and merge batch (`runQueuedBatch`) on a scratch git repo. Only the gates and the landing suites
 * are stand-ins, and one early gate is the real default gate on a pool whose only node is offline (no ssh).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import type {
  LandingCheckRequest,
  LandingCheckResult,
} from '../scripts/lib/merge-batch-landing.mts'
import { INFRA_FAULT_EXIT, NO_HEADLESS_NODE } from '../scripts/lib/merge-infra-verdict.mts'
import type { Gate, GateRequest, GateResult } from '../scripts/lib/merge-train-speculative.mts'
import { plannedShardedGate } from '../scripts/lib/merge-tip-plan.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-early-checks-'))
const saved = { ...process.env }
after(() => {
  process.env = saved
  rmSync(root, { recursive: true, force: true })
})
for (const k of ['KOVO_COMPUTE_POOL', 'KOVO_MERGE_BATCH_GATE_CMD', 'KOVO_POOL_OFF'])
  delete process.env[k]
const NODE = 'kovo-test-node-a'
Object.assign(process.env, {
  HOME: root,
  KOVO_TMPDIR: root,
  KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
  KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: null }),
  KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0',
  KOVO_MERGE_NO_PUSH: '1',
  KOVO_SPECULATE_POLL_MS: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
})

type Row = { branch: string; status: string; note: string }
const mb = (await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)) as {
  runQueuedBatch: (o: object, deps: object, q: object) => Promise<{ results: Row[] }>
  makeDefaultGate: (o: object, io: object) => Gate
}
const store = (await import(
  new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href
)) as { enqueueBranch: (ticket: object, o: object) => unknown }

const HEAD = 'agents/head'
const CAND = 'agents/cand'
const MATE = 'agents/mate'
/** A complete gate log of one failing test. */
const RED_LOG = join(root, 'red.log')
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
writeFileSync(
  RED_LOG,
  `Fast-test summary (3s): 1/2 files passed, 1 failed (5/6 cases passed)

Failing test files (unlisted failures):
  FAIL tests/bad.test.ts (1 unlisted / 3 cases, 12ms) — boom
    - [unlisted] a case (tests/bad.test.ts:9:3)

== phase summary
  FAIL        9.0s  ${FAST_PHASE}
worker-gate: FAILED_PHASES=${FAST_PHASE}

worker-gate: FAIL (42s)
`,
)
const OK: LandingCheckResult = { ok: true, reason: '' }
const failed = (fault: 'lane' | 'infra'): LandingCheckResult => ({
  ...{ ok: false, fault },
  ...{ reason: `landing checks: ${fault}`, logPath: RED_LOG },
})
const NO_MACHINE: GateResult = {
  ...{ ok: false, unavailable: true },
  ...{ host: NO_HEADLESS_NODE, rc: INFRA_FAULT_EXIT },
}

function signal<T = void>() {
  let fire!: (v: T) => void
  const fired = new Promise<T>(res => (fire = res))
  return { fired, fire }
}
/** One run of the candidate's landing suites. */
interface Suites {
  readonly base: string
  readonly tip: string
  readonly refs: string
  readonly end: (r: LandingCheckResult) => void
  readonly stopped: Promise<unknown>
  state: 'running' | 'settled' | 'stopped'
}

interface Scenario {
  /** The candidate's early gate; its suites run by then. */
  readonly early: GateResult | ((req: GateRequest, rig: Rig) => Promise<GateResult>)
  /** After the early gate ended, before the head's own suites answer `headChecks`. */
  readonly meanwhile?: (rig: Rig) => Promise<unknown> | void
  readonly headChecks?: LandingCheckResult
  /** The candidate's gate as the head runs. */
  readonly atHead?: (rig: Rig) => void
  readonly members?: readonly string[]
  /** The preflight review of this branch refuses it. */
  readonly refusedAlone?: string
}
interface Rig {
  readonly repo: string
  readonly state: string
  /** The candidate's suites have started. */
  readonly begun: Promise<void>
  /** Every start of them, in order. */
  readonly suites: Suites[]
  readonly git: (...args: string[]) => string
}

/** The head lands with the candidate gated early on its tip; the candidate is the next head. */
async function train(t: TestContext, sc: Scenario) {
  const dir = mkdtempSync(join(root, 'train-'))
  const [repo, state] = [join(dir, 'repo'), seedThisHostTrainRecord(join(dir, 'state'))]
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  process.env.KOVO_STATE_DIR = process.env.KOVO_GATE_STATE_DIR = state
  const pool = { nodes: [{ name: 'local', disabled: true }, NODE] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), '{"files":["src/server/k.ts"]}\n')
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const members = sc.members ?? [CAND]
  const file = join(state, 'merge-train-queue.json')
  const tickets = [HEAD, ...members].map(branch => {
    git('checkout', '-qb', branch, 'main')
    writeFileSync(join(repo, `${branch.replace('/', '-')}.md`), 'x\n')
    git('add', '-A')
    git('commit', '-qm', branch)
    const landing = { push: 'default', remoteGate: 'auto', syncWarmFarm: false }
    return { branch, sha: git('rev-parse', 'HEAD'), nonKernel: true, landing }
  })
  git('checkout', '-q', '--detach', 'main')
  store.enqueueBranch(tickets[0]!, { file })

  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (s: string | Uint8Array) =>
    Boolean(lines.push(Buffer.from(s).toString('utf8'))),
  )
  const [begun, ended] = [signal(), signal()]
  const rig: Rig = { repo, state, begun: begun.fired, suites: [], git }
  const gates: string[] = []
  let asked = false
  const landingChecks = async (req: LandingCheckRequest): Promise<LandingCheckResult> => {
    if (req.refs.includes(HEAD)) {
      await ended.fired
      if (!asked) await sc.meanwhile?.(rig)
      asked = true
      return sc.headChecks ?? OK
    }
    const [verdict, stopped] = [signal<LandingCheckResult>(), signal<never>()]
    const run: Suites = {
      ...{ base: req.baseSha, tip: req.tipSha, refs: req.refs.join() },
      ...{ state: 'running', stopped: stopped.fired, end: verdict.fire },
    }
    const stop = new Promise<never>((_res, rej) =>
      req.stop?.addEventListener('abort', () => rej(req.stop!.reason)),
    )
    rig.suites.push(run)
    begun.fire()
    if (rig.suites.length > 1 && !sc.atHead) run.end(OK) // started again
    try {
      const r = await Promise.race([verdict.fired, stop])
      run.state = 'settled'
      return r
    } catch (err) {
      run.state = 'stopped'
      throw err
    } finally {
      stopped.fire(undefined as never)
    }
  }
  const gate = async (req: GateRequest): Promise<GateResult> => {
    gates.push(`${req.priorityLane}:${req.branches.join()}`)
    if (req.priorityLane === 'speculative') {
      try {
        if (typeof sc.early === 'function') return await sc.early(req, rig)
        req.onStarted?.()
        await begun.fired
        return sc.early
      } finally {
        setImmediate(ended.fire) // once the train has seen the gate end
      }
    }
    if (req.branches.includes(HEAD)) {
      for (const x of tickets.slice(1)) store.enqueueBranch(x, { file })
      req.onStarted?.()
      return { ok: true }
    }
    req.onStarted?.()
    if (!sc.atHead) return { ok: true }
    sc.atHead(rig)
    // Its suites fail beside it: the gate is told to end.
    const { dropped } = req
    if (!dropped!.aborted) await new Promise(res => dropped!.addEventListener('abort', res))
    return { ok: false, unavailable: true, host: 'dropped', rc: INFRA_FAULT_EXIT }
  }
  const deps = {
    ...{ gate, landingChecks, skipSync: true },
    kernelReview: ({ branch }: { branch: string }) =>
      branch === sc.refusedAlone
        ? { kind: 'violation', ok: false, note: 'refused' }
        : { kind: 'pass', ok: true, note: '' },
    rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
    flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
  }
  const opts = { repo, base: 'main', stateDir: state, opusReview: false }
  const s = await mb.runQueuedBatch(opts, deps, { file }).finally(() => t.mock.restoreAll())
  const stderr = lines.join('')
  assert.ok(
    rig.suites.every(x => x.state !== 'running'),
    'no suite outlives the train',
  )
  const status = Object.fromEntries(s.results.map(r => [r.branch, r.status]))
  return { ...rig, gates, status, stderr, rows: s.results }
}
const stillRunning = ({ suites }: Rig) => assert.equal(suites[0]!.state, 'running')
const BOTH = [`landing:${HEAD}`, `speculative:${CAND}`, `landing:${CAND}`]
const LANDED = { [HEAD]: 'MERGED', [CAND]: 'MERGED' }
const REUSED = /^SPEC_CHECKS_REUSE tip=\w{40} on=\w{40}$/m
const STOPPED = /^SPEC_CHECKS_STOPPED /m

test('no machine for the early gate: the suites still running are awaited by the landing, started once', async t => {
  const r = await train(t, {
    early: async (req, { suites, begun, repo, state }) => {
      // The real default gate: it says itself that it began, and that no node took it.
      const at = { repo, base: 'main', stateDir: state, remoteGate: 'auto' }
      const got = await mb.makeDefaultGate(at, { planned: plannedShardedGate() })(req)
      await begun
      assert.deepEqual([got.unavailable, got.host, got.rc], [true, NO_HEADLESS_NODE, 75])
      assert.equal(suites.length, 1, 'the suites began beside it')
      return got
    },
    meanwhile: ({ suites }) => {
      assert.equal(suites[0]!.state, 'running')
      setTimeout(() => suites[0]!.end(OK), 300)
    },
  })
  assert.deepEqual(r.status, LANDED, r.stderr)
  assert.deepEqual(r.gates, BOTH)
  assert.equal(r.suites.length, 1, r.stderr)
  assert.match(r.stderr, REUSED)
  assert.doesNotMatch(r.stderr, STOPPED)
})

test('suites that passed before the tip is the head are read, not run again', async t => {
  const r = await train(t, {
    early: NO_MACHINE,
    meanwhile: async ({ suites }) => {
      suites[0]!.end(OK)
      await suites[0]!.stopped
    },
  })
  assert.deepEqual([r.status, r.suites.length], [LANDED, 1], r.stderr)
  assert.match(r.stderr, REUSED)
})

for (const when of ['before the tip is the head', 'beside its second gate'] as const)
  test(`a suite that fails ${when} ends that gate and fails the ticket, started once`, async t => {
    const fail = ({ suites }: Rig) => suites[0]!.end(failed('lane'))
    const early = when === 'before the tip is the head'
    const r = await train(t, {
      early: NO_MACHINE,
      ...(early ? { meanwhile: fail, atHead: () => {} } : { atHead: fail }),
    })
    assert.deepEqual(r.status, { [HEAD]: 'MERGED', [CAND]: 'GATE_FAILED' }, r.stderr)
    assert.equal(r.rows.find(x => x.branch === CAND)!.note, 'landing checks: lane')
    assert.deepEqual([r.gates, r.suites.length], [BOTH, 1])
  })

test('suites that ended without a verdict run again beside the gate at the head', async t => {
  const r = await train(t, {
    early: NO_MACHINE,
    meanwhile: ({ suites }) => suites[0]!.end(failed('infra')),
  })
  assert.deepEqual([r.status, r.suites.length], [LANDED, 2], r.stderr)
  assert.doesNotMatch(r.stderr, REUSED)
})

test('the base moves in between: the suites are stopped and start again on the new tip', async t => {
  const r = await train(t, {
    early: NO_MACHINE,
    meanwhile: ({ git, suites }) => {
      assert.equal(suites[0]!.state, 'running')
      const next = git('commit-tree', 'main^{tree}', '-p', 'main', '-m', 'elsewhere')
      git('update-ref', 'refs/heads/main', next)
    },
  })
  assert.deepEqual(r.status, LANDED, r.stderr)
  assert.match(r.stderr, /^SPECULATIVE_DISCARD reason=base_mismatch/m)
  const [old, again] = r.suites
  assert.deepEqual([r.suites.length, old!.state, again!.state], [2, 'stopped', 'settled'])
  assert.notEqual(old!.base, again!.base)
  assert.notEqual(old!.tip, again!.tip)
  assert.doesNotMatch(r.stderr, REUSED)
})

test('the candidate is dropped with the head it is stacked on: its suites are stopped', async t => {
  const r = await train(t, {
    ...{ early: NO_MACHINE, meanwhile: stillRunning },
    headChecks: failed('lane'),
  })
  assert.match(r.stderr, /^SPECULATIVE_DISCARD reason=head_refused/m)
  assert.deepEqual(r.status, { [HEAD]: 'GATE_FAILED', [CAND]: 'MERGED' }, r.stderr)
  assert.deepEqual(
    r.suites.map(x => x.state),
    ['stopped', 'settled'],
  )
  assert.doesNotMatch(r.stderr, REUSED)
})

test('a candidate that loses a member stops the suites of the old tip before its new gate ends', async t => {
  let atGate = ''
  const r = await train(t, {
    early: NO_MACHINE,
    meanwhile: stillRunning,
    members: [CAND, MATE],
    refusedAlone: MATE,
    atHead: ({ suites }) =>
      void setImmediate(() => {
        atGate = suites[0]!.state
        suites[1]!.end(failed('lane'))
      }),
  })
  assert.equal(r.status[MATE], 'BLOCKED_KERNEL_REVIEW', r.stderr)
  assert.deepEqual(
    r.suites.map(x => [x.refs, x.state]),
    [
      [`${CAND},${MATE}`, 'stopped'],
      [CAND, 'settled'],
    ],
  )
  assert.equal(atGate, 'stopped')
})

for (const [what, reply, starts, status] of [
  ['failed', { ok: false, rc: 1, logPath: RED_LOG }, 1, 'GATE_FAILED'],
  ['died on its machine', { ok: false, unavailable: true, host: NODE, rc: 137 }, 2, 'MERGED'],
] as const)
  test(`an early gate that ${what} stops its suites at once`, async t => {
    const r = await train(t, {
      early: reply,
      meanwhile: async ({ suites }) => {
        await suites[0]!.stopped
        assert.equal(suites[0]!.state, 'stopped')
      },
    })
    assert.equal(r.status[HEAD], 'MERGED', r.stderr)
    assert.equal(r.status[CAND], status, r.stderr)
    assert.equal(r.suites.length, starts)
    assert.match(r.stderr, STOPPED)
    assert.doesNotMatch(r.stderr, REUSED)
  })
