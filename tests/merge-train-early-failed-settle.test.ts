/**
 * A lone culprit whose short run is red on its own account (merge-batch-settle-red.mts `settleShortRed`) is settled
 * `failed` in the queue at once, while the rest of its batch still gates (merge-train-settlement.mts `settleFailedNow`),
 * so its repair starts then. The end of the batch accepts that ticket: the same record, counted once, and landed after
 * all when the rest brought its commits in.
 *
 * The real queue file, train and merge batch (`runQueuedBatch`) on a scratch git repo. Only the gate, the triage model
 * and the re-runs on main are stand-ins.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { BATCH_DECISION_LEDGER_FILE } from '../scripts/lib/merge-batch-decision-ledger.mts'
import type { ShardRequest } from '../scripts/lib/merge-batch-shard-request.mts'
import { firstTryPassRate } from '../scripts/lib/merge-train-batch-size.mts'
import { waitForTicket } from '../scripts/lib/merge-train-dag-wait.mts'
import {
  dropBranch,
  enqueueBranch,
  readQueue,
  type TrainEntry,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { landedAwareRelease } from '../scripts/lib/merge-train-settle.mts'
import {
  markLanded,
  releaseClaims,
  settleFailedNow,
} from '../scripts/lib/merge-train-settlement.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-early-failed-'))
const saved = { ...process.env }
after(() => {
  process.env = saved
  rmSync(root, { recursive: true, force: true })
})
for (const k of ['KOVO_COMPUTE_POOL', 'KOVO_MERGE_BATCH_GATE_CMD', 'KOVO_POOL_OFF'])
  delete process.env[k]
Object.assign(process.env, {
  HOME: root,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
})
const { runQueuedBatch } = await import('../scripts/merge-batch.mjs' as string)

const A = 'tests/a.test.ts'
const OTHER = 'tests/other.test.ts'
const [B1, B2, B3] = ['agents/b1', 'agents/b2', 'agents/b3']
type Reply = { ok: boolean; log?: string; unavailable?: boolean }
const redOn = (...files: string[]): Reply => ({
  ok: false,
  log: files
    .map(f => `  FAIL ${f} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] settles\n`)
    .join(''),
})
const GREEN: Reply = { ok: true }

interface Rig {
  readonly repo: string
  readonly file: string
  readonly lines: string[]
  readonly git: (...args: string[]) => string
  readonly ticket: (branch: string) => TrainEntry
  readonly main: string
  /** One more commit on `branch`: its new head. */
  readonly commitOn: (branch: string) => string
}
interface Scenario {
  /** b2's short run; default: red on its own account. */
  readonly short?: (rig: Rig) => Reply | Promise<Reply>
  /** While the rest's gate is open: b2's short run is settled and ledgered. */
  readonly restOpen?: (rig: Rig) => void | Promise<void>
  readonly rest?: Reply
  /** b3 is built on b2, so the rest lands b2's commits. */
  readonly b3OnB2?: true
  readonly otherOnMain?: 'fail' | 'no_verdict'
  readonly dryRun?: true
}

/** One claimed batch of b1, b2, b3 that is red on `A`; the model names b2. */
async function batch(t: TestContext, sc: Scenario) {
  const dir = mkdtempSync(join(root, 'run-'))
  const [repo, state] = [join(dir, 'repo'), seedThisHostTrainRecord(join(dir, 'state'))]
  process.env.KOVO_STATE_DIR = process.env.KOVO_GATE_STATE_DIR = state
  mkdirSync(repo)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: readonly string[], msg: string) => {
    for (const f of files) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), `${msg}\n`)
    }
    git('add', '-A')
    git('commit', '-qm', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const main = commit([A, OTHER, 'scripts/kernel-manifest.json'], '{"files":[]}')
  const file = join(state, 'merge-train-queue.json')
  for (const branch of [B1, B2, B3]) {
    git('checkout', '-qb', branch, branch === B3 && sc.b3OnB2 ? B2 : 'main')
    const sha = commit([`${branch.replace('/', '-')}.md`], branch)
    enqueueBranch({ branch, sha, nonKernel: true, mainSha: main }, { file })
  }
  git('checkout', '-q', '--detach', 'main')
  const commitOn = (branch: string) => {
    git('checkout', '-q', '--detach', branch)
    const sha = commit(['repair.md'], 'repair')
    git('update-ref', `refs/heads/${branch}`, sha)
    git('checkout', '-q', '--detach', main)
    return sha
  }
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (s: string | Uint8Array) =>
    Boolean(lines.push(Buffer.from(s).toString('utf8'))),
  )
  const ticket = (branch: string) => readQueue(file).entries.find(e => e.branch === branch)!
  const rig: Rig = { repo, file, lines, git, ticket, main, commitOn }
  const ledger = join(state, BATCH_DECISION_LEDGER_FILE)
  const shortEnd = async () => {
    while (!existsSync(ledger) || !readFileSync(ledger, 'utf8').includes('"triage_short_run"'))
      await delay(5)
  }
  const whole: string[] = []
  const shortReplied = Promise.withResolvers<void>()
  let logs = 0
  const reply = async (req: { branches: string[]; shardRequest: ShardRequest }) => {
    if (req.shardRequest.kind === 'residual') {
      const r = await (sc.short ?? (() => redOn(A)))(rig)
      shortReplied.resolve()
      return r
    }
    whole.push(req.branches.join())
    if (whole.length === 1) return redOn(A)
    if (whole.length > 2) return GREEN
    if (sc.dryRun) await shortReplied.promise.then(() => delay(200)) // a dry run ledgers nothing
    else await shortEnd()
    await sc.restOpen?.(rig)
    return sc.rest ?? GREEN
  }
  const deps = {
    gate: async (req: Parameters<typeof reply>[0]) => {
      const r = await reply(req)
      const logPath = join(state, `gate-${++logs}.log`)
      writeFileSync(logPath, r.log ?? '')
      return { ok: r.ok, unavailable: r.unavailable ?? false, logPath }
    },
    pickSoloFanoutHosts: async () => ['h1', 'h2'], // the claim holds all three
    poolBusy: { read: async () => ({ kind: 'busy', free: null }) },
    kernelReview: () => ({ kind: 'pass', ok: true, note: '' }),
    landingChecks: async () => ({ ok: true, reason: '' }),
    skipSync: true,
    flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
    rerunOnBase: async ({ files }: { files: string[] }) => {
      const other = files.includes(OTHER) ? sc.otherOnMain : undefined
      if (other === 'no_verdict')
        return { kind: 'inconclusive', fault: 'remote', detail: 'no node' }
      return { kind: 'conclusive', value: other === 'fail' ? { [OTHER]: ['settles'] } : {} }
    },
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
    smartTriageModel: async () => ({
      ok: true,
      text: JSON.stringify({
        members: [
          { branch: B2, verdict: 'culprit', confidence: 'high', evidence: 'it broke the test' },
        ],
      }),
    }),
    speculative: { codeFreshness: { check: () => ({ stale: false }) } },
  }
  const opts = { repo, base: 'main', stateDir: state, remoteGate: 'off', opusReview: false }
  const s = await runQueuedBatch({ ...opts, ...(sc.dryRun ? { dryRun: true } : {}) }, deps, {
    file,
  }).finally(() => t.mock.restoreAll())
  const text = lines.join('')
  const ended = existsSync(ledger)
    ? /"outcome":"(\w+)","runMs"/.exec(readFileSync(ledger, 'utf8'))
    : null
  return {
    ...rig,
    settled: s.queue.settled,
    whole,
    text,
    short: ended?.[1],
    passRate: firstTryPassRate(readQueue(file).entries as never, Date.now(), 'rest'),
  }
}

const EARLY = /^QUEUE_SETTLED_FAILED branch=agents\/b2 /m
const untouched = ({ ticket, lines }: Rig) => {
  assert.equal(ticket(B2).state, 'in_flight')
  assert.doesNotMatch(lines.join(''), EARLY)
}
/** What a settle writes, without its clock and this run's own paths and heads. */
const record = (e: TrainEntry) => {
  const { state, status, attempts, infraFaults, mainRed, claimedBy, failure } = e
  const strip = (s?: string | null) => s?.replace(/\/\S+\//g, '')
  return {
    ...{ state, status, attempts, infraFaults, mainRed, claimedBy, reason: strip(e.reason) },
    ...{ log: strip(e.logPath), requeues: e.requeues },
    failure: {
      ...{ status: failure?.status, failedTests: failure?.failedTests, branch: failure?.branch },
      ...{ summary: strip(failure?.summary), log: strip(failure?.logPath) },
      ...{ ownHead: failure?.sha === e.sha, sameMain: failure?.failedMainSha === e.failedMainSha },
    },
  }
}

test('failed in the queue while the rest still gates; the end of the batch leaves it and counts it once', async t => {
  let early: TrainEntry | undefined
  let waited: string | undefined
  const r = await batch(t, {
    restOpen: async rig => {
      early = rig.ticket(B2)
      assert.equal(rig.ticket(B1).state, 'in_flight')
      // The dispatcher's own wait on this ticket ends here: its repair starts beside the rest's gate.
      waited = await waitForTicket(B2, early.sha, {
        readTicket: rig.ticket,
        kick: () => assert.fail('no sweep is kicked'),
        redLock: () => null,
        sweepDriver: () => 'the standing consumer',
        outcome: (_b, status, exit) => `${status}/${exit}`,
        say: () => {},
        checkCode: () => {},
        now: Date.now,
        sleep: delay,
        lockTimeoutMs: 0,
        lockPollMs: 1,
        backoffCapMs: 1,
      })
    },
  })
  assert.equal(waited, 'GATE_FAILED/1')
  assert.deepEqual([early!.state, early!.status, early!.attempts], ['failed', 'GATE_FAILED', 1])
  assert.equal(early!.failedMainSha, r.main)
  assert.deepEqual(early!.failure!.failedTests, [A])
  assert.deepEqual(r.whole, [`${B1},${B2},${B3}`, `${B1},${B3}`])
  assert.deepEqual(r.ticket(B2), early, 'the end of the batch wrote nothing')
  assert.deepEqual(r.settled, { landed: [B1, B3], requeued: [], failed: [B2], stale: [] })
  assert.doesNotMatch(r.text, /SETTLE_SKIPPED/)
  assert.deepEqual(r.passRate, { lane: 'rest', p: 2 / 3, samples: 3 })
})

test('a queue write that fails: one line, and the end of the batch settles the same record', async t => {
  const early = await batch(t, {})
  const late = await batch(t, {
    short: ({ file }) => {
      renameSync(file, `${file}.kept`)
      writeFileSync(file, 'not json')
      return redOn(A)
    },
    restOpen: ({ file, ticket }) => {
      renameSync(`${file}.kept`, file)
      assert.equal(ticket(B2).state, 'in_flight')
    },
  })
  assert.equal(late.text.match(/^QUEUE_SETTLE_DEFERRED branch=agents\/b2 /gm)?.length, 1)
  assert.doesNotMatch(late.text, EARLY)
  assert.match(early.text, EARLY)
  assert.deepEqual(record(late.ticket(B2)), record(early.ticket(B2)))
  assert.deepEqual([late.settled, late.passRate], [early.settled, early.passRate])
  assert.deepEqual(late.whole, early.whole, 'the short run stands: no whole gate for b2')
})

for (const when of ['before', 'after'] as const) {
  test(`enqueued again at a new head ${when} the red: the new head stays queued`, async t => {
    let head = ''
    const enqueue = ({ file, commitOn, main }: Rig) => {
      head = commitOn(B2)
      enqueueBranch({ branch: B2, sha: head, nonKernel: true, mainSha: main }, { file })
    }
    const r = await batch(t, {
      short: rig => (when === 'before' && enqueue(rig), redOn(A)),
      restOpen: rig => {
        if (when === 'after') enqueue(rig)
        assert.deepEqual([rig.ticket(B2).sha, rig.ticket(B2).state], [head, 'queued'])
      },
    })
    const e = r.ticket(B2)
    assert.deepEqual([e.sha, e.state, e.status, e.attempts], [head, 'queued', null, 0])
    assert.equal(e.supersededClaim ?? null, null, 'free for the next claim')
    assert.equal(EARLY.test(r.text), when === 'after')
  })

  test(`dropped ${when} the red: it stays dropped`, async t => {
    const drop = ({ file }: Rig) => void dropBranch(B2, 'not wanted', file)
    const r = await batch(t, {
      short: rig => (when === 'before' && drop(rig), redOn(A)),
      restOpen: rig => void (when === 'after' && drop(rig)),
    })
    assert.deepEqual([r.ticket(B2).state, r.ticket(B2).status], ['superseded', 'DROPPED'])
    assert.equal(EARLY.test(r.text), when === 'after')
  })
}

test('claimed by another process: left alone while the batch runs', async t => {
  const r = await batch(t, {
    short: ({ file }) => {
      const claim = { claimedBy: process.ppid, claimOwner: bootIdentity(process.ppid) }
      withQueue(file, q =>
        Object.assign(
          q.entries.find(e => e.branch === B2)!,
          claim,
        ),
      )
      return redOn(A)
    },
    restOpen: untouched,
  })
  assert.equal(r.short, 'failed_alone')
})

test('its commits land with the rest: landed, and no repair queues that head again', async t => {
  const r = await batch(t, {
    b3OnB2: true,
    restOpen: ({ ticket }) => assert.equal(ticket(B2).state, 'failed'),
  })
  const e = r.ticket(B2)
  assert.deepEqual([e.state, e.status, e.failure, e.failedMainSha], ['landed', 'NOOP', null, null])
  assert.deepEqual(r.settled, { landed: [B1, B2, B3], requeued: [], failed: [], stale: [] })
  // A repair that changed nothing, on the main that moved since the failure it was started for.
  const mainSha = r.git('rev-parse', 'main')
  const same = { branch: B2, sha: e.sha, nonKernel: true, mainSha }
  assert.equal(enqueueBranch(same, { file: r.file }).enqueued, false)
  // The orphan sweep's hand-off of a repair's new head is bound to the failed ticket it read.
  const movedHeadBinding = { branch: B2, failedSha: e.sha }
  const moved = { branch: B2, sha: r.commitOn(B2), nonKernel: true, mainSha, movedHeadBinding }
  assert.match(enqueueBranch(moved, { file: r.file }).refused!, /now landed\/NOOP/)
  assert.deepEqual(r.ticket(B2), e)
})

test('re-queued at the same head before its commits land with the rest: landed', async t => {
  const r = await batch(t, {
    b3OnB2: true,
    restOpen: ({ file, ticket }) => {
      const mainSha = 'd'.repeat(40) // main moved past the failure
      const again = { branch: B2, sha: ticket(B2).sha, nonKernel: true, mainSha }
      assert.equal(enqueueBranch(again, { file }).enqueued, true)
    },
  })
  assert.deepEqual([r.ticket(B2).state, r.ticket(B2).status], ['landed', 'NOOP'])
  assert.deepEqual(r.whole.length, 2, 'never gated again')
})

test('main turns red at the end of the batch: the early failed ticket stays as it was', async t => {
  let early: TrainEntry | undefined
  const r = await batch(t, {
    rest: redOn(OTHER),
    otherOnMain: 'fail',
    restOpen: ({ ticket }) => void (early = ticket(B2)),
  })
  assert.ok(existsSync(join(dirname(r.file), 'main-red.lock')))
  assert.equal(early!.state, 'failed')
  assert.deepEqual(r.ticket(B2), early)
  assert.equal(r.ticket(B1).state, 'queued')
  assert.deepEqual(r.settled.failed, [B2])
})

const undecided: Record<string, Scenario> = {
  green: { short: () => GREEN },
  machine_fault: { short: () => ({ ok: false, unavailable: true }) },
  main_red: { short: () => redOn(OTHER), otherOnMain: 'fail' },
  main_unknown: { short: () => redOn(OTHER), otherOnMain: 'no_verdict' },
  unnamed_red: { short: () => ({ ok: false, log: 'worker-gate: FAIL (1s)\n' }) },
}
for (const [outcome, sc] of Object.entries(undecided))
  test(`a short run that ends ${outcome} writes nothing early`, async t => {
    const r = await batch(t, { ...sc, restOpen: untouched })
    assert.equal(r.short, outcome)
    assert.equal(r.ticket(B2).state, 'landed', 'its whole gate decided')
  })

test('a dry run writes nothing early', async t => {
  let open = false
  await batch(t, { dryRun: true, restOpen: rig => (untouched(rig), void (open = true)) })
  assert.ok(open)
})

test('a batch that dies after the early settle: landed when its head is in main, else still failed', t => {
  const dir = mkdtempSync(join(root, 'release-'))
  const file = join(dir, 'queue.json')
  t.mock.method(process.stderr, 'write', () => true)
  const mainSha = 'c'.repeat(40)
  const claims = ['1', '2', '3'].map(n => ({ branch: `agents/r${n}`, sha: n.repeat(40) }))
  for (const c of claims) enqueueBranch({ ...c, nonKernel: true }, { file })
  withQueue(file, q => {
    for (const e of q.entries) Object.assign(e, { state: 'in_flight', claimedBy: process.pid })
  })
  for (const c of claims)
    assert.equal(settleFailedNow({ ...c, status: 'GATE_FAILED' }, { file, mainSha }), true)
  // r3's landing was reverted off a red main: its head is in main's history, its work is not.
  withQueue(file, q => void (q.entries[2]!.status = 'REVERTED_RED'))
  const release = landedAwareRelease({
    ...{ markLanded, releaseClaims, log: () => {}, baseRefs: ['main'] },
    isAncestor: sha => sha !== claims[1]!.sha,
    landingOf: () => mainSha,
  })
  release(claims, { file })
  assert.deepEqual(
    readQueue(file).entries.map(e => [e.state, e.landedSha]),
    [
      ['landed', mainSha],
      ['failed', null],
      ['failed', null],
    ],
  )
})
