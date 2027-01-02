/**
 * A group that failed and named no culprit goes back to the queue, each ticket to gate alone (merge-batch-settle-red.mts
 * `putBack`), and its pass ends: a change that came in meanwhile gates beside the first of them instead of waiting until
 * the last one landed (2027-01-02: ten checked changes waited for the four of one group). A ticket that fails alone is
 * blamed, none ever gates with a member of its failed group again, and the put back tickets were not charged an attempt.
 * Members the others of a pass wait for (container tests) still settle in it, before the others land.
 *
 * The real queue file, train and merge batch (`runQueuedBatch`) on a scratch git repo. Only the gate, the landing suites,
 * the triage model and the re-runs on main are stand-ins.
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
import { batchPassRate } from '../scripts/lib/merge-train-batch-size.mts'
import type { GateRequest } from '../scripts/lib/merge-train-speculative.mts'
import { enqueueBranch, readQueue, withQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-put-back-'))
const saved = { ...process.env }
after(() => {
  process.env = saved
  rmSync(root, { recursive: true, force: true })
})
for (const k of ['KOVO_COMPUTE_POOL', 'KOVO_MERGE_BATCH_GATE_CMD', 'KOVO_POOL_OFF'])
  delete process.env[k]
Object.assign(process.env, {
  HOME: root,
  KOVO_SPECULATE_POLL_MS: '1',
  KOVO_MERGE_NO_PUSH: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
})
const { runQueuedBatch } = await import('../scripts/merge-batch.mjs' as string)

const RED = '  FAIL tests/a.test.ts (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] settles\n'
const RED_LOG = join(root, 'suite.log')
writeFileSync(RED_LOG, RED)

interface Scenario {
  readonly group: readonly string[]
  /** Gates red wherever it is a member. */
  readonly bad: string
  /** Comes in while the group gates. */
  readonly late?: string
  readonly priorities?: Readonly<Record<string, string>>
  /** The file a member changes; default: one of its own. */
  readonly files?: Readonly<Record<string, string>>
  readonly landingChecks?: (names: readonly string[]) => LandingCheckResult
  readonly dryRun?: true
}

/** The queue with `sc.group` in it; `cycle` runs one consumer cycle and returns its gates as `<lane>:<members>`. */
function train(t: TestContext, sc: Scenario) {
  const dir = mkdtempSync(join(root, 'run-'))
  const [repo, state] = [join(dir, 'repo'), seedThisHostTrainRecord(join(dir, 'state'))]
  process.env.KOVO_STATE_DIR = process.env.KOVO_GATE_STATE_DIR = state
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (path: string, text: string) => {
    writeFileSync(join(repo, path), text)
    git('add', '-A')
    git('commit', '-qm', path)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const mainSha = commit('scripts/kernel-manifest.json', '{"files":[]}\n')
  const file = join(state, 'merge-train-queue.json')
  const names = [...sc.group, ...(sc.late ? [sc.late] : [])]
  const shas = new Map<string, string>()
  for (const n of names) {
    git('checkout', '-qb', `agents/${n}`, 'main')
    shas.set(n, commit(sc.files?.[n] ?? `${n}.md`, 'x\n'))
  }
  git('checkout', '-q', '--detach', 'main')
  const enqueue = (n: string) =>
    enqueueBranch(
      {
        ...{ branch: `agents/${n}`, sha: shas.get(n)!, nonKernel: true, mainSha },
        ...(sc.priorities?.[n] ? { priority: sc.priorities[n], criticalReason: 'main-red' } : {}),
      } as Parameters<typeof enqueueBranch>[0],
      { file },
    )
  for (const n of sc.group) enqueue(n)
  // Three batches that passed within the hour: a passing head is the likelier end, so the train gates beside it.
  withQueue(file, q => {
    const like = q.entries[0]!
    for (const min of [10, 20, 30]) {
      const at = new Date(Date.now() - min * 60_000).toISOString()
      const landed = {
        state: 'landed' as const,
        status: 'MERGED',
        claimedAt: at,
        updatedAt: at,
        attempts: 1,
      }
      q.entries.push({ ...like, ...landed, branch: `agents/old-${min}`, sha: `${min}`.repeat(20) })
    }
  })
  const ticket = (n: string) => readQueue(file).entries.find(e => e.branch === `agents/${n}`)!
  const plain = (refs: readonly string[]) => refs.map(b => b.replace('agents/', ''))
  let logs = 0
  let isLateQueued = false
  const cycle = async () => {
    const gates: string[] = []
    const lines: string[] = []
    const mock = t.mock.method(process.stderr, 'write', (s: string | Uint8Array) =>
      Boolean(lines.push(Buffer.from(s).toString('utf8'))),
    )
    const gate = async (req: GateRequest) => {
      const members = plain(req.branches)
      gates.push(`${req.priorityLane}:${members.join()}`)
      if (sc.late && !isLateQueued) enqueue(sc.late)
      isLateQueued = true
      // A head gate is open until the gate beside it has begun.
      if (sc.late && req.priorityLane === 'landing' && ticket(sc.late).state === 'queued')
        for (let i = 0; i < 400 && members.length === 1 && gates.length < 2; i++)
          await new Promise(res => setTimeout(res, 5))
      const ok = !members.includes(sc.bad)
      const logPath = join(state, `gate-${++logs}.log`)
      writeFileSync(logPath, ok ? '' : RED)
      req.onStarted?.()
      return { ok, unavailable: false, logPath }
    }
    const deps = {
      gate,
      pickSoloFanoutHosts: async () => ['h1', 'h2'],
      kernelReview: () => ({ kind: 'pass', ok: true, note: '' }),
      landingChecks: async (req: LandingCheckRequest) =>
        sc.landingChecks?.(plain(req.refs)) ?? { ok: true, reason: '' },
      skipSync: true,
      flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
      smartTriageModel: async () => ({ ok: true, text: JSON.stringify({ members: [] }) }),
      speculative: { codeFreshness: { check: () => ({ stale: false }) } },
    }
    const opts = { repo, base: 'main', stateDir: state, remoteGate: 'off', opusReview: false }
    const dry = sc.dryRun ? { dryRun: true } : {}
    await runQueuedBatch({ ...opts, ...dry }, deps, { file }).finally(() => mock.mock.restore())
    return { gates, text: lines.join('') }
  }
  const states = () => Object.fromEntries(names.map(n => [n, ticket(n).state]))
  return { cycle, ticket, states, file }
}

test('a failed group goes back to the queue; a new change gates beside the first of it, and the bad one fails alone', async t => {
  const r = train(t, { group: ['a', 'bad', 'c'], bad: 'bad', late: 'late' })
  const first = await r.cycle()
  assert.deepEqual(first.gates, ['landing:a,bad,c'], first.text)
  assert.match(first.text, /^GROUP_PUT_BACK branches=agents\/a,agents\/bad,agents\/c /m)
  assert.deepEqual(r.states(), { a: 'queued', bad: 'queued', c: 'queued', late: 'queued' })
  for (const n of ['a', 'bad', 'c'])
    assert.deepEqual([r.ticket(n).status, r.ticket(n).attempts], ['GATE_ALONE', 0], n)
  const rate = batchPassRate(readQueue(r.file).entries as never, Date.now())
  assert.deepEqual(rate, { p: 3 / 4, samples: 4 }, 'the failed group is one failed batch')

  const second = await r.cycle()
  assert.deepEqual(second.gates.slice(0, 2), ['landing:a', 'speculative:late'], second.text)
  const all = [...second.gates]
  for (let i = 0; i < 3; i++) all.push(...(await r.cycle()).gates)
  assert.deepEqual(r.states(), { a: 'landed', bad: 'failed', c: 'landed', late: 'landed' })
  assert.equal(r.ticket('bad').status, 'GATE_FAILED')
  for (const g of all) assert.doesNotMatch(g, /,/, `nobody shares a gate: ${all.join(' ')}`)
})

test('a critical lead and its riders go back too; the lead is the next to gate, alone', async t => {
  const r = train(t, {
    group: ['rider', 'bad', 'lead'],
    bad: 'bad',
    priorities: { lead: 'critical', rider: 'high', bad: 'high' },
  })
  const first = await r.cycle()
  assert.deepEqual(first.gates, ['landing:lead,rider,bad'], first.text)
  const second = await r.cycle()
  assert.equal(second.gates[0], 'landing:lead', second.text)
  assert.equal(r.ticket('lead').state, 'landed')
})

test('a red container suite: its members settle in the pass, before the others land', async t => {
  const r = train(t, {
    group: ['p1', 'c1', 'c2', 'p2'],
    bad: '-',
    files: { c1: 'docker-compose.yml', c2: 'Dockerfile' },
    landingChecks: names =>
      names.includes('c1')
        ? { ok: false, fault: 'lane', reason: 'landing checks: suite red', logPath: RED_LOG }
        : { ok: true, reason: '' },
  })
  const { gates, text } = await r.cycle()
  assert.match(text, /^CONTAINER_EJECT batch=4 branches=agents\/c1,agents\/c2$/m)
  assert.doesNotMatch(text, /GROUP_PUT_BACK/)
  assert.equal(gates.at(-1), 'landing:p1,p2', text)
  assert.deepEqual(r.states(), { p1: 'landed', c1: 'failed', c2: 'landed', p2: 'landed' })
})

test('a dry run puts nothing back: it splits the group itself', async t => {
  const r = train(t, { group: ['a', 'bad'], bad: 'bad', dryRun: true })
  const { gates, text } = await r.cycle()
  assert.doesNotMatch(text, /GROUP_PUT_BACK/)
  assert.ok(gates.includes('landing:a') && gates.includes('landing:bad'), gates.join(' '))
})
