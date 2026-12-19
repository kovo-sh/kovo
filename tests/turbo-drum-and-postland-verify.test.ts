/**
 * RECALL-GT-TURBO b: (1) drum tags reach the merge-train ticket from both producers: kovo-dispatch (explicit
 * `--drum` / DAG `"drum"`, plus the Proof-GT funnel auto-tag while `proof_gt_ceiling` is the active drum) and
 * `merge-stream.sh <branch> [--merge-priority <lane>] [--drum <id>]` -> merge-train-land.mts; (2) the post-land
 * orchestrator appends ONE deduplicated Foundry verify job per verify-scope landing to the JSONL verify queue
 * (`KOVO_VERIFY_QUEUE_PATH`), in the row shape Foundry's verify-queue-consumer.mjs validates.
 * Hermetic: temp git repos + state dirs; real merge-stream.sh / merge-train-land.mts / post-land-orchestrator.mts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  applyDispatchDrumAutoTag,
  decideTicketDrum,
  feedsProofGtFunnel,
} from '../scripts/lib/merge-train-drum-autotag.mts'
import type { ActiveDrum } from '../scripts/lib/merge-train-drum.mts'
import { readVerifyQueueFile } from '../scripts/lib/postland-contract.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const SCRIPTS = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const q = await import(pathToFileURL(join(SCRIPTS, 'lib', 'merge-train-queue.mjs')).href)
const { parseDispatchArgs } = await import(pathToFileURL(join(SCRIPTS, 'kovo-dispatch.mjs')).href)

const ACTIVE: ActiveDrum = { kind: 'active', drumId: 'proof_gt_ceiling' }
const NONE: ActiveDrum = { kind: 'unavailable', reason: 'missing' }
const CHILD_TIMEOUT_MS = 20_000

test('funnel match: whole tokens only (proof-gt pair, pgt, recall, c104..c108)', () => {
  for (const s of [
    'c105-w0-armer-core',
    'proof-gt-ceiling-x',
    'agents/pgt-fix',
    'recall-lift',
    'C108_x',
  ])
    assert.ok(feedsProofGtFunnel([s]), s)
  for (const s of ['c1050-x', 'c109-x', 'recaller', 'proofgt', 'docs-signoff'])
    assert.ok(!feedsProofGtFunnel([s]), s)
  assert.ok(feedsProofGtFunnel(['docs', undefined, 'Recall GT turbo']), 'any label (title) matches')
})

test('decideTicketDrum: auto only under the active proof_gt_ceiling drum; explicit wins; lanes respected', () => {
  const at = (
    priority: 'high' | 'normal' | undefined,
    active: ActiveDrum = ACTIVE,
    labels = ['c106-x'],
  ) => decideTicketDrum({ drum: undefined, priority, labels, active })
  assert.deepEqual(at(undefined), {
    kind: 'auto',
    drumId: 'proof_gt_ceiling',
    priority: 'high',
    promoted: true,
  })
  assert.deepEqual(at('high'), {
    kind: 'auto',
    drumId: 'proof_gt_ceiling',
    priority: 'high',
    promoted: false,
  })
  assert.equal(at('normal').kind, 'none')
  assert.deepEqual(at(undefined, NONE), {
    kind: 'none',
    reason: 'no_active_drum',
    priority: undefined,
  })
  const other: ActiveDrum = { kind: 'active', drumId: 'merge_gate' }
  assert.deepEqual(at('high', other), { kind: 'none', reason: 'other_drum', priority: 'high' })
  assert.deepEqual(at('high', ACTIVE, ['docs-x']), {
    kind: 'none',
    reason: 'no_match',
    priority: 'high',
  })
  const explicit = decideTicketDrum({ drum: 'ops', priority: 'high', labels: ['x'], active: NONE })
  assert.deepEqual(explicit, { kind: 'explicit', drumId: 'ops', priority: 'high' })
})

test('applyDispatchDrumAutoTag mutates jobs in place (DAG nodes share them) and reports each decision', () => {
  const jobs: { stream: string; title?: string; drum?: string; mergePriority?: string }[] = [
    { stream: 'c105-seal' },
    { stream: 'docs-x', title: 'recall funnel docs' },
    { stream: 'c107-y', mergePriority: 'normal' },
    { stream: 'pgt-z', drum: 'other' },
    { stream: 'plain' },
  ]
  const nodes = jobs.map(job => ({ job }))
  const lines = applyDispatchDrumAutoTag(jobs, {
    mergePriority: undefined,
    priority: undefined,
    waveTitle: undefined,
    active: ACTIVE,
  })
  assert.deepEqual(nodes[0].job, {
    stream: 'c105-seal',
    drum: 'proof_gt_ceiling',
    mergePriority: 'high',
  })
  assert.equal(nodes[1].job.drum, 'proof_gt_ceiling', 'title match')
  assert.deepEqual(
    jobs[2],
    { stream: 'c107-y', mergePriority: 'normal' },
    'explicit normal lane kept',
  )
  assert.equal(jobs[3].drum, 'other', 'explicit drum wins')
  assert.deepEqual(jobs[4], { stream: 'plain' })
  assert.deepEqual(lines, [
    'DRUM_AUTOTAG stream=c105-seal drum=proof_gt_ceiling priority=high promoted=1',
    'DRUM_AUTOTAG stream=docs-x drum=proof_gt_ceiling priority=high promoted=1',
    'DRUM_AUTOTAG_SKIPPED stream=c107-y reason=lane_not_high',
  ])
})

test('kovo-dispatch parse: --drum rides the job; the live active drum auto-tags funnel streams', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-turbo-dispatch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'p.md'), 'brief\n')
  const base = ['--prompt-file', 'p.md', '--hold']
  const parse = (argv: string[], activeDrum?: ActiveDrum) => {
    const notes: string[] = []
    const opts = parseDispatchArgs(argv, {
      cwd: dir,
      notice: (l: string) => notes.push(l),
      activeDrum,
    })
    return { job: opts.jobs[0], notes }
  }
  const explicit = parse([
    '--stream',
    'x',
    ...base,
    '--merge-priority',
    'high',
    '--drum',
    'proof_gt_ceiling',
  ])
  assert.equal(explicit.job.drum, 'proof_gt_ceiling')
  const auto = parse(['--stream', 'c104-lift', ...base], ACTIVE)
  assert.equal(auto.job.drum, 'proof_gt_ceiling')
  assert.equal(auto.job.mergePriority, 'high')
  assert.ok(
    auto.notes.some(l => l.startsWith('DRUM_AUTOTAG stream=c104-lift')),
    auto.notes.join('\n'),
  )
  const hermetic = parse(['--stream', 'c104-lift', ...base]) // no injected drum: never reads host state
  assert.equal(hermetic.job.drum, undefined)
  assert.throws(() => parse(['--stream', 'x', ...base, '--drum', 'proof_gt_ceiling']), /high/)
})

function trainRepo(t: TestContext, branch: string, drum: string | null) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-turbo-train-'))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  seedThisHostTrainRecord(state)
  // A red main keeps the ticket queued (no sweep), so its stored drum + lane can be read back.
  writeFileSync(join(state, 'main-red.lock'), 'reason=turbo test hold\n')
  if (drum !== null)
    writeFileSync(
      join(state, 'value-stream-drum.json'),
      JSON.stringify({ version: 1, activeDrum: drum }),
    )
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_COALESCE_MS: '0',
    KOVO_MERGE_LOCK_WAIT_SEC: '0.1',
    KOVO_MERGE_STREAM_DIRECT: '0',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', branch)
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '-A')
  git('commit', '-qm', 'work')
  git('checkout', '-q', 'main')
  const mergeStream = (...args: string[]) =>
    spawnSync(
      'bash',
      [join(SCRIPTS, 'merge-stream.sh'), branch, '--remote-gate', 'local', ...args],
      {
        cwd: repo,
        env,
        encoding: 'utf8',
        timeout: CHILD_TIMEOUT_MS,
      },
    )
  const ticket = () =>
    q.readQueue(q.queuePath(env)).entries.find((e: { branch: string }) => e.branch === branch)
  return { mergeStream, ticket }
}

test('merge-stream.sh (real process): --merge-priority high --drum <id> lands on the ticket', t => {
  const h = trainRepo(t, 'agents/ops-x', null)
  const r = h.mergeStream('--merge-priority', 'high', '--drum', 'proof_gt_ceiling', '--json')
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`) // STILL_QUEUED behind the red lock
  assert.equal(JSON.parse(r.stdout).status, 'STILL_QUEUED')
  const tk = h.ticket()
  assert.deepEqual(tk.drum, { kind: 'feeds', drumId: 'proof_gt_ceiling' })
  assert.equal(tk.priority, 'high')
})

test('merge-stream.sh (real process): funnel branch auto-tags under the active drum; usage errors exit 2', t => {
  const h = trainRepo(t, 'agents/c105-seal', 'proof_gt_ceiling')
  const r = h.mergeStream('--json')
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stderr,
    /DRUM_AUTOTAG stream=c105-seal drum=proof_gt_ceiling priority=high promoted=1/,
  )
  assert.deepEqual(h.ticket().drum, { kind: 'feeds', drumId: 'proof_gt_ceiling' })
  assert.equal(h.ticket().priority, 'high')
  const noLane = h.mergeStream('--drum', 'proof_gt_ceiling', '--merge-priority', 'normal')
  assert.equal(noLane.status, 2, noLane.stderr)
  assert.match(noLane.stderr, /needs priority high/)
  const direct = h.mergeStream('--drum', 'proof_gt_ceiling', '--dry-run')
  assert.equal(direct.status, 2, direct.stderr)
  assert.match(direct.stderr, /only apply to the merge-train landing/)
})

test('merge-stream.sh (real process): funnel branch stays untagged without an active drum', t => {
  const h = trainRepo(t, 'agents/c105-seal', null)
  const r = h.mergeStream('--json')
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /DRUM_AUTOTAG_SKIPPED stream=c105-seal reason=no_active_drum/)
  assert.deepEqual(h.ticket().drum, { kind: 'none' })
})

function landingRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-turbo-postland-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const queue = join(root, 'cache', 'verify-queue.jsonl')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_VERIFY_QUEUE_PATH: queue,
  }
  delete env.KOVO_LANDING_SHA
  delete env.KOVO_LANDING_EVENT_JSON
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const commit = (path: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), `${path} ${Math.random()}\n`)
    git('add', '-A')
    git('commit', '-qm', `touch ${path}`)
    return git('rev-parse', 'HEAD')
  }
  const orchestrate = (extraEnv: NodeJS.ProcessEnv = {}, ...args: string[]) => {
    const r = spawnSync(
      process.execPath,
      [
        join(SCRIPTS, 'post-land-orchestrator.mts'),
        '--json',
        '--repo-dir',
        repo,
        '--state-dir',
        state,
        ...args,
      ],
      { env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: CHILD_TIMEOUT_MS },
    )
    return { status: r.status, stderr: r.stderr, report: JSON.parse(r.stdout || 'null') }
  }
  return { commit, orchestrate, queue }
}

/** Foundry verify-queue-consumer.mjs `validateQueueEntry` rules for one queue row. */
function assertConsumerRow(row: Record<string, unknown>, sha: string): void {
  assert.match(String(row.id), /^[a-zA-Z0-9._-]{1,128}$/)
  assert.equal(row.sha, sha)
  assert.match(String(row.sha), /^[0-9a-f]{7,40}$/)
  assert.ok(Array.isArray(row.apps) && row.apps.length > 0, 'apps required (no caseId)')
  assert.equal(row.caseId, null)
  assert.equal(typeof row.requesterRoom, 'string')
  assert.ok(!Number.isNaN(Date.parse(String(row.createdAt))), 'createdAt is the enqueue instant')
  assert.match(String(row.note), /^post-land verify: 1 file\(s\) under src\/server\/kernel\/$/)
}

test('post-land-orchestrator (real process): a kernel landing enqueues ONE verify job; reruns dedup', t => {
  const h = landingRepo(t)
  h.commit('README.md')
  const sha = h.commit('src/server/kernel/oracle.ts')
  const event = JSON.stringify({ sha, stream: 'c106-kernel-fix' })
  const first = h.orchestrate({ KOVO_LANDING_EVENT_JSON: event })
  assert.equal(first.status, 0, first.stderr)
  assert.equal(first.report.action, 'skip')
  assert.equal(first.report.reason, 'no_triggers_file')
  assert.equal(first.report.verifyQueue.kind, 'enqueued')
  assert.deepEqual(first.report.verifyQueue.files, ['src/server/kernel/oracle.ts'])
  const again = h.orchestrate({ KOVO_LANDING_EVENT_JSON: event }, '--sha', sha)
  assert.equal(again.status, 0, again.stderr)
  assert.equal(again.report.verifyQueue.kind, 'duplicate')
  const lines = readFileSync(h.queue, 'utf8').trim().split('\n')
  assert.equal(lines.length, 1, 'deduplicated: one row per landing sha')
  const row = JSON.parse(lines[0]) as Record<string, unknown>
  assertConsumerRow(row, sha)
  assert.equal(row.stream, 'c106-kernel-fix')
  assert.deepEqual(row.apps, ['rep12'])
  assert.equal(
    readVerifyQueueFile(h.queue).length,
    1,
    'the shared kovo_verify_job_v2 decoder accepts it',
  )
})

test('post-land-orchestrator (real process): out-of-scope landings and dry runs never write the queue', t => {
  const h = landingRepo(t)
  h.commit('src/server/kernel/a.ts')
  h.commit('docs/notes.md')
  const out = h.orchestrate()
  assert.equal(out.status, 0, out.stderr)
  assert.deepEqual(out.report.verifyQueue, { kind: 'out_of_scope' })
  const sha = h.commit('src/server/protocol/codecs/json.ts')
  const dry = h.orchestrate({}, '--dry-run')
  assert.equal(dry.report.verifyQueue.kind, 'would_enqueue')
  assert.equal(existsSync(h.queue), false)
  const real = h.orchestrate()
  assert.equal(real.report.verifyQueue.kind, 'enqueued')
  assert.equal(readVerifyQueueFile(h.queue)[0].sha, sha)
  assert.equal(readVerifyQueueFile(h.queue)[0].stream, `main@${sha.slice(0, 12)}`)
})

test('post-land-orchestrator (real process): a corrupt queue fails closed (exit 1), never overwritten', t => {
  const h = landingRepo(t)
  h.commit('src/server/verify/coding-prove/x.ts')
  mkdirSync(dirname(h.queue), { recursive: true })
  writeFileSync(h.queue, 'not json\n')
  const r = h.orchestrate()
  assert.equal(r.status, 1, r.stderr)
  assert.equal(r.report.verifyQueue.kind, 'error')
  assert.equal(readFileSync(h.queue, 'utf8'), 'not json\n')
})
