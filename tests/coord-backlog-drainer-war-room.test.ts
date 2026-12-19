import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import type { TestContext } from 'node:test'
import {
  drainerPolicyPath,
  warRoomAdmission,
} from '../scripts/lib/coord-backlog-drainer-policy.mts'
import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import { readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'
import type { NodeRun } from './helpers/drainer-fixture.ts'
import { appendMainLandingEvent } from '../scripts/lib/main-landing-bus.mts'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'
import { drumStatePath } from '../scripts/lib/merge-train-drum.mts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const HOOK = join(ROOT, 'scripts/coord-postland-hook.mts')
const GB_KB = 1024 * 1024
const HEALTHY_PROBE = `echo "0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1"`
const at = '2026-12-01T00:00:00.000Z'
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: at,
  updatedAt: at,
  ...options,
})

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-war-room-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${HEALTHY_PROBE}\n`, { mode: 0o700 })
  const env = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
  }
  const backlog = join(dir, 'coord-backlog.jsonl')
  const drain = (...args: string[]) => runNode(t, [DRAINER, ...args], env)
  const events = (stdout: string) =>
    stdout
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>)
  const rows = (items: BacklogItem[]) =>
    writeFileAtomic(backlog, items.map(row => `${JSON.stringify(row)}\n`).join(''))
  const queue = (states: string[]) =>
    writeFileAtomic(
      queuePath(env),
      JSON.stringify({
        schema: 'kovo.merge-train-queue/v1',
        entries: states.map((state, n) => ({
          branch: `agents/q${n}`,
          state,
          enqueuedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          ...(state === 'in_flight' ? { claimedBy: process.pid, claimedAt: at } : {}),
        })),
      }),
    )
  return { dir, env, backlog, drain, events, rows, queue }
}

const MIXED = [
  item('side-p1'),
  item('side-slow', { track: 'slow-test' }),
  item('proof-gt-row', { track: 'proof-gt', priority: 'p2' }),
  item('p0-row', { priority: 'p0' }),
]

test('@coord-callable stays in lines 1-3 of the drainer and the post-land hook', () => {
  for (const path of ['scripts/coord-backlog-drainer.mts', 'scripts/coord-postland-hook.mts']) {
    const verdict = isCoordCallableScript(path, ROOT)
    assert.equal(verdict.ok, true, `${path}: ${JSON.stringify(verdict)}`)
  }
})

test('war-room admission: drum rows first, p0 rows and wave streams admitted, c60/qa/infra backfill, rest skipped', () => {
  const admission = warRoomAdmission(
    [
      ...MIXED,
      item('done-gt', { track: 'proof-gt', status: 'done' }),
      item('recall-p2', { track: 'recall', priority: 'p2' }),
      item('kernel-p1', { track: 'kernel-refactor' }),
      item('c60-p2', { track: 'c60', priority: 'p2' }),
      item('infra-interrupt', { track: 'infra', urgency: 'interrupt' }),
    ],
    ['wave-stream'],
  )
  assert.deepEqual([...admission.proofGt], ['proof-gt-row', 'recall-p2', 'kernel-p1'])
  assert.deepEqual([...admission.admitted].sort(), [
    'kernel-p1',
    'p0-row',
    'proof-gt-row',
    'recall-p2',
    'wave-stream',
  ])
  assert.deepEqual([...admission.backfill], ['side-p1', 'c60-p2'])
  assert.deepEqual(admission.skipped, ['side-slow'])
})

// Each real-CLI test owns its mkdtemp dir, HOME and state root, and --once --dry-run takes no lock.
describe('drainer war room CLI', { concurrency: true }, () => {
  test('real CLI: --mode / --pause / --resume / --status persist under the state root and wake the daemon', async t => {
    const { dir, env, drain } = fixture(t)
    // The fixture's state root is `dir`; unset, it is `$HOME/.config/kovo` (kovo-state-dir).
    const policyFile = join(dir, 'drainer-policy.json')
    assert.equal(drainerPolicyPath(env), policyFile)
    assert.equal(
      drainerPolicyPath({ HOME: dir }),
      join(dir, '.config', 'kovo', 'drainer-policy.json'),
    )
    const status = (r: NodeRun) => {
      assert.equal(r.code, 0, r.stderr)
      return JSON.parse(r.stdout) as { source: string; policy: Record<string, unknown> }
    }
    const initial = status(await drain('--status', '--json'))
    assert.equal(initial.source, 'default')
    assert.equal(initial.policy.mode, 'balanced')
    assert.equal(existsSync(policyFile), false)

    assert.equal(
      status(await drain('--mode', 'proof-gt-war-room', '--json')).policy.mode,
      'proof-gt-war-room',
    )
    assert.equal(JSON.parse(readFileSync(policyFile, 'utf8')).mode, 'proof-gt-war-room')
    assert.ok(
      existsSync(join(dir, 'drainer-wake.stamp')),
      'a policy change publishes the wake stamp',
    )

    const paused = status(await drain('--pause', '--json')).policy
    assert.deepEqual([paused.mode, paused.resumeMode], ['paused', 'proof-gt-war-room'])
    assert.equal(status(await drain('--pause', '--json')).policy.resumeMode, 'proof-gt-war-room')
    assert.equal(status(await drain('--resume', '--json')).policy.mode, 'proof-gt-war-room')
    const shown = status(await drain('--status', '--json'))
    assert.deepEqual(
      [shown.source, shown.policy.mode, shown.policy.maxMergeQueueDepth],
      ['file', 'proof-gt-war-room', 2],
    )

    const usageErrors = [
      ['--mode', 'bogus'],
      ['--pause', '--resume'],
      ['--pause', '--once'],
      ['--status', '--dry-run'],
    ]
    const usage = await Promise.all(usageErrors.map(args => drain(...args)))
    usageErrors.forEach((args, n) => assert.equal(usage[n]?.code, 2, args.join(' ')))
    // A policy file the drainer cannot read fails closed, never silently balanced.
    writeFileSync(policyFile, JSON.stringify({ ...shown.policy, maxMergeQueueDepth: 3 }))
    const bad = await drain('--status')
    assert.equal(bad.code, 1)
    assert.match(bad.stderr, /maxMergeQueueDepth must be <= 2/)
  })

  test('real CLI: the war room plans proof-gt first, then p0, and skips side tracks; balanced plans all', async t => {
    const { drain, events, rows, backlog } = fixture(t)
    rows(MIXED)
    assert.equal((await drain('--mode', 'proof-gt-war-room')).code, 0)
    const war = await drain('--once', '--dry-run', '--json')
    assert.equal(war.code, 0, war.stderr)
    const out = events(war.stdout)
    assert.deepEqual(out.find(e => e.status === 'war-room-skipped')?.skipped, ['side-slow'])
    const planned = out.filter(e => e.status === 'planned')
    // Proof-GT ring-fence (proof-gt-ringfence.mts): the live proof-gt + p0 streams of 3 coding slots leave
    // floor(0.3 x 3) = 0 background slots, so the qa backfill row waits; p0 rows are never capped.
    assert.deepEqual(
      planned.map(e => [e.lane, e.ids]),
      [
        ['proof-gt', ['proof-gt-row']],
        ['main', ['p0-row']],
      ],
    )
    assert.ok(
      readBacklog(backlog).every(row => row.status === 'open'),
      'a dry run claims nothing',
    )

    assert.equal((await drain('--mode', 'balanced')).code, 0)
    const balanced = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(
      balanced.some(e => e.status === 'war-room-skipped'),
      false,
    )
    const ids = balanced.filter(e => e.status === 'planned').flatMap(e => e.ids as string[])
    // Balanced: one pass of 4 slots under the ring-fence holds floor(0.3 x 4) = 1 background row.
    assert.deepEqual(ids.sort(), ['p0-row', 'proof-gt-row', 'side-p1'])
  })

  test('real CLI: the war room holds at maxMergeQueueDepth; paused plans nothing', async t => {
    const { drain, events, rows, queue } = fixture(t)
    rows(MIXED)
    queue(['queued', 'in_flight', 'landed'])
    assert.equal((await drain('--mode', 'proof-gt-war-room')).code, 0)
    const held = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.deepEqual(held, [
      { status: 'blocked', reason: 'merge-queue-depth', mergeQueueDepth: 2, maxMergeQueueDepth: 2 },
    ])
    queue(['queued', 'landed'])
    const open = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(open.filter(e => e.status === 'planned').length, 2) // backfill ring-fenced

    assert.equal((await drain('--pause')).code, 0)
    const paused = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(paused.length, 1)
    assert.deepEqual([paused[0]?.status, paused[0]?.reason], ['blocked', 'policy-paused'])
  })

  test('real CLI: value-stream-drum.json activeDrum rows plan in a drum lane before main; no drum plans as before', async t => {
    const { drain, events, rows, env } = fixture(t)
    rows([
      item('side-row', { track: 'c61' }),
      item('drum-row', { track: 'infra', priority: 'p2' }),
      item('drum-qa-row', { track: 'qa', priority: 'p2' }),
      item('drum-interrupt', { track: 'qa', urgency: 'interrupt' }),
    ])
    const before = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(
      before.find(e => e.status === 'drum'),
      undefined,
      'no DBR drum file: silent',
    )
    assert.ok(before.filter(e => e.status === 'planned').every(e => e.lane === 'main'))
    const drumFile = drumStatePath(env)
    mkdirSync(join(drumFile, '..'), { recursive: true })
    const doc = { version: 1, activeDrum: 'soundness_ci', updatedAt: at }
    writeFileAtomic(drumFile, JSON.stringify(doc))
    const out = events((await drain('--once', '--dry-run', '--json')).stdout)
    const drum = out.find(e => e.status === 'drum')
    assert.deepEqual(drum?.drum, {
      kind: 'active',
      stage: 'soundness_ci',
      tracks: ['soundness_ci', 'qa', 'infra', 'slow-test'],
    })
    assert.equal(drum?.drumPath, drumFile)
    assert.deepEqual(drum?.ids, ['drum-qa-row', 'drum-row'])
    const planned = out.filter(e => e.status === 'planned')
    assert.deepEqual(planned[0]?.lane, 'drum')
    assert.deepEqual((planned[0]?.ids as string[]).sort(), ['drum-qa-row', 'drum-row'])
    assert.ok(planned.slice(1).every(e => e.lane === 'main'))
    const mainIds = planned.slice(1).flatMap(e => e.ids as string[])
    assert.ok(
      !mainIds.includes('drum-row') && mainIds.includes('side-row'),
      JSON.stringify(planned),
    )
    // A drum id no funnel stage owns plans no drum lane (reported, never guessed past).
    writeFileAtomic(drumFile, JSON.stringify({ ...doc, activeDrum: 'not-a-stage' }))
    const unknown = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.deepEqual(unknown.find(e => e.status === 'drum')?.drum, {
      kind: 'none',
      reason: 'unknown_stage',
    })
    assert.ok(unknown.filter(e => e.status === 'planned').every(e => e.lane === 'main'))
  })

  test('real CLI: coord-postland-hook --register verifySlice routes a MERGED landing to verify-queue.jsonl', async t => {
    const { dir, env } = fixture(t)
    const events = join(dir, 'main-landings.jsonl')
    const backlogFile = join(dir, 'coord-backlog.jsonl')
    const hook = (...args: string[]) =>
      runNode(t, [HOOK, ...args, '--events', events, '--backlog-file', backlogFile], env)
    const spec = {
      stream: 'gt-stream',
      verifySlice: { apps: ['app-b', 'app-a'], caseId: 'case-1', requesterRoom: 'proof-gt' },
    }
    const reg = await hook('--register', JSON.stringify(spec))
    assert.equal(reg.code, 0, reg.stderr)
    const sha = 'd'.repeat(40)
    appendMainLandingEvent(
      {
        schemaVersion: 1,
        sha,
        branch: 'agents/gt-stream',
        stream: 'gt-stream',
        priority: 'normal',
        changedFiles: ['scripts/coord-postland-hook.mts'],
        touchesKernel: false,
        mergedAt: new Date().toISOString(),
      },
      events,
    )
    const once = await hook('--once', '--json')
    assert.equal(once.code, 0, once.stderr)
    const queueFile = join(dir, '.cache', 'kovo', 'verify-queue.jsonl')
    const jobs = readFileSync(queueFile, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(jobs.length, 1)
    const [job] = jobs
    // Foundry verify-queue-consumer.mjs: { id, sha, apps, foundrySha?, caseId?, requesterRoom, createdAt }.
    assert.ok(/^[a-zA-Z0-9._-]{1,128}$/.test(job.id), job.id)
    assert.deepEqual(
      [job.sha, job.apps, job.foundrySha, job.caseId, job.requesterRoom],
      [sha, ['app-a', 'app-b'], null, 'case-1', 'proof-gt'],
    )
    assert.ok(!Number.isNaN(Date.parse(job.createdAt)), job.createdAt)
    // Idempotent: a rerun after losing the cursor never enqueues the same slice twice.
    rmSync(join(dir, '.cache', 'kovo', 'postland-cursor.json'))
    assert.equal((await hook('--once')).code, 0)
    assert.equal(readFileSync(queueFile, 'utf8').trim().split('\n').length, 1)
  })
})
