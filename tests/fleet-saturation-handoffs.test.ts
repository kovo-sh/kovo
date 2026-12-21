import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { fleetHandoffs } from '../scripts/lib/fleet-saturation-handoffs.mts'
import type { RoomAlert } from '../scripts/lib/fleet-saturation-alerts.mts'
import { formatPinoMsg } from '../scripts/lib/pino-msg.mts'
import { fleetCheck, probeLine } from './helpers/fleet-check-deps.ts'

const WORKERS = ['kovo-worker-1', 'kovo-worker-2']
const GIT_ID = ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid']

/** A throwaway state dir + repo (`main` == `origin/main`): `openBacklog` open rows, no admitted coding work. */
function fixture(t: TestContext, openBacklog: number) {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-handoffs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), JSON.stringify(value))
  }
  json(
    'compute-pool.json',
    WORKERS.map(name => ({ name, reserveCoresRatio: 0, reserveRamGb: 0, disabled: false })),
  )
  json('pool-leases.json', { version: 2, leases: [] })
  json('merge-train-queue.json', { schema: 'kovo.merge-train-queue/v1', entries: [] })
  const dagRun = { version: 1, runId: 'live', pid: process.pid, owner: null, repo: dir }
  json('dag-runs/live/meta.json', { ...dagRun, closed: false, appendDeadlineTs: null, nodes: [] })
  json('recall-funnel-latest.json', { generatedAt: new Date().toISOString() })
  const row = (i: number) =>
    JSON.stringify({
      id: `open-${i}`,
      status: 'open',
      source: 'fixture',
      track: 'ops',
      priority: 'p2',
      urgency: 'pull',
      files: ['scripts/example.mts'],
      summary: 'Maintain the fixture',
      createdAt: '2026-12-13T00:00:00Z',
      updatedAt: '2026-12-13T00:00:00Z',
    })
  writeFileSync(
    join(dir, 'coord-backlog.jsonl'),
    Array.from({ length: openBacklog }, (_, i) => row(i)).join('\n'),
  )

  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (args: string[], env: Record<string, string> = {}) => {
    const r = spawnSync('git', ['-C', repo, ...GIT_ID, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  git(['commit', '-q', '--allow-empty', '-m', 'base'])
  git(['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  /** An `agents/<stream>` branch ahead of main whose tip commit is `ageMin` minutes old. */
  const branch = (stream: string, ageMin: number) => {
    const date = `@${Math.floor(Date.now() / 1000) - ageMin * 60} +0000`
    const env = { GIT_COMMITTER_DATE: date, GIT_AUTHOR_DATE: date }
    const sha = git(
      ['commit-tree', git(['rev-parse', 'main^{tree}']), '-p', 'main', '-m', stream],
      env,
    )
    git(['update-ref', `refs/heads/agents/${stream}`, sha])
  }

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')),
  )
  const check = fleetCheck(
    {
      ...env,
      KOVO_STATE_DIR: dir,
      KOVO_GATE_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_OFF: '1',
    },
    Object.fromEntries(WORKERS.map(name => [name, probeLine(60)])),
  )
  return {
    branch,
    run: (...args: string[]) => check.run('--repo', repo, ...args),
    runCli: (...args: string[]) => check.runCli('--repo', repo, ...args),
  }
}

const RETIRED = /@\w[\w-]* should /

test('real CLI: an UNDERUTILIZED tick hands off to the coordinator as a pino-msg block, never a bare @ line', t => {
  const { runCli } = fixture(t, 3)
  const pending = runCli('--markdown')
  assert.equal(pending.status, 0, pending.stderr)
  assert.match(pending.stdout, /^\*\*WORK_CONSERVING\*\*: violation_pending for 1 tick/)
  assert.doesNotMatch(pending.stdout, /<pino-msg|@coordinator should/)

  const violation = runCli('--markdown')
  assert.equal(violation.status, 0, violation.stderr)
  const [prose, block] = violation.stdout.trimEnd().split('\n\n')
  assert.match(prose!, /^\*\*UNDERUTILIZED\*\*: violation for 2 tick\(s\)/)
  assert.doesNotMatch(violation.stdout, RETIRED)
  assert.equal(
    block,
    [
      '<pino-msg to="coordinator" kind="task">',
      'Dispatch ready backlog to idle nodes',
      '**Why:** UNDERUTILIZED: 3 open backlog item(s), no coding work admitted.',
      '**Idle nodes:** `kovo-worker-1`, `kovo-worker-2`',
      '</pino-msg>',
    ].join('\n'),
  )
})

test('an un-enqueued branch hands off once; the cooldown-suppressed repeat carries no block', async t => {
  const { branch, run } = fixture(t, 0)
  branch('idle-stream', 30)
  const first = await run('--markdown', '--exit-nonzero-on-underutilized')
  assert.equal(first.status, 10, first.stderr)
  assert.doesNotMatch(first.stdout, RETIRED)
  assert.match(
    first.stdout,
    /\n\n<pino-msg to="coordinator" kind="task">\nEnqueue or drop idle clean branches\n.*\n\*\*Branches:\*\* `agents\/idle-stream` \(30 min\)\n<\/pino-msg>\n$/,
  )
  const json = await run('--json')
  assert.equal(json.status, 0, json.stderr)
  assert.deepEqual(
    JSON.parse(json.stdout).handoffs.map((h: { title: string }) => h.title),
    ['Enqueue or drop idle clean branches'],
  )

  const repeat = await run('--markdown', '--exit-nonzero-on-underutilized')
  assert.equal(repeat.status, 0, repeat.stderr)
  assert.match(repeat.stdout, /Suppressed for @coordinator \(cooldown_dedup/)
  assert.doesNotMatch(repeat.stdout, /<pino-msg/)
})

test('recall alarms go to their owning room; steady state emits no handoff', () => {
  const alerts: RoomAlert[] = [
    { kind: 'alert', room: '@coordinator', anomalies: ['RECALL_MERGE_STALL'], signature: 'a' },
    { kind: 'alert', room: '@foundry-warm-farm-ops', anomalies: ['CANARY_STALE'], signature: 'b' },
  ]
  const handoffs = fleetHandoffs({
    underutilized: null,
    alarms: [
      {
        kind: 'RECALL_MERGE_STALL',
        outstanding: 2,
        stalledSince: '2026-12-01T00:00:00.000Z',
        hours: 7,
      },
      { kind: 'CANARY_STALE', scoredAt: null, mainHeadAt: '2026-12-02T00:00:00.000Z', hours: null },
    ],
    unenqueuedCleanBranches: [],
    alerts,
  })
  assert.deepEqual(
    handoffs.map(h => [h.to, h.kind, h.title]),
    [
      ['coordinator', 'task', 'Dispatch open P0 recall rows'],
      ['foundry-warm-farm-ops', 'task', 'Re-score Canary-10 on current main'],
    ],
  )
  for (const h of handoffs) assert.match(formatPinoMsg(h), /^<pino-msg to="[a-z-]+" kind="task">\n/)
  assert.deepEqual(
    fleetHandoffs({ underutilized: null, alarms: [], unenqueuedCleanBranches: [], alerts: [] }),
    [],
  )
})

test('formatPinoMsg refuses blocks Pino would drop', () => {
  const ok = { to: 'coordinator', kind: 'task', title: 'Do the thing', body: [] } as const
  assert.equal(
    formatPinoMsg(ok),
    '<pino-msg to="coordinator" kind="task">\nDo the thing\n</pino-msg>',
  )
  assert.throws(() => formatPinoMsg({ ...ok, to: '@coordinator' }), /invalid room handle/)
  assert.throws(() => formatPinoMsg({ ...ok, title: ' ' }), /one non-empty line/)
  assert.throws(() => formatPinoMsg({ ...ok, title: 'two\nlines' }), /one non-empty line/)
  assert.throws(() => formatPinoMsg({ ...ok, body: ['</pino-msg>'] }), /nested pino-msg/)
})
