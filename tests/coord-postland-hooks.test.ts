import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { appendMainLandingEvent } from '../scripts/lib/main-landing-bus.mts'
import {
  enqueueVerifyJob,
  parsePostLandSpec,
  PostLandSpecError,
  readVerifyQueue,
} from '../scripts/lib/postland-contract.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const HOOK = join(REPO, 'scripts', 'coord-postland-hook.mts')
const BACKLOG_CLI = join(REPO, 'scripts', 'coord-backlog.mts')
const scratch = mkdtempSync(join(tmpdir(), 'coord-postland-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const SHA_C = 'c'.repeat(40)
const SHA_D = 'd'.repeat(40)

interface Sandbox {
  readonly home: string
  readonly state: string
  readonly cache: string
  readonly events: string
  readonly backlog: string
}

function sandbox(): Sandbox {
  const home = mkdtempSync(join(scratch, 'home-'))
  const state = join(home, 'state')
  mkdirSync(state, { recursive: true })
  return {
    home,
    state,
    cache: join(home, '.cache', 'kovo'),
    events: join(state, 'main-landings.jsonl'),
    backlog: join(state, 'coord-backlog.jsonl'),
  }
}

function run(sb: Sandbox, script: string, args: readonly string[]) {
  const r = spawnSync(process.execPath, [script, ...args], {
    cwd: REPO,
    encoding: 'utf8',
    env: { ...process.env, HOME: sb.home, KOVO_STATE_DIR: sb.state },
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const hook = (sb: Sandbox, args: readonly string[]) =>
  run(sb, HOOK, [...args, '--events', sb.events, '--backlog-file', sb.backlog])

function land(sb: Sandbox, sha: string, stream: string): void {
  appendMainLandingEvent(
    {
      schemaVersion: 1,
      sha,
      branch: `agents/${stream}`,
      stream,
      priority: 'normal',
      changedFiles: ['scripts/coord-postland-hook.mts'],
      touchesKernel: false,
      mergedAt: new Date().toISOString(),
    },
    sb.events,
  )
}

const ledger = (sb: Sandbox) =>
  readFileSync(join(sb.cache, 'postland-events.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Record<string, unknown>)

describe('coord-postland-hook', () => {
  test('is @coord-callable', () => {
    const verdict = isCoordCallableScript('scripts/coord-postland-hook.mts', REPO)
    assert.equal(verdict.ok, true, JSON.stringify(verdict))
  })

  test('register -> MERGED landing -> backlog done + verify job + handoff group, idempotent', () => {
    const sb = sandbox()
    const add = run(sb, BACKLOG_CLI, [
      'add',
      '--file',
      sb.backlog,
      '--id',
      'pl-item-1',
      '--source',
      'coordinator',
      '--track',
      'infra',
      '--priority',
      'p2',
      '--urgency',
      'pull',
      '--files',
      'scripts/coord-postland-hook.mts',
      '--summary',
      'post-land hook fixture item',
    ])
    assert.equal(add.code, 0, add.stderr)

    const specA = {
      stream: 'pl-alpha',
      handoffGroup: 'grp-1',
      handoffGroupTotal: 2,
      backlogIds: ['pl-item-1'],
      replayCassettes: true,
      verifySlice: { apps: ['app-two', 'app-one'], caseId: 'case-7', note: 'slice' },
      notifyRoom: { to: 'foundry', kind: 'fyi', summary: 'alpha landed' },
    }
    const specB = { stream: 'pl-beta', handoffGroup: 'grp-1', handoffGroupTotal: 2 }
    for (const spec of [specA, specB]) {
      const r = hook(sb, ['--register', JSON.stringify(spec)])
      assert.equal(r.code, 0, r.stderr)
      assert.match(r.stdout, /POSTLAND_REGISTER registered/)
    }
    assert.match(hook(sb, ['--register', JSON.stringify(specB)]).stdout, /unchanged/)

    land(sb, SHA_A, 'pl-alpha')
    land(sb, SHA_C, 'pl-unrelated')

    const dry = hook(sb, ['--once', '--dry-run'])
    assert.equal(dry.code, 0, dry.stderr)
    assert.match(dry.stdout, /POSTLAND_WOULD_FIRE pl-alpha@a{40}/)
    assert.equal(existsSync(join(sb.cache, 'postland-events.jsonl')), false)

    const first = hook(sb, ['--once', '--json'])
    assert.equal(first.code, 0, first.stderr)
    const summary = JSON.parse(first.stdout)
    assert.equal(summary.scanned, 2)
    assert.equal(summary.landed.length, 1)
    assert.equal(summary.groupsCompleted.length, 0)
    const actions = summary.landed[0].actions
    assert.deepEqual(actions.backlog, { kind: 'done', ids: ['pl-item-1'] })
    assert.equal(actions.replay.kind, 'no_cassettes')
    assert.equal(actions.verify.kind, 'enqueued')
    assert.deepEqual(actions.notify, {
      kind: 'emitted',
      note: { to: 'foundry', kind: 'fyi', summary: 'alpha landed' },
    })

    const item = readBacklog(sb.backlog).find(i => i.id === 'pl-item-1')
    assert.equal(item?.status, 'done')
    assert.equal(item?.landedSha, SHA_A)
    const queue = readVerifyQueue(sb.cache)
    assert.equal(queue.length, 1)
    assert.deepEqual(queue[0]?.apps, ['app-one', 'app-two'])
    assert.equal(queue[0]?.sha, SHA_A)
    assert.equal(queue[0]?.caseId, 'case-7')

    land(sb, SHA_B, 'pl-beta')
    const second = hook(sb, ['--once', '--json'])
    assert.equal(second.code, 0, second.stderr)
    const s2 = JSON.parse(second.stdout)
    assert.equal(s2.scanned, 1)
    assert.equal(s2.groupsCompleted.length, 1)
    assert.equal(s2.groupsCompleted[0].group, 'grp-1')

    // Re-run after losing the cursor: every landing is rescanned, the ledger dedups every action.
    rmSync(join(sb.cache, 'postland-cursor.json'))
    const third = hook(sb, ['--once', '--json'])
    assert.equal(third.code, 0, third.stderr)
    const s3 = JSON.parse(third.stdout)
    assert.equal(s3.cursor, 'none')
    assert.equal(s3.landed.length, 0)
    assert.equal(s3.groupsCompleted.length, 0)
    assert.equal(s3.alreadyProcessed.length, 2)
    assert.equal(readVerifyQueue(sb.cache).length, 1)
    const records = ledger(sb)
    assert.equal(records.filter(r => r.kind === 'handoffGroupComplete').length, 1)
    assert.equal(records.filter(r => r.kind === 'landed').length, 2)

    const st = hook(sb, ['--status', '--json'])
    assert.equal(st.code, 0, st.stderr)
    const status = JSON.parse(st.stdout)
    assert.equal(status.pendingLandings, 0)
    assert.deepEqual(status.handoffGroups, [
      { group: 'grp-1', total: 2, landed: ['pl-alpha', 'pl-beta'], complete: true },
    ])
  })

  test('an action failure holds the cursor and exits 1; a fixed spec then lands', () => {
    const sb = sandbox()
    const bad = { stream: 'pl-gamma', backlogIds: ['missing-id'] }
    assert.equal(hook(sb, ['--register', JSON.stringify(bad)]).code, 0)
    land(sb, SHA_A, 'pl-gamma')
    const r = hook(sb, ['--once'])
    assert.equal(r.code, 1)
    assert.match(r.stderr, /cursor held: pl-gamma@a{40}: backlog: .*missing-id/)
    assert.equal(existsSync(join(sb.cache, 'postland-cursor.json')), false)

    const fixed = {
      stream: 'pl-gamma',
      notifyRoom: { to: 'qa', kind: 'action', summary: 'gamma' },
    }
    assert.match(hook(sb, ['--register', JSON.stringify(fixed)]).stdout, /replaced/)
    const ok = hook(sb, ['--once'])
    assert.equal(ok.code, 0, ok.stderr)
    assert.match(ok.stdout, /POSTLAND_LANDED .*"stream":"pl-gamma"/)
  })

  test('replayCassettes runs the real proof-gt-replay: fpP0 + delta vs the previous report', () => {
    const sb = sandbox()
    const cassettes = join(sb.home, 'latest.jsonl')
    writeFileSync(cassettes, '')
    const spec = { stream: 'pl-replay', replayCassettes: true }
    assert.equal(hook(sb, ['--register', JSON.stringify(spec)]).code, 0)
    land(sb, SHA_A, 'pl-replay')
    const first = hook(sb, ['--once', '--json', '--cassettes', cassettes])
    assert.equal(first.code, 0, first.stderr)
    const r1 = JSON.parse(first.stdout).landed[0].actions.replay
    assert.equal(r1.kind, 'ran')
    assert.equal(r1.fpP0, 0)
    assert.equal(r1.delta, null)
    land(sb, SHA_B, 'pl-replay')
    const second = hook(sb, ['--once', '--json', '--cassettes', cassettes])
    assert.equal(second.code, 0, second.stderr)
    const r2 = JSON.parse(second.stdout).landed[0].actions.replay
    assert.deepEqual(r2.delta, { newlyUnlocked: 0, regressed: 0, newFpDecoys: 0 })

    // A pre-upgrade (other-schema) last.json is retired instead of wedging every later replay at exit 2.
    const last = join(sb.cache, 'postland-replay', 'last.json')
    writeFileSync(last, JSON.stringify({ schema: 'proof_gt_replay_report_v1', cases: [] }))
    land(sb, SHA_D, 'pl-replay')
    const third = hook(sb, ['--once', '--json', '--cassettes', cassettes])
    assert.equal(third.code, 0, third.stderr)
    assert.match(third.stderr, /retiring replay baseline/)
    assert.equal(JSON.parse(third.stdout).landed[0].actions.replay.delta, null)
    assert.equal(JSON.parse(readFileSync(last, 'utf8')).schema, 'proof_gt_replay_report_v2')

    writeFileSync(cassettes, '{not json\n')
    land(sb, SHA_C, 'pl-replay')
    const bad = hook(sb, ['--once', '--cassettes', cassettes])
    assert.equal(bad.code, 1)
    assert.match(bad.stderr, /replay: proof-gt-replay: exited 2 without a verdict/)
  })

  test('malformed specs fail closed (exit 2, nothing written)', () => {
    const sb = sandbox()
    const cases: readonly unknown[] = [
      { stream: 'x' },
      { stream: 'x', handoffGroup: 'g' },
      { stream: 'x', handoffGroupTotal: 2 },
      { stream: 'x', backlogIds: [] },
      { stream: 'x', verifySlice: { apps: [] } },
      { stream: 'x', verifySlice: { apps: ['a'], foundrySha: 'not-a-sha' } },
      { stream: 'x', notifyRoom: { to: 'r', kind: 'shout', summary: 's' } },
      { stream: 'x', replayCassettes: true, extra: 1 },
      { stream: '', replayCassettes: true },
    ]
    for (const spec of cases) {
      assert.throws(() => parsePostLandSpec(spec), PostLandSpecError, JSON.stringify(spec))
      const r = hook(sb, ['--register', JSON.stringify(spec)])
      assert.equal(r.code, 2, `${JSON.stringify(spec)}: ${r.stderr}`)
    }
    assert.equal(hook(sb, ['--register', '{not json']).code, 2)
    assert.equal(hook(sb, ['--once', '--status']).code, 2)
    assert.equal(existsSync(join(sb.cache, 'postland-specs.jsonl')), false)
  })

  test('verify queue dedups by (sha, apps, caseId) and rejects a corrupted queue', () => {
    const sb = sandbox()
    const job = {
      sha: SHA_A,
      stream: 's',
      apps: ['b', 'a'],
      foundrySha: null,
      caseId: null,
      requesterRoom: null,
      note: null,
    }
    assert.equal(enqueueVerifyJob(job, sb.cache).kind, 'enqueued')
    assert.equal(
      enqueueVerifyJob({ ...job, apps: ['a', 'b'], note: 'x' }, sb.cache).kind,
      'duplicate',
    )
    assert.equal(enqueueVerifyJob({ ...job, caseId: 'c1' }, sb.cache).kind, 'enqueued')
    assert.equal(readVerifyQueue(sb.cache).length, 2)
    writeFileSync(join(sb.cache, 'verify-queue.jsonl'), '{"schema":"bogus"}\n')
    assert.throws(() => enqueueVerifyJob(job, sb.cache), /kovo_verify_job_v2/)
  })
})
