/**
 * First enqueue to land (merge-train-first-enqueue.mts): a re-enqueue of a not-landed ticket keeps its
 * `firstEnqueuedAt` and appends one typed `requeues` row (cause from the previous ticket); a landed ticket starts
 * fresh. The real `enqueueBranch` / `markFailed` / `markLanded` write a temp queue file, then the real critpath CLI
 * and `merge-queue-daemon.mjs --status` report the branch from its FIRST enqueue (< 5 s, no network).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { markFailed, markLanded } from '../scripts/lib/merge-train-queue.mjs'
import { FLAKE_RETRY_REARM } from '../scripts/lib/merge-train-head-refusal.mts'
import {
  carryFirstEnqueue,
  firstEnqueueToLand,
  noteRefusedHead,
} from '../scripts/lib/merge-train-first-enqueue.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// enqueueBranch is not in merge-train-queue.d.mts: load the untyped surface.
const { enqueueBranch } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href
)) as Rec
const CRITPATH = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-critpath.mts')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const [SHA_A, SHA_B, SHA_C, MAIN] = ['a', 'b', 'c', 'e'].map(c => c.repeat(40))
const BRANCH = 'agents/first-e2l'

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
const env = (state: string) => {
  const e: Record<string, string | undefined> = { ...process.env, KOVO_GATE_STATE_DIR: state }
  delete e.KOVO_STATE_DIR
  return e
}
const ticketOf = (file: string): Rec =>
  JSON.parse(readFileSync(file, 'utf8')).entries.find((e: Rec) => e.branch === BRANCH)
const enqueue = (file: string, sha: string, extra: Rec = {}) =>
  enqueueBranch({ branch: BRANCH, sha, ...extra }, { file, ...extra.opts })

/** enqueue A an hour ago -> A fails its gate -> new head B enqueued -> B lands. */
function failThenLand() {
  const state = tmp('kovo-first-e2l-')
  const file = join(state, 'merge-train-queue.json')
  const firstAt = new Date(Date.now() - 3600_000).toISOString()
  assert.equal(enqueue(file, SHA_A, { opts: { now: () => firstAt } }).enqueued, true)
  assert.equal(markFailed(BRANCH, SHA_A, { file, status: 'GATE_FAILED', mainSha: MAIN }), true)
  assert.equal(enqueue(file, SHA_B).enqueued, true)
  assert.equal(markLanded(BRANCH, SHA_B, { file }), true)
  return { state, file, firstAt }
}

describe('first enqueue to land', () => {
  test('enqueue -> fail -> new head -> land: firstEnqueuedAt kept, one requeue row, critpath counts from the first enqueue', () => {
    const { state, file, firstAt } = failThenLand()
    const t = ticketOf(file)
    assert.equal(t.firstEnqueuedAt, firstAt)
    assert.notEqual(t.enqueuedAt, firstAt, 'the ticket enqueuedAt is the new head (ticket e2l)')
    assert.equal(t.requeues.length, 1)
    const [row] = t.requeues
    assert.deepEqual(
      { sha: row.sha, prevSha: row.prevSha, prevState: row.prevState, prevStatus: row.prevStatus },
      { sha: SHA_B, prevSha: SHA_A, prevState: 'failed', prevStatus: 'GATE_FAILED' },
    )
    assert.deepEqual(row.cause, { kind: 'gate_failure' })
    assert.equal(row.prevClaimedAt, null)
    assert.equal(typeof row.prevSettledAt, 'string')

    mkdirSync(join(state, 'merge-logs'))
    const r = spawnSync(process.execPath, [CRITPATH, '--state-dir', state, '--json'], {
      encoding: 'utf8',
      env: env(state),
    })
    assert.equal(
      r.status,
      2,
      'no LANDING_TIMING fixtures: CRITPATH_INCOMPLETE, report still printed',
    )
    const f = JSON.parse(r.stdout).firstEnqueueToLand
    assert.equal(f.landed, 1)
    assert.equal(f.excluded, 0)
    assert.equal(f.legacy, 0)
    assert.ok(
      f.e2l.p50 >= 3599 && f.e2l.p50 < 3700,
      `first e2l from the first enqueue: ${f.e2l.p50}`,
    )
    assert.ok(f.split.queuedSec >= 3599, 'A was never claimed: its hour counts as queued')
    assert.equal(f.requeuedBranches, 1)
    assert.deepEqual(f.causes, [{ cause: 'gate_failure', n: 1 }])
    assert.equal(f.worst[0].branch, BRANCH)

    const text = spawnSync(process.execPath, [CRITPATH, '--state-dir', state], {
      encoding: 'utf8',
      env: env(state),
    })
    assert.match(text.stdout, /^First enqueue to land over 1 landed branch\(es\)/m)
    assert.match(text.stdout, /^ {2}requeued=1 branch\(es\), 1 re-queue\(s\): gate_failure:1$/m)
    assert.match(
      text.stdout,
      new RegExp(`^  worst ${BRANCH} first_e2l=36\\d\\d(\\.\\d)?s .* causes=gate_failure$`, 'm'),
    )
  })

  test('merge-queue-daemon --status prints first_e2l_24h', () => {
    const { state } = failThenLand()
    const repo = tmp('kovo-first-e2l-repo-')
    const git = (...args: string[]) =>
      assert.equal(
        spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).status,
        0,
        args.join(' '),
      )
    git('init', '-q', '-b', 'main')
    git(
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@t.local',
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      'base',
    )
    const r = spawnSync(process.execPath, [DAEMON, '--status'], {
      cwd: repo,
      encoding: 'utf8',
      env: env(state),
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^ {2}first_e2l_24h p50=36\d\d(\.\d)?s p90=36\d\d(\.\d)?s requeued=1 landed=1 excluded=0$/m,
    )
  })

  test('a landed ticket re-enqueued at a new head starts fresh', () => {
    const { file, firstAt } = failThenLand()
    assert.equal(enqueue(file, SHA_C).enqueued, true)
    const t = ticketOf(file)
    assert.notEqual(t.firstEnqueuedAt, firstAt)
    assert.equal(t.firstEnqueuedAt, t.enqueuedAt)
    assert.deepEqual(t.requeues, [])
  })

  test('causes: conflict, flake re-arm of the same head, repair, operator, pre-enqueue refusal, new head', () => {
    const file = join(tmp('kovo-first-e2l-causes-'), 'merge-train-queue.json')
    enqueue(file, SHA_A)
    markFailed(BRANCH, SHA_A, { file, status: 'CONFLICT', mainSha: MAIN })
    enqueue(file, SHA_B)
    markFailed(BRANCH, SHA_B, { file, status: 'GATE_FAILED', mainSha: MAIN })
    assert.equal(enqueue(file, SHA_B, { rearm: FLAKE_RETRY_REARM }).enqueued, true)
    const t = ticketOf(file)
    assert.deepEqual(
      t.requeues.map((r: Rec) => [r.cause.kind, r.prevSha]),
      [
        ['conflict', SHA_A],
        ['flake', SHA_B],
      ],
    )

    const at = new Date().toISOString()
    const prev = { sha: SHA_A, state: 'failed', status: 'DROPPED', enqueuedAt: at, updatedAt: at }
    const req = { sha: SHA_B, at, flake: false, repair: false }
    const kind = (p: Rec, r = req) => carryFirstEnqueue(p as never, r).requeues[0].cause
    assert.deepEqual(kind(prev, { ...req, repair: true }), { kind: 'repair' })
    assert.deepEqual(kind({ ...prev, state: 'superseded' }), { kind: 'operator' })
    assert.deepEqual(kind({ ...prev, state: 'queued', status: null }), { kind: 'new_head' })
    const refused: Rec = { ...prev }
    noteRefusedHead(refused as never, SHA_C, at)
    assert.deepEqual(kind(refused), { kind: 'pre_enqueue_refusal', refusedSha: SHA_C })
    const landed: Rec = { ...prev, state: 'landed' }
    noteRefusedHead(landed as never, SHA_C, at)
    assert.equal(landed.refusedHead, undefined, 'a landed ticket records no refusal')
  })

  test('legacy tickets count from enqueuedAt; out-of-order stamps are excluded, never guessed', () => {
    const now = Date.now()
    const iso = (sec: number) => new Date(now - sec * 1000).toISOString()
    const s = firstEnqueueToLand(
      [
        {
          branch: 'agents/old',
          state: 'landed',
          enqueuedAt: iso(600),
          claimedAt: iso(500),
          updatedAt: iso(100),
        },
        {
          branch: 'agents/bad',
          state: 'landed',
          enqueuedAt: iso(100),
          claimedAt: iso(600),
          updatedAt: iso(50),
        },
        { branch: 'agents/live', state: 'queued', enqueuedAt: iso(100), updatedAt: iso(100) },
      ],
      now - 3600_000,
      now,
    )
    assert.deepEqual([s.landed, s.excluded, s.legacy], [2, 1, 1])
    assert.deepEqual(s.e2l, { p50: 500, p90: 500 })
    assert.deepEqual([s.split.queuedSec, s.split.gatingSec, s.split.failedWaitSec], [100, 400, 0])
  })
})
