/**
 * `merge-queue-daemon.mjs --status` silent-failure categories (NO-SILENT-FAIL-2): each category is empty on a clean
 * fixture and populated on its failure fixture, missing ledgers are tolerated, and the text output prints one line
 * per non-empty category. Unit cases inject the process table / git / claim probes; one real-process case spawns
 * the actual daemon against a temp repo + temp state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  collectSilentFailures,
  DISPATCH_REJECTIONS_FILE,
  LONGEST_EXPECTED_BATCH_MS,
  silentFailureLines,
  type ConsumerProcessRow,
  type QueueEntryView,
  type SilentFailureDeps,
} from '../scripts/lib/merge-queue-silent-failures.mts'
import type { ProcessRow } from '../scripts/lib/merge-train-dispatch-owners.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const NOW = Date.parse('2026-12-10T12:00:00Z')
const iso = (agoMs: number) => new Date(NOW - agoMs).toISOString()
const SHA = 'a'.repeat(40)

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'mq-silent-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function deps(stateDir: string, over: Partial<SilentFailureDeps> = {}): SilentFailureDeps {
  return {
    stateDir,
    repo: '/nonexistent',
    base: 'main',
    entries: [],
    queueLock: { held: false, ownerPid: null },
    nowMs: NOW,
    git: args => {
      if (args[0] === 'rev-list') return { ok: true, out: '0', err: '' }
      return { ok: true, out: '', err: '' }
    },
    consumerTable: () => [],
    dispatchTable: () => [],
    claimHeld: () => false,
    ...over,
  }
}

const entry = (e: Partial<QueueEntryView> & { branch: string }): QueueEntryView => ({
  sha: SHA,
  state: 'failed',
  status: 'GATE_FAILED',
  reason: '',
  updatedAt: iso(60_000),
  ...e,
})

describe('merge-queue --status silent failures', () => {
  test('clean fixture: every category empty, missing ledger files tolerated, no text lines', t => {
    const s = collectSilentFailures(deps(tempDir(t)))
    assert.equal(s.silentFailureCount, 0)
    for (const k of [
      'dispatchRejections',
      'unownedFailed',
      'unpushedMain',
      'postMergeReviewGaps',
      'strayConsumers',
    ] as const)
      assert.deepEqual(s[k], [], k)
    assert.deepEqual(silentFailureLines(s), [])
  })

  test('dispatchRejections: last 24h only, newest first; torn lines counted', t => {
    const dir = tempDir(t)
    const rows = [
      { ts: iso(3_600_000), stream: 'older', reason: 'brief_lint' },
      { ts: iso(25 * 3_600_000), stream: 'stale', reason: 'brief_lint' },
      { ts: iso(60_000), stream: 'newest', reason: 'heal_lint' },
    ]
    writeFileSync(
      join(dir, DISPATCH_REJECTIONS_FILE),
      `${rows.map(r => JSON.stringify(r)).join('\n')}\n{torn\n`,
    )
    const s = collectSilentFailures(deps(dir))
    assert.deepEqual(
      s.dispatchRejections.map(r => r.record.stream),
      ['newest', 'older'],
    )
    assert.equal(s.dispatchRejectionsMalformed, 1)
    assert.equal(s.silentFailureCount, 3)
  })

  test('unownedFailed: unowned failures only; parked, claimed, dispatch-owned and repair-targeted excluded', t => {
    const dir = tempDir(t)
    const entries = [
      entry({ branch: 'agents/orphan', stream: 'orphan', updatedAt: iso(2 * 3_600_000) }),
      entry({ branch: 'agents/kern', stream: 'kern', status: 'BLOCKED_KERNEL_REVIEW' }),
      entry({ branch: 'agents/dropped', stream: 'dropped', status: 'DROPPED' }),
      entry({ branch: 'agents/held', stream: 'held', status: 'HELD_DECISION' }),
      entry({ branch: 'agents/claimed', stream: 'claimed' }),
      entry({ branch: 'agents/dispatched', stream: 'dispatched', status: 'CONFLICT_DEFERRED' }),
      entry({ branch: 'agents/repairing', stream: 'repairing' }),
      entry({ branch: 'agents/landed', stream: 'landed', state: 'landed', status: 'MERGED' }),
    ]
    const dispatchTable = (): ProcessRow[] => [
      {
        pid: 4242,
        ppid: 1,
        argv: ['node', '/x/scripts/kovo-dispatch.mjs', '--stream', 'dispatched'],
        cwd: dir,
      },
      // A failed ticket stays owned only while its dispatcher has live work for it (here: its worker).
      {
        pid: 5242,
        ppid: 4242,
        argv: ['bash', '-c', "exec node x worker-exec --stream 'dispatched'"],
        cwd: dir,
      },
      // A live repair of a ticket's branch under another stream name owns it, exactly as in the orphan sweep.
      {
        pid: 4243,
        ppid: 1,
        argv: [
          'node',
          '/x/scripts/kovo-dispatch.mjs',
          '--stream',
          'fix-x',
          '--target-branch',
          'agents/repairing',
        ],
        cwd: dir,
      },
      {
        pid: 5243,
        ppid: 4243,
        argv: ['node', 'kovo-dispatch.mjs', 'worker-exec', '--stream', 'fix-x'],
        cwd: dir,
      },
    ]
    const claimHeld = (s: string) => s === 'claimed'
    const review = {
      kind: 'review_started',
      reviewId: 'r',
      base: SHA,
      head: SHA,
      landed: ['agents/landed'],
      ts: iso(0),
    }
    writeFileSync(join(dir, 'post-merge-reviews.jsonl'), `${JSON.stringify(review)}\n`)
    const s = collectSilentFailures(deps(dir, { entries, dispatchTable, claimHeld }))
    assert.deepEqual(
      s.unownedFailed.map(e => e.branch),
      ['agents/orphan', 'agents/kern'],
    )
    assert.equal(s.unownedFailed[0].ageMs, 2 * 3_600_000)
    assert.equal(s.silentFailureCount, 2)
  })

  test('unpushedMain: flagged only when ahead > 0 and no consumer holds the queue lock', t => {
    const dir = tempDir(t)
    const git = (args: readonly string[]) =>
      args[0] === 'rev-list' ? { ok: true, out: '3', err: '' } : { ok: true, out: '', err: '' }
    const idle = collectSilentFailures(deps(dir, { git }))
    assert.deepEqual(idle.unpushedMain, [
      { base: 'main', ahead: 3, consumerRunning: false, fetchError: null },
    ])
    const busy = collectSilentFailures(deps(dir, { git, queueLock: { held: true, ownerPid: 7 } }))
    assert.deepEqual(busy.unpushedMain, [])
    const noUpstream = (args: readonly string[]) => ({
      ok: args[0] !== 'rev-parse',
      out: '3',
      err: '',
    })
    assert.deepEqual(collectSilentFailures(deps(dir, { git: noUpstream })).unpushedMain, [])
  })

  test('postMergeReviewGaps: recent landed entries with no review event; skip records cover', t => {
    const dir = tempDir(t)
    const entries = [
      entry({ branch: 'agents/reviewed', state: 'landed', status: 'MERGED' }),
      entry({ branch: 'agents/skipped', state: 'landed', status: 'MERGED' }),
      entry({ branch: 'agents/gap', state: 'landed', status: 'MERGED' }),
      entry({
        branch: 'agents/old',
        state: 'landed',
        status: 'MERGED',
        updatedAt: iso(48 * 3_600_000),
      }),
    ]
    const recs = [
      {
        kind: 'review_started',
        reviewId: 'r1',
        base: SHA,
        head: SHA,
        landed: ['agents/reviewed'],
        ts: iso(0),
      },
      {
        kind: 'review_skipped',
        reviewId: 'r2',
        base: SHA,
        head: SHA,
        landed: ['agents/skipped'],
        reason: 'premerge_notes',
        ts: iso(0),
      },
      { kind: 'p0_claimed', id: 'p0-1', stream: 'fix-p0-1', pid: 123, reclaim: false, ts: iso(0) },
      // The speculative `skipped` alias is not a coverage record: agents/gap stays a gap.
      { kind: 'skipped', landed: ['agents/gap'], ts: iso(0) },
    ]
    writeFileSync(
      join(dir, 'post-merge-reviews.jsonl'),
      recs.map(r => `${JSON.stringify(r)}\n`).join(''),
    )
    const s = collectSilentFailures(deps(dir, { entries }))
    assert.deepEqual(
      s.postMergeReviewGaps.map(g => g.branch),
      ['agents/gap'],
    )
    assert.equal(s.postMergeLedgerMalformed, 0)
    writeFileSync(
      join(dir, 'post-merge-reviews.jsonl'),
      `${JSON.stringify({ kind: 'review_skipped', reviewId: 'r3', ts: iso(0) })}\n`,
    )
    const torn = collectSilentFailures(deps(dir, { entries }))
    assert.equal(torn.postMergeLedgerMalformed, 1)
    assert.equal(torn.postMergeReviewGaps.length, 3)
  })

  test('strayConsumers: parent not the lock owner, or orphaned past the longest batch', t => {
    const dir = tempDir(t)
    const consume = '/usr/bin/node /r/scripts/lib/merge-train-queue.mjs consume --base main'
    const table = (): ConsumerProcessRow[] => [
      { pid: 10, ppid: 7, ageMs: 60_000, args: consume },
      { pid: 11, ppid: 1, ageMs: LONGEST_EXPECTED_BATCH_MS + 1, args: consume },
      { pid: 12, ppid: 99, ageMs: 60_000, args: consume },
      {
        pid: 13,
        ppid: 99,
        ageMs: 60_000,
        args: '/usr/bin/node /r/scripts/lib/merge-train-queue.mjs status',
      },
    ]
    const owned = collectSilentFailures(
      deps(dir, { consumerTable: table, queueLock: { held: true, ownerPid: 7 } }),
    )
    assert.deepEqual(
      owned.strayConsumers.map(c => [c.pid, c.why]),
      [
        [11, 'orphaned_past_longest_batch'],
        [12, 'parent_not_lock_owner'],
      ],
    )
    const free = collectSilentFailures(deps(dir, { consumerTable: table }))
    assert.deepEqual(
      free.strayConsumers.map(c => c.pid),
      [10, 11, 12],
    )
  })

  test('text output: one SILENT line per non-empty category', t => {
    const dir = tempDir(t)
    writeFileSync(
      join(dir, DISPATCH_REJECTIONS_FILE),
      `${JSON.stringify({ ts: iso(0), stream: 's', reason: 'lint' })}\n`,
    )
    const s = collectSilentFailures(
      deps(dir, {
        entries: [
          entry({ branch: 'agents/o' }),
          entry({ branch: 'agents/l', state: 'landed', status: 'MERGED' }),
        ],
        git: args => ({ ok: true, out: args[0] === 'rev-list' ? '2' : '', err: '' }),
        consumerTable: () => [
          { pid: 5, ppid: 1, ageMs: 1, args: 'node merge-train-queue.mjs consume' },
        ],
      }),
    )
    const lines = silentFailureLines(s)
    assert.equal(lines.length, 5, lines.join('\n'))
    for (const cat of [
      'dispatch_rejections',
      'unowned_failed',
      'unpushed_main',
      'post_merge_review_gaps',
      'stray_consumers',
    ])
      assert.equal(lines.filter(l => l.includes(`SILENT ${cat}`)).length, 1, cat)
    assert.equal(s.silentFailureCount, 5)
  })

  test('real process: daemon --status reports fixture failures in JSON and text', t => {
    const root = tempDir(t)
    const state = join(root, 'state')
    const repo = join(root, 'repo')
    const origin = join(root, 'origin.git')
    mkdirSync(state)
    const g = (cwd: string, ...args: string[]) => {
      const r = spawnSync(
        'git',
        ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', ...args],
        { encoding: 'utf8' },
      )
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    g(root, 'init', '-q', '--bare', '-b', 'main', origin)
    g(root, 'init', '-q', '-b', 'main', repo)
    g(repo, 'commit', '-q', '--allow-empty', '-m', 'base')
    g(repo, 'remote', 'add', 'origin', origin)
    g(repo, 'push', '-q', 'origin', 'main')
    g(repo, 'commit', '-q', '--allow-empty', '-m', 'unpushed local merge')
    const now = Date.now()
    const stream = `silent-fixture-${process.pid}-${now}`
    const queue = {
      schema: 'kovo.merge-train-queue/v1',
      entries: [
        entry({
          branch: `agents/${stream}`,
          stream,
          updatedAt: new Date(now - 60_000).toISOString(),
        }),
        entry({
          branch: `agents/${stream}-landed`,
          stream: `${stream}-landed`,
          state: 'landed',
          status: 'MERGED',
          updatedAt: new Date(now).toISOString(),
        }),
      ],
    }
    writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(queue))
    writeFileSync(
      join(state, DISPATCH_REJECTIONS_FILE),
      `${JSON.stringify({ ts: new Date(now).toISOString(), stream, reason: 'brief_lint' })}\n`,
    )
    const env = { ...process.env, KOVO_GATE_STATE_DIR: state, KOVO_STATE_DIR: state }
    const run = (...extra: string[]) =>
      spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo, ...extra], {
        encoding: 'utf8',
        env,
        timeout: 20_000,
      })
    const json = run('--json')
    assert.equal(json.status, 0, json.stderr)
    const s = JSON.parse(json.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.equal(s.schema, 'kovo.merge-queue.status/v2')
    assert.deepEqual(
      s.dispatchRejections.map((r: { record: { stream: string } }) => r.record.stream),
      [stream],
    )
    assert.deepEqual(
      s.unownedFailed.map((e: { stream: string }) => e.stream),
      [stream],
    )
    assert.deepEqual(
      s.unpushedMain.map((u: { ahead: number }) => u.ahead),
      [1],
    )
    assert.deepEqual(
      s.postMergeReviewGaps.map((x: { branch: string }) => x.branch),
      [`agents/${stream}-landed`],
    )
    assert.ok(s.silentFailureCount >= 4)
    const text = run()
    assert.equal(text.status, 0, text.stderr)
    for (const cat of [
      'dispatch_rejections',
      'unowned_failed',
      'unpushed_main',
      'post_merge_review_gaps',
    ])
      assert.equal(
        text.stdout.split('\n').filter(l => l.includes(`SILENT ${cat}`)).length,
        1,
        `${cat}\n${text.stdout}`,
      )
  })
})
