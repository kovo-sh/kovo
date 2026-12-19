/**
 * `DECISION: REVIEW-LIMIT-2`: verify-flip-gates.sh no longer fails on open post-merge reviews (they block release cuts
 * only), so no landing path may keep a second, stale review hold keyed on it (pmr-f5d8178a8e53):
 *   - an open post-merge P0 never leaves a queued `agents/c*-cutover` ticket unclaimed (real queue, real ledger);
 *   - the real `merge-queue-daemon --status` process reports no open-P0 wait for it;
 *   - the flip gate itself never invokes the post-merge / kernel review checkers;
 *   - the retired hold module stays deleted.
 * Hermetic: temp state dir, queue file and git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const FLIP_GATES = join(ROOT, 'scripts', 'verify-flip-gates.sh')
type Entry = { branch: string; state: string; attempts: number }
const q = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)) as {
  enqueueBranch(t: Record<string, unknown>, o: { file: string }): Entry
  dequeueReadyBatch(o: Record<string, unknown>): Entry[]
  claimableCount(file: string): number
}

const P0 = 'pmr-0123456789ab'
const CUTOVER = 'agents/c64-w2-legacy-cutover'
const SHA = 'a'.repeat(40)
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)

function stateWithOpenP0(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flip-review-no-hold-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { ...HERMETIC, KOVO_GATE_STATE_DIR: dir, KOVO_STATE_DIR: dir }
  ledger.appendLedger(ledger.ledgerPath(dir), [
    {
      kind: 'finding',
      id: P0,
      reviewId: 'r1',
      severity: 'P0',
      ruleId: 'R1',
      file: 'scripts/x.mjs',
      line: 1,
      edge: null,
      proof: 'p',
      branch: 'agents/feat-x',
      blame: '',
      landed: ['agents/feat-x'],
      base: SHA,
      head: SHA,
      status: 'open',
      ts: new Date().toISOString(),
    },
  ])
  const queueFile = join(dir, 'merge-train-queue.json')
  q.enqueueBranch({ branch: CUTOVER, sha: SHA }, { file: queueFile })
  return { dir, env, queueFile }
}

test('an open post-merge P0 never holds a queued cutover ticket at claim time', t => {
  const s = stateWithOpenP0(t)
  const prev = { gate: process.env.KOVO_GATE_STATE_DIR, state: process.env.KOVO_STATE_DIR }
  process.env.KOVO_GATE_STATE_DIR = s.dir
  process.env.KOVO_STATE_DIR = s.dir
  t.after(() => {
    for (const [k, v] of [
      ['KOVO_GATE_STATE_DIR', prev.gate],
      ['KOVO_STATE_DIR', prev.state],
    ] as const)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
  assert.equal(
    ledger
      .foldLedger(ledger.readLedger(ledger.ledgerPath(s.dir)).records)
      .findings.some(ledger.isOpenP0),
    true,
  )
  assert.equal(q.claimableCount(s.queueFile), 1, 'the cutover ticket wakes a consumer')
  const claimed = q.dequeueReadyBatch({ file: s.queueFile, env: s.env })
  assert.deepEqual(
    claimed.map(e => [e.branch, e.state, e.attempts]),
    [[CUTOVER, 'in_flight', 1]],
  )
})

test('real merge-queue-daemon --status reports no open-P0 landing wait', t => {
  const s = stateWithOpenP0(t)
  const repo = mkdtempSync(join(tmpdir(), 'kovo-flip-review-no-hold-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      env: {
        ...HERMETIC,
        GIT_AUTHOR_NAME: 't',
        GIT_AUTHOR_EMAIL: 't@t',
        GIT_COMMITTER_NAME: 't',
        GIT_COMMITTER_EMAIL: 't@t',
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_CONFIG_NOSYSTEM: '1',
      },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const run = (args: string[]) =>
    spawnSync(process.execPath, [DAEMON, '--status', ...args, '--repo', repo], {
      cwd: repo,
      encoding: 'utf8',
      env: s.env,
      timeout: 15_000,
    })
  const json = run(['--json'])
  assert.equal(json.status, 0, json.stderr)
  assert.equal('waitingOpenP0' in JSON.parse(json.stdout), false)
  const text = run([])
  assert.equal(text.status, 0, text.stderr)
  assert.ok(!/waiting_open_p0|WAITING_OPEN_P0/.test(text.stdout), text.stdout)
})

test('the flip gate never invokes the review checkers, and the retired hold module stays deleted', async () => {
  const sh = readFileSync(FLIP_GATES, 'utf8')
  const invokes = (script: string) =>
    sh.split('\n').some(l => !l.trimStart().startsWith('#') && l.includes(script))
  assert.equal(invokes('check-post-merge-review.mts'), false)
  assert.equal(invokes('check-kernel-review.ts'), false)
  const retired = ['scripts', 'lib', 'merge-train-open-p0-wait.mts'].join('/')
  await assert.rejects(import(pathToFileURL(join(ROOT, retired)).href))
})
