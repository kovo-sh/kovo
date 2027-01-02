/**
 * Release readiness (scripts/lib/release-readiness.mts): the newest `main` commit the release check passes, kept while a
 * later tip is blocked, and the standing consumer's watch that re-evaluates it. A real git repo and the real CLI process.
 */
// @watches-folder: it waits for the release readiness watch of the state folder
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, watch, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { BACKLOG_FILENAME } from '../scripts/lib/coord-backlog.mts'
import {
  type FindingRecord,
  appendLedger,
  ledgerPath,
} from '../scripts/lib/post-merge-review-ledger.mts'
import {
  evaluateReleaseReadiness,
  releaseReadinessLine,
  startReleaseReadinessWatch,
} from '../scripts/lib/release-readiness.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const READINESS = join(ROOT, 'scripts/lib/release-readiness.mts')
const P0 = 'pmr-0123456789ab'

test('release readiness: the newest commit the release check passes, kept while a later tip is blocked', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-readiness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, stateDir] = [join(dir, 'repo'), join(dir, 'gate')]
  for (const d of [repo, stateDir]) mkdirSync(d)
  const env = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    ...{ GIT_CONFIG_NOSYSTEM: '1', KOVO_STATE_DIR: stateDir, KOVO_GATE_STATE_DIR: stateDir },
  }
  const git = (...a: string[]) => {
    const r = spawnSync('git', a, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const land = () => (git('commit', '-q', '--allow-empty', '-m', 'land'), git('rev-parse', 'HEAD'))
  const ledger = ledgerPath(stateDir)
  writeFileSync(join(stateDir, BACKLOG_FILENAME), '')
  const ts = new Date().toISOString()
  /** The landing's range review row, as the train ledgers one for every tip. */
  const reviewed = (sha: string) =>
    appendLedger(ledger, [
      {
        ...{ kind: 'review_skipped', reviewId: `rv-${sha.slice(0, 10)}`, base: sha, head: sha },
        ...{ landed: ['agents/x'], reason: 'no_prod_files', ts },
      },
    ])
  const kinds = () => evaluateReleaseReadiness(repo, stateDir).blockers.map(b => b.kind)
  const record = (...flags: string[]) => {
    const args = [READINESS, '--json', ...flags, '--root', repo, '--state-dir', stateDir]
    const p = spawnSync(process.execPath, args, { encoding: 'utf8', env })
    assert.equal(p.status, 0, p.stderr)
    return JSON.parse(p.stdout)
  }
  git('init', '-q', '-b', 'main')
  const clean = land()
  assert.deepEqual(kinds(), ['unreviewed_head'])
  reviewed(clean)
  assert.deepEqual([record('--record').releasable, record().newest.sha], [true, clean])

  const next = land()
  reviewed(next)
  const finding: FindingRecord = {
    ...{ kind: 'finding', id: P0, reviewId: 'rv-1', severity: 'P0', ruleId: 'R1' },
    ...{ file: 'src/server/x.ts', line: 1, edge: null, proof: 'p', branch: null, blame: '' },
    ...{ landed: [next], base: clean, head: next, status: 'open', ts },
  }
  appendLedger(ledger, [finding])
  const now = record('--record')
  assert.deepEqual([now.releasable, now.newest.sha, now.behind], [false, clean, 1])
  const day = 24 * 60 * 60_000
  const line = (ms: number) => releaseReadinessLine(now, repo, Date.parse(now.checkedAt) + ms)
  assert.match(
    line(0),
    / newest=\w{10} seen=0m_ago behind=1 now=blocked post_merge_p0=1\(pmr-\w+\) /,
  )
  assert.ok(!line(day / 2).includes('STALE') && line(day).includes('release_ready:       STALE '))
  assert.match(releaseReadinessLine(null, repo, 0), /never evaluated/)

  // An old after-landing kernel review nothing runs any more still blocks (fail closed).
  appendLedger(ledger, [
    { kind: 'close', id: P0, by: next, verdict: { kind: 'fix' }, ts },
    {
      ...{ kind: 'review_started', reviewId: 'kernel-r305-old', base: clean, head: next },
      ...{ landed: [next], ts, backstopSec: 60 },
    },
  ])
  assert.deepEqual(kinds(), ['review_pending'])
})

test('release readiness watch: one child at a time, and a ledger or backlog write during a run starts one more', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-readiness-watch-'))
  const children: EventEmitter[] = []
  const spawnChild = (() => {
    const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter() })
    children.push(child)
    return child
  }) as unknown as typeof spawn
  const log: string[] = []
  const w = startReleaseReadinessWatch({
    ...{ repo: dir, stateDir: dir, log: l => void log.push(l), spawnChild },
  })
  t.after(() => {
    w.stop()
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(children.length, 1, 'evaluated at start')
  const seen = new Promise<void>(done => watch(dir, () => done()).unref())
  writeFileSync(ledgerPath(dir), '{}\n')
  writeFileSync(join(dir, 'other.json'), '')
  await seen
  await new Promise(done => setImmediate(done))
  assert.equal(children.length, 1, 'never two at once')
  children[0]!.emit('close', 1)
  assert.equal(children.length, 2, 'the write during the run is evaluated after it')
  const again = new Promise<void>(done => watch(dir, () => done()).unref())
  writeFileSync(join(dir, BACKLOG_FILENAME), '')
  await again
  await new Promise(done => setImmediate(done))
  children[1]!.emit('close', 0)
  assert.equal(children.length, 3, 'a P0 can be filed or done in the backlog alone')
  children[2]!.emit('close', 0)
  assert.equal(children.length, 3)
  assert.deepEqual(
    log.map(l => l.split(':')[0]),
    ['RELEASE_READINESS_FAULT child exit=1'],
  )
})
