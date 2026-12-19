/**
 * scripts/lib/merge-train-failure-classes.mts via the orphan sweep: one failure class (failing phase + test file +
 * normalized message) on 3 distinct branches in 24h files exactly one coord-backlog item (urgency pull); a repeat
 * sweep or a 4th branch never files a duplicate; 3 different classes file nothing. The filed item is read back
 * through the real `node scripts/coord-backlog.mts list --json` process.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const sweep = await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const fakeSha = (i: number) => i.toString(16).padStart(40, 'c')

interface Failure {
  readonly branch: string
  readonly test: string
  readonly host: string
}

function harness() {
  const state = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failure-class-')))
  roots.push(state)
  const file = join(state, 'merge-train-queue.json')
  const env = { KOVO_STATE_DIR: state }
  const says: string[] = []
  let n = 0
  let clock = Date.now() // each failure settles 1s after the previous one; a sweep runs 1ms after the latest
  const fail = ({ branch, test, host }: Failure) => {
    const sha = fakeSha(++n)
    const logPath = join(state, `gate-${n}.log`)
    writeFileSync(
      logPath,
      [
        'worker-gate: running fast behavioral suites',
        'check-unwired: OK', // a passing check never joins the class
        '-- FAIL fast behavioral suites (last 40 log lines)',
        `   | not ok ${n} - ${test}`,
        `   |   expected fixture at /home/u/wt-${n}/fixtures/live.json`,
        'worker-gate: FAILED_PHASES=fast behavioral suites',
        '',
      ].join('\n'),
    )
    q.enqueueBranch({ branch, sha }, { file })
    q.markFailed(branch, sha, {
      file,
      status: 'GATE_FAILED',
      reason: `gate failed @${host}; log: ${logPath} (${n} tests)`,
      mainSha: fakeSha(99),
    })
    clock += 1_000
    type Row = { branch: string; logPath: string | null; updatedAt: string }
    q.withQueue(file, (queue: { entries: Row[] }) => {
      const row = queue.entries.find(e => e.branch === branch)!
      Object.assign(row, { logPath, updatedAt: new Date(clock).toISOString() })
    })
  }
  const run = () =>
    sweep.sweepOrphanRepairs({
      file,
      env,
      repo: REPO_ROOT,
      intervalMs: 60_000,
      now: () => clock + 1,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => null, // the orphan repair lane is out of scope here
    })
  const backlog = () => {
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'coord-backlog.mts'), 'list', '--json'],
      { encoding: 'utf8', env: { ...process.env, ...env } },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as {
      id: string
      urgency: string
      files: string[]
      ref: string
      briefPath: string
      source: string
      status: string
    }[]
  }
  return { state, env, says, fail, run, backlog }
}

describe('merge-train repeat failure classes', () => {
  test('3 branches with one class -> one backlog item; the same class again -> no duplicate', () => {
    const h = harness()
    const coupled = 'tests/live-repo-coupled.test.ts'
    h.fail({ branch: 'agents/alpha', test: coupled, host: 'pool-1' })
    h.fail({ branch: 'agents/beta', test: coupled, host: 'ci-box' })
    h.run()
    assert.equal(h.backlog().length, 0, 'two branches are not a class yet')
    h.fail({ branch: 'agents/gamma', test: coupled, host: 'pool-3' })
    h.run()
    const items = h.backlog()
    assert.equal(items.length, 1)
    const [item] = items
    assert.equal(item.urgency, 'pull')
    assert.equal(item.source, 'merge-train')
    assert.deepEqual(item.files, [coupled])
    assert.match(item.ref, /^merge-train-failure-class:[0-9a-f]{12}$/)
    const brief = readFileSync(item.briefPath, 'utf8')
    for (const b of ['agents/alpha', 'agents/beta', 'agents/gamma']) assert.ok(brief.includes(b), b)
    assert.ok(brief.includes(join(h.state, 'gate-1.log')), 'examples carry their gate log path')
    assert.ok(brief.includes(`- ${coupled}`), 'files involved')
    assert.equal(h.says.filter(l => l.startsWith('merge-train: FAILURE_CLASS_FILED ')).length, 1)

    h.run()
    h.fail({ branch: 'agents/delta', test: coupled, host: 'pool-4' })
    h.run()
    assert.equal(h.backlog().length, 1, 'an open item for the class is never duplicated')
    assert.equal(h.says.filter(l => l.includes('FAILURE_CLASS_FILED')).length, 1)
    assert.deepEqual(
      h.says.filter(l => l.includes('FAILURE_CLASS_SWEEP_FAILED')),
      [],
      'no sweep failure',
    )
  })

  test('3 branches with 3 different classes -> no backlog item', () => {
    const h = harness()
    h.fail({ branch: 'agents/one', test: 'tests/one.test.ts', host: 'pool-1' })
    h.fail({ branch: 'agents/two', test: 'tests/two.test.ts', host: 'pool-1' })
    h.fail({ branch: 'agents/three', test: 'tests/three.test.ts', host: 'pool-1' })
    h.run()
    assert.deepEqual(h.backlog(), [])
    assert.deepEqual(
      h.says.filter(l => l.includes('FAILURE_CLASS')),
      [],
    )
    assert.ok(
      existsSync(join(h.state, 'merge-train-failure-classes.json')),
      'observations recorded',
    )
  })

  test('a done item re-files only after 3 new branches fail in the class', () => {
    const h = harness()
    const t = 'tests/dup-helper.test.ts'
    for (const b of ['a1', 'a2', 'a3']) h.fail({ branch: `agents/${b}`, test: t, host: 'h' })
    h.run()
    const [first] = h.backlog()
    const done = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'coord-backlog.mts'), 'done', first.id],
      { encoding: 'utf8', env: { ...process.env, ...h.env } },
    )
    assert.equal(done.status, 0, done.stderr)
    h.run()
    assert.equal(h.backlog().length, 1, 'the failures it already covered never re-file')
    for (const b of ['b1', 'b2', 'b3']) h.fail({ branch: `agents/${b}`, test: t, host: 'h' })
    h.run()
    const items = h.backlog()
    assert.equal(items.length, 2)
    assert.equal(items.filter(i => i.status === 'open').length, 1)
  })
})

test('the sweep files through the backlog library, never the coord-backlog CLI entrypoint (pmr-0a9a94b2d4d5)', () => {
  const src = readFileSync(
    join(REPO_ROOT, 'scripts', 'lib', 'merge-train-failure-classes.mts'),
    'utf8',
  )
  assert.doesNotMatch(src, /from '\.\.\/coord-backlog\.mts'/)
  assert.match(src, /addItem\(items, input/)
})
