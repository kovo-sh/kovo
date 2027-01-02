/**
 * QA 90e24d0d1: the full-sweep ledger never owes a sweep for a tip that was never published.
 *   (a) a --push `prepare` whose push origin rejected ledgers nothing (the `follow` stage, after origin accepted the
 *       tip, ledgers it);
 *   (b) a `scheduled` row whose commit object is gone (gc pruned it) reads as retired: one FULL_SWEEP_ROW_RETIRED line,
 *       one `retired` row, and `merge-queue-daemon.mjs --status` stays readable (real process);
 *   (c) the runner's conclusive row compacts the ledger (real `post-merge-full-sweep.mts run` process) and keeps every
 *       still-owed row;
 *   (e) infra-692136334d: compaction also drops conclusive rows a descendant conclusive row subsumes (regressions
 *       stay) and the history of settled shas, so the covered set — and the owed read — is unchanged;
 *   (f) infra-0f7fba3a1b: a conclusive row whose head object is gone (a local-only base head swept, local `<base>`
 *       reset to origin, then gc pruned) retires like a `scheduled` row: the owed read, `--status` and the runner's
 *       compaction never hand the missing head to `git rev-list`;
 *   (d) GATE-CACHE-S2b-2: the swept command runs with `KOVO_GATE_UNIT_CACHE=off` under an ambient `enforce`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import { owedFullSweeps } from '../scripts/lib/post-merge-full-sweep.mts'
import * as ledgerMod from '../scripts/lib/post-merge-full-sweep-ledger.mts'
import { SCOPED_GATE_LANE, writeSweepMark } from '../scripts/lib/post-merge-full-sweep-mark.mts'

const RUNNER = fileURLToPath(new URL('../scripts/lib/post-merge-full-sweep.mts', import.meta.url))
const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const ENV_KEYS = [
  'KOVO_STATE_DIR',
  'KOVO_GATE_STATE_DIR',
  'KOVO_TMPDIR',
  'KOVO_POST_MERGE_SWEEP_CMD',
] as const
const MISSING = 'deadbeef'.repeat(5)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-retire-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  process.env.KOVO_STATE_DIR = stateDir
  process.env.KOVO_GATE_STATE_DIR = stateDir
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  process.env.KOVO_POST_MERGE_SWEEP_CMD = 'true'
  t.after(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POST_MERGE_SWEEP_CMD: 'true',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  const commit = (file: string, markBase: string) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-qm', file)
    const sha = git('rev-parse', 'HEAD')
    if (markBase) {
      const mark = {
        lane: SCOPED_GATE_LANE,
        stateDir,
        baseSha: markBase,
        fastLane: 'graph',
      } as const
      assert.deepEqual(writeSweepMark(repo, sha, mark), { ok: true })
    }
    return sha
  }
  const ledgerFile = join(stateDir, 'post-merge-full-sweep.jsonl')
  const ledger = () =>
    existsSync(ledgerFile)
      ? readFileSync(ledgerFile, 'utf8')
          .trim()
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as { event: string; sha: string })
      : []
  const writeLedger = (rows: readonly { sha: string; event: string; base?: string }[]) =>
    writeFileSync(
      ledgerFile,
      rows.map(r => `${JSON.stringify({ at: new Date().toISOString(), ...r })}\n`).join(''),
    )
  const spawn = (args: readonly string[], extra: NodeJS.ProcessEnv = {}) =>
    spawnSync(process.execPath, args, { cwd: repo, env: { ...env, ...extra }, encoding: 'utf8' })
  return { dir, repo, stateDir, git, commit, ledger, writeLedger, spawn }
}

test('(a) a prepared landing whose push was rejected owes nothing; the follow stage ledgers a published one', t => {
  const fx = fixture(t)
  const base = fx.commit('README.md', '')
  const tip = fx.commit('a.txt', base)
  fx.git('checkout', '-q', '--detach', tip)
  fx.git('update-ref', 'refs/heads/main', base)

  assert.deepEqual(fastForward(fx.repo, 'main', base, tip, 'l1', '', null, 'prepare'), { ok: true })
  assert.deepEqual(fx.ledger(), [], 'prepare (push not yet accepted) ledgers nothing')
  assert.deepEqual(owedFullSweeps(fx.repo, fx.stateDir), [])

  // Origin accepted the push: `follow` ledgers the owed sweep.
  assert.deepEqual(fastForward(fx.repo, 'main', base, tip, 'l1', '', null, 'follow'), { ok: true })
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [['scheduled', tip]],
  )
})

test('(b) a scheduled row whose commit object is missing reads as retired and --status stays readable', t => {
  const fx = fixture(t)
  const base = fx.commit('README.md', '')
  fx.writeLedger([{ sha: MISSING, event: 'scheduled', base: 'main' }])

  const st = fx.spawn([DAEMON, '--status', '--repo', fx.repo])
  assert.equal(st.status, 0, `${st.stdout}\n${st.stderr}`)
  assert.doesNotMatch(st.stdout, /FULL_SWEEP_/, 'no UNREADABLE and nothing overdue')
  assert.match(st.stderr, new RegExp(`FULL_SWEEP_ROW_RETIRED sha=${MISSING} reason=missing_object`))
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [
      ['scheduled', MISSING],
      ['retired', MISSING],
    ],
  )
  // The object check runs once: a second read ledgers nothing more.
  assert.deepEqual(owedFullSweeps(fx.repo, fx.stateDir), [])
  assert.equal(fx.ledger().length, 2)

  // The runner reads the same ledger: idle, never throws.
  const run = fx.spawn([
    RUNNER,
    'run',
    '--repo',
    fx.repo,
    '--base',
    'main',
    '--state-dir',
    fx.stateDir,
  ])
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=idle/)
  assert.ok(base)
})

test('(c) a conclusive sweep compacts covered + retired rows and keeps every still-owed row', t => {
  const fx = fixture(t)
  const base = fx.commit('README.md', '')
  const tip1 = fx.commit('a.txt', '')
  const tip2 = fx.commit('b.txt', '')
  fx.git('checkout', '-q', '-b', 'side', base)
  const offBase = fx.commit('c.txt', '') // a published-elsewhere tip the swept head does not contain
  fx.git('checkout', '-q', '--detach', tip2)
  fx.git('update-ref', 'refs/heads/main', tip2)
  fx.writeLedger([
    { sha: tip1, event: 'scheduled', base: 'main' },
    { sha: MISSING, event: 'scheduled', base: 'main' },
    { sha: offBase, event: 'scheduled', base: 'main' },
    { sha: tip2, event: 'scheduled', base: 'main' },
  ])

  const run = fx.spawn([
    RUNNER,
    'run',
    '--repo',
    fx.repo,
    '--base',
    'main',
    '--state-dir',
    fx.stateDir,
  ])
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=passed/)
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [
      ['scheduled', offBase],
      ['passed', tip2],
    ],
    'covered ancestors, the retired row and the settled head history are compacted; the off-base row survives',
  )
  assert.deepEqual(
    owedFullSweeps(fx.repo, fx.stateDir).map(r => r.sha),
    [offBase],
  )
})

test('(d) the backstop sweep never consumes the gate unit cache: an ambient enforce runs the swept cmd with off', t => {
  const fx = fixture(t)
  const tip = fx.commit('README.md', '')
  fx.git('update-ref', 'refs/heads/main', tip)
  fx.writeLedger([{ sha: tip, event: 'scheduled', base: 'main' }])
  const seen = join(fx.dir, 'seen-mode')
  const run = fx.spawn(
    [RUNNER, 'run', '--repo', fx.repo, '--base', 'main', '--state-dir', fx.stateDir],
    {
      KOVO_GATE_UNIT_CACHE: 'enforce',
      KOVO_POST_MERGE_SWEEP_CMD: `printf '%s' "$KOVO_GATE_UNIT_CACHE" > ${JSON.stringify(seen)}`,
    },
  )
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=passed/)
  assert.equal(readFileSync(seen, 'utf8'), 'off')
})

test('(e) compaction drops subsumed conclusive rows and settled history; regression rows and owed history stay', t => {
  const fx = fixture(t)
  const c1 = fx.commit('1.txt', '')
  const c2 = fx.commit('2.txt', '')
  const c3 = fx.commit('3.txt', '')
  const c4 = fx.commit('4.txt', '')
  fx.git('checkout', '-q', '-b', 'side', c2)
  const offBase = fx.commit('side.txt', '')
  fx.git('checkout', '-q', '--detach', c4)
  fx.git('update-ref', 'refs/heads/main', c4)
  const conclusive = { event: 'passed', logPath: '/x.log' }
  const rows = [
    { sha: c1, ...conclusive },
    { sha: c2, event: 'regression', tests: ['tests/a.test.ts'], lockFile: '/l', note: 'n' },
    { sha: c2, event: 'started', logPath: '/x.log' },
    { sha: c3, event: 'not_reproduced', tests: ['tests/a.test.ts'], note: 'n' },
    { sha: c3, ...conclusive }, // a later conclusive row for the same sha supersedes the first
    { sha: '', event: 'coalesced', holder: 'pid 1' },
    { sha: offBase, event: 'scheduled', base: 'main' },
    { sha: offBase, event: 'inconclusive', detail: 'infra' },
    { sha: c4, event: 'scheduled', base: 'main' },
  ]
  fx.writeLedger(rows)
  const owedBefore = owedFullSweeps(fx.repo, fx.stateDir).map(r => r.sha)
  assert.deepEqual(owedBefore, [offBase, c4])

  const run = fx.spawn([
    RUNNER,
    'run',
    '--repo',
    fx.repo,
    '--base',
    'main',
    '--state-dir',
    fx.stateDir,
  ])
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=passed/)
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [
      ['regression', c2],
      ['scheduled', offBase],
      ['inconclusive', offBase],
      ['passed', c4],
    ],
  )
  assert.deepEqual(
    owedFullSweeps(fx.repo, fx.stateDir).map(r => r.sha),
    [offBase],
  )
})

test('(f) a conclusive row on a gc-pruned head retires: owed read, --status and compaction never throw', t => {
  const fx = fixture(t)
  const tip = fx.commit('README.md', '')
  fx.git('update-ref', 'refs/heads/main', tip)
  const rows = [
    { sha: MISSING, event: 'passed', logPath: '/x.log' },
    { sha: MISSING, event: 'regression', tests: ['tests/a.test.ts'], lockFile: '/l', note: 'n' },
    { sha: MISSING, event: 'inconclusive', detail: 'infra' },
    { sha: tip, event: 'scheduled', base: 'main' },
  ]
  fx.writeLedger(rows)

  const st = fx.spawn([DAEMON, '--status', '--repo', fx.repo])
  assert.equal(st.status, 0, `${st.stdout}\n${st.stderr}`)
  assert.doesNotMatch(st.stdout, /FULL_SWEEP_STATUS_UNREADABLE/)
  assert.match(st.stderr, new RegExp(`FULL_SWEEP_ROW_RETIRED sha=${MISSING} reason=missing_object`))
  assert.deepEqual(fx.ledger().at(-1), { ...fx.ledger().at(-1), event: 'retired', sha: MISSING })
  assert.equal(fx.ledger().length, rows.length + 1, 'one retired row for the missing head')
  assert.deepEqual(
    owedFullSweeps(fx.repo, fx.stateDir).map(r => r.sha),
    [tip],
  )
  assert.equal(fx.ledger().length, rows.length + 1, 'the object check runs once')

  const run = fx.spawn([
    RUNNER,
    'run',
    '--repo',
    fx.repo,
    '--base',
    'main',
    '--state-dir',
    fx.stateDir,
  ])
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=passed/)
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [['passed', tip]],
    'every row of the retired head is compacted away',
  )
  assert.deepEqual(owedFullSweeps(fx.repo, fx.stateDir), [])
})

test('(f2) compaction retires a conclusive head pruned since the last read without a prior retired row', t => {
  const fx = fixture(t)
  const tip = fx.commit('README.md', '')
  fx.git('update-ref', 'refs/heads/main', tip)
  fx.writeLedger([{ sha: tip, event: 'scheduled', base: 'main' }])
  const { appendConclusiveSweepRow } = ledgerMod
  // The pruned head's row lands between the runner's read and its conclusive append.
  writeFileSync(
    join(fx.stateDir, 'post-merge-full-sweep.jsonl'),
    `${JSON.stringify({ at: new Date().toISOString(), sha: MISSING, event: 'not_reproduced', tests: [], note: 'n' })}\n`,
    { flag: 'a' },
  )
  appendConclusiveSweepRow(fx.repo, fx.stateDir, tip, { event: 'passed', logPath: '/x.log' })
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [['passed', tip]],
  )
})
