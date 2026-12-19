/**
 * scripts/strategic-meta-pulse.mts: the pure evaluator over every trigger (trip + clear), the digest / markdown
 * renderers, and real-process runs of the actual CLI against a hermetic temp git repo + temp state dir (no real
 * `$HOME/.config/kovo` or `~/runs`). Fixture queue entries / dag-run descriptors use the producers' on-disk shapes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  EXIT_ALL_CLEAR,
  EXIT_TRIPPED,
  conflictFiles,
  evaluateStrategicTriggers,
  frozenLegacyLoc,
  renderDigest,
  renderMarkdown,
  unwiredTicketCount,
  type PulseInputs,
} from '../scripts/strategic-meta-pulse.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'strategic-meta-pulse.mts')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const NOW = Date.parse('2026-12-15T12:00:00.000Z')
const MIN = 60_000
const HOUR = 60 * MIN

const clearInputs = (over: Partial<PulseInputs> = {}): PulseInputs => ({
  nowMs: NOW,
  windowHours: 4,
  queue: [],
  commits: [],
  legacy: {
    baseSha: 'b'.repeat(40),
    unwiredTickets: { base: 3, head: 3 },
    frozenLoc: { base: null, head: null },
    oracleNetLoc: 0,
    oracleFilesDeleted: 0,
  },
  dagRuns: [],
  harvestedRunIds: new Set(),
  ...over,
})

const merged = (branch: string, latencyMin: number) => ({
  branch,
  status: 'MERGED',
  reason: '',
  enqueuedAtMs: NOW - HOUR - latencyMin * MIN,
  updatedAtMs: NOW - HOUR,
})

const ids = (inputs: PulseInputs) => evaluateStrategicTriggers(inputs).triggers.map(t => t.id)

test('all clear: zero triggers -> ALL_CLEAR, exit 0, every trigger noted in markdown', () => {
  const r = evaluateStrategicTriggers(clearInputs({ queue: [merged('a', 3), merged('b', 5)] }))
  assert.equal(r.status, 'ALL_CLEAR')
  assert.equal(r.exitCode, EXIT_ALL_CLEAR)
  assert.deepEqual(r.triggers, [])
  const md = renderMarkdown(r)
  for (const id of Object.keys(r.notes)) assert.match(md, new RegExp(`## clear: ${id}`))
  assert.match(md, /median latency 4\.0m/)
})

test('CONTENTION_HUB_DETECTED: median latency > 15m trips; one file in >= 2 conflict deferrals names the hub', () => {
  assert.deepEqual(
    ids(clearInputs({ queue: [merged('a', 20), merged('b', 30), merged('c', 5)] })),
    ['CONTENTION_HUB_DETECTED'],
  )
  const conflict = (branch: string, reason: string) => ({
    branch,
    status: 'CONFLICT_DEFERRED',
    reason,
    enqueuedAtMs: NOW - 2 * HOUR,
    updatedAtMs: NOW - HOUR,
  })
  const r = evaluateStrategicTriggers(
    clearInputs({
      queue: [
        conflict('x', 'conflicts with main 939f11cdd178: scripts/lib/hub.mts, tests/a.test.ts'),
        conflict(
          'y',
          'queued recheck after landing 63e3d1: conflicts with 63e3d1 in scripts/lib/hub.mts',
        ),
        // outside the window: never counted
        {
          ...conflict('z', 'conflicts with main abc: scripts/lib/hub.mts'),
          updatedAtMs: NOW - 5 * HOUR,
        },
      ],
    }),
  )
  assert.equal(r.exitCode, EXIT_TRIPPED)
  assert.equal(r.triggers[0].id, 'CONTENTION_HUB_DETECTED')
  assert.match(r.triggers[0].detail, /scripts\/lib\/hub\.mts \(2 conflict deferrals\)/)
  assert.match(r.triggers[0].recommendation, /Law 8: generate scripts\/lib\/hub\.mts/)
  assert.deepEqual(conflictFiles('conflicts with main 939f: a/b.ts, c/d.mts'), [
    'a/b.ts',
    'c/d.mts',
  ])
  assert.deepEqual(conflictFiles('gate failed'), [])
})

test('REPEAT_BUG_CLASS_ESCALATE: >= 2 fixes on one file without a companion gate trips; a gate companion clears', () => {
  const fix = (sha: string, files: string[]) => ({
    sha,
    committedMs: NOW - HOUR,
    isFix: true,
    files,
  })
  const commits = [
    fix('1', ['src/server/a/hot.ts', 'tests/x.test.ts']),
    fix('2', ['src/server/a/hot.ts']),
  ]
  const r = evaluateStrategicTriggers(clearInputs({ commits }))
  assert.deepEqual(
    r.triggers.map(t => t.id),
    ['REPEAT_BUG_CLASS_ESCALATE'],
  )
  assert.match(
    r.triggers[0].detail,
    /src\/server\/a\/hot\.ts \(2 fixes, subsystem src\/server\/a\/\)/,
  )
  assert.doesNotMatch(r.triggers[0].detail, /tests\/x/)
  const gated = [
    ...commits,
    {
      sha: '3',
      committedMs: NOW,
      isFix: false,
      files: ['src/server/a/hot.ts', 'scripts/check-hot.mts'],
    },
  ]
  assert.deepEqual(ids(clearInputs({ commits: gated })), [])
  const adt = [
    ...commits,
    fix('4', ['src/server/a/hot.ts', 'src/server/kernel/support/hot-brand.ts']),
  ]
  assert.deepEqual(ids(clearInputs({ commits: adt })), [])
})

test('LEGACY_COMPLEXITY_DRIFT: unwired tickets / frozen LOC growth or unretired oracle LOC growth trips', () => {
  const base = clearInputs().legacy
  assert.deepEqual(
    ids(clearInputs({ legacy: { ...base, unwiredTickets: { base: 3, head: 4 } } })),
    ['LEGACY_COMPLEXITY_DRIFT'],
  )
  assert.deepEqual(ids(clearInputs({ legacy: { ...base, frozenLoc: { base: 900, head: 950 } } })), [
    'LEGACY_COMPLEXITY_DRIFT',
  ])
  assert.deepEqual(ids(clearInputs({ legacy: { ...base, oracleNetLoc: 40 } })), [
    'LEGACY_COMPLEXITY_DRIFT',
  ])
  // growth that retires an old path (a deleted oracle file, or a retired unwired ticket) is fine
  assert.deepEqual(
    ids(clearInputs({ legacy: { ...base, oracleNetLoc: 40, oracleFilesDeleted: 1 } })),
    [],
  )
  assert.deepEqual(
    ids(
      clearInputs({ legacy: { ...base, oracleNetLoc: 40, unwiredTickets: { base: 3, head: 2 } } }),
    ),
    [],
  )
  // freeze file newly landed (absent at base) is not growth; no 24h-old base = unmeasured, never tripped
  assert.deepEqual(
    ids(clearInputs({ legacy: { ...base, frozenLoc: { base: null, head: 950 } } })),
    [],
  )
  const r = evaluateStrategicTriggers(
    clearInputs({ legacy: { ...base, baseSha: null, oracleNetLoc: 99 } }),
  )
  assert.deepEqual(r.triggers, [])
  assert.match(r.notes.LEGACY_COMPLEXITY_DRIFT, /unmeasured/)
  assert.equal(
    unwiredTicketCount({ keepUnwired: [{ ticket: 'A' }, { ticket: 'A' }, { ticket: 'B' }] }),
    2,
  )
  assert.equal(frozenLegacyLoc({ files: [{ loc: 10 }, { nested: { loc: 5 } }] }), 15)
  assert.equal(frozenLegacyLoc({ totalLoc: 7, files: [{ loc: 10 }] }), 7)
})

const run = (
  runId: string,
  startTs: number,
  statuses: string[],
  closedTs: number | null = null,
) => ({
  runId,
  startTs,
  closed: closedTs !== null,
  closedTs,
  nodes: statuses.map((status, i) => ({ id: `${runId}-n${i}`, stream: `${runId}-s${i}`, status })),
})

test('AUTOMATE_GLUE_LOOP: >= 4 single-job dispatches in the last hour trips; 3, or older ones, do not', () => {
  const singles = ['a', 'b', 'c', 'd'].map(id => run(id, NOW - 10 * MIN, ['ok']))
  const r = evaluateStrategicTriggers(clearInputs({ dagRuns: singles }))
  assert.deepEqual(
    r.triggers.map(t => t.id),
    ['AUTOMATE_GLUE_LOOP'],
  )
  assert.match(r.triggers[0].detail, /4 single-job dispatches in 1h: a-s0, b-s0, c-s0, d-s0/)
  assert.deepEqual(ids(clearInputs({ dagRuns: singles.slice(0, 3) })), [])
  assert.deepEqual(
    ids(clearInputs({ dagRuns: [...singles.slice(0, 3), run('old', NOW - 2 * HOUR, ['ok'])] })),
    [],
  )
})

test('HARVEST_SPRINT_PRACTICES: a clean >= 3-job DAG closed in the last hour cues once; failed/harvested do not', () => {
  const wave = run('wave1', NOW - 50 * MIN, ['ok', 'ok', 'ok'], NOW - 5 * MIN)
  const r = evaluateStrategicTriggers(clearInputs({ dagRuns: [wave] }))
  assert.deepEqual(
    r.triggers.map(t => [t.id, t.runIds]),
    [['HARVEST_SPRINT_PRACTICES', ['wave1']]],
  )
  assert.deepEqual(ids(clearInputs({ dagRuns: [wave], harvestedRunIds: new Set(['wave1']) })), [])
  assert.deepEqual(
    ids(
      clearInputs({
        dagRuns: [
          { ...wave, nodes: [...wave.nodes.slice(0, 2), { ...wave.nodes[2], status: 'failed' }] },
        ],
      }),
    ),
    [],
  )
  assert.deepEqual(ids(clearInputs({ dagRuns: [{ ...wave, nodes: wave.nodes.slice(0, 2) }] })), [])
})

test('renderDigest stays <= 15 lines even when every trigger trips', () => {
  const r = evaluateStrategicTriggers(
    clearInputs({
      queue: [merged('a', 40)],
      commits: [1, 2].map(n => ({
        sha: `${n}`,
        committedMs: NOW,
        isFix: true,
        files: ['src/x.ts'],
      })),
      legacy: { ...clearInputs().legacy, oracleNetLoc: 10 },
      dagRuns: [
        ...['a', 'b', 'c', 'd'].map(id => run(id, NOW - MIN, ['ok'])),
        run('w', NOW - 30 * MIN, ['ok', 'ok', 'ok'], NOW - MIN),
      ],
    }),
  )
  assert.equal(r.triggers.length, 5)
  const lines = renderDigest(r, '/tmp/x.md').trimEnd().split('\n')
  assert.ok(lines.length <= 15, `digest has ${lines.length} lines`)
  assert.match(lines[0], /5 strategic trigger\(s\) tripped/)
})

// ---------------------------------------------------------------------------------------------------------------
// Real-process runs
// ---------------------------------------------------------------------------------------------------------------

function sh(cwd: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...env } })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A temp repo whose single (old) commit is the 24h base, plus a temp state dir and HOME. */
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'strategic-pulse-'))
  roots.push(root)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const home = join(root, 'home')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(state)
  mkdirSync(home)
  sh(repo, ['init', '-q', '-b', 'main'])
  sh(repo, ['config', 'user.email', 'qa@example.invalid'])
  sh(repo, ['config', 'user.name', 'qa'])
  writeFileSync(
    join(repo, 'scripts', 'unwired-baseline.json'),
    JSON.stringify({ keepUnwired: [{ ticket: 'T1' }] }),
  )
  writeFileSync(join(repo, 'README.md'), 'x\n')
  const old = new Date(Date.now() - 48 * HOUR).toISOString()
  sh(repo, ['add', '-A'])
  sh(repo, ['commit', '-q', '-m', 'init'], { GIT_COMMITTER_DATE: old, GIT_AUTHOR_DATE: old })
  const commit = (file: string, body: string, msg: string) => {
    mkdirSync(join(repo, file, '..'), { recursive: true })
    writeFileSync(join(repo, file), body)
    sh(repo, ['add', '-A'])
    sh(repo, ['commit', '-q', '-m', msg])
  }
  const env = {
    ...process.env,
    HOME: home,
    KOVO_STATE_DIR: '',
    KOVO_GATE_STATE_DIR: '',
    KOVO_META_REVIEW_PATH: '',
  }
  const pulse = (...args: string[]) => {
    const t0 = Date.now()
    const r = spawnSync(process.execPath, [SCRIPT, '--repo', repo, '--state-dir', state, ...args], {
      encoding: 'utf8',
      env,
    })
    return { ...r, ms: Date.now() - t0 }
  }
  return { root, repo, state, home, commit, pulse }
}

test('real process: all clear exits 0 silently and atomically writes the default ~/runs report', () => {
  const f = fixture()
  f.commit('src/a.ts', 'a\n', 'feat: add a')
  const r = f.pulse()
  assert.equal(r.status, EXIT_ALL_CLEAR, r.stderr)
  assert.equal(r.stdout, '')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'real-process-all-clear-exits-0',
    ms: r.ms,
    budgetMs: 3000,
  })
  const md = join(f.home, 'runs', 'strategic-meta-review.md')
  assert.match(readFileSync(md, 'utf8'), /Status: \*\*ALL_CLEAR\*\*/)
  assert.deepEqual(
    readdirSync(join(f.home, 'runs')).filter(n => n.endsWith('.tmp')),
    [],
  )
})

test('real process: repeat fixes trip exit 10 with a compact digest; --json is valid; --no-write writes nothing', () => {
  const f = fixture()
  f.commit('src/server/hot.ts', '1\n', 'fix(hot): first')
  f.commit('src/server/hot.ts', '2\n', 'chore: tweak\n\nFixes: BUG-1')
  const md = join(f.root, 'out', 'review.md')
  const r = f.pulse('--write-md', md)
  assert.equal(r.status, EXIT_TRIPPED, r.stderr)
  const lines = r.stdout.trimEnd().split('\n')
  assert.ok(lines.length <= 15)
  assert.match(r.stdout, /REPEAT_BUG_CLASS_ESCALATE: .*src\/server\/hot\.ts \(2 fixes/)
  assert.match(r.stdout, new RegExp(`report: ${md}`))
  assert.match(readFileSync(md, 'utf8'), /## TRIPPED: REPEAT_BUG_CLASS_ESCALATE/)

  const j = f.pulse('--json', '--no-write', '--write-md', join(f.root, 'never.md'))
  assert.equal(j.status, EXIT_TRIPPED)
  const parsed = JSON.parse(j.stdout)
  assert.equal(parsed.status, 'TRIPPED')
  assert.deepEqual(
    parsed.triggers.map((t: { id: string }) => t.id),
    ['REPEAT_BUG_CLASS_ESCALATE'],
  )
  assert.equal(existsSync(join(f.root, 'never.md')), false)
})

test('real process: a clean DAG wave cues HARVEST once, then the state marker suppresses it', () => {
  const f = fixture()
  const runDir = join(f.state, 'dag-runs', 'wave-run-1')
  mkdirSync(runDir, { recursive: true })
  const now = Date.now()
  const node = (id: string) => ({
    id,
    stream: id,
    status: 'ok',
    lease: null,
    mode: 'implement',
    dependsOn: [],
    leaseWait: [],
  })
  writeFileSync(
    join(runDir, 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'wave-run-1',
      pid: 1,
      startTs: now - 30 * MIN,
      baseRef: 'x',
      repo: f.repo,
      waveTitle: '',
      appendDeadlineTs: null,
      closed: true,
      ownerRoom: null,
      closedTs: now - MIN,
      nodes: [node('a'), node('b'), node('c')],
    }),
  )
  const first = f.pulse('--no-write')
  assert.equal(first.status, EXIT_TRIPPED, first.stderr)
  assert.match(
    first.stdout,
    /HARVEST_SPRINT_PRACTICES: clean DAG wave\(s\): wave-run-1 \(3 jobs, 0 failed\)/,
  )
  assert.equal(
    existsSync(join(f.state, 'strategic-meta-pulse-state.json')),
    false,
    '--no-write never marks',
  )
  assert.equal(f.pulse().status, EXIT_TRIPPED)
  const marker = JSON.parse(readFileSync(join(f.state, 'strategic-meta-pulse-state.json'), 'utf8'))
  assert.deepEqual(Object.keys(marker.harvested), ['wave-run-1'])
  const again = f.pulse()
  assert.equal(again.status, EXIT_ALL_CLEAR, again.stdout)
})

test('real process: contention hub read from the merge-train queue in the state dir', () => {
  const f = fixture()
  const at = (ago: number) => new Date(Date.now() - ago).toISOString()
  const entry = (branch: string) => ({
    branch,
    status: 'CONFLICT_DEFERRED',
    reason: 'conflicts with main 939f11cdd178: scripts/lib/shared-hub.mts',
    enqueuedAt: at(40 * MIN),
    updatedAt: at(30 * MIN),
  })
  writeFileSync(
    join(f.state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      entries: [entry('agents/a'), entry('agents/b')],
    }),
  )
  const r = f.pulse('--no-write')
  assert.equal(r.status, EXIT_TRIPPED, r.stderr)
  assert.match(
    r.stdout,
    /CONTENTION_HUB_DETECTED: hub scripts\/lib\/shared-hub\.mts \(2 conflict deferrals\)/,
  )
})

test('real process: bad flags exit 2', () => {
  const f = fixture()
  assert.equal(f.pulse('--bogus').status, 2)
  assert.equal(f.pulse('--window-hours', '0').status, 2)
})
