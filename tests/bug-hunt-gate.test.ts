/**
 * bug-hunt-gate.mjs: `$0` diff-gate for the recurring bug-hunt factory skill. Hermetic: every case
 * builds its own temp git repo, temp ledger, and temp red-lock path; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'bug-hunt-gate.mjs',
)
type Fn = (...args: any[]) => any
const gateMod = (await import(pathToFileURL(SCRIPT).href)) as {
  markAudited: Fn
  planDeltaShards: Fn
  LENSES: string[]
}
const ALL_OPUS = (): { lens: string; model: string }[] =>
  LENSES.map(lens => ({ lens, model: 'opus' }))
const TEST_EXCLUDES = [
  ':(exclude)tests',
  ':(exclude,glob)**/tests/**',
  ':(exclude,glob)**/*.test.*',
]
const LENSES = [
  'storage-ui-mcp',
  'kernel-replay-narrative',
  'c16-protocol-floor',
  'real-cve-circularity',
  'lifecycle-concurrency',
  'accel-vel-infra',
  'golden-arch',
]

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const cleanEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  return {
    ...env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Gate Test',
    GIT_AUTHOR_EMAIL: 'gate@test.invalid',
    GIT_COMMITTER_NAME: 'Gate Test',
    GIT_COMMITTER_EMAIL: 'gate@test.invalid',
  }
}

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'bug-hunt-gate-'))
  tmpRoots.push(dir)
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env = cleanEnv()
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const commit = (files: Record<string, number>, msg = 'change') => {
    for (const [file, lines] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      const body = Array.from({ length: lines }, (_, i) => `line ${i} ${msg}`).join('\n')
      writeFileSync(join(repo, file), `${body}\n`)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const ledger = join(dir, 'state', 'bug-hunt-ledger.json')
  const redLock = join(dir, 'state', 'main-red.lock')
  const run = (...args: string[]) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--json', '--repo', repo, '--ledger', ledger, '--red-lock', redLock, ...args],
      { encoding: 'utf8', env },
    )
    return { status: r.status, stderr: r.stderr, json: r.stdout ? JSON.parse(r.stdout) : null }
  }
  const gate = (...args: string[]) => {
    const r = run(...args)
    assert.equal(r.status, 0, r.stderr)
    return r.json
  }
  return { dir, repo, git, commit, ledger, redLock, run, gate }
}

describe('bug-hunt diff gate', () => {
  it('yields silently when main-red.lock is present', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.redLock), { recursive: true })
    writeFileSync(s.redLock, 'verify.yml red on abc123\n')
    const out = s.gate()
    assert.equal(out.action, 'YIELD_RED_MAIN')
    assert.equal(out.reason, 'verify.yml red on abc123')
    assert.equal(existsSync(s.ledger), false, 'yield must not create the ledger')
    assert.deepEqual(Object.keys(out).sort(), [
      'action',
      'classFlushAlerts',
      'classFlushAlertsSkipped',
      'reason',
      'redLock',
      'structuralEscalations',
    ])
  })

  it('treats a missing ledger as the initial full run with every lens on opus', () => {
    const s = sandbox()
    const head = s.commit({ 'src/a.ts': 3 })
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.initialRun, true)
    assert.equal(out.headSha, head)
    assert.deepEqual(out.lenses, ALL_OPUS())
    assert.deepEqual(out.hotspotLenses, [])
    assert.deepEqual(out.deltaShards, [], 'initial run audits everything: no delta shards')
    assert.equal(out.siblingSweepsSince, null)
    assert.deepEqual(out.siblingSweeps, [])
    assert.deepEqual(out.knownOpenFingerprints, [])
    assert.deepEqual(out.knownFixedFingerprints, [])
  })

  it('treats an unreachable lastAuditedSha as an initial run', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.ledger), { recursive: true })
    const ghost = 'f'.repeat(40)
    writeFileSync(
      s.ledger,
      JSON.stringify({ lastAuditedSha: ghost, rotationCursor: 4, runs: [], findings: {} }),
    )
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.initialRun, true)
    assert.equal(out.lastAuditedSha, ghost)
    assert.equal(out.rotationCursor, 4, 'cursor is kept but no longer selects lenses')
    assert.deepEqual(out.lenses, ALL_OPUS())
  })

  it('soaks only below both thresholds even when tests churn 500 lines', () => {
    const s = sandbox()
    const base = s.commit({ 'src/a.ts': 3 })
    s.gate('--mark-audited', base)
    s.commit({ 'src/a.ts': 40 }, 'small prod fix')
    s.commit({ 'tests/big.test.ts': 250, 'src/lib/x.test.ts': 250 }, 'test churn')
    s.commit({ 'tests/more.test.ts': 30 }, 'more tests')
    s.commit({ 'scripts/tool.mjs': 20 }, 'script tweak')
    s.commit({ 'docs/notes.md': 400 }, 'docs only')
    const out = s.gate()
    assert.equal(out.action, 'SOAK_ONLY')
    assert.equal(out.initialRun, false)
    assert.equal(out.nonTestCommits, 2)
    assert.ok(out.nonTestChangedLoc < 250, `loc=${out.nonTestChangedLoc}`)
    assert.equal(out.range, `${base}..HEAD`)
    for (const k of ['hotspotLenses', 'deltaShards', 'siblingSweeps', 'siblingSweepsSince']) {
      assert.equal(k in out, false, `SOAK_ONLY must not carry ${k}`)
    }
  })

  it('runs full at >= 3 non-test commits', () => {
    const s = sandbox()
    s.gate('--mark-audited', s.commit({ 'src/a.ts': 3 }))
    s.commit({ 'src/a.ts': 4 }, 'one')
    s.commit({ 'worker/w.ts': 2 }, 'two')
    s.commit({ 'packages/p/index.ts': 2 }, 'three')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.nonTestCommits, 3)
    assert.ok(out.nonTestChangedLoc < 250)
  })

  it('runs full at >= 250 non-test LOC in a single commit', () => {
    const s = sandbox()
    s.gate('--mark-audited', s.commit({ 'src/a.ts': 3 }))
    s.commit({ 'src/big.ts': 260 }, 'big feature')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.nonTestCommits, 1)
    assert.ok(out.nonTestChangedLoc >= 250)
  })

  it(`lists all ${LENSES.length} lenses on opus every cycle while --advance-rotation still moves the cursor`, () => {
    const s = sandbox()
    const summary = { newBugs: 0, lensCount: LENSES.length, promoted: 1 }
    let last = ''
    for (let i = 0; i < 4; i++) {
      last = s.commit({ 'src/a.ts': i + 2 }, `round ${i}`)
      const out = s.gate()
      assert.deepEqual(out.lenses, ALL_OPUS())
      const mark = s.gate(
        '--mark-audited',
        'HEAD',
        '--advance-rotation',
        '2',
        '--summary',
        JSON.stringify(summary),
      )
      assert.equal(mark.lastAuditedSha, last)
      assert.equal(mark.rotationCursor, ((i + 1) * 2) % LENSES.length)
      assert.deepEqual(mark.nextLenses, ALL_OPUS())
    }
    assert.deepEqual(gateMod.LENSES, LENSES)
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.equal(ledger.lastAuditedSha, last)
    assert.equal(ledger.runs.length, 4)
    assert.deepEqual(ledger.runs[0].summary, summary)
    assert.deepEqual(ledger.runs[0].lenses, LENSES)
    assert.ok(Number.isFinite(Date.parse(ledger.runs[3].at)), 'every audited run records `at`')
    assert.equal(ledger.runs[1].previousSha, ledger.runs[0].sha)
    assert.deepEqual(
      readdirSync(dirname(s.ledger)).filter(f => f.includes('.tmp-')),
      [],
    )
  })

  it('emits hotspot lenses for the top P0/P1-dense directory buckets', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const findings: Record<string, object> = {}
    const seed = (n: number, file: (i: number) => string, severity: string, status = 'fixed') => {
      for (let i = 0; i < n; i++) {
        const f = file(i)
        findings[`${f}:sym${i}:${severity}`] = { file: f, severity, status, class: 'race' }
      }
    }
    seed(7, i => `src/server/engine/sub${i}/x.ts`, 'P1')
    seed(6, i => `scripts/lib/l${i}.mjs`, 'p0', 'open')
    seed(5, i => `scripts/t${i}.mjs`, 'P1') // qualifies but ranks third
    seed(4, i => `src/server/verify/v${i}.ts`, 'P1') // below the 5-finding floor
    seed(9, i => `src/server/kernel/k${i}.ts`, 'P2') // P2s never count
    mkdirSync(dirname(s.ledger), { recursive: true })
    writeFileSync(s.ledger, JSON.stringify({ lastAuditedSha: null, runs: [], findings }))
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.deepEqual(out.hotspotLenses, [
      { lens: 'hot-src-server-engine', paths: ['src/server/engine'], p1Count: 7 },
      { lens: 'hot-scripts-lib', paths: ['scripts/lib'], p1Count: 6 },
    ])
  })

  it('groups the delta into directory shards of >= 400 LOC with a remainder shard', () => {
    const s = sandbox()
    s.gate('--mark-audited', s.commit({ 'README.md': 1 }))
    s.commit({ 'src/server/engine/a.ts': 300, 'src/server/engine/deep/b.ts': 200 }, 'engine')
    s.commit({ 'src/server/verify/v.ts': 100, 'src/server/x.ts': 150 }, 'server')
    s.commit({ 'scripts/lib/l.mjs': 120, 'scripts/t.mjs': 30, 'worker/src/w.ts': 10 }, 'infra')
    s.commit({ 'tests/big.test.ts': 999, 'src/server/engine/e.test.ts': 999 }, 'tests')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.nonTestChangedLoc, 910)
    assert.deepEqual(out.deltaShards, [
      {
        shard: 'delta-1',
        pathspec: ['src/server/engine', ...TEST_EXCLUDES],
        files: ['src/server/engine/a.ts', 'src/server/engine/deep/b.ts'],
        loc: 500,
      },
      {
        shard: 'delta-2',
        pathspec: [
          ':(glob)scripts/*',
          ':(glob)src/server/*',
          'scripts/lib',
          'src/server/verify',
          ...TEST_EXCLUDES,
        ],
        files: ['scripts/lib/l.mjs', 'scripts/t.mjs', 'src/server/verify/v.ts', 'src/server/x.ts'],
        loc: 400,
      },
      {
        shard: 'delta-3',
        pathspec: ['worker/src', ...TEST_EXCLUDES],
        files: ['worker/src/w.ts'],
        loc: 10,
      },
    ])
    // Each shard pathspec renders exactly its own files (no test churn, no sibling-shard overlap).
    for (const shard of out.deltaShards) {
      const names = s.git('diff', '--name-only', out.range, '--', ...shard.pathspec)
      assert.deepEqual(names.split('\n').filter(Boolean).sort(), shard.files)
    }
  })

  it('never plans more than four delta shards', () => {
    const dirs = 'abcdefghij'.split('')
    const shards = gateMod.planDeltaShards(
      dirs.map(d => ({ file: `src/server/${d}/f.ts`, loc: 500 })),
    )
    // target = max(400, ceil(5000 / 4)) = 1250: three closed shards of 1500 + one 500 LOC remainder.
    assert.deepEqual(
      shards.map((x: { loc: number }) => x.loc),
      [1500, 1500, 1500, 500],
    )
    assert.equal(shards.flatMap((x: { files: string[] }) => x.files).length, 10)
    const small = gateMod.planDeltaShards([{ file: 'scripts/x.mjs', loc: 5 }])
    assert.deepEqual(small, [
      {
        shard: 'delta-1',
        pathspec: [':(glob)scripts/*', ...TEST_EXCLUDES],
        files: ['scripts/x.mjs'],
        loc: 5,
      },
    ])
  })

  it('lists sibling sweeps only for P0/P1 findings fixed after the last audit', () => {
    const s = sandbox()
    const base = s.commit({ 'src/a.ts': 3 })
    const lastAuditAt = '2026-12-01T00:00:00.000Z'
    const fixed = (at: string, severity = 'P1', extra: object = {}) => ({
      severity,
      status: 'fixed',
      class: 'race',
      history: [
        { at: '2026-11-01T00:00:00.000Z', status: 'open', fixBranch: null },
        { at, status: 'fixed', fixBranch: 'agents/fix' },
      ],
      ...extra,
    })
    const findings = {
      'BH-old': fixed('2026-11-30T00:00:00.000Z', 'P1', { file: 'src/server/a.ts' }),
      'BH-new-p0': fixed('2026-12-03T00:00:00.000Z', 'P0', {
        file: 'src/server/b.ts',
        class: 'authz',
      }),
      'BH-new-p1': fixed('2026-12-02T00:00:00.000Z', 'P1', { file: 'scripts/c.mjs' }),
      'BH-new-p2': fixed('2026-12-02T00:00:00.000Z', 'P2', { file: 'src/d.ts' }),
      'BH-wontfix': { ...fixed('2026-12-02T00:00:00.000Z'), status: 'wont_fix', file: 'src/e.ts' },
      'BH-legacy': {
        severity: 'P1',
        status: 'fixed',
        file: 'src/f.ts',
        class: 'leak',
        updatedAt: '2026-12-04T00:00:00.000Z',
      },
    }
    const runs = [{ sha: base, previousSha: null, at: lastAuditAt }]
    mkdirSync(dirname(s.ledger), { recursive: true })
    writeFileSync(
      s.ledger,
      JSON.stringify({ lastAuditedSha: base, rotationCursor: 0, runs, findings }),
    )
    s.commit({ 'src/big.ts': 300 }, 'big')
    const out = s.gate()
    assert.equal(out.action, 'RUN_FULL')
    assert.equal(out.siblingSweepsSince, lastAuditAt)
    assert.deepEqual(out.siblingSweeps, [
      {
        fingerprint: 'BH-new-p1',
        file: 'scripts/c.mjs',
        class: 'race',
        fixedAt: '2026-12-02T00:00:00.000Z',
      },
      {
        fingerprint: 'BH-new-p0',
        file: 'src/server/b.ts',
        class: 'authz',
        fixedAt: '2026-12-03T00:00:00.000Z',
      },
      {
        fingerprint: 'BH-legacy',
        file: 'src/f.ts',
        class: 'leak',
        fixedAt: '2026-12-04T00:00:00.000Z',
      },
    ])
    assert.deepEqual(
      out.classFlushAlerts,
      [],
      'class-flush output unchanged (all opened > 24h ago)',
    )

    // A hand-written run without `at` falls back to the audited commit's committer time.
    const commitMs = Number(s.git('show', '-s', '--format=%ct', base)) * 1000
    const handRuns = [{ sha: base, previousSha: null }]
    writeFileSync(s.ledger, JSON.stringify({ lastAuditedSha: base, runs: handRuns, findings }))
    assert.equal(s.gate().siblingSweepsSince, new Date(commitMs).toISOString())

    // `at` is stamped at --mark-audited close, after that run's gate froze its sweep list: a P1 fixed
    // between the previous gate (>= audited commit time) and its close must still be swept next run.
    const iso = (ms: number) => new Date(ms).toISOString()
    const gapFindings = { 'BH-gap': fixed(iso(commitMs + 60_000), 'P1', { file: 'src/g.ts' }) }
    const closedRuns = [{ sha: base, previousSha: null, at: iso(commitMs + 120_000) }]
    const gapLedger = { lastAuditedSha: base, runs: closedRuns, findings: gapFindings }
    writeFileSync(s.ledger, JSON.stringify(gapLedger))
    const gap = s.gate()
    assert.equal(gap.siblingSweepsSince, iso(commitMs))
    assert.deepEqual(
      gap.siblingSweeps.map((w: { fingerprint: string }) => w.fingerprint),
      ['BH-gap'],
    )
  })

  it('keeps only the last 50 runs and rejects unresolvable shas', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const head = s.git('rev-parse', 'HEAD')
    for (let i = 0; i < 52; i++) {
      gateMod.markAudited({ repo: s.repo, ledgerPath: s.ledger, sha: head, advance: 1 })
    }
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.equal(ledger.runs.length, 50)
    assert.equal(ledger.rotationCursor, 52 % LENSES.length)
    const bad = s.run('--mark-audited', 'deadbeefdeadbeef')
    assert.equal(bad.status, 1)
  })

  it('records findings atomically by fingerprint and exposes open/fixed sets', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const base = {
      file: 'src/server/x.ts',
      symbol: 'doThing',
      class: 'race',
      severity: 'P1',
      line: 10,
    }
    const first = s.gate('--record-finding', JSON.stringify({ ...base, summary: 'lost update' }))
    assert.equal(first.fingerprint, 'src/server/x.ts:doThing:race')
    assert.equal(first.created, true)
    s.gate(
      '--record-finding',
      JSON.stringify({ id: 'BH-7', file: 'src/y.ts', status: 'in_flight' }),
    )
    s.gate('--record-finding', JSON.stringify({ id: 'BH-8', file: 'src/z.ts', status: 'wont_fix' }))
    const upd = s.gate(
      '--record-finding',
      JSON.stringify({ ...base, status: 'fixed', fixBranch: 'agents/fix-x' }),
    )
    assert.equal(upd.created, false)
    assert.equal(upd.finding.summary, 'lost update', 'upsert preserves prior fields')
    assert.equal(upd.finding.fixBranch, 'agents/fix-x')

    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.deepEqual(Object.keys(ledger.findings).sort(), [
      'BH-7',
      'BH-8',
      'src/server/x.ts:doThing:race',
    ])
    assert.equal(ledger.findings['src/server/x.ts:doThing:race'].status, 'fixed')
    assert.deepEqual(
      readdirSync(dirname(s.ledger)).filter(f => f.includes('.tmp-')),
      [],
    )

    const out = s.gate()
    assert.deepEqual(out.knownOpenFingerprints, ['BH-7'])
    assert.deepEqual(out.knownFixedFingerprints, ['BH-8', 'src/server/x.ts:doThing:race'])

    assert.equal(s.run('--record-finding', '{"file":"only-file.ts"}').status, 1)
    assert.equal(s.run('--record-finding', '{"id":"BH-9","status":"maybe"}').status, 1)
    assert.equal(s.run('--record-finding', 'not json').status, 1)
  })

  it('fails closed on a corrupt ledger instead of overwriting it', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    mkdirSync(dirname(s.ledger), { recursive: true })
    writeFileSync(s.ledger, '{ truncated')
    const r = s.run()
    assert.equal(r.status, 2)
    assert.match(r.stderr, /corrupt ledger/)
    assert.equal(readFileSync(s.ledger, 'utf8'), '{ truncated')
  })

  it('lists dirty files from non-main worktrees as active leases', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const wt = join(s.dir, 'wt-stream')
    s.git('worktree', 'add', '-q', '-b', 'agents/stream', wt)
    writeFileSync(join(wt, 'src', 'a.ts'), 'edited\n')
    writeFileSync(join(wt, 'src', 'new.ts'), 'new\n')
    writeFileSync(join(s.repo, 'src', 'main-only.ts'), 'main dirt is not a lease\n')
    const out = s.gate()
    assert.deepEqual(out.activeLeaseFiles, ['src/a.ts', 'src/new.ts'])
    assert.equal(out.activeLeaseFilesTruncated, false)
    assert.equal(out.worktrees[0].branch, 'agents/stream')
  })
})
