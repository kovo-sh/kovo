/**
 * Real-process E2Es for `scripts/recall-cliff-detector.mts` (ENCODE-RECALL-LOOP a + c) and its live-status consumer
 * `scripts/sync-priorities.mjs`: blind-safe aggregates, Stage 0–6 funnel + Top 3 cliffs, the >= 15% council trigger and
 * its fingerprint dedup, idempotent 0600 `--append`, run-id / cliff dedup of enqueued `track=recall` rows, Markdown input
 * rendered by the real death-map producer, and the sync-priorities funnel block (present / absent / unreadable).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(REPO, 'scripts', 'recall-cliff-detector.mts')
const SYNC = join(REPO, 'scripts', 'sync-priorities.mjs')
const LEAKS = ['secret-dev', 'sealed-app-zeta']
// The real death-map producer formatter (untyped .mjs; a computed specifier keeps tsc from resolving it).
const DEATH_MAP_MODULE = '../scripts/recall-death-map.mjs'
const { renderMarkdown } = (await import(DEATH_MAP_MODULE)) as {
  renderMarkdown: (report: unknown) => string
}

interface TargetSpec {
  target: string
  pairRole?: 'target' | 'clean_twin'
  confirmed: number | null
  ub: number | null
  gt?: number | null
  http2xx: number
  leads?: number
  kis?: number
  rejects?: [string, number][]
  sealed?: boolean
}

function target(s: TargetSpec) {
  const rejects = (s.rejects ?? []).map(([reasonCode, count]) => ({ reasonCode, count }))
  return {
    target: s.target,
    pairRole: s.pairRole ?? 'target',
    confirmed: s.confirmed,
    ubCeiling: s.ub,
    groundTruthCeiling: s.gt ?? null,
    harvested2xxOps: s.http2xx,
    tenantHeadersObserved: 0,
    http2xx: s.http2xx,
    httpTotal: s.http2xx + 5,
    agentic2xxRate: s.http2xx / (s.http2xx + 5),
    turnsTotal: 9,
    firstProve: null,
    stageRows: {
      endpoints: 1,
      swarmUnits: 0,
      verificationLeads: s.leads ?? 0,
      kernelInputSnapshots: s.kis ?? 0,
    },
    toolCallsByTool: [],
    top3Rejections: rejects,
    rejectionHistogram: [],
    topRejectsByOracle: [],
    storedLeadRejections: null,
    triggers: [],
    cliffReasons: [],
    cliffScore: 0,
    ...(s.sealed ? { heldOut: true, firewalled: true } : {}),
  }
}

/**
 * Lost bugs: rejected 8, unreachable 6, never-requested 4, requested-never-proved 3 (+1 from the unlisted label the
 * manifest predicate seals despite no firewalled flag), wrong-oracle 2, sealed 6.
 */
function deathMap(sealedLabel = 'sealed-app-zeta') {
  return {
    schema: 'kovo.recall-death-map/v1',
    truncated: false,
    targets: [
      target({
        target: 'secret-dev-alpha',
        confirmed: 2,
        ub: 10,
        http2xx: 50,
        rejects: [['missing_valid_control', 40]],
      }),
      target({ target: 'secret-dev-beta', confirmed: 0, ub: 5, gt: 6, http2xx: 0 }),
      target({ target: 'secret-dev-gamma', confirmed: 0, ub: 4, http2xx: 9 }),
      target({
        target: 'secret-dev-delta',
        confirmed: 0,
        ub: 3,
        http2xx: 9,
        leads: 2,
        rejects: [['verify_backend_unavailable', 5]],
      }),
      target({
        target: 'secret-dev-epsilon',
        confirmed: 0,
        ub: 2,
        http2xx: 9,
        rejects: [
          ['secret-dev-epsilon_custom', 100],
          ['xss_unsupported_class', 9],
        ],
      }),
      target({
        target: sealedLabel,
        confirmed: 1,
        ub: 7,
        http2xx: 10,
        kis: 3,
        rejects: [['sealed-app-zeta_leak', 3]],
        sealed: true,
      }),
      target({
        target: 'secret-dev-unlisted',
        confirmed: 0,
        ub: 1,
        http2xx: 9,
        rejects: [['missing_valid_control', 50]],
      }),
      target({
        target: 'secret-dev-alpha-clean',
        pairRole: 'clean_twin',
        confirmed: 0,
        ub: null,
        http2xx: 4,
      }),
      target({ target: 'secret-dev-unscored', confirmed: 0, ub: null, http2xx: 4 }),
    ],
    rankedBottleneck: null,
    control_cells: 1,
    unknown_pair_cells: 0,
    findings_unavailable: 0,
    fp_safety: {
      status: 'pass',
      control_cells: 1,
      missing_control_cells: 0,
      fp_cells: [],
      unavailable_cells: [],
    },
  }
}

const SEEDER = {
  cells: [
    { status: 'refused', bugs: 5, app: 'sealed-app-zeta', note: 'secret-dev seeding text' },
    { status: 'seeded', bugs: 3 },
  ],
}

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'recall-cliff-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const env = { ...process.env, HOME: dir, KOVO_STATE_DIR: state }
  const write = (name: string, data: unknown) => {
    const p = join(dir, name)
    writeFileSync(p, typeof data === 'string' ? data : JSON.stringify(data))
    return p
  }
  const manifest = writeRecallCorpusManifest(dir, {
    ...Object.fromEntries(
      ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'unscored'].map(n => [
        `secret-dev-${n}`,
        'train' as const,
      ]),
    ),
    'secret-dev-alpha-clean': 'clean_twin',
  })
  const run = (args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, '--corpus-manifest', manifest, ...args], {
      encoding: 'utf8',
      env,
    })
  return { dir, state, env, write, run, snapshot: join(state, 'recall-funnel-latest.json') }
}

const assertBlind = (text: string) => {
  for (const leak of LEAKS) assert.ok(!text.includes(leak), `output leaked ${leak}`)
}
const mode = (p: string) => statSync(p).mode & 0o777

describe('recall-cliff-detector.mts real process', { concurrency: true }, () => {
  test('blind-safe funnel, Top 3 cliffs and >= 15% council trigger', (t: TestContext) => {
    const s = sandbox(t)
    const dm = s.write('dm.json', deathMap())
    const seeder = s.write('seeder.json', SEEDER)
    const r = s.run(['--death-map', dm, '--seeder-diagnostic', seeder, '--json'])
    assert.equal(r.status, 0, r.stderr)
    assertBlind(r.stdout)
    assertBlind(readFileSync(s.snapshot, 'utf8'))
    assert.equal(mode(s.snapshot), 0o600)
    const snap = JSON.parse(r.stdout)
    assert.equal(snap.schema, 'kovo.recall-funnel/v1')
    const bugs = Object.fromEntries(
      snap.funnel.map((row: { stage: string; bugs: number }) => [row.stage, row.bugs]),
    )
    assert.deepEqual(bugs, {
      seeder_refused: 5,
      unreachable: 6,
      never_requested: 4,
      requested_never_proved: 4,
      wrong_oracle: 2,
      right_oracle_rejected: 8,
      sealed_oracle_withheld: 6,
      confirmed: 3,
    })
    assert.equal(snap.missedBugs, 35)
    assert.deepEqual(
      [snap.scoredCells, snap.sealedCells, snap.unscoredCells, snap.controlCells],
      [7, 2, 1, 1],
    )
    const wrong = snap.funnel.find((row: { stage: string }) => row.stage === 'wrong_oracle')
    assert.deepEqual(wrong.topRejectCodes, [
      { code: 'unregistered', count: 100 },
      { code: 'xss_unsupported_class', count: 9 },
    ])
    assert.deepEqual(
      snap.cliffs.map((c: { mode: string; bugsLost: number; councilCandidate: boolean }) => [
        c.mode,
        c.bugsLost,
        c.councilCandidate,
      ]),
      [
        ['right_oracle_rejected:missing_valid_control', 8, true],
        ['unreachable', 6, true],
        ['seeder_refused', 5, false],
      ],
    )
    assert.equal(snap.council.status, 'new')
    assert.deepEqual(snap.council.modes, [
      'right_oracle_rejected:missing_valid_control',
      'unreachable',
    ])
    const again = s.run(['--death-map', dm, '--seeder-diagnostic', seeder, '--json'])
    assert.equal(JSON.parse(again.stdout).council.status, 'unchanged')
    const strict = s.run(['--death-map', dm, '--council-threshold', '0.5', '--json'])
    assert.equal(JSON.parse(strict.stdout).council.status, 'none')
  })

  test('--append upserts one 0600 section idempotently, preserving neighbours', (t: TestContext) => {
    const s = sandbox(t)
    const dm = s.write('dm.json', deathMap())
    const card = s.write('SCORECARD.md', '# Scorecard\n\nintro\n\n## Later section\n\nkeep me\n')
    const pack = join(s.dir, 'nested', 'ACTION_PACK.md')
    for (let i = 0; i < 2; i++) {
      const r = s.run(['--death-map', dm, '--append', card, '--append', pack])
      assert.equal(r.status, 0, r.stderr)
      assertBlind(r.stdout)
    }
    for (const p of [card, pack]) {
      const text = readFileSync(p, 'utf8')
      assertBlind(text)
      assert.equal(mode(p), 0o600)
      assert.equal(text.split('## Top 3 Recall Cliffs ($0)').length, 2, 'exactly one section')
      assert.match(text, /1\. `right_oracle_rejected:missing_valid_control`/)
    }
    const card2 = readFileSync(card, 'utf8')
    assert.ok(card2.startsWith('# Scorecard\n\nintro\n'))
    assert.match(card2, /## Later section\n\nkeep me\n/)
  })

  test('--enqueue-cliffs upserts track=recall rows once per fresh run id and changed cliffs', (t: TestContext) => {
    const s = sandbox(t)
    const dm = s.write('dm.json', deathMap())
    const backlog = join(s.state, 'coord-backlog.jsonl')
    const rows = () =>
      readFileSync(backlog, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    const enqueue = (runId: string, file = dm) => {
      const r = s.run(['--death-map', file, '--run-id', runId, '--enqueue-cliffs', '--json'])
      assert.equal(r.status, 0, r.stderr)
      assert.ok(!r.stdout.includes(runId), 'run id is hashed, never emitted')
      return JSON.parse(r.stdout).enqueue
    }
    assert.equal(enqueue('bench-run-1').kind, 'enqueued')
    const first = rows()
    assert.deepEqual(
      first.map(i => [i.track, i.priority, i.ref]),
      [
        ['recall', 'p0', 'recall-cliff:right_oracle_rejected:missing_valid_control'],
        ['recall', 'p0', 'recall-cliff:unreachable'],
        ['recall', 'p1', 'recall-cliff:never_requested'],
      ],
    )
    for (const i of first)
      for (const f of i.files) assert.ok(existsSync(join(REPO, f)), `owner ${f} exists`)
    assertBlind(readFileSync(backlog, 'utf8'))
    assert.deepEqual(enqueue('bench-run-1'), { kind: 'skipped', reason: 'unchanged_run' })
    assert.deepEqual(enqueue('bench-run-2'), { kind: 'skipped', reason: 'unchanged_cliffs' })
    const shifted = deathMap()
    shifted.targets[1]!.ubCeiling = 30
    assert.equal(enqueue('bench-run-3', s.write('dm2.json', shifted)).kind, 'enqueued')
    assert.equal(rows().length, 3, 'coord-backlog dedups the same cliffs by track/files/ref')
    const bad = s.run(['--death-map', dm, '--enqueue-cliffs'])
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /--enqueue-cliffs requires --run-id/)
  })

  test('reads the real death-map Markdown table and fails closed on truncation', (t: TestContext) => {
    const s = sandbox(t)
    const md = s.write('dm.md', renderMarkdown(deathMap('held-out:6')))
    const r = s.run(['--death-map', md, '--json'])
    assert.equal(r.status, 0, r.stderr)
    assertBlind(r.stdout)
    const snap = JSON.parse(r.stdout)
    const bugs = Object.fromEntries(
      snap.funnel.map((row: { stage: string; bugs: number }) => [row.stage, row.bugs]),
    )
    assert.equal(bugs.unreachable, 6)
    assert.equal(bugs.right_oracle_rejected, 8)
    assert.equal(bugs.wrong_oracle, 2)
    assert.equal(snap.sealedCells, 2)
    const cut = s.write(
      'cut.md',
      `${renderMarkdown(deathMap())}\n- … 3 more lines omitted (use --json)\n`,
    )
    const bad = s.run(['--death-map', cut])
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /truncated/)
  })
})

describe('sync-priorities.mjs recall funnel block', () => {
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  test(
    'renders the snapshot block, stays clean when absent and notes an unreadable snapshot',
    {
      skip: realGit ? false : 'git not on PATH',
    },
    (t: TestContext) => {
      const s = sandbox(t)
      const repo = join(s.dir, 'repo')
      const git = (...args: string[]) => {
        const g = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env: s.env })
        assert.equal(g.status, 0, g.stderr)
      }
      spawnSync('git', ['init', '-q', '-b', 'main', repo], { env: s.env })
      git(
        '-c',
        'user.email=qa@example.invalid',
        '-c',
        'user.name=qa',
        'commit',
        '-q',
        '--allow-empty',
        '-m',
        'init',
      )
      const out = join(s.state, 'live-status.md')
      const sync = () => {
        const r = spawnSync(process.execPath, [SYNC, '--repo', repo, '--out', out, '--quiet'], {
          encoding: 'utf8',
          env: { ...s.env, KOVO_GATE_STATE_DIR: s.state },
        })
        assert.equal(r.status, 0, r.stderr)
        return readFileSync(out, 'utf8')
      }
      assert.ok(!sync().includes('Recall Funnel'), 'absent snapshot renders nothing')
      assert.equal(s.run(['--death-map', s.write('dm.json', deathMap())]).status, 0)
      const live = sync()
      assertBlind(live)
      assert.match(live, /### Recall Funnel \(Stage 0–6\) & Top Cliffs/)
      assert.match(live, /\| Stage 5 right-oracle-rejected \| 8 \|/)
      assert.match(live, /1\. `right_oracle_rejected:missing_valid_control`/)
      assert.match(live, /RECOMMENDED/)
      writeFileSync(s.snapshot, '{not json')
      assert.match(sync(), /_Snapshot unreadable: snapshot JSON does not parse: /)
    },
  )
})
