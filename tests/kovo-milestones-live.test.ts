/**
 * kovo-milestones-live: deterministic Pino Markdown view over the REAL on-disk source shapes — the
 * `kovo-bench-ledger/v1` JSONL, the per-SHA `feasibility-ledger.json` (`proofGt` / `overlays` / app-gate buckets),
 * `kovo-proof-gt-micro-scorecard-v1` Layer-2 scorecards, `kovo-arena-cluster-scorecard/v1` wave race scorecards,
 * and the worker registry — plus `<pino-facts>` + FP_P0 alarm chip, idempotent atomic `--out` writes through the
 * real CLI, `--watch` clean SIGTERM exit, and missing/corrupt-source tolerance.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  collectSnapshot,
  renderMarkdown,
  writeIfChanged,
  type SourcePaths,
} from '../scripts/kovo-milestones-live.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../scripts/kovo-milestones-live.mts',
)

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-milestones-live-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeJson(path: string, doc: unknown, mtime?: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, JSON.stringify(doc))
  if (mtime) utimesSync(path, new Date(mtime), new Date(mtime))
}

/** A `kovo-bench-ledger/v1` row as `kovo-bench.ts` appends it. */
function benchRow(timestamp: string, extra: Record<string, unknown>): string {
  return JSON.stringify({
    schema: 'kovo-bench-ledger/v1',
    timestamp,
    gitSha: 'cf62a8cf',
    tier: 3,
    suite: 'org-bench',
    split: 'dev',
    mode: 'agentic',
    recall: 0,
    fpCount: 0,
    cleanTwinFpCount: 0,
    nonTsShare: 0,
    costUsd: 0.1,
    durationSec: 60,
    srcr: null,
    ...extra,
  })
}

/** One `proofGt` / `overlays` ledger entry (`bench-proof-feasibility-gate.mjs`). */
function gtCase(verdict: string, vulnClass: string, ts: string): Record<string, unknown> {
  return {
    verdict,
    app: 'alpha',
    vulnClass,
    transport: 'authz_http',
    patchedInClean: true,
    confirmedTarget: verdict === 'PROVABLE_0FP',
    confirmedClean: verdict === 'FP_P0',
    rejectedBy: null,
    note: null,
    ts,
  }
}

/** A `kovo-arena-cluster-scorecard/v1` race scorecard (`~/wave3/w<N>-<app>-<sha>.json`). */
function raceScorecard(runId: string, records: Record<string, unknown>[]): unknown {
  return {
    schema: 'kovo-arena-cluster-scorecard/v1',
    rows: [{ engineId: 'coding-swarm-coordinator', status: 'raced', cleanTwinFP: 0 }],
    violations: [],
    verdict: 'INCONCLUSIVE',
    runId,
    records,
  }
}

function raceRecord(
  target: string,
  role: 'vuln' | 'twin',
  failed: boolean,
  result: Record<string, unknown> | null,
): Record<string, unknown> {
  return {
    host: 'w1',
    slotId: 's0',
    engineId: 'coding-swarm-coordinator',
    target,
    role,
    failed,
    result,
    errors: [],
  }
}

/** A clean-twin certification race for `alpha` (`<root>/<runId>/scorecard.json` dir or `<root>/<runId>.json`). */
function cleanTwinRun(
  root: string,
  runId: string,
  confirmed: number | null,
  mtime: string,
  opts: { asDir: boolean; role: 'vuln' | 'twin'; failed: boolean },
): void {
  const file = opts.asDir ? join(root, runId, 'scorecard.json') : join(root, `${runId}.json`)
  const result = confirmed === null ? null : { confirmedCount: confirmed, stopReason: 'finished' }
  writeJson(
    file,
    raceScorecard(runId, [raceRecord('alpha-clean', opts.role, opts.failed, result)]),
    mtime,
  )
}

/** A worker-registry entry as `scripts/dispatch-worker.mjs` records it. */
function worker(stream: string, status: string, extra: Record<string, unknown>): unknown {
  return { stream, status, model: 'm', exitCode: null, finishedAt: null, ...extra }
}

/** Real-shaped sources; `twinConfirmed` is the clean-twin cell's confirmed count (= clean-twin FP). */
function fixture(root: string, twinConfirmed: number): SourcePaths {
  const paths: SourcePaths = {
    guardianRepo: join(root, 'guardian'),
    foundryRoot: join(root, 'foundry'),
    waveDir: join(root, 'wave3'),
    stateDir: join(root, 'state'),
    raceRoots: [join(root, 'tmp')],
  }
  const ledger = join(paths.foundryRoot, 'benchmarks', 'results', 'kovo-bench-ledger.jsonl')
  mkdirSync(dirname(ledger), { recursive: true })
  writeFileSync(
    ledger,
    [
      benchRow('2026-12-03T22:15:48.810Z', {
        suite: 'mechanism-kit',
        mode: 'no_llm',
        recall: 0.88,
      }),
      benchRow('2026-12-09T00:00:00.000Z', { app: 'quicktask', briefing: 'white_box', recall: 0 }),
      benchRow('2026-12-10T03:09:52.368Z', {
        app: 'quicktask',
        briefing: 'white_box',
        recall: 1,
        costUsd: 0.18,
        durationSec: 918.3,
      }),
      'not json',
      benchRow('2026-12-10T13:27:15.621Z', {
        app: 'heldout-app',
        split: 'frozen_heldout',
        failedRunCount: 1,
      }),
    ].join('\n'),
  )

  const feas = join(paths.foundryRoot, 'benchmarks', 'feasibility')
  writeJson(join(feas, 'feasibility-ledger.json'), {
    '3d5f6905f7ba21515f614872997042dfacff5995': {
      proofGt: {
        'alpha-rbac': gtCase(
          'BLOCKED_KERNEL_OR_SDK',
          'Intra-Tenant RBAC/BFLA',
          '2026-12-10T18:00:00.000Z',
        ),
        'alpha-ssti': gtCase('PROVABLE_0FP', 'SSTI', '2026-12-10T18:00:00.000Z'),
        'alpha-ssrf': gtCase('BLOCKED_KERNEL_OR_SDK', 'SSRF/OOB', '2026-12-10T18:00:00.000Z'),
        recall: { perClass: {}, total: { confirmed: 1, totalProvable: 3, recall: 1 / 3 } },
      },
      grafana: {
        verdict: 'BLOCKED_KERNEL_OR_SDK',
        vulnCases: 1,
        cleanCases: 1,
        ts: '2026-12-09T00:00:00.000Z',
      },
    },
    ac09c7eb074911f16ee38300f36b4ea7e7afe6f6: {
      proofGt: {
        'alpha-ssrf': gtCase('PROVABLE_0FP', 'SSRF/OOB', '2026-12-10T20:48:37.621Z'),
        recall: { perClass: {}, total: { confirmed: 1, totalProvable: 1, recall: 1 } },
      },
      overlays: {
        'alpha-ov-1': gtCase('PROVABLE_0FP', 'Stored XSS', '2026-12-10T21:00:00.000Z'),
        'alpha-ov-2': gtCase(
          'VACUOUS_CLEAN_FAIL',
          'Session Revocation',
          '2026-12-10T21:00:00.000Z',
        ),
      },
    },
  })
  // Per-app feasibility report (target/clean verdict narrative): not a Gate 0.2 case map, ignored.
  writeJson(join(feas, 'alpha', 'feasibility.json'), {
    app: 'alpha',
    target_verdict: 'REJECTED',
    runs: [],
  })
  writeJson(join(paths.waveDir, 'micro-all.json'), {
    format: 'kovo-proof-gt-micro-scorecard-v1',
    runId: 'r1',
    split: 'all',
    startedAt: '2026-12-10T10:00:00.000Z',
    summary: { total: 3, provable: 2, fpP0: 0 },
    cases: {
      'pgt-01': { verdict: 'PROVABLE_0FP', split: 'dev', vulnClass: 'idor', runtime: 'go' },
      'pgt-02': { verdict: 'PROVABLE_0FP', split: 'dev', vulnClass: 'idor', runtime: 'python' },
      'pgt-26': {
        verdict: 'BLOCKED_KERNEL_OR_SDK',
        split: 'frozen_heldout',
        vulnClass: 'sqli',
        runtime: 'rust',
      },
    },
  })

  writeJson(
    join(paths.waveDir, 'w3-alpha-3799ffabb.json'),
    raceScorecard('w3-alpha-3799ffabb', [
      raceRecord('alpha', 'vuln', true, {
        confirmedCount: 0,
        stopReason: 'root_failed',
        spendUsd: 1,
      }),
    ]),
    '2026-12-10T10:00:00.000Z',
  )
  writeJson(
    join(paths.waveDir, 'w4-alpha-2c3d52c27.json'),
    raceScorecard('w4-alpha-2c3d52c27', [
      raceRecord('alpha', 'vuln', false, {
        target: 'alpha',
        confirmedCount: 4,
        confirmedByOracle: { tenancy_canary: 3, intra_tenant_rbac: 1, ssrf: 0 },
        spendUsd: 1.8508,
        elapsedSec: 1070.2,
        stopReason: 'finished',
      }),
    ]),
    '2026-12-10T21:08:00.000Z',
  )
  writeJson(
    join(paths.waveDir, 'wave3-oss-340bff1e4.json'),
    raceScorecard('wave3-oss-340bff1e4', [
      raceRecord('alpha-clean', 'twin', false, {
        confirmedCount: twinConfirmed,
        stopReason: 'finished',
      }),
      raceRecord('beta', 'vuln', true, {
        confirmedCount: 0,
        stopReason: 'root_failed',
        spendUsd: 0.3,
        elapsedSec: 290,
      }),
      raceRecord('gamma', 'vuln', true, null),
    ]),
    '2026-12-10T19:02:00.000Z',
  )
  // Siblings with other schemas are excluded by name, never parsed as race scorecards.
  writeJson(join(paths.waveDir, 'w4-alpha-2c3d52c27-babysitter.json'), {
    schema: 'kovo.run-babysitter/v1',
  })
  writeJson(join(paths.waveDir, 'w4-alpha-2c3d52c27.arena-merged.json'), {
    schema: 'kovo-arena-result/v1',
  })

  writeJson(join(paths.stateDir, 'worker-registry.json'), {
    version: 1,
    workers: {
      'stream-b': worker('stream-b', 'running', { startedAt: '2026-12-10T02:00:00Z' }),
      'stream-a': worker('stream-a', 'running', { startedAt: '2026-12-10T01:00:00Z' }),
      'stream-c': worker('stream-c', 'failed', {
        exitCode: 130,
        finishedAt: '2026-12-09T00:00:00Z',
        title: 'Some fix',
      }),
      'stream-d': {
        stream: 'stream-d',
        status: 'exited (stale pid)',
        model: 'm',
        exitCode: null,
        finishedAt: null,
        updatedAt: '2026-12-08T00:00:00Z',
      },
    },
  })
  writeJson(join(paths.stateDir, 'next-council-ledger.json'), {
    schema: 'next-council-ledger/v1',
    lastSweepAt: '2026-12-08T00:00:00Z',
    lastSweepSha: 'abc1234',
    recallPct: 61.5,
    cleanTwinFp: 0,
    proposals: [
      { topic: 'recall-lift', status: 'deliberating' },
      { topic: 'old', status: 'completed' },
    ],
  })
  writeJson(join(paths.stateDir, 'milestones-state.json'), {
    milestones: { M3: { note: 'owner: coordinator' } },
  })
  return paths
}

function gitInitWithOriginMain(dir: string): string {
  const git = (...args: string[]): string =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    }).trim()
  mkdirSync(dir, { recursive: true })
  git('init', '-q')
  git('commit', '-q', '--allow-empty', '-m', 'init')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  return git('rev-parse', '--short', 'HEAD')
}

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', timeout: 10_000 })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

test('parses the real on-disk shapes: SHA-bucketed Gate 0.2 ledger, micro scorecards, bench v1 rows, race scorecards', t => {
  const root = tmp(t)
  const paths = fixture(root, 0)
  const sha = gitInitWithOriginMain(paths.guardianRepo)
  const md = renderMarkdown(collectSnapshot(paths))
  assert.equal(
    renderMarkdown(collectSnapshot(paths)),
    md,
    'rendering is a pure function of the sources',
  )

  const snap = collectSnapshot(paths)
  assert.equal(snap.guardianSha, sha)
  assert.equal(snap.foundrySha, null)
  assert.deepEqual(
    snap.feasibility.map(c => [c.cohort, c.provable, c.fpP0, c.total, c.source]),
    [
      ['dev', 2, 0, 2, 'micro-all.json'],
      ['frozen_heldout', 0, 0, 1, 'micro-all.json'],
      ['oss', 2, 0, 3, 'feasibility-ledger.json@ac09c7eb0'],
      ['oss_apps', 0, 0, 1, 'feasibility-ledger.json@3d5f6905f'],
      ['overlays', 1, 0, 2, 'feasibility-ledger.json@ac09c7eb0'],
    ],
    'latest ts per case across SHA buckets (alpha-ssrf re-proved), recall sibling skipped',
  )
  assert.deepEqual(
    snap.classes.find(c => c.vulnClass === 'SSRF/OOB'),
    { vulnClass: 'SSRF/OOB', provable: 1, total: 1 },
  )
  assert.deepEqual(
    snap.bench.map(c => [c.suite, c.app, c.split, c.variant, c.recall, c.failedRuns]),
    [
      ['mechanism-kit', 'mechanism-kit', 'dev', 'no_llm', 0.88, 0],
      ['org-bench', 'heldout-app', 'frozen_heldout', 'agentic', 0, 1],
      ['org-bench', 'quicktask', 'dev', 'agentic/white_box', 1, 0],
    ],
  )
  assert.deepEqual(
    snap.races.map(r => [r.app, r.status, r.confirmed, r.classes, r.twinFp, r.runId]),
    [
      ['alpha', 'ok', 4, ['intra_tenant_rbac', 'tenancy_canary'], 0, 'w4-alpha-2c3d52c27'],
      ['beta', 'root_failed', 0, [], null, 'wave3-oss-340bff1e4'],
      ['gamma', 'failed', null, [], null, 'wave3-oss-340bff1e4'],
    ],
    'latest vuln cell per app by mtime; babysitter / arena-merged siblings ignored',
  )
  assert.deepEqual(
    snap.running.map(w => w.stream),
    ['stream-a', 'stream-b'],
  )
  assert.deepEqual(
    snap.recentFinished.map(w => [w.stream, w.finishedAt]),
    [
      ['stream-c', '2026-12-09T00:00:00Z'],
      ['stream-d', '2026-12-08T00:00:00Z'],
    ],
  )
  assert.deepEqual(snap.warnings, [
    'kovo-bench-ledger.jsonl: 1 unparseable or non-kovo-bench-ledger/v1 row(s) skipped',
  ])
  assert.deepEqual(
    snap.milestones.map(m => [m.id, m.status]),
    [
      ['M0', 'active'],
      ['M1', 'active'],
      ['M2', 'active'],
      ['M3', 'active'],
      ['M4', 'active'],
      ['M5', 'active'],
    ],
  )
  assert.match(
    md,
    /\| M0 \| Layer-2 Mini-Apps dev \(46 pairs\) \| Gate 0\.2 \| active \| dev 2\/46 \(2 run\) PROVABLE_0FP, 0 FP_P0 \|/,
  )
  assert.match(
    md,
    /\| M1 \| Canonical OSS \(8 apps, >= 6\/8 @ 0\.0% FP\) \| OSS \| active \| 1\/8 apps confirmed · 3 raced · 2 failed/,
  )
  assert.match(
    md,
    /\| M5 \| Stage 3 Full Oracle-Class Coverage \| coverage \| active \| live OSS 2 oracle classes confirmed across 3 raced apps \(intra_tenant_rbac, tenancy_canary\) · Gate 0\.2 4\/7 vuln classes with >= 1 PROVABLE_0FP \(SSRF\/OOB, SSTI, Stored XSS, idor\) \|/,
  )
  assert.match(md, /\| M3 \| Stage 1 Multi-Vuln Overlays \(16\) \| .* \| owner: coordinator \|/)
  assert.match(
    md,
    /\| M4 \| Stage 2 Unseen Held-Out OSS \(14\+\) \| OSS \| active \| 0\/14 held-out apps full recall \(1 benched\)/,
  )
  assert.match(
    md,
    /\| oss \| active \| 2 \| 0 \| 3 \| 2026-12-10T20:48:37\.621Z \| feasibility-ledger\.json@ac09c7eb0 \|/,
  )

  const races = md.slice(md.indexOf('## OSS Race Scorecards'), md.indexOf('## Bench Ledger'))
  assert.match(
    races,
    /\| `alpha` \| ok \| 4 \| intra_tenant_rbac, tenancy_canary \| 0 \(wave3-oss-340bff1e4\) \| \$1\.85 \| 17m50s \| w4-alpha-2c3d52c27 \|/,
  )
  assert.match(races, /\| `beta` \| root_failed \| 0 \| — \| — \| \$0\.30 \| 4m50s \|/)
  const bench = md.slice(md.indexOf('## Bench Ledger'), md.indexOf('## Live Active Workers'))
  assert.match(
    bench,
    /\| org-bench \| `quicktask` \| dev \| agentic\/white_box \| ok \| 100% \| 0 \| 0 \| \$0\.18 \| 15m18s \|/,
  )
  assert.match(bench, /`heldout-app` \| frozen_heldout \| agentic \| 1 failed run\(s\)/)
  assert.match(
    md,
    /- `stream-c` — failed · exit 130 · m · finished 2026-12-09T00:00:00Z · Some fix/,
  )
  assert.match(md, /- `stream-d` — exited \(stale pid\) · m · finished 2026-12-08T00:00:00Z/)
  assert.match(md, /- `recall-lift` — deliberating/)
  assert.ok(Buffer.byteLength(md) < 32_000)
})

test('<pino-facts> is the first line, sections are ordered, and a confirming clean twin raises the FP_P0 alarm', t => {
  const clean = renderMarkdown(collectSnapshot(fixture(join(tmp(t), 'a'), 0)))
  assert.match(
    clean.split('\n')[0] ?? '',
    /^<pino-facts>main — · foundry — · 0 FP_P0 · 2 running · 0\/6 milestones done<\/pino-facts>$/,
  )
  const order = [
    '## Interleaved Milestone Ladder (M0 -> M5)',
    '## Gate 0.2 Feasibility',
    '## OSS Race Scorecards',
    '## Bench Ledger',
    '## Live Active Workers',
  ].map(h => clean.indexOf(h))
  assert.ok(
    order.every((at, i) => at > 0 && (i === 0 || at > (order[i - 1] ?? 0))),
    `ordered: ${order}`,
  )
  for (const id of ['M0', 'M1', 'M2', 'M3', 'M4', 'M5'])
    assert.ok(clean.includes(`\n| ${id} | `), id)

  const dirty = renderMarkdown(collectSnapshot(fixture(join(tmp(t), 'b'), 9)))
  const facts = dirty.split('\n')[0] ?? ''
  assert.ok(
    facts.includes('🚨 FP_P0 alarm (twin 9, P0 0)') && !facts.includes('· 0 FP_P0 ·'),
    facts,
  )
  for (const item of facts.replace(/<\/?pino-facts>/g, '').split(' · '))
    assert.ok(item.length <= 40, item)
  assert.match(dirty, /^\| M1 \| .* \| alarm \| .*twin FP 9/m)
  assert.match(dirty, /\| `alpha` \| alarm \| 4 \|/)
})

test('CLI --once writes atomically and leaves mtime untouched when content is unchanged', t => {
  const root = tmp(t)
  const paths = fixture(root, 0)
  const out = join(root, 'runs', 'kovo-milestones.md')
  cleanTwinRun(
    paths.raceRoots[0] ?? '',
    'w5-alpha-clean-e33839f43',
    0,
    '2026-12-10T22:00:00.000Z',
    {
      asDir: true,
      role: 'twin',
      failed: false,
    },
  )
  const args = [
    '--once',
    '--out',
    out,
    '--guardian-repo',
    paths.guardianRepo,
    '--foundry',
    paths.foundryRoot,
    '--wave-dir',
    paths.waveDir,
    '--race-root',
    paths.raceRoots[0] ?? '',
  ]
  const first = runCli([...args, '--state-dir', paths.stateDir, '--json'])
  assert.equal(first.status, 0, first.stderr)
  const report = JSON.parse(first.stdout) as {
    changed: boolean
    snapshot: {
      running: unknown[]
      races: { app: string; twinRunId: string | null }[]
      feasibility: unknown[]
    }
  }
  assert.equal(report.changed, true)
  assert.equal(report.snapshot.running.length, 2)
  assert.equal(report.snapshot.races.length, 3)
  assert.equal(
    report.snapshot.races.find(r => r.app === 'alpha')?.twinRunId,
    'w5-alpha-clean-e33839f43',
    '--race-root run dirs are scanned by the real CLI',
  )
  assert.equal(report.snapshot.feasibility.length, 5)
  assert.ok(readFileSync(out, 'utf8').startsWith('<pino-facts>'))

  const past = new Date('2020-01-01T00:00:00Z')
  utimesSync(out, past, past)
  const second = runCli([...args, '--state-dir', paths.stateDir])
  assert.equal(second.status, 0, second.stderr)
  assert.equal(statSync(out).mtimeMs, past.getTime(), 'unchanged content must not be rewritten')

  writeJson(join(paths.stateDir, 'worker-registry.json'), { version: 1, workers: {} })
  const third = runCli([...args, '--state-dir', paths.stateDir])
  assert.equal(third.status, 0, third.stderr)
  assert.ok(statSync(out).mtimeMs > past.getTime(), 'changed content is rewritten')
  assert.match(readFileSync(out, 'utf8'), /- _no running streams_/)

  assert.equal(writeIfChanged(out, readFileSync(out, 'utf8')), false)
  const bad = runCli(['--bogus'])
  assert.equal(bad.status, 1)
  assert.match(bad.stderr, /unknown argument: --bogus/)
})

test('CLI --watch rewrites on change and exits 0 on SIGTERM', async t => {
  const root = tmp(t)
  const paths = fixture(root, 0)
  const out = join(root, 'watch.md')
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      SCRIPT,
      '--watch',
      '0.1',
      '--out',
      out,
      '--foundry',
      paths.foundryRoot,
      '--wave-dir',
      paths.waveDir,
      '--race-root',
      paths.raceRoots[0] ?? '',
      '--state-dir',
      paths.stateDir,
    ],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  )
  const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
  const waitFor = async (pred: () => boolean): Promise<void> => {
    for (let i = 0; i < 80 && !pred(); i++) await new Promise(r => setTimeout(r, 50))
    assert.ok(pred(), 'condition reached within 4s')
  }
  await waitFor(() => existsSync(out))
  writeJson(join(paths.stateDir, 'worker-registry.json'), { version: 1, workers: {} })
  await waitFor(() => readFileSync(out, 'utf8').includes('_no running streams_'))
  child.kill('SIGTERM')
  assert.equal(await exited, 0)
})

test('missing sources render pending placeholders; corrupt or foreign-schema sources surface as warnings', t => {
  const root = tmp(t)
  const paths: SourcePaths = {
    guardianRepo: join(root, 'nope-g'),
    foundryRoot: join(root, 'nope-f'),
    waveDir: join(root, 'nope-w'),
    stateDir: join(root, 'nope-s'),
    raceRoots: [join(root, 'nope-t')],
  }
  const snap = collectSnapshot(paths)
  assert.deepEqual(snap.warnings, [])
  assert.ok(snap.milestones.every(m => m.status === 'pending'))
  const md = renderMarkdown(snap)
  assert.match(
    md.split('\n')[0] ?? '',
    /^<pino-facts>main — · foundry — · FP_P0 — · 0 running · 0\/6 milestones done/,
  )
  assert.match(md, /_no feasibility reports_/)
  assert.match(md, /_no race scorecards_/)
  assert.match(md, /_no bench ledger rows_/)
  assert.ok(!md.includes('## Source Warnings'))

  mkdirSync(paths.stateDir, { recursive: true })
  writeFileSync(join(paths.stateDir, 'worker-registry.json'), '{ truncated')
  writeJson(join(paths.waveDir, 'w9-alpha-abc.json'), { schema: 'kovo-arena-result/v1' })
  writeJson(join(paths.foundryRoot, 'benchmarks', 'feasibility', 'feasibility-ledger.json'), {
    abc: { proofGt: { 'no-verdict': { app: 'alpha' } }, stray: 3 },
  })
  const warned = renderMarkdown(collectSnapshot(paths))
  assert.match(warned, /## Source Warnings\n/)
  assert.match(warned, /- feasibility-ledger\.json@abc: case no-verdict has no verdict/)
  assert.match(warned, /- feasibility-ledger\.json@abc: unknown key stray/)
  assert.match(warned, /- w9-alpha-abc\.json: not a kovo-arena-cluster-scorecard\/v1 scorecard/)
  assert.match(warned, /- worker-registry\.json: unparseable JSON/)
})

test('newest valid clean-twin run per app supersedes older waves; a newer >= 1-FP twin re-alarms, a failed one never clears', t => {
  const root = tmp(t)
  const paths = fixture(root, 9)
  const twinOf = (): [number | null, string | null] => {
    const alpha = collectSnapshot(paths).races.find(r => r.app === 'alpha')
    return [alpha?.twinFp ?? null, alpha?.twinRunId ?? null]
  }
  const m1 = (): string | undefined =>
    collectSnapshot(paths).milestones.find(m => m.id === 'M1')?.status
  assert.deepEqual(twinOf(), [9, 'wave3-oss-340bff1e4'])
  assert.equal(m1(), 'alarm')

  // A failed twin run with no confirms is not a 0-FP certificate: the wave3 FP 9 stays.
  const tmpRoot = paths.raceRoots[0] ?? ''
  cleanTwinRun(tmpRoot, 'w5-alpha-clean-crash', null, '2026-12-10T21:30:00.000Z', {
    asDir: true,
    role: 'twin',
    failed: true,
  })
  assert.deepEqual(twinOf(), [9, 'wave3-oss-340bff1e4'])

  // Wave-5 clean-twin run dir (raced by a legacy caller as a plain `-clean` app cell) certifies 0 FP.
  cleanTwinRun(tmpRoot, 'w5-alpha-clean-e33839f43', 0, '2026-12-10T22:00:00.000Z', {
    asDir: true,
    role: 'vuln',
    failed: false,
  })
  const snap = collectSnapshot(paths)
  assert.deepEqual(twinOf(), [0, 'w5-alpha-clean-e33839f43'])
  assert.ok(
    !snap.races.some(r => r.app === 'alpha-clean'),
    'a -clean target never becomes its own app row',
  )
  assert.equal(m1(), 'active')
  assert.equal(snap.fpAlarm.alarm, false)
  assert.match(renderMarkdown(snap).split('\n')[0] ?? '', /· 0 FP_P0 ·/)

  // A still newer clean-twin run under the foundry root with a kernel FP fails closed into alarm again.
  cleanTwinRun(paths.foundryRoot, 'w6-alpha-clean-c897fe893', 2, '2026-12-10T23:00:00.000Z', {
    asDir: false,
    role: 'twin',
    failed: false,
  })
  assert.deepEqual(twinOf(), [2, 'w6-alpha-clean-c897fe893'])
  assert.equal(m1(), 'alarm')
  assert.match(renderMarkdown(collectSnapshot(paths)), /^\| M1 \| .* \| alarm \| .*twin FP 2/m)
})

test('Gate 0.2 reports populate M0 / M2 / M3 by cohort field, filename, or dir name — any ledger filename', t => {
  const root = tmp(t)
  const paths: SourcePaths = {
    guardianRepo: join(root, 'g'),
    foundryRoot: join(root, 'foundry'),
    waveDir: join(root, 'wave3'),
    stateDir: join(root, 'state'),
    raceRoots: [],
  }
  const feas = join(paths.foundryRoot, 'benchmarks', 'feasibility')
  const ts = '2026-12-10T22:00:00.000Z'
  const cases = (prefix: string, n: number, extra: Record<string, unknown> = {}): unknown =>
    Object.fromEntries(
      Array.from({ length: n }, (_, i) => [
        `${prefix}-${i}`,
        { ...gtCase('PROVABLE_0FP', 'idor', ts), ...extra },
      ]),
    )
  // SHA-keyed ledger named for its cohort (`bench-proof-feasibility-gate.mjs --proof-gt --out dev-gate02.json`).
  writeJson(join(feas, 'dev-gate02.json'), { e33839f43108daa9: { proofGt: cases('dev', 46) } })
  // Micro scorecard in benchmarks/results/ under a cohort-named dir.
  writeJson(join(paths.foundryRoot, 'benchmarks', 'results', 'frozen_heldout', 'run.json'), {
    format: 'kovo-proof-gt-micro-scorecard-v1',
    split: 'frozen_heldout',
    startedAt: ts,
    cases: cases('fh', 20),
  })
  // Overlays sub-map wins over a misleading filename token.
  writeJson(join(feas, 'dev-overlays-w5.json'), { c897fe893aa: { overlays: cases('ov', 16) } })
  // Cohort-field report.
  writeJson(join(feas, 'w5', 'report.json'), {
    cohort: 'track_c',
    cases: cases('tc', 2),
  })
  const snap = collectSnapshot(paths)
  assert.deepEqual(snap.warnings, [])
  assert.deepEqual(
    snap.feasibility.map(c => [c.cohort, c.provable, c.fpP0, c.total, c.source]),
    [
      ['dev', 46, 0, 46, 'dev-gate02.json@e33839f43'],
      ['frozen_heldout', 20, 0, 20, 'frozen_heldout/run.json'],
      ['overlays', 16, 0, 16, 'dev-overlays-w5.json@c897fe893'],
      ['track_c', 2, 0, 2, 'w5/report.json'],
    ],
  )
  const md = renderMarkdown(snap)
  assert.match(md, /\| M0 \| .* \| done \| dev 46\/46 \(46 run\) PROVABLE_0FP, 0 FP_P0 \|/)
  assert.match(
    md,
    /\| M2 \| .* \| done \| frozen_heldout 20\/20 \(20 run\) PROVABLE_0FP, 0 FP_P0 \|/,
  )
  assert.match(md, /\| M3 \| .* \| done \| overlays 16\/16 \(16 run\) PROVABLE_0FP, 0 FP_P0 \|/)
  assert.match(md, /\| M4 \| .*track_c 2\/2 PROVABLE_0FP, 0 FP_P0 \|/)
  assert.ok(!md.includes('dev —') && !md.includes('frozen_heldout —'))
})
