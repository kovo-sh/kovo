/**
 * kovo-milestones-live: deterministic Pino Markdown view over local ledgers (bench ledger, Gate 0.2
 * feasibility, worker registry, next-council ledger), `<pino-facts>` first line + FP_P0 alarm chip,
 * idempotent atomic `--out` writes through the real CLI, `--watch` clean SIGTERM exit, and missing-file tolerance.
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

function writeJson(path: string, doc: unknown): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, JSON.stringify(doc))
}

function benchRow(
  app: string,
  split: string,
  recordedAt: string,
  extra: Record<string, unknown>,
): string {
  return JSON.stringify({
    suite: 'realistic-bench',
    app,
    split,
    recordedAt,
    status: 'VALID',
    ...extra,
  })
}

/** Synthetic sources; `cleanTwinFp` feeds the next-council ledger. */
function fixture(root: string, cleanTwinFp: number): SourcePaths {
  const paths: SourcePaths = {
    guardianRepo: join(root, 'guardian'),
    foundryRoot: join(root, 'foundry'),
    stateDir: join(root, 'state'),
  }
  const ledger = join(paths.foundryRoot, 'benchmarks', 'results', 'kovo-bench-ledger.jsonl')
  mkdirSync(dirname(ledger), { recursive: true })
  writeFileSync(
    ledger,
    [
      benchRow('alpha-oss', 'dev', '2026-12-01T00:00:00Z', {
        confirmed: 1,
        targets: 4,
        recall: 0.25,
      }),
      benchRow('alpha-oss', 'dev', '2026-12-05T00:00:00Z', {
        confirmed: 3,
        targets: 4,
        recall: 0.75,
        cwe: ['CWE-639', 'CWE-285'],
        costUsd: 1.234,
        durationMs: 125_000,
        decoyFalsePositives: 0,
        unmatchedFalsePositives: 0,
      }),
      'not json',
      benchRow('beta-oss', 'held-out', '2026-12-06T00:00:00Z', {
        confirmed: 2,
        targets: 2,
        recall: 1,
      }),
      benchRow('mini-one', 'dev', '2026-12-07T00:00:00Z', { confirmed: 5, targets: 5, recall: 1 }),
    ].join('\n'),
  )
  const feas = join(paths.foundryRoot, 'benchmarks', 'feasibility')
  writeJson(join(feas, 'gate0-dev-old.json'), {
    generatedAt: '2026-11-01T00:00:00Z',
    counts: { PROVABLE_0FP: 1, FP_P0: 0, BLOCKED: 3 },
  })
  writeJson(join(feas, 'gate0-dev.json'), {
    generatedAt: '2026-12-02T00:00:00Z',
    counts: { PROVABLE_0FP: 4, FP_P0: 0 },
  })
  writeJson(join(feas, 'nested', 'oss-run.json'), {
    cohort: 'oss',
    generatedAt: '2026-12-03T00:00:00Z',
    apps: [{ classification: 'PROVABLE_0FP' }, { classification: 'NOT_PROVABLE' }],
  })
  writeJson(join(paths.stateDir, 'worker-registry.json'), {
    version: 1,
    workers: {
      'stream-b': {
        stream: 'stream-b',
        status: 'running',
        model: 'm',
        startedAt: '2026-12-10T02:00:00Z',
      },
      'stream-a': {
        stream: 'stream-a',
        status: 'running',
        model: 'm',
        startedAt: '2026-12-10T01:00:00Z',
      },
      'stream-c': {
        stream: 'stream-c',
        status: 'failed',
        model: 'm',
        exitCode: 130,
        finishedAt: '2026-12-09T00:00:00Z',
        title: 'Some fix',
      },
    },
  })
  writeJson(join(paths.stateDir, 'next-council-ledger.json'), {
    lastSweepAt: '2026-12-08T00:00:00Z',
    lastSweepSha: 'abc1234',
    recallPct: 61.5,
    cleanTwinFp,
    proposals: [
      { topic: 'recall-lift', status: 'deliberating' },
      { topic: 'old', status: 'completed' },
    ],
  })
  writeJson(join(paths.stateDir, 'milestones-state.json'), {
    miniApps: ['mini-one'],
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

test('renders a deterministic view from synthetic ledgers (latest rows, cohorts, workers, overrides)', t => {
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
  const alpha = snap.bench.find(c => c.app === 'alpha-oss')
  assert.equal(alpha?.confirmed, 3, 'latest recordedAt row wins')
  assert.deepEqual(alpha?.cwe, ['CWE-285', 'CWE-639'])
  assert.deepEqual(
    snap.feasibility.map(c => [c.cohort, c.provable, c.fpP0, c.total]),
    [
      ['dev', 4, 0, 4],
      ['oss', 1, 0, 2],
    ],
  )
  assert.deepEqual(
    snap.running.map(w => w.stream),
    ['stream-a', 'stream-b'],
  )
  assert.deepEqual(snap.warnings, ['kovo-bench-ledger.jsonl: 1 unparseable row(s) skipped'])
  assert.deepEqual(
    snap.milestones.map(m => [m.id, m.status]),
    [
      ['M0', 'done'],
      ['M1', 'done'],
      ['M2', 'done'],
      ['M3', 'active'],
      ['M4', 'active'],
      ['M5', 'active'],
    ],
  )

  const oss = md.slice(md.indexOf('## Real-World OSS Recall'), md.indexOf('## Layer-2 Mini-Apps'))
  const mini = md.slice(md.indexOf('## Layer-2 Mini-Apps'), md.indexOf('## Live Active Workers'))
  assert.match(
    oss,
    /\| `alpha-oss` \| dev \| VALID \| 3\/4 \| 75% \| 0 \| CWE-285, CWE-639 \| \$1\.23 \| 2m05s \|/,
  )
  assert.match(oss, /`beta-oss` \| held-out/)
  assert.ok(!oss.includes('mini-one') && mini.includes('`mini-one`'))
  assert.match(
    md,
    /\| M3 \| Canonical OSS recall \(dev split\) \| north star \| active \| .* \| owner: coordinator \|/,
  )
  assert.match(
    md,
    /- `stream-c` — failed · exit 130 · m · finished 2026-12-09T00:00:00Z · Some fix/,
  )
  assert.match(md, /- `recall-lift` — deliberating/)
  assert.ok(Buffer.byteLength(md) < 32_000)
})

test('<pino-facts> is the first line, sections are ordered, and cleanTwinFp > 0 raises the FP_P0 alarm chip', t => {
  const clean = renderMarkdown(collectSnapshot(fixture(join(tmp(t), 'a'), 0)))
  const lines = clean.split('\n')
  assert.match(
    lines[0] ?? '',
    /^<pino-facts>main — · foundry — · 0 FP_P0 · 2 running · 3\/6 milestones done<\/pino-facts>$/,
  )
  const order = [
    '## Interleaved Milestone Ladder (M0 -> M5)',
    '## Real-World OSS Recall',
    '## Layer-2 Mini-Apps',
    '## Live Active Workers',
  ].map(h => clean.indexOf(h))
  assert.ok(
    order.every((at, i) => at > 0 && (i === 0 || at > (order[i - 1] ?? 0))),
    `ordered: ${order}`,
  )
  for (const id of ['M0', 'M1', 'M2', 'M3', 'M4', 'M5'])
    assert.ok(clean.includes(`\n| ${id} | `), id)

  const dirty = renderMarkdown(collectSnapshot(fixture(join(tmp(t), 'b'), 2)))
  const facts = dirty.split('\n')[0] ?? ''
  assert.ok(
    facts.includes('🚨 FP_P0 alarm (twin 2, P0 0)') && !facts.includes('· 0 FP_P0 ·'),
    facts,
  )
  for (const item of facts.replace(/<\/?pino-facts>/g, '').split(' · '))
    assert.ok(item.length <= 40, item)
  assert.match(dirty, /^\| M0 \| .* \| alarm \|/m)
})

test('CLI --once writes atomically and leaves mtime untouched when content is unchanged', t => {
  const root = tmp(t)
  const paths = fixture(root, 0)
  const out = join(root, 'runs', 'kovo-milestones.md')
  const args = [
    '--once',
    '--out',
    out,
    '--guardian-repo',
    paths.guardianRepo,
    '--foundry',
    paths.foundryRoot,
  ]
  const first = runCli([...args, '--state-dir', paths.stateDir, '--json'])
  assert.equal(first.status, 0, first.stderr)
  const report = JSON.parse(first.stdout) as { changed: boolean; snapshot: { running: unknown[] } }
  assert.equal(report.changed, true)
  assert.equal(report.snapshot.running.length, 2)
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

test('missing sources render pending placeholders; corrupt JSON is surfaced as a warning', t => {
  const root = tmp(t)
  const paths: SourcePaths = {
    guardianRepo: join(root, 'nope-g'),
    foundryRoot: join(root, 'nope-f'),
    stateDir: join(root, 'nope-s'),
  }
  const snap = collectSnapshot(paths)
  assert.deepEqual(snap.warnings, [])
  assert.ok(snap.milestones.every(m => m.status === 'pending'))
  const md = renderMarkdown(snap)
  assert.match(
    md.split('\n')[0] ?? '',
    /^<pino-facts>main — · foundry — · FP_P0 — · 0 running · 0\/6 milestones done/,
  )
  assert.match(md, /_no OSS bench ledger rows_/)
  assert.ok(!md.includes('## Source Warnings'))

  mkdirSync(paths.stateDir, { recursive: true })
  writeFileSync(join(paths.stateDir, 'worker-registry.json'), '{ truncated')
  const warned = renderMarkdown(collectSnapshot(paths))
  assert.match(warned, /## Source Warnings\n\n- worker-registry\.json: unparseable JSON/)
})
