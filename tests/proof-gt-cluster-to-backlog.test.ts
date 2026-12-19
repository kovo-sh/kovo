/**
 * Real-process E2Es for `scripts/proof-gt-cluster-to-backlog.mts` (Perpetual Fleet Engine Pillar C2): a hermetic
 * `KOVO_STATE_DIR` / `--out-dir`, a hand-built Proof-GT report in all three accepted shapes, and the real
 * coord-backlog store + dispatcher brief lint (`lintDispatchJobs`, `scripts/check-worker-brief.mjs`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { generatedBrief, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { clusterProofGtMisses } from '../scripts/proof-gt-cluster-to-backlog.mts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(REPO, 'scripts', 'proof-gt-cluster-to-backlog.mts')
const BRIEF_LINT = join(REPO, 'scripts', 'check-worker-brief.mjs')
const { lintDispatchJobs } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): { jobs: { status: string; findings?: { id: string }[] }[] }
}

/** Raw report strings that must never reach stdout, briefs or backlog rows. */
const LEAKS = ['leak-fixture', '/api/v1/orders', 'secret-path', '<canary>', '/fixtures/']
const MAPPED = 'pgt-blocked-victim_object_binding_missing'
const COUNCIL = 'pgt-unmodeled-skipped_browser_runtime_required'

const CASES = [
  {
    id: 'c1',
    app: 'app-alpha',
    verdict: 'BLOCKED_KERNEL_OR_SDK',
    rejectedBy: 'victim_object_binding_missing',
  },
  {
    id: 'c2',
    app: 'app-beta',
    verdict: 'BLOCKED_KERNEL_OR_SDK',
    rejectedBy: 'victim_object_binding_missing',
  },
  {
    id: 'c3',
    app: 'app-beta',
    verdict: 'BLOCKED_KERNEL_OR_SDK',
    rejectedBy: 'victim_object_binding_missing',
  },
  {
    id: 'c4',
    app: 'app-alpha',
    verdict: 'UNMODELED_TRANSPORT',
    note: 'skipped:browser_runtime_required',
  },
  {
    id: 'c5',
    app: 'app-beta',
    verdict: 'UNMODELED_TRANSPORT',
    note: 'skipped:browser_runtime_required',
  },
  {
    id: 'c6',
    app: 'app-alpha',
    verdict: 'MISSING_PRIMITIVE',
    mechanism: 'frame_codec_gap',
    note: 'replay_error: GET /fixtures/secret-path?q=<canary>',
  },
  {
    id: 'c7',
    app: 'app-alpha',
    verdict: 'BLOCKED_KERNEL_OR_SDK',
    note: 'replay_error:/x/leak-fixture.json POST /api/v1/orders',
  },
  { id: 'c8', app: 'app-alpha', verdict: 'PROVABLE_0FP' },
  { id: 'd1', app: 'app-alpha', verdict: 'UNMODELED_TRANSPORT', isDecoy: true },
  { id: 'c9', app: 'app-beta', verdict: 'VACUOUS_CLEAN_FAIL' },
]
const FLAT = { cases: CASES }
const NESTED = {
  apps: [
    {
      app: 'app-alpha',
      cases: CASES.filter(c => c.app === 'app-alpha').map(({ app: _, ...c }) => c),
    },
    {
      name: 'app-beta',
      cases: CASES.filter(c => c.app === 'app-beta').map(({ app: _, ...c }) => c),
    },
  ],
}
const FOUNDRY = { results: Object.fromEntries(CASES.map(({ id, ...c }) => [id, c])) }

interface Outcome {
  kind: 'direct' | 'council' | 'skipped'
  action?: string
  reason?: string
  module?: string
  briefPath?: string
  lease?: string
}
interface Report {
  action: string
  reason?: string
  added: number
  excluded: { passed: number; decoys: number; unstructured: number }
  clusters: { id: string; bugCount: number; appCount: number; apps: string[]; outcome: Outcome }[]
  councilPackages: { id: string; briefPath: string; lease: string; bugCount: number }[]
}

function sandbox(t: TestContext, report: unknown = FLAT) {
  const dir = mkdtempSync(join(tmpdir(), 'pgt-cluster-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const out = join(dir, 'out')
  const input = join(dir, 'proof-gt.json')
  writeFileSync(input, typeof report === 'string' ? report : JSON.stringify(report))
  const env = { ...process.env, HOME: dir, KOVO_STATE_DIR: join(dir, 'unused-state') }
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env, cwd: REPO })
    for (const leak of LEAKS)
      assert.ok(!(r.stdout + r.stderr).includes(leak), `output leaked ${leak}`)
    return r
  }
  const cycle = (...extra: string[]) => {
    const r = run('--input', input, '--state-dir', state, '--out-dir', out, '--json', ...extra)
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as Report
  }
  const backlog = join(state, 'coord-backlog.jsonl')
  const rows = (): BacklogItem[] =>
    readFileSync(backlog, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as BacklogItem)
  return {
    dir,
    state,
    out,
    input,
    run,
    cycle,
    backlog,
    rows,
    stamp: join(state, 'drainer-wake.stamp'),
  }
}

const lintClean = (stream: string, text: string) => {
  const [verdict] = lintDispatchJobs([{ stream, promptFile: `<${stream}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => text,
  }).jobs
  assert.equal(verdict?.status, 'pass', `${stream}: ${JSON.stringify(verdict?.findings)}`)
}

describe('proof-gt-cluster-to-backlog.mts', { concurrency: true }, () => {
  test('missing snapshot skips cleanly; malformed JSON fails closed', (t: TestContext) => {
    const s = sandbox(t, '{"cases": [')
    const absent = s.run('--input', join(s.dir, 'absent.json'), '--state-dir', s.state, '--json')
    assert.equal(absent.status, 0, absent.stderr)
    const r = JSON.parse(absent.stdout) as Report
    assert.equal(r.action, 'skip')
    assert.equal(r.reason, 'no_proof_gt_snapshot')
    const bad = s.run('--input', s.input, '--state-dir', s.state, '--out-dir', s.out)
    assert.equal(bad.status, 1)
    assert.ok(bad.stderr.includes('malformed Proof-GT JSON'), bad.stderr)
    assert.ok(!existsSync(s.backlog) && !existsSync(s.out), 'nothing written on malformed input')
    const shapeless = sandbox(t, { totals: { provable: 3 } })
    const r2 = shapeless.run('--input', shapeless.input, '--state-dir', shapeless.state)
    assert.equal(r2.status, 1)
    assert.ok(!existsSync(shapeless.backlog))
  })

  test('flat cases[], nested apps[].cases[] and Foundry results{} cluster identically, ranked by bug count', () => {
    const flat = clusterProofGtMisses(FLAT)
    assert.deepEqual(clusterProofGtMisses(NESTED), flat)
    assert.deepEqual(clusterProofGtMisses(FOUNDRY), flat)
    assert.deepEqual(
      flat.clusters.map(c => [c.id, c.bugCount, c.appCount]),
      [
        [MAPPED, 3, 2],
        [COUNCIL, 2, 2],
        ['pgt-blocked-replay_error', 1, 1],
        ['pgt-missing-primitive-frame_codec_gap', 1, 1],
      ],
    )
    assert.deepEqual(flat.excluded, { passed: 1, decoys: 1, unstructured: 1 })
    assert.equal(flat.misses, 7)
    assert.throws(() => clusterProofGtMisses({ cases: [{ id: 'x', app: 'a' }] }), /verdict/)
    assert.throws(() => clusterProofGtMisses({ cases: [CASES[0], CASES[0]] }), /duplicate case id/)
  })

  test('files lint-clean p0 rows + a council package once; re-runs add 0 duplicates', (t: TestContext) => {
    const s = sandbox(t)
    const preview = s.cycle('--dry-run')
    assert.equal(preview.added, 0)
    assert.ok(
      !existsSync(s.backlog) && !existsSync(s.out) && !existsSync(s.stamp),
      'dry-run writes nothing',
    )
    assert.deepEqual(
      preview.clusters.map(c => [c.id, c.outcome.kind, c.outcome.action ?? c.outcome.reason]),
      [
        [MAPPED, 'direct', 'would_add'],
        [COUNCIL, 'council', 'would_add'],
        ['pgt-blocked-replay_error', 'skipped', 'below_min_cluster_size'],
        ['pgt-missing-primitive-frame_codec_gap', 'skipped', 'below_min_cluster_size'],
      ],
    )

    const first = s.cycle()
    assert.equal(first.added, 2)
    assert.ok(existsSync(s.stamp), 'new rows wake the drainer')
    const stamp = readFileSync(s.stamp, 'utf8')
    const rows = s.rows()
    assert.deepEqual(rows.map(r => r.id).sort(), [COUNCIL, MAPPED].sort())
    for (const row of rows) {
      assert.equal(row.track, 'recall')
      assert.equal(row.priority, 'p0')
      assert.equal(row.urgency, 'pull')
      assert.equal(row.status, 'open')
      for (const leak of LEAKS) assert.ok(!JSON.stringify(row).includes(leak), `row leaked ${leak}`)
    }
    const direct = rows.find(r => r.id === MAPPED)!
    assert.equal(direct.briefPath, undefined)
    assert.deepEqual(direct.files, [first.clusters[0]?.outcome.module])
    assert.ok(direct.files[0]?.startsWith('src/server/') && existsSync(join(REPO, direct.files[0])))
    for (const needle of [
      '3 ground-truth bugs',
      '2 apps',
      'victim_object_binding_missing',
      direct.files[0] ?? '-',
    ])
      assert.ok(direct.summary.includes(needle), `summary names ${needle}: ${direct.summary}`)
    lintClean(direct.id, generatedBrief(direct))

    const second = s.cycle()
    assert.equal(second.added, 0)
    assert.deepEqual(
      second.clusters.slice(0, 2).map(c => [c.id, c.outcome.reason]),
      [
        [MAPPED, 'already_tracked'],
        [COUNCIL, 'already_tracked'],
      ],
    )
    assert.equal(s.rows().length, 2, 'no duplicate rows')
    assert.equal(readFileSync(s.stamp, 'utf8'), stamp, 'no wake without new rows')

    const done = s
      .rows()
      .map(r => (r.id === MAPPED ? { ...r, status: 'done', landedSha: 'abcdef1' } : r))
    writeFileSync(s.backlog, done.map(r => `${JSON.stringify(r)}\n`).join(''))
    const third = s.cycle()
    assert.equal(third.added, 0, 'landed (done) clusters are never re-filed')
    assert.equal(third.clusters[0]?.outcome.reason, 'already_tracked')
  })

  test('an unmapped multi-bug cluster emits a lint-clean mini-council Markdown package', (t: TestContext) => {
    const s = sandbox(t, FOUNDRY)
    const r = s.cycle()
    assert.equal(r.councilPackages.length, 1)
    const pkg = r.councilPackages[0]!
    assert.equal(pkg.id, COUNCIL)
    assert.equal(pkg.bugCount, 2)
    assert.equal(
      pkg.briefPath,
      join(s.out, 'cluster-unmodeled-skipped_browser_runtime_required.md'),
    )
    assert.equal(pkg.lease, 'docs/proof-gt-cluster-unmodeled-skipped_browser_runtime_required.md')
    assert.equal(statSync(pkg.briefPath).mode & 0o777, 0o600)
    const brief = readFileSync(pkg.briefPath, 'utf8')
    for (const needle of [
      'Proof-GT mini-council',
      '2 ground-truth bugs across 2 apps',
      '`UNMODELED_TRANSPORT`',
      '`skipped_browser_runtime_required`',
      '`app-alpha`, `app-beta`',
      '## Bitter-Lesson design questions',
      `- \`${pkg.lease}\``,
    ])
      assert.ok(brief.includes(needle), `brief carries ${needle}`)
    for (const leak of LEAKS) assert.ok(!brief.includes(leak), `brief leaked ${leak}`)
    lintClean(pkg.id, brief)
    const cli = spawnSync(process.execPath, [BRIEF_LINT, pkg.briefPath], {
      encoding: 'utf8',
      cwd: REPO,
    })
    assert.equal(cli.status, 0, cli.stderr)
    const row = s.rows().find(x => x.id === COUNCIL)!
    assert.equal(row.briefPath, pkg.briefPath)
    assert.deepEqual(row.files, [pkg.lease])

    const strict = sandbox(t, FOUNDRY).cycle('--dry-run', '--min-cluster-size', '3')
    assert.equal(
      strict.clusters.find(c => c.id === COUNCIL)?.outcome.reason,
      'below_min_cluster_size',
    )
    assert.equal(strict.councilPackages.length, 0)
  })
})
