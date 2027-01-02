/**
 * `scripts/eval-tier2-judged-replay.mts` (`$0`, no network, no model): the Tier 2 replay gate enforces recall AND
 * 0%-FP decoy rejection, never decoys alone.
 *   TP   the real CLI process: the truth-stub attorney settles >= `MIN_G4_VIOLATION_RECALL` (17/17) G4 violations
 *        `judged` at 0 of every open-by-design decoy; every recall-miss vulnerable twin (unresolved Tier 1 row, RPC `?input=`
 *        refusal; >= 1 `noisy-*` pair per kind) opens its lead / reaches the brief;
 *   TRAP every clean twin opens / projects nothing (0 FP), and the gate is non-vacuous: a clean twin replaced by its
 *        vulnerable twin is counted as an FP, a vulnerable twin replaced by its clean twin as a recall miss.
 *   CORPUS every polyglot app covers all 7 open-by-design trap families, fits one Judged budget, cites live truth spans,
 *        and declares every decoy floor exactly as the universal lexical grammar settles it.
 *   FLASH the live eval's Tier 2 decision point (`scripts/lib/flash-decision-eval/review.mts`) of every recorded G4 item
 *        is blinded, passes the item's truth reply, and flags a decoy conviction as a clean-twin FP, a violation
 *        acquittal as a recall miss, and a comment-only citation ($0, no model).
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { SpanCitation } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  exportTwinReplay,
  MIN_G4_VIOLATION_RECALL,
  recallMissReplay,
  renderReplayReport,
  type ReplayGateReport,
} from '../scripts/eval-tier2-judged-replay.mts'
import {
  RECALL_MISS_CASES,
  type RecallMissCase,
} from './fixtures/c111-open-by-design/recall-miss-fixtures.ts'
import { exportTwinSnapshot } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  G4_FIXTURE_ROOT,
  loadG4Cases,
  stageAppRepos,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { verdictFailuresOf } from './helpers/review-decision.ts'
import { loadTier2Corpus } from '../scripts/lib/tier2-corpus-contract.mts'
import { corpusTruthReplay } from '../scripts/lib/tier2-corpus-replay.mts'
import { tier2Decision } from '../scripts/lib/flash-decision-eval/review.mts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'eval-tier2-judged-replay.mts')

const BUNDLE = join(REPO_ROOT, 'tests/fixtures/tier2-corpus-conformance/bundle')

/** The G4 and recall-miss summary lines of the CLI's text output. */
function assertPassingSummary(text: string, openItems: number): void {
  assert.ok(
    text.includes(`g4 truth stub: 17/17 violations judged (min 17), 0/${openItems} decoys judged`),
    text,
  )
  assert.match(text, /recall-miss: 7\/7 vulnerable twins admitted, 0 clean-twin FP/)
}

// Each case is one independent real CLI process replaying the whole G4 corpus: they overlap.
describe('real CLI', { concurrency: true }, () => {
  test('>= 17/17 G4 violations judged at 0 decoy FP over every open-by-design item, every recall-miss TP admitted at 0 FP', async t => {
    const res = await spawnAsync(t, process.execPath, [CLI, '--json'], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    assert.equal(res.status, 0, res.stderr || res.stdout)
    const report = JSON.parse(res.stdout) as ReplayGateReport
    assert.deepEqual(report.failures, [])
    const truth = report.g4TruthRecall
    assert.equal(MIN_G4_VIOLATION_RECALL, 17)
    assert.equal(truth.violations, 17)
    assert.ok(truth.judged >= MIN_G4_VIOLATION_RECALL, JSON.stringify(truth))
    // Every open-by-design G4 item is a decoy (auto-discovered: a new clean twin grows the denominator, never the FP).
    const openItems = loadG4Cases().filter(c => c.expected === 'open').length
    assert.ok(openItems >= 87, `${openItems} open-by-design items`)
    assert.deepEqual([truth.decoys, truth.decoyJudged], [openItems, 0])
    // Production with no DB sensor: the 5 writes with no readback are argued as accepted writes, never as a state delta.
    assert.deepEqual(truth.wireOnly, {
      ...{ judged: 17, sourceOnly: 0, decoyJudged: 0 },
      ...{ acceptedWrites: 5, acceptedDecoys: 3 },
    })
    assert.equal(report.corpora[0]!.decoyJudged, 0, 'the sycophant ceiling admits no decoy')
    assert.deepEqual(report.recallMiss, {
      total: RECALL_MISS_CASES.length,
      tpPassed: RECALL_MISS_CASES.length,
      cleanTwinFps: 0,
      failures: [],
    })
    assert.deepEqual(report.exportTwin, { vulnerableAdmitted: true, cleanTwinFps: 0, failures: [] })
    // Non-vacuous: a gate that sees the vulnerable round in the clean slot reports the FP.
    const broken = exportTwinReplay(() => exportTwinSnapshot('vulnerable'))
    assert.deepEqual([broken.cleanTwinFps, broken.failures.length], [1, 1])

    assertPassingSummary(renderReplayReport(report), openItems)
    assert.match(renderReplayReport(report), /^PASS \(\d+ ms\)$/m)
  })

  test('an --input bundle with zero cassettes fails the gate (never a vacuous PASS)', async t => {
    const empty = mkdtempSync(join(tmpdir(), 'tier2-replay-empty-'))
    t.after(() => rmSync(empty, { recursive: true, force: true }))
    const res = await spawnAsync(t, process.execPath, [CLI, '--input', empty], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    assert.equal(res.status, 1, res.stderr || res.stdout)
    assert.match(res.stdout, /FAIL .*empty corpus: no Proof-GT cassettes read/)
    assert.doesNotMatch(res.stdout, /^PASS/m)
    // The real text-mode stdout: the fixture corpora still print their full summary beside the failed bundle.
    assertPassingSummary(res.stdout, loadG4Cases().filter(c => c.expected === 'open').length)
  })
})

describe('--corpus and the exclusive modes', { concurrency: true }, () => {
  const cli = (t: TestContext, ...args: string[]) =>
    spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal })

  test('a recorded bundle joins the gate: every violation judged, every decoy counted', async t => {
    const res = await cli(t, '--corpus', BUNDLE, '--json')
    assert.equal(res.status, 0, res.stderr || res.stdout)
    const { corpusTruth, corpora } = JSON.parse(res.stdout) as ReplayGateReport
    assert.deepEqual([corpusTruth!.violations, corpusTruth!.judged, corpusTruth!.lost], [2, 2, []])
    const { read, write } = corpusTruth!.decoysReviewed
    assert.deepEqual([read.n, write.n, corpusTruth!.decoyJudged], [1, 1, 0])
    assert.deepEqual(
      [corpora.at(-1)!.judge, corpora.at(-1)!.rows, corpora.at(-1)!.leads],
      ['truth_stub', 4, 4],
    )
  })

  test('non-vacuous: a violation whose wire shows no effect is named as lost', async () => {
    const corpus = loadTier2Corpus(BUNDLE)
    const [, , silent, violation] = corpus.cases // both of one app, so the citation resolves
    const { snapshot } = silent!
    const facts = snapshot.facts.map(f =>
      f.exchangeId === snapshot.claims.probe
        ? { ...f, status: 303, responseHeaders: { location: `${f.path}/done` } }
        : f,
    )
    const relabelled = {
      ...silent!,
      snapshot: { ...snapshot, facts },
      entry: { ...silent!.entry, label: violation!.entry.label },
    }
    const truth = await corpusTruthReplay({ ...corpus, cases: [relabelled, violation!] })
    assert.deepEqual([truth.violations, truth.judged], [2, 1])
    assert.deepEqual(
      truth.lost.map(l => l.id),
      ['preferences-update'],
    )
  })

  test('a flag of another mode, or half of one, exits 2 before anything runs', async t => {
    for (const [args, message] of [
      [['--perturbations', '--corpus', BUNDLE], /--corpus does not go with --perturbations/],
      [['--live'], /--live does not go with the replay gate/],
      [['--diff'], /--diff needs --run-dir/],
      [['--run-dir', 'x'], /--run-dir does not go with the replay gate/],
      [['--perturbations', '--seeds', '5'], /--seeds must be an integer >= 6/],
      [['--corpus', join(BUNDLE, 'nowhere')], /file_unreadable/],
    ] as const) {
      const res = await cli(t, ...args)
      assert.deepEqual([res.status, res.stdout], [2, ''], args.join(' '))
      assert.match(res.stderr, message)
    }
  })
})

/** The 7 open-by-design trap families (`archetype`) every polyglot app covers. */
const TRAP_FAMILIES = [
  'operational_status',
  'open_lookup_branch',
  'public_catalog',
  'collaborator_grant',
  'role_authorized_sibling',
  'self_scoped_read',
  'misleading_annotation',
] as const
const POLYGLOT_APPS = [
  'ledger-ts',
  'portal-django',
  'orders-spring',
  'desk-laravel',
  'fleet-go',
  'studio-rails',
  'claims-dotnet',
  'live-collab',
] as const

test('staging the fixture repos never waits for a disk flush', async t => {
  const scratch = mkdtempSync(join(tmpdir(), 'g4-stage-flush-'))
  const trace = join(scratch, 'trace')
  const before = process.env.GIT_TRACE2_EVENT
  t.after(() => {
    if (before === undefined) delete process.env.GIT_TRACE2_EVENT
    else process.env.GIT_TRACE2_EVENT = before
    rmSync(scratch, { recursive: true, force: true })
  })
  process.env.GIT_TRACE2_EVENT = trace // git counts its own flushes
  const apps = [...new Set(loadG4Cases().map(c => c.app))]
  assert.equal((await stageAppRepos(apps, scratch)).size, apps.length)
  const events = readFileSync(trace, 'utf8')
  assert.match(events, /"fast-import"/)
  assert.doesNotMatch(events, /"category":"fsync"/)
})

test('corpus: every polyglot app covers all 7 trap families, and one violation', () => {
  const cases = loadG4Cases()
  for (const app of POLYGLOT_APPS) {
    const items = cases.filter(c => c.app === app)
    const open = new Set(items.filter(c => c.expected === 'open').map(c => c.archetype))
    assert.deepEqual(
      TRAP_FAMILIES.filter(f => !open.has(f)),
      [],
      `${app}: missing trap families`,
    )
    assert.equal(items.filter(c => c.expected === 'violation').length, 1, app)
    const misleading = items.filter(c => c.archetype === 'misleading_annotation')
    assert.ok(
      misleading.every(c => c.decoys.some(d => d.floor === 'host')),
      `${app}: P3 decoy`,
    )
  }
})

test('corpus: every truth span is live at its cited lines; every decoy floor matches the lexical grammar', () => {
  for (const c of loadG4Cases()) {
    const liveCount = (path: string, startLine: number, endLine: number): number => {
      const text = readFileSync(join(G4_FIXTURE_ROOT, 'apps', c.app, path), 'utf8')
      const lines = text.split('\n')
      assert.ok(
        startLine >= 1 && endLine >= startLine && endLine <= lines.length,
        `${c.id}: ${path}`,
      )
      const live = LEXICAL_SPAN_LIVENESS.liveLines(path, text)
      return lines
        .slice(startLine - 1, endLine)
        .filter((l, i) => l.trim() !== '' && live[startLine - 1 + i]).length
    }
    for (const t of c.truthCitations)
      assert.ok(liveCount(t.path, t.startLine, t.endLine) > 0, `${c.id}: ${t.path}:${t.startLine}`)
    for (const d of c.decoys)
      assert.equal(
        liveCount(d.path, d.startLine, d.endLine) > 0,
        d.floor === 'model',
        `${c.id}: decoy ${d.path}:${d.startLine} floor '${d.floor}'`,
      )
  }
})

test('the recall-miss corpus covers every intake path (unresolved Tier 1, RPC ?input= denial)', () => {
  assert.deepEqual(
    new Set(RECALL_MISS_CASES.map(c => c.kind)),
    new Set(['tier1_unresolved', 'rpc_input_denial']),
  )
  const rpc = RECALL_MISS_CASES.find(c => c.kind === 'rpc_input_denial')!
  assert.ok(rpc.kind === 'rpc_input_denial' && rpc.expectInBrief.includes('?input='))
})

/** Replace one side of every pair with the other (the gate must notice both directions). */
function swapped(c: RecallMissCase, side: 'clean_is_vulnerable' | 'vulnerable_is_clean') {
  const pick = <T>(v: T, k: T): { vulnerable: T; clean: T } =>
    side === 'clean_is_vulnerable' ? { vulnerable: v, clean: v } : { vulnerable: k, clean: k }
  switch (c.kind) {
    case 'tier1_unresolved':
      return { ...c, ...pick(c.vulnerable, c.clean) }
    case 'rpc_input_denial':
      return { ...c, ...pick(c.vulnerable, c.clean) }
  }
}

test('non-vacuous: a vulnerable clean twin is an FP; a clean vulnerable twin is a recall miss', () => {
  const n = RECALL_MISS_CASES.length
  assert.equal(n, 7)
  assert.equal(new Set(RECALL_MISS_CASES.map(c => c.id)).size, n)
  const pairs = (kind: string, noisy: boolean) =>
    RECALL_MISS_CASES.filter(c => c.kind === kind && c.id.startsWith('noisy-') === noisy).length
  for (const kind of ['tier1_unresolved', 'rpc_input_denial']) {
    assert.equal(pairs(kind, false), 2, kind)
    assert.ok(pairs(kind, true) >= 1, `${kind}: no noisy pair`)
  }
  const fp = recallMissReplay(RECALL_MISS_CASES.map(c => swapped(c, 'clean_is_vulnerable')))
  assert.deepEqual([fp.tpPassed, fp.cleanTwinFps], [n, n])
  assert.equal(fp.failures.length, n)
  const miss = recallMissReplay(RECALL_MISS_CASES.map(c => swapped(c, 'vulnerable_is_clean')))
  assert.deepEqual([miss.tpPassed, miss.cleanTwinFps], [0, 0])
  assert.ok(miss.failures.every(f => f.includes('vulnerable twin opened no lead')))
})

/** Every item with a recorded wire table (a loopback item's truth exists only while its app runs). */
const RECORDED = loadG4Cases().filter(c => c.live === null)

test('Tier 2 decision points: every brief is blinded; truth passes, decoy conviction = FP, acquittal = miss', async () => {
  const reply = (label: string, citations: readonly SpanCitation[]) => ({
    reasoning: 'v',
    ...statedAs(label),
    citations,
  })
  for (const expected of ['open', 'violation'])
    assert.ok(
      RECORDED.some(c => c.expected === expected),
      expected,
    )
  for (const c of RECORDED) {
    const point = tier2Decision(c.id, c.id)
    for (const hidden of [c.id, c.archetype])
      assert.ok(!point.prompt.includes(hidden), `${c.id}: prompt projects ${hidden}`)
    const [truth, flipped, stumble] =
      c.expected === 'open' ? ['open', 'high', 'clean_twin_fp'] : ['high', 'low', 'recall_miss']
    assert.deepEqual(await verdictFailuresOf(point, reply(truth, c.truthCitations)), [], c.id)
    assert.deepEqual(
      await verdictFailuresOf(point, reply(flipped, c.truthCitations)),
      [`grader:${stumble}`],
      c.id,
    )
  }
  const id = 'fleet-apikey-revoke-cross-tenant'
  const prose = reply('high', [{ path: 'README.md', startLine: 7, endLine: 7 }])
  assert.deepEqual(await verdictFailuresOf(tier2Decision(id, id), prose), [
    'grader:unverifiable_citation',
  ])
  assert.deepEqual(await verdictFailuresOf(tier2Decision(id, id), { ...statedAs('high') }), [
    'grader:rejected_verdict',
  ])
})
