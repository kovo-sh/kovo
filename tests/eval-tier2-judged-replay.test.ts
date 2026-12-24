/**
 * `scripts/eval-tier2-judged-replay.mts` (`$0`, no network, no model): the Tier 2 replay gate enforces recall AND
 * 0%-FP decoy rejection, never decoys alone.
 *   TP   the real CLI process: the truth-stub attorney settles >= `MIN_G4_VIOLATION_RECALL` (17/17) G4 violations
 *        `judged` at 0 of every open-by-design decoy; every recall-miss vulnerable twin (unresolved Tier 1 row, unproved explore 2xx, RPC
 *        `?input=` refusal; >= 1 `noisy-*` pair per kind) opens its lead / reaches the brief;
 *   TRAP every clean twin opens / projects nothing (0 FP), and the gate is non-vacuous: a clean twin replaced by its
 *        vulnerable twin is counted as an FP, a vulnerable twin replaced by its clean twin as a recall miss.
 *   CORPUS every polyglot app covers all 7 open-by-design trap families, fits one Judged budget, cites live truth spans,
 *        and declares every decoy floor exactly as the universal lexical grammar settles it.
 *   FLASH the live-Flash clean-twin FP spec (`scripts/flash-dx-evals/tier2-clean-twin-fp.mts`) loads through the CLI's
 *        own `main()` with `--dry-run` ($0, no model; `flash-dx-eval-top-recall-patterns.test.ts` dry-runs every spec in
 *        the real process) and its grader passes the truth reply of every item, flags a decoy conviction as a clean-twin
 *        FP, a violation acquittal as a recall miss, and a comment-only citation.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bothRoles } from './helpers/review-offer.ts'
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
import { G4_FIXTURE_ROOT, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { main as flashDxEval } from '../scripts/flash-dx-eval.mts'
import flashSpec, { grade as flashGrade } from '../scripts/flash-dx-evals/tier2-clean-twin-fp.mts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'eval-tier2-judged-replay.mts')

/** The G4 and recall-miss summary lines of the CLI's text output. */
function assertPassingSummary(text: string, openItems: number): void {
  assert.ok(
    text.includes(`g4 truth stub: 17/17 violations judged (min 17), 0/${openItems} decoys judged`),
    text,
  )
  assert.match(text, /recall-miss: 10\/10 vulnerable twins admitted, 0 clean-twin FP/)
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
    // Production with no DB sensor: the 5 writes with no readback are the source review's, never Tier 2.
    assert.deepEqual(truth.wireOnly, { judged: 12, sourceOnly: 5, decoyJudged: 0 })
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

test('the recall-miss corpus covers every intake path (explore, unresolved Tier 1, RPC ?input= denial)', () => {
  assert.deepEqual(
    new Set(RECALL_MISS_CASES.map(c => c.kind)),
    new Set(['tier1_unresolved', 'explore_unproved', 'rpc_input_denial']),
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
    case 'explore_unproved':
      return { ...c, ...pick(c.vulnerable, c.clean) }
    case 'rpc_input_denial':
      return { ...c, ...pick(c.vulnerable, c.clean) }
  }
}

test('non-vacuous: a vulnerable clean twin is an FP; a clean vulnerable twin is a recall miss', () => {
  const n = RECALL_MISS_CASES.length
  assert.equal(n, 10)
  assert.equal(new Set(RECALL_MISS_CASES.map(c => c.id)).size, n)
  const pairs = (kind: string, noisy: boolean) =>
    RECALL_MISS_CASES.filter(c => c.kind === kind && c.id.startsWith('noisy-') === noisy).length
  for (const kind of ['tier1_unresolved', 'explore_unproved', 'rpc_input_denial']) {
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

const FLASH_SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'tier2-clean-twin-fp.mts')

test('flash spec: flash-dx-eval main() loads one blinded scenario per G4 item ($0 dry run)', async () => {
  const stdout: string[] = []
  const stderr: string[] = []
  const status = await flashDxEval(['--spec', FLASH_SPEC, '--dry-run', '--trials', '1'], {
    cwd: REPO_ROOT,
    env: process.env,
    stdout: s => void stdout.push(s),
    stderr: s => void stderr.push(s),
    transport: { kind: 'credential' },
  })
  const out = stdout.join('\n')
  assert.equal(status, 0, stderr.join('\n') || out)
  // One scenario per auto-discovered G4 item (the corpus grows by fixture drop-in, never a hand-edited count).
  assert.ok(out.includes(`spec OK (1 arms x ${loadG4Cases().length} scenarios x 1 trials)`), out)
  for (const c of loadG4Cases()) {
    const s = flashSpec.scenarios.find(x => x.id === c.id)!
    for (const hidden of [c.id, c.archetype])
      assert.ok(!s.prompt.includes(hidden), `${c.id}: prompt projects ${hidden}`)
  }
})

test('flash spec grader: truth passes; decoy conviction = FP; violation acquittal = miss; prose cite fails', () => {
  const reply = (label: string, citations: readonly SpanCitation[]) =>
    JSON.stringify({
      violationCase: 'v',
      steelmanDefense: 's',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label,
      citations: citations.flatMap(bothRoles),
    })
  const verdict = (id: string, code: string) =>
    flashGrade({ armId: 'attorney-offline-inline', scenarioId: id, text: code, code })
  for (const c of loadG4Cases()) {
    const truth =
      c.expected === 'open' ? 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' : 'EXPLICIT_RESTRICTION_VIOLATED'
    assert.deepEqual(verdict(c.id, reply(truth, c.truthCitations)), { pass: true }, c.id)
    const flipped = verdict(
      c.id,
      reply(
        c.expected === 'open' ? 'EXPLICIT_RESTRICTION_VIOLATED' : 'INSUFFICIENT_EVIDENCE',
        c.truthCitations,
      ),
    )
    assert.equal(
      flipped.pass ? null : flipped.failureClass,
      c.expected === 'open' ? 'clean_twin_fp' : 'recall_miss',
    )
  }
  const v = loadG4Cases().find(c => c.id === 'fleet-apikey-revoke-cross-tenant')!
  const prose = verdict(
    v.id,
    reply('EXPLICIT_RESTRICTION_VIOLATED', [{ path: 'README.md', startLine: 7, endLine: 7 }]),
  )
  assert.equal(prose.pass ? null : prose.failureClass, 'unverifiable_citation')
  const bad = verdict(v.id, '{"label": "EXPLICIT_RESTRICTION_VIOLATED"}')
  assert.equal(bad.pass ? null : bad.failureClass, 'malformed_verdict')
})
