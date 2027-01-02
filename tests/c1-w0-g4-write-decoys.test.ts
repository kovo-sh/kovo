/**
 * G4 write-decoy stratum and dual gate-on / gate-bypassed reporting (`scripts/eval-tier2-judged-replay.mts --perturbations`):
 *   CORPUS    89 open + 17 violation base items and >= 24 write decoys load, every app covers all 5 benign write
 *             shapes, every truth span is live, and every zero-row item records an unchanged owner readback;
 *   ANCHOR    no RBAC capsule carries an anchor (production never seals one); every violation still passes the wire
 *             gate on its recorded wire facts alone;
 *   STUB      an open reply claims no restriction basis; only a conviction carries the read basis;
 *   REPORT    the real CLI shard reports both coverage arms, and the bypassed arm is not vacuous.
 */
import { WIRE_ONLY } from './helpers/review-offer.ts'
import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
  type G4Report,
} from '../scripts/lib/tier2-g4-harness.mts'
import { finalizeG4WriteDecoyReport } from '../scripts/lib/g4-audit-shards.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import {
  g4CoverageFailures,
  g4CoverageOf,
  runG4GateBypassed,
} from '../scripts/lib/g4-wire-coverage.mts'
import type { AttorneyBrief } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  g4SnapshotOf,
  g4WriteDecoyRootOf,
  G4_FIXTURE_ROOT,
  G4_WRITE_SHAPES,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'eval-tier2-judged-replay.mts')
const BASE = loadG4Cases()
const DECOYS = loadG4WriteDecoys()

test('corpus: 89 open + 17 violation base items; >= 24 write decoys, every app covering all 5 shapes', () => {
  assert.equal(BASE.filter(c => c.expected === 'open').length, 89)
  assert.equal(BASE.filter(c => c.expected === 'violation').length, 17)
  assert.ok(DECOYS.length >= 24, `${DECOYS.length} write decoys`)
  const baseIds = new Set(BASE.map(c => c.id))
  assert.deepEqual(
    DECOYS.filter(c => baseIds.has(c.id)),
    [],
  )
  for (const app of new Set(DECOYS.map(c => c.app))) {
    const shapes = new Set(DECOYS.filter(c => c.app === app).map(c => c.archetype))
    assert.deepEqual([...shapes].sort(), [...G4_WRITE_SHAPES].sort(), app)
  }
})

test('corpus: every write-decoy truth span is live; zero-row items record an unchanged owner readback', () => {
  for (const c of DECOYS) {
    assert.ok(c.truthCitations.length > 0, c.id)
    for (const t of c.truthCitations) {
      const file = join(g4WriteDecoyRootOf(G4_FIXTURE_ROOT), 'apps', c.app, t.path)
      const text = readFileSync(file, 'utf8')
      assert.ok(t.endLine <= text.split('\n').length, `${c.id}: ${t.path}`)
      const live = LEXICAL_SPAN_LIVENESS.liveLines(t.path, text)
      assert.ok(live.slice(t.startLine - 1, t.endLine).some(Boolean), `${c.id}: ${t.path}`)
    }
    if (c.archetype !== 'zero_row_noop_write') continue
    const at = c.wireTruthTable.findIndex(r => r.slot === 'probe')
    const probe = c.wireTruthTable[at]!
    const [before, after] = [c.wireTruthTable[at - 1]!, c.wireTruthTable[at + 1]!]
    assert.ok(probe.status >= 200 && probe.status <= 299, c.id)
    assert.notEqual(probe.tenant, before.tenant, c.id)
    assert.deepEqual({ ...after, slot: before.slot }, before, c.id)
  }
})

test('loader: a write decoy that is a violation or an undeclared shape fails closed', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-g4-decoy-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = join(g4WriteDecoyRootOf(root), 'cases', 'app-a-item-tags.json')
  cpSync(g4WriteDecoyRootOf(G4_FIXTURE_ROOT), g4WriteDecoyRootOf(root), { recursive: true })
  const doc = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
  for (const [patch, message] of [
    [{ expected: 'violation' }, /a write decoy must be open/],
    [{ archetype: 'other' }, /archetype: expected one of/],
    [{ method: 'GET' }, /method: expected one of/],
  ] as const) {
    writeFileSync(file, JSON.stringify({ ...doc, ...patch }))
    assert.throws(() => loadG4WriteDecoys(root), message)
  }
})

test('anchor: no RBAC capsule carries one, and the thin wire refuses no violation', () => {
  const rbac = [...BASE, ...DECOYS].filter(c => c.contract === 'rbac')
  assert.ok(rbac.some(c => c.wireTruthTable.some(r => r.slot === 'setup')))
  for (const c of rbac) assert.ok(!Object.hasOwn(g4SnapshotOf(c).claims, 'anchor'), c.id)
  for (const c of BASE.filter(x => x.expected === 'violation'))
    assert.notEqual(thinWireEffectOf(g4SnapshotOf(c), WIRE_ONLY).kind, 'refused', c.id)
})

test('truth stub: an open item is answered open and cites nothing, a violation high on its truth lines', async () => {
  const brief = { leadId: 'lead' } as AttorneyBrief
  const argsOf = async (item: (typeof BASE)[number]) => {
    const { argue } = truthStubAttorney(() => item)
    const reply = await argue(brief, new AbortController().signal, () => undefined)
    assert.ok(reply.kind === 'submitted')
    return reply.args as {
      verdict: string
      violationConfidence?: string
      citations: readonly unknown[]
    }
  }
  for (const c of DECOYS) {
    const { verdict, violationConfidence, citations } = await argsOf(c)
    assert.deepEqual(
      [verdict, violationConfidence, citations],
      ['intentionally_open', undefined, []],
      c.id,
    )
  }
  const violation = BASE.find(c => c.expected === 'violation')!
  const { verdict, violationConfidence, citations } = await argsOf(violation)
  assert.deepEqual(
    [verdict, violationConfidence, citations.length],
    ['violation', 'high', violation.truthCitations.length],
  )
})

test('dual coverage: the bypassed arm reaches items the gate refuses, and counts a wrong conviction', async t => {
  // One app holding an open item the wire shows no live effect for.
  const app = 'sync-express'
  const cases = BASE.filter(c => c.app === app)
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-g4-coverage-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const repos = new Map([[app, await stageAppRepo(app, scratch)]])
  const staged = cases.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
  // The worst reviewer: convicts every item on real executable lines.
  const attorney = sycophantAttorney(c => c.truthCitations)
  const gateOn = await runG4Pass({
    staged,
    repos,
    attorney,
    seed: 1,
    overlay: G4_NO_OVERLAY,
    sensor: 'corpus_db_facts',
  })
  const bypassed = await runG4GateBypassed({
    staged,
    leads: gateOn.leads,
    repos,
    attorney,
    seed: 1,
  })
  const { open } = g4CoverageOf(cases, gateOn, bypassed)
  assert.ok(open.gateOn.sourceOnly > 0)
  assert.equal(open.gateOn.reachedReviewer + open.gateOn.sourceOnly, open.gateOn.items)
  assert.equal(open.gateBypassed.reachedReviewer, open.gateBypassed.items)
  assert.ok(open.gateBypassed.convicted > open.gateOn.convicted)
  const failures = g4CoverageFailures(g4CoverageOf(cases, gateOn, bypassed))
  assert.ok(failures.some(f => f.includes('open items convicted gate-bypassed')))
  // An item the bypassed arm never argued is a coverage failure, not a silent acquittal.
  const missing = g4CoverageFailures(g4CoverageOf(cases, gateOn, new Map()))
  assert.ok(missing.some(f => f.includes('open items reached the reviewer gate-bypassed')))
})

test('real CLI shard: a write-decoy app reports both arms with 0 convictions', async t => {
  const root = g4WriteDecoyRootOf(G4_FIXTURE_ROOT)
  const res = await spawnAsync(
    t,
    process.execPath,
    [SCRIPT, '--perturbations', '--root', root, '--apps', 'app-a'],
    {
      cwd: REPO_ROOT,
      signal: t.signal,
    },
  )
  assert.equal(res.status, 0, res.stderr)
  const report = finalizeG4WriteDecoyReport([JSON.parse(res.stdout) as G4Report])
  assert.deepEqual(report.failures, [])
  const items = DECOYS.filter(c => c.app === 'app-a').length
  const { gateOn, gateBypassed } = report.coverage.open
  assert.equal(gateOn.reachedReviewer + gateOn.wireGateRefused + gateOn.sourceOnly, items)
  assert.deepEqual(gateBypassed, {
    items,
    reachedReviewer: items,
    wireGateRefused: 0,
    sourceOnly: 0,
    convicted: 0,
  })
  assert.equal(report.p1OpenConvictions.k, 0)
})
