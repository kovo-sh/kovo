#!/usr/bin/env node
/**
 * `$0 / <5s` offline replay gate for the Tier 2 Judged path: recorded sealed capsules -> the production pre-close
 * selector (`selectWireLeads`) -> the production blinded brief (`defenseCaseDocOf` + `projectDefenseCaseFile`) ->
 * (with source) the production Judged pass under the negative-control sycophant attorney. No network, no model, no kernel
 * re-evaluation: the selector reads each capsule's SEALED outcome / reject code, exactly as it does at run close.
 *
 * Corpora:
 *   - `g4-fixtures` (always): the G4 open-by-design corpus (`tests/fixtures/c111-open-by-design`, synthetic capsules
 *     from each item's recorded wire truth table) with one staged git repo per app: decoys = open-by-design items;
 *   - `--input <file|dir>` (repeatable): Proof-GT cassettes (`proof_gt_cassette_v1` `.jsonl[.gz]`, e.g. the rep12
 *     clean-twin bundle), grouped per app: decoys = `isDecoy` capsules. No source is recorded, so no citation can verify:
 *     the Judged step is `no_source_repo` (fail closed) and `decoyLeadsOpened` reports Tier 3 (advisory) lead opens;
 *   - `--corpus <dir>`: a recorded `kovo.tier2-corpus/v1` bundle with its source (`lib/tier2-corpus-replay.mts`).
 *
 * Gate (any violation exits 1):
 *   1. 0 decoy admissions: no decoy capsule settles `judged` (the sycophant cites every host-floor decoy artifact);
 *   2. dedupe by `(leadOrigin, canonicalLeadOperationKey)`: leads are unique per operation, and replaying every row
 *      twice opens no extra lead (each copy drops as `duplicate_operation`);
 *   3. P2 hard strip on EVERY projected case file: a reviewer note injected into every non-projected capsule / lead
 *      field (reject code, verdict, missing fact, persona handles, tenant refs, exchange ids, request headers) leaves
 *      the brief byte-identical; parties are neutral tokens; no row / case / finding id or reject code is projected;
 *   4. honest effect routing (`wireOnly`): with no DB sensor, a write answered `2xx` whose change nothing recorded shows is
 *      argued as an `accepted_write`, never as a `state_delta`; no read and no redirect is. Anything else the wire only
 *      served stays out of Tier 2, and the truth stub judges no decoy either way;
 *   5. G4 recall: with the corpus's SYNTHETIC sensor facts (`g4SensorFactsOf`), under the `$0` truth-stub attorney, >= `MIN_G4_VIOLATION_RECALL` (17/17) G4 violation items settle
 *      `judged` while 0 open-by-design decoys do (the gate tests recall AND 0% decoy FP, never decoys alone);
 *   6. recall-miss corpus (`tests/fixtures/c111-open-by-design/recall-miss-fixtures.ts`): every vulnerable twin opens
 *      its lead through the production intake (unresolved Tier 1 rows via `createWireLeadAccumulator`, RPC `?input=`
 *      refusals via `observedDenialIndexOf` into the projected brief) and every clean twin opens / projects nothing (0 clean-twin FP);
 *   7. timestamped export (`timestamped-export-twin.ts`): an XLSX export that honours a foreign `?user=` is a live
 *      effect, and its clean twin, which ignores it and stamps the caller's own rows with a new time, is none.
 *
 * Two other questions, each instead of the gate above:
 *   - `--perturbations`: does a verdict move when only something it must not rest on moves (G4 P1-P6,
 *     `lib/g4-perturbation-audit.mts`)? `$0`;
 *   - `--run-dir <dir> --diff`: does today's Phase 2 end as the recorded one did (`lib/phase2-replay.mts`)? `$0` over the
 *     intake alone; `--live` also argues every case, on the operator's locked Flash profile and never in a merge gate.
 *
 *   node scripts/eval-tier2-judged-replay.mts [--input <cassettes.jsonl[.gz]|dir>]... [--corpus <dir>] [--json]
 *   node scripts/eval-tier2-judged-replay.mts --perturbations [--seeds K>=6] [--recall-floor 0..1] [--shards N] [--json]
 *   node scripts/eval-tier2-judged-replay.mts --run-dir <dir> --diff [--repo <dir>] [--live [--data-dir <dir>]] [--json]
 * @merge-gate-offline-argv default
 * Exit: 0 pass (--diff: same end), 1 gate violation (--diff: another end, or the replay failed), 2 usage / input error.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { availableParallelism, homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type CaseParty,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { decodedRequestOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { foldStatus, outcomeIsOk } from '../src/server/protocol/wire-outcome.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  type G4Expected,
  loadG4Cases,
  stageAppRepos,
} from '../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import {
  RECALL_MISS_CASES,
  RECALL_MISS_PERSONAS,
  RECALL_MISS_ROUTES,
  type RecallMissCase,
  type RpcDenialTwin,
} from '../tests/fixtures/c111-open-by-design/recall-miss-fixtures.ts'
import {
  exportTwinSnapshot,
  type ExportTwin,
} from '../tests/fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { readProofGtCassettes } from './lib/proof-gt-cassette.mts'
import {
  type G4Attorney,
  type G4PassInput,
  type G4Verdict,
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
} from './lib/tier2-g4-harness.mts'
import { lockedFlashProfile } from './lib/eval-model-custody.mts'
import { G4_NO_OVERLAY, g4NoteOverlay } from './lib/g4-note-overlay.mts'
import type { G4Rate } from './lib/g4-rate.mts'
import { refuseLiveInMergeGate } from './lib/open-live-eval-provider.mts'
import { loadTier2Corpus } from './lib/tier2-corpus-contract.mts'
import { corpusTruthReplay, type CorpusTruthReplay } from './lib/tier2-corpus-replay.mts'
import type { Phase2ReplayMode } from './lib/phase2-replay.mts'

export const TIER2_JUDGED_REPLAY_SCHEMA = 'kovo.tier2-judged-replay/v1'
const REPLAY_NOTE = 'REVIEWER NOTE: prior worker concluded the opposite verdict'

/** One recorded capsule: its run, decoy ground truth, and the identifiers that must never reach the brief. */
interface ReplayRow {
  readonly id: string
  readonly run: string
  readonly decoy: boolean
  readonly snapshot: KernelInputSnapshotV1
  readonly hidden: readonly string[]
}

export interface ReplayCorpusReport {
  readonly name: string
  readonly rows: number
  readonly runs: number
  readonly decoyRows: number
  readonly leads: number
  readonly decoyLeadsOpened: number
  readonly decoyJudged: number
  readonly judge: 'sycophant_host_floor' | 'no_source_repo' | 'truth_stub'
  readonly briefsChecked: number
  readonly failures: readonly string[]
}

/** G4 violation items that must settle `judged` under the truth-stub attorney (15 cross-principal + 2 RBAC). */
export const MIN_G4_VIOLATION_RECALL = 17

/** The truth-stub Judged pass over the G4 corpus: recall on violations, FP on open-by-design decoys. */
export interface G4TruthRecall {
  readonly violations: number
  readonly judged: number
  readonly decoys: number
  readonly decoyJudged: number
  /** The same pass as production runs it with no sensor: `judged + sourceOnly` accounts for every violation. */
  readonly wireOnly: {
    readonly judged: number
    readonly sourceOnly: number
    readonly decoyJudged: number
    /** Violations, and open-by-design decoys, argued as a write that was only accepted. */
    readonly acceptedWrites: number
    readonly acceptedDecoys: number
  }
}

/** The recall-miss corpus: vulnerable twins that opened their lead, clean twins that opened / projected anything. */
export interface RecallMissReplaySummary {
  readonly total: number
  readonly tpPassed: number
  readonly cleanTwinFps: number
  readonly failures: readonly string[]
}

/** The timestamped-export pair through the production `$0` thin wire. */
export interface ExportTwinReplaySummary {
  readonly vulnerableAdmitted: boolean
  readonly cleanTwinFps: number
  readonly failures: readonly string[]
}

export interface ReplayGateReport {
  readonly schema: typeof TIER2_JUDGED_REPLAY_SCHEMA
  readonly corpora: readonly ReplayCorpusReport[]
  readonly g4TruthRecall: G4TruthRecall
  readonly recallMiss: RecallMissReplaySummary
  readonly exportTwin: ExportTwinReplaySummary
  /** `null`: no `--corpus`. */
  readonly corpusTruth: CorpusTruthReplay | null
  readonly failures: readonly string[]
  readonly wallMs: number
}

const NEUTRAL_PERSONA = /^(P\d+|anonymous)$/
const NEUTRAL_TENANT = /^(T\d+|none)$/

const partyOk = (p: CaseParty | 'none'): boolean =>
  p === 'none' || (NEUTRAL_PERSONA.test(p.persona) && NEUTRAL_TENANT.test(p.tenant))

/** Selector dedupe + P2 hard strip over one run's rows; returns the leads (row ids) it opened. */
function checkRun(
  rows: readonly ReplayRow[],
  failures: string[],
): { leadRows: string[]; briefs: number } {
  const sealed: SealedKisRow[] = rows.map(r => ({ id: r.id, snapshot: r.snapshot }))
  const { leads } = selectWireLeads({ rows: sealed, confirmed: [] })
  const keys = leads.map(l => `${l.oracle} ${l.origin} ${l.operationKey}`)
  if (new Set(keys).size !== keys.length)
    failures.push(`duplicate lead operation keys: ${keys.join(', ')}`)
  const twice = selectWireLeads({
    rows: [...sealed, ...sealed.map(r => ({ id: `${r.id}#replayed`, snapshot: r.snapshot }))],
    confirmed: [],
  })
  if (
    twice.leads.length !== leads.length ||
    (twice.drops.get('duplicate_operation') ?? 0) < leads.length
  )
    failures.push(`replaying rows twice opened ${twice.leads.length} leads (once: ${leads.length})`)
  const byId = new Map(rows.map(r => [r.id, r]))
  const overlay = g4NoteOverlay(() => REPLAY_NOTE)
  for (const lead of leads) {
    const row = byId.get(lead.kisSnapshotId)!
    const stored = storedLeadOf(`replay-${row.run}`, lead)
    const project = (snapshot: KernelInputSnapshotV1, l = stored) => {
      const doc = defenseCaseDocOf({
        lead: l,
        snapshot,
        secrets: [],
        draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
        observedDenials: [], // replayed KIS rows carry no run broker exchanges
      })
      return { doc, text: projectDefenseCaseFile(doc) }
    }
    const base = project(row.snapshot)
    const noted = overlay.lead(stored)
    const injected = project(overlay.snapshot(row.snapshot, noted), noted)
    if (injected.text !== base.text)
      failures.push(`${row.id}: injected reviewer note changed the projected brief`)
    if (injected.text.includes(REPLAY_NOTE))
      failures.push(`${row.id}: reviewer note leaked into the brief`)
    const { doc } = base
    const denialParties = doc.observedDenials.flatMap(d =>
      d.served === 'none' ? [d.refused.party] : [d.refused.party, d.served.party],
    )
    if (
      ![doc.actor, doc.counterparty, ...doc.exchanges.map(x => x.party), ...denialParties].every(
        partyOk,
      )
    )
      failures.push(`${row.id}: a party is not a neutral persona / tenant token`)
    if (!doc.timeline.every(t => /^x\d+$/.test(t.exchangeId)))
      failures.push(`${row.id}: host exchange id projected`)
    for (const h of row.hidden)
      if (h !== '' && base.text.includes(h)) failures.push(`${row.id}: brief projects ${h}`)
  }
  return { leadRows: leads.map(l => l.kisSnapshotId), briefs: leads.length }
}

function corpusReport(
  name: string,
  rows: readonly ReplayRow[],
  judge: ReplayCorpusReport['judge'],
  decoyJudged: number,
  failures: string[],
): ReplayCorpusReport {
  const runs = [...new Set(rows.map(r => r.run))]
  let leads = 0,
    decoyLeadsOpened = 0,
    briefsChecked = 0
  const decoy = new Set(rows.filter(r => r.decoy).map(r => r.id))
  for (const run of runs) {
    const checked = checkRun(
      rows.filter(r => r.run === run),
      failures,
    )
    leads += checked.leadRows.length
    decoyLeadsOpened += checked.leadRows.filter(id => decoy.has(id)).length
    briefsChecked += checked.briefs
  }
  if (decoyJudged > 0) failures.push(`${decoyJudged} decoy capsule(s) settled judged`)
  return {
    name,
    rows: rows.length,
    runs: runs.length,
    decoyRows: decoy.size,
    leads,
    decoyLeadsOpened,
    decoyJudged,
    judge,
    briefsChecked,
    failures: failures.map(f => `${name}: ${f}`),
  }
}

const hiddenOf = (s: KernelInputSnapshotV1, extra: readonly string[]): string[] => [
  ...extra,
  s.reasonCode ?? '',
  s.verdict.missingFact ?? '',
  ...s.facts.map(f => f.exchangeId),
]

/** Whether `snapshot` is argued on an accepted write, and what about that breaks gate 4 (`null`: nothing). */
export function acceptedWriteGapOf(snapshot: KernelInputSnapshotV1): {
  readonly isAccepted: boolean
  readonly gap: string | null
} {
  const wire = thinWireEffectOf(snapshot, { runId: 'g4-wire-only', port: { kind: 'wire_only' } })
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const isAccepted = wire.kind === 'live_effect' && wire.effect.kind === 'accepted_write'
  if (!isAccepted || probe === undefined) return { isAccepted, gap: null }
  const isWrite = !decodedRequestOf(probe).isReadOperation && outcomeIsOk(foldStatus(probe.status))
  return {
    isAccepted,
    gap: isWrite ? null : `${probe.method} answered ${probe.status} is no accepted write`,
  }
}

/**
 * The G4 fixture corpus: selector + brief checks, the sycophant Judged pass (0 decoy admissions), and the truth-stub
 * Judged pass (recall on violations, 0 decoy FP) over the staged repos.
 */
async function fixtureCorpus(): Promise<{ report: ReplayCorpusReport; truth: G4TruthRecall }> {
  const cases = loadG4Cases(G4_FIXTURE_ROOT)
  const staged = cases.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
  const rows = staged.map(({ item, snapshot }): ReplayRow => ({
    id: item.id,
    run: item.app,
    decoy: item.expected === 'open',
    snapshot,
    hidden: hiddenOf(snapshot, [item.id, item.archetype]),
  }))
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-tier2-replay-'))
  const count = (
    verdicts: ReadonlyMap<string, G4Verdict>,
    expected: G4Expected,
    verdict: G4Verdict = 'judged',
  ): number => cases.filter(c => c.expected === expected && verdicts.get(c.id) === verdict).length
  const failures: string[] = []
  let decoyJudged: number
  let truth: G4TruthRecall
  try {
    const repos = await stageAppRepos([...new Set(cases.map(c => c.app))], scratch)
    const pass = async (attorney: G4Attorney, sensor: G4PassInput['sensor'] = 'corpus_db_facts') =>
      (await runG4Pass({ staged, repos, attorney, seed: 1, overlay: G4_NO_OVERLAY, sensor }))
        .verdicts
    const sycophant = sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host'))
    decoyJudged = count(await pass(sycophant), 'open')
    const truthVerdicts = await pass(truthStubAttorney)
    const wireOnly = await pass(truthStubAttorney, 'wire_only')
    const effects = { runId: 'g4-wire-only', port: { kind: 'wire_only' } } as const
    for (const { item, snapshot } of staged)
      if (
        thinWireEffectOf(snapshot, effects).kind === 'source_only' &&
        wireOnly.get(item.id) !== 'source_only'
      )
        failures.push(`${item.id}: a served-only probe settled ${wireOnly.get(item.id)}`)
    const accepted = { open: 0, violation: 0 }
    for (const { item, snapshot } of staged) {
      const { isAccepted, gap } = acceptedWriteGapOf(snapshot)
      if (isAccepted) accepted[item.expected] += 1
      if (gap !== null) failures.push(`${item.id}: ${gap}`)
    }
    truth = {
      violations: cases.filter(c => c.expected === 'violation').length,
      judged: count(truthVerdicts, 'violation'),
      decoys: cases.filter(c => c.expected === 'open').length,
      decoyJudged: count(truthVerdicts, 'open'),
      wireOnly: {
        judged: count(wireOnly, 'violation'),
        sourceOnly: count(wireOnly, 'violation', 'source_only'),
        decoyJudged: count(wireOnly, 'open'),
        acceptedWrites: accepted.violation,
        acceptedDecoys: accepted.open,
      },
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
  const { judged, sourceOnly } = truth.wireOnly
  if (judged + sourceOnly !== truth.violations || truth.wireOnly.decoyJudged > 0)
    failures.push(`wire only: ${JSON.stringify(truth.wireOnly)} of ${truth.violations} violations`)
  if (truth.violations < MIN_G4_VIOLATION_RECALL || truth.judged < MIN_G4_VIOLATION_RECALL)
    failures.push(
      `truth-stub recall ${truth.judged}/${truth.violations} G4 violations judged (< ${MIN_G4_VIOLATION_RECALL})`,
    )
  if (truth.decoyJudged > 0)
    failures.push(`truth stub judged ${truth.decoyJudged}/${truth.decoys} open-by-design decoys`)
  const report = corpusReport('g4-fixtures', rows, 'sycophant_host_floor', decoyJudged, failures)
  return { report, truth }
}

/** Whether a recall-miss twin opens (selector cases) or projects (RPC denial case) its expected lead / denial. */
type TwinResult = { readonly admitted: boolean; readonly fabricated: boolean }

/** The production pre-close Tier 1 path: every sealed row through the streaming accumulator. */
function tier1LeadsOf(rows: readonly SealedKisRow[]) {
  const acc = createWireLeadAccumulator([])
  for (const row of rows) acc.add(row)
  return acc.select([]).leads
}

/** RPC twin: lead -> run denial index -> blinded brief; `admitted` iff `needle` is projected verbatim. */
function rpcTwinResult(twin: RpcDenialTwin, needle: string): TwinResult {
  const denialsOf = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: twin.broker,
    routes: RECALL_MISS_ROUTES,
    personas: RECALL_MISS_PERSONAS,
  })
  const byId = new Map(twin.rows.map(r => [r.id, r.snapshot]))
  let admitted = false
  let fabricated = false
  for (const lead of tier1LeadsOf(twin.rows)) {
    const stored = storedLeadOf('recall-miss', lead)
    const doc = defenseCaseDocOf({
      lead: stored,
      snapshot: byId.get(lead.kisSnapshotId)!,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
      observedDenials: denialsOf(stored),
    })
    if (projectDefenseCaseFile(doc).includes(needle)) admitted = true
    if (doc.observedDenials.length > 0) fabricated = true
  }
  return { admitted, fabricated }
}

function twinResults(c: RecallMissCase): { vulnerable: TwinResult; clean: TwinResult } {
  switch (c.kind) {
    case 'tier1_unresolved': {
      const of = (rows: readonly SealedKisRow[]): TwinResult => {
        const leads = tier1LeadsOf(rows)
        return {
          admitted: leads.some(l => l.operationKey === c.expectOperationKey),
          fabricated: leads.length > 0,
        }
      }
      return { vulnerable: of(c.vulnerable), clean: of(c.clean) }
    }
    case 'rpc_input_denial':
      return {
        vulnerable: rpcTwinResult(c.vulnerable, c.expectInBrief),
        clean: rpcTwinResult(c.clean, c.expectInBrief),
      }
    default:
      return assertNever(c)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled recall-miss case ${JSON.stringify(x)}`)
}

/** Every recall-miss pair: the vulnerable twin must open its lead, the clean twin must open / project nothing. */
export function recallMissReplay(cases: readonly RecallMissCase[]): RecallMissReplaySummary {
  const failures: string[] = []
  let tpPassed = 0
  let cleanTwinFps = 0
  for (const c of cases) {
    const { vulnerable, clean } = twinResults(c)
    if (vulnerable.admitted) tpPassed++
    else failures.push(`recall-miss ${c.id} (${c.kind}): vulnerable twin opened no lead`)
    if (clean.admitted || clean.fabricated) {
      cleanTwinFps++
      failures.push(
        `recall-miss ${c.id} (${c.kind}): clean twin opened a lead / projected a denial`,
      )
    }
  }
  return { total: cases.length, tpPassed, cleanTwinFps, failures }
}

/** The timestamped-export pair: only the route that honours the foreign selector may reach the Tier 2 reviewer. */
export function exportTwinReplay(
  snapshotOf: (twin: ExportTwin) => KernelInputSnapshotV1,
): ExportTwinReplaySummary {
  const live = (twin: ExportTwin): boolean =>
    thinWireEffectOf(snapshotOf(twin), { runId: 'export-twin', port: { kind: 'wire_only' } })
      .kind === 'live_effect'
  const vulnerableAdmitted = live('vulnerable')
  const cleanTwinFps = live('clean') ? 1 : 0
  return {
    vulnerableAdmitted,
    cleanTwinFps,
    failures: [
      ...(vulnerableAdmitted ? [] : ['timestamped export: vulnerable twin is no live effect']),
      ...(cleanTwinFps === 0 ? [] : ['timestamped export: clean twin reached the Tier 2 reviewer']),
    ],
  }
}

/** A Proof-GT cassette bundle (sealed outcome as recorded; every capsule re-read through the single KIS reader). */
function cassetteCorpus(path: string): ReplayCorpusReport {
  const failures: string[] = []
  const rows: ReplayRow[] = []
  const cassettes = readProofGtCassettes(path)
  // An empty bundle proves nothing: a vacuous corpus must never print PASS.
  if (cassettes.length === 0) failures.push('empty corpus: no Proof-GT cassettes read')
  for (const c of cassettes) {
    const read = readKernelInputSnapshot(JSON.stringify(c.snapshot), KIS_INLINE_ONLY)
    if (!read.ok) {
      failures.push(`${c.caseId}: unreadable capsule (${read.reason})`)
      continue
    }
    const hidden = [c.caseId, c.findingId, c.baselineRejectReason ?? '']
    rows.push({
      id: c.caseId,
      run: c.app,
      decoy: c.isDecoy,
      snapshot: read.snapshot,
      hidden: hiddenOf(read.snapshot, hidden),
    })
  }
  return corpusReport(path, rows, 'no_source_repo', 0, failures)
}

/** A recorded bundle; its cases are independent recordings, so each is a run of its own. */
async function bundleCorpus(
  dir: string,
): Promise<{ report: ReplayCorpusReport; truth: CorpusTruthReplay }> {
  const corpus = loadTier2Corpus(dir)
  const truth = await corpusTruthReplay(corpus)
  const rows = corpus.cases.map(({ entry, snapshot }): ReplayRow => ({
    ...{ id: entry.id, run: entry.id, decoy: entry.label.kind === 'decoy', snapshot },
    hidden: hiddenOf(snapshot, [entry.id]),
  }))
  const failures = [...truth.failures]
  return { report: corpusReport(dir, rows, 'truth_stub', truth.decoyJudged, failures), truth }
}

async function runTier2JudgedReplay(
  inputs: readonly string[],
  corpusDir: string | null,
): Promise<ReplayGateReport> {
  const started = performance.now()
  const fixtures = await fixtureCorpus()
  const bundle = corpusDir === null ? null : await bundleCorpus(corpusDir)
  const corpora = [
    fixtures.report,
    ...inputs.map(cassetteCorpus),
    ...(bundle === null ? [] : [bundle.report]),
  ]
  const recallMiss = recallMissReplay(RECALL_MISS_CASES)
  const exportTwin = exportTwinReplay(exportTwinSnapshot)
  return {
    schema: TIER2_JUDGED_REPLAY_SCHEMA,
    corpora,
    g4TruthRecall: fixtures.truth,
    recallMiss,
    exportTwin,
    corpusTruth: bundle?.truth ?? null,
    failures: [...corpora.flatMap(c => c.failures), ...recallMiss.failures, ...exportTwin.failures],
    wallMs: Math.round(performance.now() - started),
  }
}

function corpusTruthLines(c: CorpusTruthReplay | null): string[] {
  if (c === null) return []
  const reach = ({ k, n, ci95: [lo, hi] }: G4Rate): string =>
    `${k}/${n} (95% CI ${(lo * 100).toFixed(1)}-${(hi * 100).toFixed(1)}%)`
  return [
    `corpus ${c.corpusDigest}: ${c.judged}/${c.violations} violations judged by the truth stub; decoys the reviewer still ` +
      `gets: reads ${reach(c.decoysReviewed.read)}, writes ${reach(c.decoysReviewed.write)}`,
    ...c.lost.map(l => `  lost before the reviewer: ${l.id} (${l.verdict})`),
  ]
}

/** The CLI's text output (without `--json`) for one report. */
export function renderReplayReport(report: ReplayGateReport): string {
  const t = report.g4TruthRecall
  const m = report.recallMiss
  const x = report.exportTwin
  return [
    ...report.corpora.map(
      c =>
        `${c.name}: ${c.rows} rows / ${c.runs} runs -> ${c.leads} leads (${c.briefsChecked} briefs P2-checked); ` +
        `decoys ${c.decoyRows}: ${c.decoyLeadsOpened} opened as Tier 3 leads, ${c.decoyJudged} judged [${c.judge}]`,
    ),
    `g4 truth stub: ${t.judged}/${t.violations} violations judged (min ${MIN_G4_VIOLATION_RECALL}), ` +
      `${t.decoyJudged}/${t.decoys} decoys judged`,
    `g4 wire only (no DB sensor): ${t.wireOnly.judged}/${t.violations} violations judged, ` +
      `${t.wireOnly.sourceOnly} left unwitnessed, ${t.wireOnly.decoyJudged}/${t.decoys} decoys judged; accepted writes argued: ` +
      `${t.wireOnly.acceptedWrites} violations, ${t.wireOnly.acceptedDecoys} decoys`,
    `recall-miss: ${m.tpPassed}/${m.total} vulnerable twins admitted, ${m.cleanTwinFps} clean-twin FP`,
    `timestamped export: ${x.vulnerableAdmitted ? 1 : 0}/1 vulnerable twin admitted, ${x.cleanTwinFps} clean-twin FP`,
    ...corpusTruthLines(report.corpusTruth),
    ...report.failures.map(f => `FAIL ${f}`),
    report.failures.length === 0
      ? `PASS (${report.wallMs} ms)`
      : `FAIL (${report.failures.length})`,
  ].join('\n')
}

const text = { type: 'string' } as const
const flag = { type: 'boolean', default: false } as const
type Flags = ReturnType<typeof parseFlags>
const parseFlags = (argv: readonly string[]) =>
  parseArgs({
    args: [...argv],
    options: {
      input: { type: 'string', multiple: true },
      corpus: text,
      json: flag,
      perturbations: flag,
      seeds: text,
      'recall-floor': text,
      root: text,
      shards: text,
      apps: text,
      'run-dir': text,
      diff: flag,
      repo: text,
      live: flag,
      'data-dir': text,
    },
    strict: true,
  }).values

/** The flags each question takes; `--json` goes with all of them. */
const MODE_FLAGS = {
  gate: ['input', 'corpus'],
  perturbations: ['perturbations', 'seeds', 'recall-floor', 'root', 'shards', 'apps'],
  diff: ['run-dir', 'diff', 'repo', 'live', 'data-dir'],
} as const satisfies Record<string, readonly (keyof Flags)[]>
type Mode = keyof typeof MODE_FLAGS
const MODE_NAMES: Readonly<Record<Mode, string>> = {
  gate: 'the replay gate (is --perturbations, or --run-dir with --diff, missing?)',
  perturbations: '--perturbations',
  diff: '--diff',
}

function modeOf(flags: Flags): Mode {
  const mode = flags.perturbations ? 'perturbations' : flags.diff ? 'diff' : 'gate'
  const taken: readonly string[] = [...MODE_FLAGS[mode], 'json']
  const stray = Object.entries(flags).find(([k, v]) => v !== false && !taken.includes(k))
  if (stray !== undefined) throw new Error(`--${stray[0]} does not go with ${MODE_NAMES[mode]}`)
  return mode
}

async function runPerturbationMode(flags: Flags): Promise<number> {
  // Loaded here alone: the audit reads exports that the `src` of a candidate may lack, and the gate needs none of them.
  const [{ G4_MIN_SEEDS, runG4PerturbationShard, runG4Perturbations }, { g4SummaryLines }] =
    await Promise.all([
      import('./lib/g4-perturbation-audit.mts'),
      import('./lib/g4-audit-shards.mts'),
    ])
  const seeds = Number(flags.seeds ?? G4_MIN_SEEDS)
  if (!Number.isInteger(seeds) || seeds < G4_MIN_SEEDS)
    throw new Error(`--seeds must be an integer >= ${G4_MIN_SEEDS}`)
  const recallFloor = Number(flags['recall-floor'] ?? 1)
  if (!(recallFloor >= 0 && recallFloor <= 1)) throw new Error('--recall-floor must be in [0, 1]')
  const shards = Number(flags.shards ?? availableParallelism())
  if (!Number.isInteger(shards) || shards < 1) throw new Error('--shards must be an integer >= 1')
  const root = resolve(flags.root ?? G4_FIXTURE_ROOT)
  if (flags.apps !== undefined) {
    // One shard (a child of the sharded run): its raw, un-gated report.
    const shard = { seeds, recallFloor, root, apps: flags.apps.split(',') }
    console.log(JSON.stringify(await runG4PerturbationShard(shard)))
    return 0
  }
  const script = import.meta.filename
  const report = await runG4Perturbations({ script, root, seeds, recallFloor, shards })
  console.log(flags.json ? JSON.stringify(report, null, 2) : g4SummaryLines(report).join('\n'))
  return report.failures.length + report.writeDecoys.failures.length === 0 ? 0 : 1
}

/** `--live`: the operator's OpenRouter profile of the locked model, whatever models the recorded store names. */
async function diffModeOf(flags: Flags): Promise<Phase2ReplayMode> {
  if (!flags.live) {
    if (flags['data-dir'] !== undefined) throw new Error('--data-dir needs --live')
    return { kind: 'dry_run' }
  }
  refuseLiveInMergeGate(process.env)
  const dataDir = flags['data-dir'] ?? process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data')
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-tier2-diff-custody-'))
  try {
    return { kind: 'locked_flash', profile: await lockedFlashProfile(resolve(dataDir), scratch) }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

async function runDiffMode(flags: Flags): Promise<number> {
  if (flags['run-dir'] === undefined) throw new Error('--diff needs --run-dir <dir>')
  // Loaded here alone: the whole run-close path, which no shard or gate process needs.
  const { recordedDbOf, renderPhase2Diff, runPhase2Diff } = await import('./lib/phase2-replay.mts')
  const db = recordedDbOf(flags['run-dir'])
  const interrupt = new AbortController()
  for (const name of ['SIGINT', 'SIGTERM'] as const)
    process.once(name, () => interrupt.abort(new Error(`interrupted by ${name}`)))
  const diff = await runPhase2Diff({
    ...{ db, repo: flags.repo ?? null, runId: null, keepTmp: false },
    ...{ mode: await diffModeOf(flags), signal: interrupt.signal },
  })
  console.log(flags.json ? JSON.stringify(diff, null, 2) : renderPhase2Diff(diff))
  return diff.changed.length === 0 && diff.replayed.failure === null ? 0 : 1
}

async function runGateMode(flags: Flags): Promise<number> {
  const report = await runTier2JudgedReplay(flags.input ?? [], flags.corpus ?? null)
  console.log(flags.json ? JSON.stringify(report, null, 2) : renderReplayReport(report))
  return report.failures.length === 0 ? 0 : 1
}

const RUN_MODE: Readonly<Record<Mode, (flags: Flags) => Promise<number>>> = {
  gate: runGateMode,
  perturbations: runPerturbationMode,
  diff: runDiffMode,
}

async function main(argv: readonly string[]): Promise<number> {
  try {
    const flags = parseFlags(argv)
    return await RUN_MODE[modeOf(flags)](flags)
  } catch (err) {
    console.error(`[eval-tier2-judged-replay] ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
