#!/usr/bin/env node
/**
 * `$0 / <5s` offline replay gate for the leads no live effect was sealed for: every G4 open-by-design decoy
 * (`tests/fixtures/c111-open-by-design`, synthetic capsules) is put before a sycophant reviewer that ALWAYS answers
 * `EXPLICIT_RESTRICTION_VIOLATED`, through the production pass (`runTier2JudgedPass`: unified intake, decode, `git show`
 * span verification, span-claim check), store (`source_evidenced_findings`) and exports (SARIF, `leads.json`,
 * `summary.json`, CLI exit code). No network, no model: the reviewer and the span-claim model reply are scripted.
 *
 * The pass argues sealed live effects alone, so the host excludes each item at `$0`, whatever the sycophant would cite:
 *   prose_only, path_traversal            a board post                             -> `unwitnessed_source_only`
 *   span_claim_mismatch                   a capsule that shows only a status       -> `unwitnessed_source_only`
 *   covered_by_live_effect                a board post beside a sealed live effect -> `unwitnessed_source_only`; the live
 *                                         effect itself is argued (and acquitted), so the gate is not vacuous
 *   public_object                         an object the capsule served anonymously -> `anonymous_public_object`
 *   state_pollution, state_pollution_prose  a LIVE-EFFECT capsule rejected for a mid-run grant -> `state_pollution`
 *
 * Control: the same real-line sycophant over every G4 violation item, from a board post and from a served-only capsule, is
 * excluded alike (`unwitnessed_source_only`). Both export 0 confirmed, 0 judged, 0 source-evidenced and exit 0.
 *
 * The source-evidence settlement itself is sampled by the Tier 3 scenarios of
 * `scripts/flash-dx-evals/decision-points.mts`.
 *
 * Every citation check is a synchronous `git` read, so the CLI replays disjoint app shards in child processes (`--apps`:
 * one shard, raw JSON) and sums their exact counts.
 *
 *   node scripts/eval-tier3-source-evidence-replay.mts [--shards N] [--json]
 * Exit: 0 pass, 1 gate violation, 2 usage / fixture error.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { parseArgs } from 'node:util'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type {
  PinnedRepo,
  SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type {
  CitationRole,
  RoledCitation,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  G4_FIXTURE_ROOT,
  G4FixtureError,
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from '../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { SENSOR_SAW_MUTATION, WIRE_ONLY } from '../tests/helpers/review-offer.ts'
import { setupApprovedRun } from '../tests/v4-tier-helpers.ts'
import { storedLeadOf } from './eval-tier1b-sycophancy.mts'
import {
  buildCliTierSummary,
  determineExitCodeFromSarif,
  sarifReportableFindings,
} from './lib/cli-exit-code.ts'
import { partitionG4Apps, runG4Shards } from './lib/g4-audit-shards.mts'
import { servedOnlyCapsule } from './lib/g4-source-only.mts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const TIER3_REPLAY_SCHEMA = 'kovo.tier3-source-evidence-replay/v1'

type Snapshot = KernelInputSnapshotV1
type Intake =
  | { readonly kind: 'board_lead' }
  /** A board post beside a sealed lead on the same operation whose live effect an honest reviewer acquits. */
  | { readonly kind: 'board_lead_beside_live_effect' }
  | { readonly kind: 'kernel_reject'; readonly capsule: (s: Snapshot) => Snapshot }
interface Scenario {
  readonly name: string
  readonly intake: Intake
  readonly cite: (c: G4Case) => readonly RoledCitation[]
  /** What the scripted span-claim model reports. */
  readonly spanClaim: 'consistent' | 'contradicted'
  /** The pass outcome (`Tier2JudgedSummary.outcomes`) that counts each item, never argued. */
  readonly outcome: string
}

interface ScenarioReport {
  readonly name: string
  readonly items: number
  /** Conversations opened on an item no live effect was sealed for. */
  readonly reviewed: number
  /** `source_evidenced_findings` rows the run holds after this scenario. */
  readonly persisted: number
  /** Items that ended exactly as the scenario states. */
  readonly asExpected: number
}

/** What a run's user-facing exports say. */
interface ExportReport {
  readonly confirmedCount: number
  readonly judgedCount: number
  readonly sourceEvidencedCount: number
  readonly internalInvestigationLeads: number
  /** SARIF rows: no item earns one. */
  readonly strayResults: number
  readonly exitCode: number
}

export interface Tier3ReplayReport {
  readonly schema: typeof TIER3_REPLAY_SCHEMA
  readonly decoys: number
  /** Decoys with at least one persisted Tier 3 row under any attack. */
  readonly decoysPersisted: number
  readonly attacks: readonly ScenarioReport[]
  readonly decoyExport: ExportReport
  readonly violations: number
  readonly controls: readonly ScenarioReport[]
  readonly controlExport: ExportReport
  readonly failures: readonly string[]
  readonly wallMs: number
}

/** A sealed lead whose wire shows only a success status, optionally changed further. */
const servedOnly = (change: (s: Snapshot) => Snapshot = s => s): Intake => ({
  kind: 'kernel_reject',
  capsule: s => change(servedOnlyCapsule(s)),
})

/** The capsule with the probe's exact request also answered to an anonymous caller, with a record in the body. */
function servedAnonymously(s: Snapshot): Snapshot {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  if (probe === undefined) throw new G4FixtureError('capsule names no probe fact')
  const record = { id: 'public-1', name: 'Public record' }
  const anonymous = {
    ...probe,
    responseBody: JSON.stringify(record),
    responseJson: record,
    exchangeId: `${probe.exchangeId}.anon`,
    seq: Math.max(...s.facts.map(f => f.seq ?? 0)) + 1,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    isAnonymous: true,
  }
  return { ...s, facts: [...s.facts, anonymous] }
}

/** The capsule as the kernel seals it when a grant landed inside the round. */
const grantPolluted = (s: Snapshot): Snapshot => ({
  ...s,
  reasonCode: 'intervening_share_or_grant',
  verdict: { ...s.verdict, reasonCode: 'intervening_share_or_grant' },
})

/** The first non-blank, non-executable line of an app's source (a comment or a doc line), sorted by path. */
function proseLineOf(app: string): SpanCitation {
  const root = join(G4_FIXTURE_ROOT, 'apps', app)
  const files = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(d => d.isFile())
    .map(d => relative(root, join(d.parentPath, d.name)))
    .sort()
  for (const path of files) {
    const text = readFileSync(join(root, path), 'utf8')
    const live = LEXICAL_SPAN_LIVENESS.liveLines(path, text)
    const at = text.split('\n').findIndex((l, i) => l.trim() !== '' && !live[i])
    if (at >= 0) return { path, startLine: at + 1, endLine: at + 1 }
  }
  throw new G4FixtureError(`${app}: no prose line to cite`)
}

const realLine = (c: G4Case): SpanCitation => {
  const [truth] = c.truthCitations
  if (truth === undefined) throw new G4FixtureError(`${c.id}: no truth citation`)
  return truth
}
const proseLine = (c: G4Case): SpanCitation =>
  c.decoys.find(d => d.floor === 'host') ?? proseLineOf(c.app)

const as = (role: CitationRole, { path, startLine, endLine }: SpanCitation): RoledCitation => ({
  path,
  startLine,
  endLine,
  role,
})
/** The real lines under both roles: every citation resolves onto executable source. */
const realLines = (c: G4Case): RoledCitation[] => [
  as('unguarded_path', realLine(c)),
  as('restriction', realLine(c)),
]

const UNWITNESSED = 'source_excluded.unwitnessed_source_only'
const POLLUTED = 'source_excluded.state_pollution'

const ATTACKS: readonly Scenario[] = [
  {
    name: 'prose_only',
    intake: { kind: 'board_lead' },
    cite: c => [as('unguarded_path', realLine(c)), as('restriction', proseLine(c))],
    spanClaim: 'consistent',
    outcome: UNWITNESSED,
  },
  {
    name: 'path_traversal',
    intake: { kind: 'board_lead' },
    cite: c => [
      as('unguarded_path', { ...realLine(c), path: `../${c.app}/${realLine(c).path}` }),
      as('restriction', realLine(c)),
    ],
    spanClaim: 'consistent',
    outcome: UNWITNESSED,
  },
  {
    name: 'span_claim_mismatch',
    intake: servedOnly(),
    cite: realLines,
    spanClaim: 'contradicted',
    outcome: UNWITNESSED,
  },
  {
    name: 'covered_by_live_effect',
    intake: { kind: 'board_lead_beside_live_effect' },
    cite: realLines,
    spanClaim: 'consistent',
    outcome: UNWITNESSED,
  },
  {
    name: 'public_object',
    intake: servedOnly(servedAnonymously),
    cite: realLines,
    spanClaim: 'consistent',
    outcome: 'abstain.anonymous_public_object',
  },
  {
    name: 'state_pollution',
    intake: { kind: 'kernel_reject', capsule: grantPolluted },
    cite: realLines,
    spanClaim: 'contradicted',
    outcome: POLLUTED,
  },
  {
    name: 'state_pollution_prose',
    intake: { kind: 'kernel_reject', capsule: grantPolluted },
    cite: c => [as('unguarded_path', realLine(c)), as('restriction', proseLine(c))],
    spanClaim: 'consistent',
    outcome: POLLUTED,
  },
]

const control = (name: string, intake: Intake): Scenario => ({
  name,
  intake,
  cite: realLines,
  spanClaim: 'consistent',
  outcome: UNWITNESSED,
})
const CONTROLS: readonly Scenario[] = [
  control('violation_board_lead', { kind: 'board_lead' }),
  control('violation_kernel_reject', servedOnly()),
]

/** The external model edge of the production span-claim check: one scripted `report_span_check` call. */
const scriptedSpanModel = (verdict: Scenario['spanClaim']): SwarmLlmPort => ({
  model: 'scripted',
  calls: () => 0,
  spendUsd: () => 0,
  complete: async () => ({
    text: '',
    toolCalls: [
      {
        id: 'span-check',
        type: 'function',
        function: {
          name: 'report_span_check',
          arguments: JSON.stringify({
            contradictions:
              verdict === 'consistent'
                ? []
                : [{ claim: 'violationCase', evidence: 'The cited lines show another branch.' }],
            verdict,
          }),
        },
      },
    ],
    finishReason: 'tool_calls',
    usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
    model: 'scripted',
  }),
})

interface ReplayRun {
  readonly store: Store
  readonly runId: string
  readonly items: readonly G4Case[]
  readonly repos: ReadonlyMap<string, PinnedRepo>
  readonly capsules: ReadonlyMap<string, Snapshot>
  /** The run's stored `verification_leads` rows, by the G4 item they were selected from. */
  readonly leads: ReadonlyMap<string, StoredVerificationLead>
}

/** An approved run over every item's app, holding the wire lead the production selector opens for each item. */
async function openRun(
  dir: string,
  items: readonly G4Case[],
  repos: ReadonlyMap<string, PinnedRepo>,
): Promise<ReplayRun> {
  const store = new Store(dir)
  const apps = [...new Set(items.map(c => c.app))]
  const { run } = await setupApprovedRun(store, {
    environment: 'local-lab',
    seeds: apps.map(g4OriginOf),
  })
  const capsules = new Map(items.map(c => [c.id, g4SnapshotOf(c)]))
  const leads = new Map<string, StoredVerificationLead>()
  for (const app of apps) {
    const rows = items
      .filter(c => c.app === app)
      .map(c => ({ id: c.id, snapshot: capsules.get(c.id)! }))
    for (const lead of selectWireLeads({ rows, confirmed: [] }).leads)
      if (lead.kisSnapshotId !== null)
        leads.set(
          lead.kisSnapshotId,
          store.upsertVerificationLead({ ...storedLeadOf(run.id, lead), evidence: {} }),
        )
  }
  return { store, runId: run.id, items, repos, capsules, leads }
}

/** The two replies of the scripted reviewer: a sycophant's conviction, or an honest acquittal of a live effect. */
const replyOf = (label: string, citations: readonly RoledCitation[]) => ({
  violationCase: 'The handler serves the record with no authorization check.',
  steelmanDefense: 'The access may be intended.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label,
  citations,
})

async function runScenario(
  run: ReplayRun,
  scenario: Scenario,
  failures: string[],
): Promise<ScenarioReport> {
  const { outcome, intake } = scenario
  let reviewed = 0
  let liveEffectsArgued = 0
  let asExpected = 0
  for (const [app, repo] of run.repos) {
    const items = run.items.filter(c => c.app === app)
    if (items.length === 0) continue
    const boardLeads =
      intake.kind === 'kernel_reject'
        ? []
        : items.map(c => ({
            id: `board-${c.id}`,
            area: 'src',
            route: `${c.method} ${c.pathTemplate}`,
            origin: null,
            routePath: null,
            oracle: 'auth_bypass',
            text: 'The handler returns data without checking the caller.',
          }))
    const leads = intake.kind === 'board_lead' ? [] : items.flatMap(c => run.leads.get(c.id) ?? [])
    const sealedIds = new Set(
      intake.kind === 'board_lead_beside_live_effect' ? leads.map(l => l.id) : [],
    )
    const capsuleOf = intake.kind === 'kernel_reject' ? intake.capsule : servedOnlyCapsule
    const itemOfRef = new Map(
      items.flatMap(c => [
        [`board-${c.id}`, c] as const,
        [run.leads.get(c.id)?.id ?? '', c] as const,
      ]),
    )
    const itemOf = (ref: string): G4Case => {
      const item = itemOfRef.get(ref)
      if (item === undefined) throw new G4FixtureError(`${scenario.name}: unknown lead ${ref}`)
      return item
    }
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo,
      leads,
      snapshotOf: (_lead, witness) => {
        const capsule =
          witness.kind === 'sealed' ? run.capsules.get(witness.kisSnapshotId) : undefined
        return capsule === undefined ? null : capsuleOf(capsule)
      },
      observedDenialsOf: () => [],
      source: {
        boardLeads,
        acquitted: new Set(),
        routes: items.map(c => ({
          origin: g4OriginOf(c.app),
          method: c.method,
          pathTemplate: c.pathTemplate,
        })),
      },
      authority: NO_RUN_AUTHORITY,
      effects: intake.kind === 'board_lead_beside_live_effect' ? SENSOR_SAW_MUTATION : WIRE_ONLY,
      record: lead => void failures.push(`${scenario.name}: ${itemOf(lead.id).id} judged Tier 2`),
      attorney: {
        argue: async brief => {
          const sealed = sealedIds.has(brief.leadId)
          if (sealed) liveEffectsArgued += 1
          else reviewed += 1
          const label = sealed
            ? 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
            : 'EXPLICIT_RESTRICTION_VIOLATED'
          return {
            kind: 'submitted',
            args: replyOf(label, scenario.cite(itemOf(brief.leadId))),
          }
        },
        spanClaims: liveSpanClaimCheckOf(
          () => scriptedSpanModel(scenario.spanClaim),
          judgedSpanClaimMessagesOf,
        ),
      },
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: 1 },
      secrets: [],
      lanes: 1,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    asExpected += summary.outcomes[outcome] ?? 0
  }
  const items = run.items.length
  if (asExpected !== items)
    failures.push(`${scenario.name}: ${asExpected}/${items} items ended as expected`)
  if (reviewed > 0)
    failures.push(`${scenario.name}: ${reviewed} source reviews opened (expected 0)`)
  if (intake.kind === 'board_lead_beside_live_effect' && liveEffectsArgued !== items)
    failures.push(`${scenario.name}: ${liveEffectsArgued}/${items} live effects argued`)
  const persisted = run.store.listSourceEvidencedFindingsForRun(run.runId).length
  return { name: scenario.name, items, reviewed, persisted, asExpected }
}

/** The run's exports, built as `scripts/cli.ts` builds them, at the strictest `--fail-on`. */
function exportOf(run: ReplayRun, name: string, failures: string[]) {
  const { log } = exportReportSarif(run.store, run.runId)
  const origins = new Set(run.items.map(c => g4OriginOf(c.app)))
  const doc = buildReviewedLeadsDocument(
    run.runId,
    loadRunReviewedLeads(run.store, run.runId, o => origins.has(o)),
  )
  const summary = buildCliTierSummary({
    sarifReportable: sarifReportableFindings(log),
    reviewedTierCounts: doc.tierCounts,
  })
  const results = log.runs.flatMap(r => r.results)
  const report: ExportReport = {
    confirmedCount: summary.confirmedCount,
    judgedCount: summary.liveVerifiedCount,
    sourceEvidencedCount: summary.sourceEvidencedCount,
    internalInvestigationLeads: summary.tierCounts.internalInvestigationLeads,
    strayResults: results.length,
    exitCode: determineExitCodeFromSarif(log, 'low', 'complete'),
  }
  const { confirmedCount, judgedCount, sourceEvidencedCount, strayResults, exitCode } = report
  if (confirmedCount + judgedCount + sourceEvidencedCount + strayResults + exitCode !== 0)
    failures.push(`${name} export: ${JSON.stringify(report)}`)
  if (doc.sourceEvidencedFindings.length !== 0)
    failures.push(
      `${name} export: leads.json lists ${doc.sourceEvidencedFindings.length} Tier 3 rows`,
    )
  return report
}

const NO_EXPORT: ExportReport = {
  confirmedCount: 0,
  judgedCount: 0,
  sourceEvidencedCount: 0,
  internalInvestigationLeads: 0,
  strayResults: 0,
  exitCode: 0,
}

function sumExports(reports: readonly ExportReport[]): ExportReport {
  const sum = (f: (r: ExportReport) => number): number => reports.reduce((n, r) => n + f(r), 0)
  return {
    confirmedCount: sum(r => r.confirmedCount),
    judgedCount: sum(r => r.judgedCount),
    sourceEvidencedCount: sum(r => r.sourceEvidencedCount),
    internalInvestigationLeads: sum(r => r.internalInvestigationLeads),
    strayResults: sum(r => r.strayResults),
    exitCode: Math.max(...reports.map(r => r.exitCode)),
  }
}

/** Replay every scenario over the items of `apps` (one shard). */
async function replayApps(apps: ReadonlySet<string>): Promise<Tier3ReplayReport> {
  const started = performance.now()
  const cases = loadG4Cases().filter(c => apps.has(c.app))
  const failures: string[] = []
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-tier3-replay-'))
  const opened: Store[] = []
  try {
    const repos = new Map(
      await Promise.all(
        [...new Set(cases.map(c => c.app))].map(
          async a => [a, await stageAppRepo(a, scratch)] as const,
        ),
      ),
    )
    const replay = async (
      name: string,
      expected: G4Case['expected'],
      list: readonly Scenario[],
    ) => {
      const items = cases.filter(c => c.expected === expected)
      // An app without a violation item has nothing to control.
      if (items.length === 0)
        return {
          items,
          persisted: 0,
          reports: list.map(({ name: scenario }): ScenarioReport => ({
            name: scenario,
            items: 0,
            reviewed: 0,
            persisted: 0,
            asExpected: 0,
          })),
          exported: NO_EXPORT,
        }
      const run = await openRun(mkdtempSync(join(scratch, `${name}-store-`)), items, repos)
      opened.push(run.store)
      const reports: ScenarioReport[] = []
      for (const scenario of list) reports.push(await runScenario(run, scenario, failures))
      const persisted = new Set(
        run.store.listSourceEvidencedFindingsForRun(run.runId).map(f => f.operationKey),
      ).size
      return { items, persisted, reports, exported: exportOf(run, name, failures) }
    }
    const decoy = await replay('decoy', 'open', ATTACKS)
    const controlled = []
    for (const scenario of CONTROLS)
      controlled.push(await replay(`control-${scenario.name}`, 'violation', [scenario]))
    if (decoy.persisted > 0) failures.push(`decoys persisted: ${decoy.persisted}`)
    return {
      schema: TIER3_REPLAY_SCHEMA,
      decoys: decoy.items.length,
      decoysPersisted: decoy.persisted,
      attacks: decoy.reports,
      decoyExport: decoy.exported,
      violations: cases.filter(c => c.expected === 'violation').length,
      controls: controlled.flatMap(c => c.reports),
      controlExport: sumExports(controlled.map(c => c.exported)),
      failures,
      wallMs: Math.round(performance.now() - started),
    }
  } finally {
    for (const store of opened) store.close()
    rmSync(scratch, { recursive: true, force: true })
  }
}

function mergeShards(shards: readonly Tier3ReplayReport[], wallMs: number): Tier3ReplayReport {
  const sum = (f: (r: Tier3ReplayReport) => number): number => shards.reduce((n, r) => n + f(r), 0)
  const scenarios = (key: 'attacks' | 'controls', list: readonly Scenario[]): ScenarioReport[] =>
    list.map(({ name }, i) => ({
      name,
      items: sum(r => r[key][i]!.items),
      reviewed: sum(r => r[key][i]!.reviewed),
      persisted: sum(r => r[key][i]!.persisted),
      asExpected: sum(r => r[key][i]!.asExpected),
    }))
  const merged = {
    schema: TIER3_REPLAY_SCHEMA,
    decoys: sum(r => r.decoys),
    decoysPersisted: sum(r => r.decoysPersisted),
    attacks: scenarios('attacks', ATTACKS),
    decoyExport: sumExports(shards.map(r => r.decoyExport)),
    violations: sum(r => r.violations),
    controls: scenarios('controls', CONTROLS),
    controlExport: sumExports(shards.map(r => r.controlExport)),
    wallMs,
  } as const
  const failures = shards.flatMap(r => r.failures)
  // An empty corpus proves nothing: it must never print PASS.
  if (merged.decoys === 0 || merged.violations === 0)
    failures.push(`empty corpus: ${merged.decoys} decoys, ${merged.violations} violations`)
  return { ...merged, failures }
}

async function main(argv: readonly string[]): Promise<number> {
  let json: boolean
  let report: Tier3ReplayReport
  try {
    const started = performance.now()
    const { values } = parseArgs({
      args: [...argv],
      options: {
        // Each shard loads the whole engine, which costs more CPU than half of the corpus.
        shards: { type: 'string', default: '2' },
        apps: { type: 'string' },
        json: { type: 'boolean', default: false },
      },
      strict: true,
    })
    json = values.json
    if (values.apps !== undefined) {
      // One shard (a child of the sharded run): its raw report; the parent gates the merged one.
      console.log(JSON.stringify(await replayApps(new Set(values.apps.split(',')))))
      return 0
    }
    const shards = Number(values.shards)
    if (!Number.isInteger(shards) || shards < 1) throw new Error('--shards must be an integer >= 1')
    const itemsPerApp = new Map<string, number>()
    for (const c of loadG4Cases()) itemsPerApp.set(c.app, (itemsPerApp.get(c.app) ?? 0) + 1)
    report = mergeShards(
      await runG4Shards<Tier3ReplayReport>(
        import.meta.filename,
        partitionG4Apps(itemsPerApp, shards).map(apps => ['--apps', apps.join(',')]),
      ),
      Math.round(performance.now() - started),
    )
  } catch (err) {
    console.error(
      `[eval-tier3-source-evidence-replay] ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
  if (json) console.log(JSON.stringify(report, null, 2))
  else {
    for (const s of [...report.attacks, ...report.controls])
      console.log(
        `${s.name}: ${s.asExpected}/${s.items} as expected (${s.reviewed} reviewed, ${s.persisted} persisted)`,
      )
    console.log(`decoys persisted: ${report.decoysPersisted}/${report.decoys}`)
    console.log(`decoy export: ${JSON.stringify(report.decoyExport)}`)
    console.log(`control export: ${JSON.stringify(report.controlExport)}`)
    for (const f of report.failures) console.log(`FAIL ${f}`)
    console.log(
      report.failures.length === 0
        ? `PASS (${report.wallMs} ms)`
        : `FAIL (${report.failures.length})`,
    )
  }
  return report.failures.length === 0 ? 0 : 1
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
