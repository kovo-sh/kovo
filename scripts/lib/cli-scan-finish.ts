/**
 * The end of a `kovo scan`: its files are written as soon as the run is over, before anything is torn down. A teardown
 * that hangs, or is killed for hanging, then loses no finding. Whatever the teardown still changed (a stopped run's last
 * records, what its last model calls cost, the seed restore) is written once it is over.
 */
import { mkdirSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { autoCertifyAdvisoriesForRun } from '../../src/server/app/cli/advisory-cli.ts'
import { loadExportRedactionPolicy } from '../../src/server/app/export/export-redaction-policy.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
} from '../../src/server/app/export/leads-export.ts'
import {
  runTeardownStep,
  type TeardownEmit,
} from '../../src/server/orchestration/teardown-steps.ts'
import { exportReportMarkdown } from '../../src/server/report-export.ts'
import { exportReportSarif } from '../../src/server/sarif-export.ts'
import type { Store } from '../../src/server/store.ts'
import { AGENT_EXIT_CODES } from '../../src/shared/agent-contract/index.ts'
import { exportedAccountOf } from '../../src/shared/unfinished-checks.ts'
import type { CliOptions } from './cli-args.ts'
import {
  buildCliTierSummary,
  determineExitCodeFromSarif,
  sarifReportableFindings,
} from './cli-exit-code.ts'
import { openCliExportFiles, type CliExportFiles } from './cli-export-files.ts'
import type { CliLabSeedReport, CliModelProfileSource } from './cli-lab-seed.ts'
import {
  cliAgentWireExchanges,
  cliScanVerdict,
  type CliScanVerdict,
} from './cli-scan-termination.ts'

type Advisories = Awaited<ReturnType<typeof autoCertifyAdvisoriesForRun>>

export interface CliScanFinish {
  readonly storage: Store
  /** The run the scan stopped waiting for. Each export reads its row again: a review under way is still charged to it. */
  readonly runId: string
  readonly opts: Pick<CliOptions, 'outputDir' | 'sarifPath' | 'failOn'>
  readonly diffScopes: readonly { repo: string; diffBase: string; changedFiles: string[] }[]
  readonly modelProfiles: CliModelProfileSource | null
  readonly emit: TeardownEmit
  /** Gate-6 auto-certification: it needs the engine's backend and the lab, so it runs before they stop. */
  readonly certifyAdvisories: () => Promise<Advisories | null>
  readonly stopEngine: () => Promise<void>
  /** The signal the scan got, `null` for none. Asked at each export: one may still come during the teardown. */
  readonly stopSignal: () => NodeJS.Signals | null
  /** Restores and verifies the seeded generation and closes its ext host. */
  readonly labSeed:
    | { readonly kind: 'none' }
    | { readonly kind: 'open'; readonly close: () => Promise<CliLabSeedReport | null> }
}

/** What only the teardown can tell `summary.json`. */
interface TeardownFacts {
  readonly fixtureSnapshot: CliLabSeedReport | { readonly kind: 'pending_teardown' } | null
  readonly advisory: Advisories | null
}

/** `summary.json` spend: the run row's `spentUsd` when numeric and finite, else `null` (unknown, never a fake 0). */
export function cliSummarySpentUsd(run: { spentUsd?: unknown }): number | null {
  return typeof run.spentUsd === 'number' && Number.isFinite(run.spentUsd) ? run.spentUsd : null
}

/** A scan that got a signal says so, whatever it had found: its findings are not the result of a whole scan. */
type CliScanExit = CliScanVerdict['exitCode'] | typeof AGENT_EXIT_CODES.interrupted

/** Exports, tears down, exports what changed, prints the summary, and returns the scan's exit code. */
export async function finishCliScan(scan: CliScanFinish): Promise<CliScanExit> {
  const { storage, runId, opts, emit, labSeed } = scan
  const files = openCliExportFiles(storage, storage.run(runId), {
    outputDir: opts.outputDir,
    sarifPath: opts.sarifPath,
  })
  const early = new Map<string, string>()
  exportFiles(scan, recordingInto(early, files), {
    fixtureSnapshot: labSeed.kind === 'open' ? { kind: 'pending_teardown' } : null,
    advisory: null,
  })

  const advisory = await scan.certifyAdvisories()
  await runTeardownStep(emit, 'engine_stop', scan.stopEngine)
  const fixtureSnapshot =
    labSeed.kind === 'open' ? await runTeardownStep(emit, 'lab_seed_close', labSeed.close) : null

  const facts = { fixtureSnapshot, advisory }
  const settled = new Map<string, string>()
  const { verdict, summary } = exportFiles(scan, recordingInto(settled, null), facts)
  // All four again, never some: they describe one state of the run.
  if ([...settled].some(([path, content]) => early.get(path) !== content)) {
    exportFiles(scan, files, facts)
    // A later report has a file name of its own. The early one goes only once the new files are there.
    for (const path of early.keys()) if (!settled.has(path)) rmSync(path, { force: true })
  }
  if (verdict.abnormalNotice !== null) console.error(`[kovo] ${verdict.abnormalNotice}`)
  console.log(JSON.stringify(summary))
  return summary.exitCode
}

/** Keeps the content of each file by its path; writes it only when there is a `files` to write to. */
function recordingInto(
  contents: Map<string, string>,
  files: CliExportFiles | null,
): CliExportFiles {
  return {
    write: (artifact, render) => {
      const file = files ? files.write(artifact, render) : render()
      contents.set(file.path, file.content)
      return file
    },
    noReport: () => files?.noReport(),
  }
}

function exportFiles(
  { storage, runId, opts, diffScopes, modelProfiles, stopSignal }: CliScanFinish,
  files: CliExportFiles,
  { fixtureSnapshot, advisory }: TeardownFacts,
) {
  const finalRun = storage.run(runId)
  const latestReport = storage.runDetail(runId).reports[0]
  if (latestReport)
    files.write('markdown', () => {
      const md = exportReportMarkdown(storage, runId, latestReport.id)
      return { path: join(opts.outputDir, md.filename), content: md.content }
    })
  else files.noReport()

  const sarif = files.write('sarif', () => {
    const { filename, content, log } = exportReportSarif(storage, runId, latestReport?.id)
    const path = opts.sarifPath ?? join(opts.outputDir, filename)
    mkdirSync(resolve(path, '..'), { recursive: true })
    return { path, content, log }
  })

  // Same scope SARIF uses; an empty approval set (never expected) falls back to unscoped so CI fails closed.
  const scopedOrigins = finalRun.candidates
    .filter(c => finalRun.approved.includes(c.id))
    .map(c => c.origin)
  const approvedOrigins = scopedOrigins.length ? scopedOrigins : undefined
  const findingsExit = determineExitCodeFromSarif(sarif.log, opts.failOn, finalRun.status)
  const verdict = cliScanVerdict(storage, runId, findingsExit, finalRun.status)
  const exitCode: CliScanExit =
    stopSignal() === null ? verdict.exitCode : AGENT_EXIT_CODES.interrupted
  const sarifReportable = sarifReportableFindings(sarif.log)
  // The reviewed advisory tiers, scoped like SARIF, feed `leads.json` and the `summary.json` tier counts.
  const inScope = (origin: string) => !approvedOrigins || approvedOrigins.includes(origin)
  // Leads live in their own file, never in the SARIF failing results or the confirmed counts.
  const { path: leadsPath, leadsDoc } = files.write('leads', () => {
    const leadsDoc = buildReviewedLeadsDocument(
      runId,
      loadRunReviewedLeads(storage, runId, inScope),
    )
    // Same fail-closed export policy (KOVO_ZDR_MODE + persona / model-key keyring) as the Markdown report and SARIF.
    const leadsPolicy = loadExportRedactionPolicy(storage, finalRun, {
      zdr: undefined,
      extraSecrets: [],
      context: 'leads.json export',
    })
    const content = formatReviewedLeadsJson(leadsDoc, leadsPolicy)
    return { path: join(opts.outputDir, 'leads.json'), content, leadsDoc }
  })
  const tierSummary = buildCliTierSummary({
    sarifReportable,
    reviewedTierCounts: leadsDoc.tierCounts,
  })
  const summary = {
    runId,
    status: finalRun.status,
    phase: finalRun.phase,
    // How the engine ended (explicit `null`s, never omitted): a failed / unreported engine never exits 0.
    outcome: verdict.outcome,
    stopReason: verdict.stopReason,
    settlement: verdict.settlement,
    ...exportedAccountOf(finalRun),
    failOn: opts.failOn,
    exitCode,
    // Reportable = runtime-confirmed + static-verified; confirmedCount is Tier 1 Proved only. Tier 2 Live Verified,
    // Tier 3 Source-Evidenced and internal leads are counted separately (`tierCounts`) and never change the exit code.
    ...tierSummary,
    leadsPath,
    spentUsd: cliSummarySpentUsd(finalRun),
    agentWireExchanges: cliAgentWireExchanges(storage, runId),
    sarifPath: sarif.path,
    diffScopes,
    fixtureSnapshot,
    modelProfiles,
    ...(advisory ? { advisory } : {}),
  }
  files.write('summary', () => ({
    path: join(opts.outputDir, 'summary.json'),
    content: JSON.stringify(summary, null, 2) + '\n',
  }))
  return { verdict, summary }
}
