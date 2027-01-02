/**
 * CLI wiring for local human-review advisory bundles (`src/server/app/export/advisory-export.ts`), one per root cause:
 *
 *   - `kovo scan ... --advisory-out <dir> [--fix] [--known-advisories <osv-or-ghsa.json>]` — after the run settles, the scan
 *     model groups the confirmed High/Critical findings and the High/Critical Tier 2 rows by root cause, and each group is one
 *     bundle. With `--fix` the strongest confirmed finding of a group first goes through
 *     `Execution.autoCertifyHighSeverityPatch` (Gate-6 patch workflow). When that cannot run, the bundle is still written,
 *     marked uncertified, so the operator never loses a High/Critical finding.
 *   - `kovo advisory export --scan-dir <dir> [--run <id>] --advisory-out <dir> [--known-advisories <file>]` — offline
 *     re-export from a finished scan's SQLite: the groups that scan saved, else one bundle per finding, with the latest saved
 *     patch proposal (zero LLM, zero network).
 *   - `kovo advisory list --scan-dir <dir> [--run <id>]` — prints the run's exported bundle summaries
 *     (`advisory.bundle.exported` projection via `listExportedAdvisoryBundles`).
 *
 * Nothing here submits anywhere: output is a local directory only (`autoSubmitted: false`). A bundle the leak gate blocks is
 * reported as `blocked_leak_gate`, and none of its files are written.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import {
  isGate6CertifiedPatch,
  type Execution,
  type Gate6AdvisoryExportResult,
} from '../../execution.ts'
import { PATCH_AUTHOR_BUDGETS } from '../../core/budgets/run-safety-budgets-patch-author.ts'
import { redactForExport } from '../../redact.ts'
import { Store, type PatchProposal } from '../../store.ts'
import {
  advisoryModelCall,
  clusterAdvisories,
  openAdvisoryRun,
  withPinnedRepos,
  type AdvisoryCluster,
  type AdvisoryClusteringMode,
  type AdvisoryRun,
  type RepoPins,
} from '../export/advisory-cluster.ts'
import {
  ADVISORY_LOCAL_CUSTODY,
  ADVISORY_REVIEW_STATUS,
  exportAdvisoryBundle,
  listExportedAdvisoryBundles,
  loadKnownAdvisoriesFile,
  type KnownAdvisoryRecord,
} from '../export/advisory-export.ts'

export interface AdvisoryClusterOutcome {
  /** Finding ids (`proved`) and Tier 2 assessment ids (`live_verified`) the bundle covers. */
  readonly members: readonly { readonly tier: 'proved' | 'live_verified'; readonly id: string }[]
  readonly result: Gate6AdvisoryExportResult
  readonly gate6Certified: boolean
  /** Why Gate-6 did not run (redacted; never raw request material). */
  readonly gate6Unavailable?: string
}

export interface AdvisoryRunSummary {
  readonly outDir: string
  /** Findings in the High/Critical band, and the root causes they were grouped into. */
  readonly eligible: number
  readonly clusters: number
  readonly exported: number
  readonly blocked: number
  readonly gate6Certified: number
  /** Why the model did not group the findings of a repository. */
  readonly clusteringDegraded: readonly string[]
  readonly autoSubmitted: typeof ADVISORY_LOCAL_CUSTODY.autoSubmitted
  readonly outcomes: readonly AdvisoryClusterOutcome[]
}

interface AdvisoryExportOptions {
  readonly storage: Store
  readonly runId: string
  readonly outDir: string
  readonly knownAdvisories?: readonly KnownAdvisoryRecord[]
}

const errText = (err: unknown) => redactForExport(err instanceof Error ? err.message : String(err))

type ClusterPatch = Parameters<typeof exportAdvisoryBundle>[0]['patch']

/** The newest saved proposal of the strongest member that has one. */
function savedPatchOf({ storage, runId }: AdvisoryRun, { members }: AdvisoryCluster): ClusterPatch {
  for (const { tier, id } of members) {
    const proposal = tier === 'proved' ? storage.listPatchProposals(runId, id)[0] : undefined
    if (proposal) return { proposal, findingId: id }
  }
  return null
}

/** Groups the run's findings, then settles each group with `settle`; a failed group never stops the ones after it. */
async function exportClusters(
  opts: AdvisoryExportOptions,
  modeOf: (run: AdvisoryRun, signal: AbortSignal) => AdvisoryClusteringMode,
  settle: (
    run: AdvisoryRun,
    cluster: AdvisoryCluster,
    write: (patch: ClusterPatch) => Gate6AdvisoryExportResult,
  ) => Promise<Omit<AdvisoryClusterOutcome, 'members'>>,
): Promise<AdvisoryRunSummary> {
  const outDir = resolve(opts.outDir)
  const run = openAdvisoryRun(opts.storage, opts.runId)
  const signal = AbortSignal.timeout(PATCH_AUTHOR_BUDGETS.loopWallClockMs)
  const writerOf = (cluster: AdvisoryCluster, pins: RepoPins) => (patch: ClusterPatch) => {
    try {
      return exportAdvisoryBundle({
        ...{ run, cluster, patch, outDir, pin: pins(cluster.members[0].repo) },
        ...(opts.knownAdvisories ? { knownAdvisories: opts.knownAdvisories } : {}),
      })
    } catch (err) {
      // A failed bundle write is one outcome, never a throw: the scan's SARIF / report / leads.json follow.
      return { status: 'skipped' as const, reason: `export_failed: ${errText(err)}` }
    }
  }
  return withPinnedRepos(run, signal, async pins => {
    const { clusters, degraded } = await clusterAdvisories(run, modeOf(run, signal), pins, signal)
    const outcomes: AdvisoryClusterOutcome[] = []
    for (const cluster of clusters)
      outcomes.push({
        members: cluster.members.map(({ tier, id }) => ({ tier, id })),
        ...(await settle(run, cluster, writerOf(cluster, pins))),
      })
    const count = (status: Gate6AdvisoryExportResult['status']): number =>
      outcomes.filter(o => o.result.status === status).length
    return {
      ...{ outDir, eligible: run.members.length, clusters: clusters.length },
      ...{ exported: count('exported'), blocked: count('blocked_leak_gate') },
      gate6Certified: outcomes.filter(o => o.gate6Certified).length,
      clusteringDegraded: degraded,
      ...ADVISORY_LOCAL_CUSTODY,
      outcomes,
    }
  })
}

/** Certified only when a bundle with that patch is on disk. */
const outcomeOf = (
  result: Gate6AdvisoryExportResult,
  proposal: PatchProposal | null,
): Pick<AdvisoryClusterOutcome, 'result' | 'gate6Certified'> => ({
  result,
  gate6Certified: result.status === 'exported' && isGate6CertifiedPatch(proposal),
})

/** The scan's own model groups the findings; without a usable profile the saved groups stand, with the reason. */
function scanClusteringMode(run: AdvisoryRun, signal: AbortSignal): AdvisoryClusteringMode {
  try {
    return { kind: 'model', ask: advisoryModelCall(run, signal) }
  } catch (err) {
    return { kind: 'model', ask: () => Promise.reject(err) }
  }
}

/** `--advisory-out` scan hook: one bundle per root cause of a settled run; `fix` also asks for a verified patch each. */
export function autoCertifyAdvisoriesForRun(
  opts: AdvisoryExportOptions & {
    readonly engine: Pick<Execution, 'autoCertifyHighSeverityPatch'>
    /** `--fix`: run the patch workflow. Off, a bundle carries the latest saved proposal, if any. */
    readonly fix: boolean
  },
): Promise<AdvisoryRunSummary> {
  const { engine, runId, fix } = opts
  return exportClusters(opts, scanClusteringMode, async (run, cluster, write) => {
    const unpatched = (): Pick<AdvisoryClusterOutcome, 'result' | 'gate6Certified'> => {
      const saved = savedPatchOf(run, cluster)
      return outcomeOf(write(saved), saved?.proposal ?? null)
    }
    // Only a confirmed finding has a replay the patch can be retested with.
    const target = cluster.members.find(m => m.tier === 'proved')
    if (!fix || target === undefined) return unpatched()
    try {
      const certified = await engine.autoCertifyHighSeverityPatch(runId, target.id, c =>
        write({ proposal: c.patch, findingId: c.findingId }),
      )
      if (certified !== null) return outcomeOf(certified.bundle, certified.patch)
      return { ...unpatched(), gate6Unavailable: 'not_eligible' }
    } catch (err) {
      // Gate-6 could not run (no model profile / mounted repo / lab): keep the findings as an uncertified bundle.
      return { ...unpatched(), gate6Unavailable: errText(err) }
    }
  })
}

/** Offline re-export (zero LLM): the saved groups with their latest saved patch proposal. */
export function exportAdvisoriesFromStore(
  opts: AdvisoryExportOptions,
): Promise<AdvisoryRunSummary> {
  return exportClusters(
    opts,
    () => ({ kind: 'replay_saved_or_singleton' }),
    async (run, cluster, write) => {
      const saved = savedPatchOf(run, cluster)
      return outcomeOf(write(saved), saved?.proposal ?? null)
    },
  )
}

export interface AdvisoryCliOptions {
  command: 'export' | 'list'
  scanDir: string
  runId?: string
  /** Required for `export`; unused by `list`. */
  advisoryOut?: string
  knownAdvisoriesPath?: string
}

export function formatAdvisoryCliHelp(): string {
  return [
    'Usage:',
    '  kovo advisory export --scan-dir <dir> --advisory-out <dir> [--run <id>] [--known-advisories <file>]',
    '  kovo advisory list --scan-dir <dir> [--run <id>]',
    '',
    'Writes local, secret-redacted GitHub PVR advisory bundles for the CVSS >= 7.0 findings of a finished scan, one per',
    'root cause as the scan grouped them (else one per finding). A bundle that would name a test account, a lab address',
    'or a secret is not written: it is reported as blocked_leak_gate, and the exit code is 1.',
    `Each file has mode 0600. Bundles stay local (${ADVISORY_REVIEW_STATUS}, autoSubmitted false).`,
    '  --scan-dir <dir>          A `kovo scan --output-dir` directory (reads <dir>/data and <dir>/summary.json)',
    '  --run <id>                Run id (default: runId from <dir>/summary.json)',
    '  --advisory-out <dir>      Output directory for advisory bundles',
    '  --known-advisories <file> Offline OSV/GHSA JSON records for the duplicate check',
    '`list` prints the JSON summaries of bundles already exported for the run.',
  ].join('\n')
}

export function parseAdvisoryCliArgs(argv: readonly string[]): AdvisoryCliOptions {
  const command = argv[0]
  if (command !== 'export' && command !== 'list')
    throw new Error(
      'Expected "kovo advisory export" or "kovo advisory list". Run "kovo advisory --help".',
    )
  const opts: Partial<AdvisoryCliOptions> = { command }
  for (let i = 1; i < argv.length; i += 2) {
    const flag = argv[i]!
    const val = argv[i + 1]
    if (val === undefined || val.startsWith('--')) throw new Error(`Missing value for ${flag}.`)
    if (flag === '--scan-dir') opts.scanDir = resolve(val)
    else if (flag === '--run') opts.runId = val.trim()
    else if (flag === '--advisory-out' && command === 'export') opts.advisoryOut = resolve(val)
    else if (flag === '--known-advisories' && command === 'export')
      opts.knownAdvisoriesPath = resolve(val)
    else throw new Error(`Unknown advisory flag: "${flag}".`)
  }
  if (!opts.scanDir) throw new Error(`kovo advisory ${command} requires --scan-dir <dir>.`)
  if (command === 'export' && !opts.advisoryOut)
    throw new Error('kovo advisory export requires --scan-dir <dir> and --advisory-out <dir>.')
  return opts as AdvisoryCliOptions
}

/** `kovo advisory ...` entry (dispatched by `scripts/cli.ts`). */
export async function runAdvisoryCli(argv: readonly string[]): Promise<0 | 1> {
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    console.log(formatAdvisoryCliHelp())
    return 0
  }
  let storage: Store | null = null
  try {
    const opts = parseAdvisoryCliArgs(argv)
    const summaryPath = join(opts.scanDir, 'summary.json')
    const runId =
      opts.runId ||
      (existsSync(summaryPath)
        ? String(JSON.parse(readFileSync(summaryPath, 'utf8')).runId ?? '')
        : '')
    if (!runId) throw new Error('No --run given and no runId in <scan-dir>/summary.json.')
    if (opts.command === 'list') {
      storage = new Store(join(opts.scanDir, 'data'), { autoRecover: false })
      console.log(JSON.stringify({ runId, ...listExportedAdvisoryBundles(storage, runId) }))
      return 0
    }
    if (!opts.advisoryOut) throw new Error('kovo advisory export requires --advisory-out <dir>.')
    const knownAdvisories = opts.knownAdvisoriesPath
      ? loadKnownAdvisoriesFile(opts.knownAdvisoriesPath)
      : undefined
    storage = new Store(join(opts.scanDir, 'data'), { autoRecover: false })
    const summary = await exportAdvisoriesFromStore({
      storage,
      runId,
      outDir: opts.advisoryOut,
      ...(knownAdvisories ? { knownAdvisories } : {}),
    })
    console.log(JSON.stringify(summary))
    if (summary.blocked === 0) return 0
    console.error(
      `[kovo] The leak gate blocked ${summary.blocked} advisory bundle(s); nothing of them was written.`,
    )
    return 1
  } catch (err) {
    console.error(`[kovo] ${errText(err)}`)
    return 1
  } finally {
    storage?.close()
  }
}
