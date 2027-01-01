/**
 * `$0 / <2s` Proof-GT kernel replay (SHIFT-LEFT-PROOF-GT-V2): replays every recorded Proof-GT cassette (ground-truth
 * findings + clean-twin decoys, `scripts/lib/proof-gt-cassette.mts`) against THIS worktree's untouched kernel and
 * reports the provable-at-0-FP ceiling, decoy false positives (`fpP0`), reject-bucket histogram, per-vuln-class pass
 * rate, and the delta against a previous `--json` report. Zero Docker, zero LLM, zero network. Recall seeds enter git
 * only as closed-vocabulary TP scenarios via `scripts/proof-gt-distill.mts` (raw cassette inputs never enter git).
 *
 * Cassettes stream line by line (`streamProofGtCassetteRecords`) to heap-bounded replay processes and only a small
 * `CaseRow` per case is retained, so peak RSS tracks one capsule per replay process, never the whole bundle.
 * `--write-live-md` (the 1 GiB-capped live-doc updater) defaults to ONE replay process unless `--jobs` is explicit;
 * otherwise replay spans the cores. A trailing `replayPeakRssMiB=` / `treePeakRssMiB=` line reports peak memory.
 *
 * Pair accounting (`proof_gt_replay_report_v2`, `scripts/lib/proof-gt-pair-accounting.mts`): a confirmed finding is
 * provable at 0 FP only when every clean twin was replayed AND explicitly rejected (closed `PairDisposition`); the hard
 * gate is `decoysChecked > 0 && fpP0 === 0 && explicitlyRejectedTwins === decoysChecked`. `--baseline` refuses any
 * other report schema.
 * `armDemandCoverage` (`scripts/lib/proof-gt-arm-demand.mts`) is informational only: each case's declared oracle
 * resolved through the production auto-armer plan (settlement arm + anonymous-control gate); it never gates.
 * `--autopsy-subbuckets` adds the informational `autopsySubbuckets` report block and its text lines: which recorded proof
 * ingredients each uncredited finding has (`scripts/lib/proof-gt-autopsy.mts`). Without it the output is unchanged.
 *
 * Twin provenance (`TwinProvenance`): decoys join findings on every `(app, pairedFindingIds[i])` (legacy: own
 * `findingId`); self-twinned oracles (`browser_exec` / `header_contract` / `terminal`) with no linked decoy are
 * `eligible_self_twin`, credited only when the whole decoy gate passed; any `fpP0 > 0` credits ZERO provable findings.
 * `accountingHealth.status === 'zero_twin_key_overlap'` (decoys + confirmed findings, yet no finding joins any external
 * decoy) always prints `ACCOUNTING_BROKEN` and a live-doc caution banner. Bundle provenance (stamps, else snapshot HTTP
 * `Date` headers) heads the live doc, with a STALE banner past `--max-age-hours` (default 6) or when undatable.
 * Case ids and stamps are rendered there by hashed handle: a legacy bundle's own may spell a target name.
 *
 * Every run prints one `freshness` line. `--fail-on-stale` (opt-in, never on a merge gate) exits 75 only on the
 * structural verdict: an undatable bundle, or one that is not `--expect-pulse` / `--expect-sha`; age alone only warns.
 *
 * Exits (PROOF_GT_REPLAY_EXITS in lib/proof-gt-replay-exits.mts, imported by every caller that grades a tree with this replay): 0 ok, 1 when
 * `--fail-on-fp` and the gate fails (a decoy confirms or is not explicitly rejected, or NO_DECOYS_REPLAYED) and, with no
 * flag, whenever no finding joins any decoy (ACCOUNTING_BROKEN), 2 when the replayed tree's own kernel throws on a
 * well-formed cassette (ProofGtKernelThrew: a verdict on that tree), 64 usage, 75 host fault (an unreadable /
 * malformed bundle, a stale one under `--fail-on-stale`, a replay process lost or OOM-killed, an unwritable output): no
 * verdict on the tree.
 */
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { availableParallelism, homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { redact } from '../src/server/redact.ts'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './lib/kovo-paths.mts'
import {
  auditSnapshotArmDemands,
  auditSubbuckets,
  renderArmDemandLine,
  renderSubbucketLines,
} from './lib/proof-gt-arm-demand.mts'
import {
  type BundleFreshnessVerdict,
  bundleFreshness,
  bundleProvenance,
  bundleSha256,
  type HeadInfo,
  headInfo,
  publicHandle,
  renderProvenanceLine,
  renderStaleBanner,
  type Staleness,
  staleness,
} from './lib/proof-gt-bundle-provenance.mts'
import type { ProofGtReplayRow } from './lib/proof-gt-cassette.mts'
import {
  PAIR_DISPOSITION_KINDS,
  pairAccounting,
  type PairDispositionKind,
  PROOF_GT_REPORT_SCHEMA,
  type ProofGtVerdictKind,
} from './lib/proof-gt-pair-accounting.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { PROOF_GT_REPLAY_USAGE_EXIT } from './lib/proof-gt-replay-exits.mts'
import { ProofGtKernelThrew, replayCassettesParallel } from './lib/proof-gt-replay-worker.mts'

const USAGE =
  'Usage: node scripts/proof-gt-replay.mts [--cassettes <path>] [--baseline <prev.json>] [--bucket <reason>] ' +
  '[--apps <a,b>] [--target <bucket-or-app>] [--summary] [--jobs <n>] [--fail-on-fp] [--json <out.json>] ' +
  '[--write-live-md <path>] [--max-age-hours <h>] [--fail-on-stale] [--expect-pulse <id>] ' +
  '[--expect-sha <sha256>] [--autopsy-subbuckets]'

class UsageError extends Error {}

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))

interface CaseRow {
  readonly caseId: string
  readonly app: string
  readonly findingId: string
  readonly pairedFindingIds: readonly string[]
  readonly isDecoy: boolean
  readonly vulnClass: string
  readonly oracleId: string
  readonly kernelOracle: string
  readonly verdictKind: ProofGtVerdictKind
  readonly confirmed: boolean
  readonly rejectReason: string | null
}

interface ClassRate {
  findings: number
  provable: number
  passRatePct: number
}

interface Delta {
  readonly baseline: string
  readonly newlyUnlocked: readonly string[]
  readonly regressed: readonly string[]
  readonly newFpDecoys: readonly string[]
}

const caseRow = (r: ProofGtReplayRow): CaseRow => ({
  caseId: r.caseId,
  app: r.app,
  findingId: r.findingId,
  pairedFindingIds: r.pairedFindingIds,
  isDecoy: r.isDecoy,
  vulnClass: r.vulnClass,
  oracleId: r.oracleId,
  kernelOracle: r.kernelOracle,
  verdictKind: r.verdict.kind,
  confirmed: r.verdict.kind === 'confirmed',
  rejectReason:
    r.verdict.kind === 'rejected'
      ? r.verdict.rejectReason
      : r.verdict.kind === 'unreplayable'
        ? `unreplayable:${r.verdict.oracle}`
        : null,
})

const pct = (n: number, d: number): number => (d === 0 ? 0 : Math.round((n / d) * 10000) / 100)
const sortedCounts = (m: Record<string, number>): [string, number][] =>
  Object.entries(m).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))

function summarize(rows: readonly CaseRow[]) {
  const findings = rows.filter(r => !r.isDecoy)
  const decoys = rows.filter(r => r.isDecoy)
  const fpDecoys = decoys
    .filter(r => r.confirmed)
    .map(r => ({ caseId: r.caseId, oracleId: r.oracleId, app: r.app }))
  // Provable at 0 FP = credited by `pairAccounting`: an `eligible` external pair under fpP0 = 0, or an
  // `eligible_self_twin` under the passed decoy gate (absent, unreplayable, or confirming twins never earn credit).
  const acct = pairAccounting(rows)
  const pairs = Object.fromEntries(PAIR_DISPOSITION_KINDS.map(k => [k, 0])) as Record<
    PairDispositionKind,
    number
  >
  const rejectBuckets: Record<string, number> = {}
  const byVulnClass: Record<string, ClassRate> = {}
  rows.forEach((r, i) => {
    const d = acct.dispositions[i]
    if (r.isDecoy || d === null || d === undefined) return
    pairs[d.kind]++
    if (r.rejectReason !== null)
      rejectBuckets[r.rejectReason] = (rejectBuckets[r.rejectReason] ?? 0) + 1
    const c = (byVulnClass[r.vulnClass] ??= { findings: 0, provable: 0, passRatePct: 0 })
    c.findings++
    if (acct.credited[i] === true) c.provable++
  })
  for (const c of Object.values(byVulnClass)) c.passRatePct = pct(c.provable, c.findings)
  const gate = acct.gate
  return {
    totalFindings: findings.length,
    provable0fp: acct.provable0fp,
    provableBreakdown: acct.provableBreakdown,
    ceilingPct: pct(acct.provable0fp, findings.length),
    decoysChecked: gate.decoysChecked,
    fpP0: gate.fpP0,
    explicitlyRejectedTwins: gate.explicitlyRejectedTwins,
    gatePassed: gate.passed,
    pairs,
    accountingHealth: acct.accountingHealth,
    fpDecoys,
    rejectBuckets: Object.fromEntries(sortedCounts(rejectBuckets)),
    byVulnClass,
  }
}

function readBaseline(path: string): ReadonlyMap<string, boolean> {
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`--baseline ${path}: unreadable report (${(err as Error).message})`)
  }
  const d = doc as { schema?: unknown; cases?: unknown }
  if (d?.schema !== PROOF_GT_REPORT_SCHEMA) {
    throw new UsageError(
      `--baseline ${path}: schema ${JSON.stringify(d?.schema)} is not ${PROOF_GT_REPORT_SCHEMA} ` +
        '(a report from another schema counts provability differently; regenerate the baseline)',
    )
  }
  if (!Array.isArray(d.cases)) throw new UsageError(`--baseline ${path}: report has no cases array`)
  const out = new Map<string, boolean>()
  for (const c of d.cases as { caseId?: unknown; confirmed?: unknown }[]) {
    if (typeof c?.caseId !== 'string' || typeof c.confirmed !== 'boolean') {
      throw new UsageError(`--baseline ${path}: malformed case row`)
    }
    out.set(c.caseId, c.confirmed)
  }
  return out
}

function deltaOf(baselinePath: string, rows: readonly CaseRow[]): Delta {
  const before = readBaseline(baselinePath)
  const was = (id: string): boolean => before.get(id) === true
  return {
    baseline: baselinePath,
    newlyUnlocked: rows.filter(r => !r.isDecoy && r.confirmed && !was(r.caseId)).map(r => r.caseId),
    regressed: rows.filter(r => !r.isDecoy && !r.confirmed && was(r.caseId)).map(r => r.caseId),
    newFpDecoys: rows.filter(r => r.isDecoy && r.confirmed && !was(r.caseId)).map(r => r.caseId),
  }
}

// ------------------------------------------------------------------------------------------------
// Rendering
// ------------------------------------------------------------------------------------------------

type Report = Awaited<ReturnType<typeof buildReport>>['report']

/** Live-run context that is nondeterministic (wall clock, checkout HEAD), so it never enters the `--json` report. */
interface LiveContext {
  readonly head: HeadInfo
  readonly staleness: Staleness
  readonly freshness: BundleFreshnessVerdict
}

const freshnessText = (f: BundleFreshnessVerdict): string =>
  f.kind === 'fresh' ? 'fresh' : `stale:${f.reason}`

/** The one freshness telemetry line (`stale` is the structural verdict, `ageWarning` the wall-clock one). */
const renderFreshnessLine = (r: Report, live: LiveContext): string =>
  `proof-gt-replay: freshness bundleSha256=${r.bundleSha256.slice(0, 16)} ` +
  `ageHours=${live.staleness.ageHours ?? 'unknown'} ageWarning=${live.staleness.stale ? 1 : 0} ` +
  `commitsBehind=${(live.head.kind === 'head' ? live.head.commitsSinceGuardianSha : null) ?? 'unknown'} ` +
  `stale=${live.freshness.kind === 'stale' ? 1 : 0} verdict=${freshnessText(live.freshness)}\n`

function accountingBrokenText(r: Report): string {
  const h = r.accountingHealth
  return (
    `ACCOUNTING_BROKEN: ZERO_TWIN_KEY_OVERLAP: ${h.decoysChecked} decoy(s) and ${h.confirmedFindings} confirmed ` +
    `finding(s), but externalKeyOverlap=${h.externalKeyOverlap}: no finding joins any external decoy ` +
    '(decoys lack pairedFindingIds naming their VULN ids?); external pair credit is structurally 0'
  )
}

const NO_DECOYS_TEXT =
  'NO_DECOYS_REPLAYED: no clean-twin decoy was replayed (findings-only bundle or filter?); 0 FP is unproven'

function renderMarkdown(r: Report, live: LiveContext): string {
  const b = r.provableBreakdown
  const lines = [
    '# Proof-GT Ceiling Burn-Down',
    '',
    ...renderStaleBanner(live.staleness),
    ...(r.accountingHealth.status === 'zero_twin_key_overlap'
      ? [`> [!CAUTION] ${accountingBrokenText(r)}`, '']
      : []),
    ...(r.accountingHealth.status === 'no_decoys_replayed'
      ? [`> [!CAUTION] ${NO_DECOYS_TEXT}`, '']
      : []),
    renderProvenanceLine(r.provenance, live.head),
    `- Bundle SHA-256: \`${r.bundleSha256}\` (${freshnessText(live.freshness)})`,
    `- Provable at 0 FP: **${r.provable0fp} / ${r.totalFindings}** (${r.ceilingPct}%) = ` +
      `${b.externalPaired} external-paired + ${b.selfTwinned} self-twinned` +
      (r.fpP0 > 0 ? ' (0 credited: fpP0 > 0)' : ''),
    `- Decoys checked: ${r.decoysChecked} (explicitly rejected: ${r.explicitlyRejectedTwins})`,
    `- 0-FP status: ${
      r.decoysChecked === 0
        ? '**UNPROVEN (no decoys replayed)**'
        : r.fpP0 === 0
          ? 'OK (fpP0 = 0)'
          : `**FAIL (fpP0 = ${r.fpP0})**`
    }`,
    `- Twin gate: ${r.gatePassed ? 'OK' : '**FAIL**'} (>= 1 decoy, fpP0 = 0 and every decoy explicitly rejected)`,
    `- Pair dispositions: ${PAIR_DISPOSITION_KINDS.map(k => `${k}=${r.pairs[k]}`).join(' ')}`,
    `- Replay walltime: ${r.elapsedMs} ms over ${r.replayed} cassettes`,
  ]
  for (const d of r.fpDecoys)
    lines.push(`  - FP decoy \`${publicHandle('case', d.caseId)}\` (${d.oracleId})`)
  if (r.delta) {
    lines.push('', `## Delta vs baseline`, '')
    lines.push(`- Newly unlocked: ${r.delta.newlyUnlocked.length}`)
    lines.push(`- Regressed: ${r.delta.regressed.length}`)
    lines.push(`- New FP decoys: ${r.delta.newFpDecoys.length}`)
  }
  lines.push(
    '',
    '## Remaining reject buckets',
    '',
    '| Reject reason | Findings |',
    '| --- | ---: |',
  )
  for (const [reason, n] of Object.entries(r.rejectBuckets)) lines.push(`| \`${reason}\` | ${n} |`)
  lines.push(
    '',
    '## Per vuln class',
    '',
    '| Vuln class | Provable | Findings | Pass % |',
    '| --- | ---: | ---: | ---: |',
  )
  for (const [cls, c] of Object.entries(r.byVulnClass).sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`| \`${cls}\` | ${c.provable} | ${c.findings} | ${c.passRatePct} |`)
  }
  lines.push(
    '',
    '## Auto-armer demand (informational)',
    '',
    '| Arm | Findings | Confirmed | Rejected | Twins | Anon-control armed |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  )
  for (const [arm, b] of Object.entries(r.armDemandCoverage.arms)) {
    lines.push(
      `| \`${arm}\` | ${b.findings} | ${b.confirmedFindings} | ${b.rejectedFindings} | ${b.decoys} | ` +
        `${b.anonControlArmed} |`,
    )
  }
  return `${lines.join('\n')}\n`
}

function atomicWriteText(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = join(dirname(path), `.proof-gt-${randomUUID()}.tmp`)
  try {
    writeFileSync(tmp, text, { flag: 'wx' })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

const renderHeadline = (r: Report): string =>
  `proof-gt-replay: provable0fp=${r.provable0fp}/${r.totalFindings} ceiling=${r.ceilingPct}% ` +
  `decoys=${r.decoysChecked} fpP0=${r.fpP0} rejectedTwins=${r.explicitlyRejectedTwins} ` +
  `gate=${r.gatePassed ? 'pass' : 'FAIL'} replayed=${r.replayed} elapsedMs=${r.elapsedMs}`

const renderDeltaLine = (d: Delta): string =>
  `delta: newlyUnlocked=${d.newlyUnlocked.length} regressed=${d.regressed.length} ` +
  `newFpDecoys=${d.newFpDecoys.length}`

/**
 * Explicit `--cassettes` wins; otherwise `$KOVO_PROOF_GT_CASSETTES_DIR/latest.jsonl.gz` (default
 * `~/.cache/kovo/proof-gt-cassettes`). A missing default fails closed, never a silent empty replay.
 */
function resolveCassettes(explicit: string | undefined): string {
  if (explicit) return resolve(explicit)
  const dir = process.env[PROOF_GT_CASSETTES_ENV]?.trim() || join(homedir(), PROOF_GT_CASSETTES_REL)
  const path = resolve(dir, 'latest.jsonl.gz')
  if (!existsSync(path)) {
    throw new UsageError(
      `no --cassettes given and default bundle ${path} does not exist ` +
        '(run scripts/sync-proof-gt-cassettes.sh, or pass --cassettes <path>)',
    )
  }
  return path
}

function renderText(r: Report, summary: boolean): string {
  if (summary) {
    const out = [
      renderHeadline(r),
      `pairs: ${PAIR_DISPOSITION_KINDS.map(k => `${k}=${r.pairs[k]}`).join(' ')}`,
    ]
    if (r.delta) out.push(renderDeltaLine(r.delta))
    for (const d of r.fpDecoys) out.push(`FP_DECOY ${d.caseId} oracle=${d.oracleId}`)
    return `${out.join('\n')}\n`
  }
  const out = [
    renderHeadline(r),
    `pairs: ${PAIR_DISPOSITION_KINDS.map(k => `${k}=${r.pairs[k]}`).join(' ')}`,
    `provable0fp breakdown: externalPaired=${r.provableBreakdown.externalPaired} ` +
      `selfTwinned=${r.provableBreakdown.selfTwinned} externalKeyOverlap=${r.accountingHealth.externalKeyOverlap} ` +
      `accounting=${r.accountingHealth.status}`,
    renderArmDemandLine(r.armDemandCoverage),
  ]
  if (r.accountingHealth.status === 'zero_twin_key_overlap') out.push(accountingBrokenText(r))
  if (r.accountingHealth.status === 'no_decoys_replayed') out.push(NO_DECOYS_TEXT)
  if (r.delta) out.push(renderDeltaLine(r.delta))
  for (const [reason, n] of Object.entries(r.rejectBuckets)) out.push(`  bucket ${reason}: ${n}`)
  for (const d of r.fpDecoys) out.push(`FP_DECOY ${d.caseId} oracle=${d.oracleId}`)
  return `${out.join('\n')}\n`
}

// ------------------------------------------------------------------------------------------------
// main
// ------------------------------------------------------------------------------------------------

/**
 * `--write-live-md` runs under the live-doc updater's memory cap: one heap-bounded replay process. Otherwise use
 * the cores; tiny fixtures replay in-thread either way (`replayCassettesParallel`).
 */
function defaultJobs(writeLiveMd: boolean): number {
  return writeLiveMd ? 1 : Math.min(8, Math.max(1, availableParallelism()))
}

function parseMaxAgeHours(raw: string | undefined): number {
  if (raw === undefined) return 6
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isFinite(n) || n <= 0) {
    throw new UsageError(`--max-age-hours must be a positive number, got ${raw}`)
  }
  return n
}

function parseJobs(raw: string | undefined): number | null {
  if (raw === undefined) return null
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < 1 || String(n) !== raw) {
    throw new UsageError(`--jobs must be a positive integer, got ${raw}`)
  }
  return n
}

/** `--expect-sha`: a whole SHA-256, or the 16 leading hex digits a bundle file is named by. */
function parseExpectSha(raw: string | undefined): string | null {
  if (raw === undefined) return null
  if (!/^(?:[0-9a-f]{16}|[0-9a-f]{64})$/.test(raw))
    throw new UsageError('--expect-sha must be 16 or 64 lowercase hex digits')
  return raw
}

async function buildReport(opts: {
  readonly cassettes: string
  readonly apps: ReadonlySet<string> | null
  readonly bucket: string | null
  readonly target: string | null
  readonly baseline: string | null
  readonly jobs: number
  readonly autopsy: boolean
}) {
  const started = performance.now()
  // One inode for the digest and the replay: a refresh that swaps the bundle's name mid-run never mixes the two.
  const pinned = existsSync(opts.cassettes) ? realpathSync(opts.cassettes) : opts.cassettes
  const sha256 = await bundleSha256(pinned)
  const run = await replayCassettesParallel(pinned, opts.jobs, {
    apps: opts.apps === null ? null : [...opts.apps],
    bucket: opts.bucket,
    target: opts.target,
    autopsy: opts.autopsy,
  })
  const rows = run.rows.map(caseRow)
  const summary = summarize(rows)
  const delta = opts.baseline === null ? null : deltaOf(opts.baseline, rows)
  const report = {
    schema: PROOF_GT_REPORT_SCHEMA,
    cassettes: opts.cassettes,
    filters: {
      apps: opts.apps === null ? null : [...opts.apps].sort(),
      bucket: opts.bucket,
      target: opts.target,
    },
    bundleSha256: sha256,
    cassettesLoaded: run.loaded,
    replayed: rows.length,
    ...summary,
    provenance: bundleProvenance(run.rows.map(r => r.provenance)),
    armDemandCoverage: auditSnapshotArmDemands(rows),
    delta,
    elapsedMs: Math.round(performance.now() - started),
    cases: rows,
    ...(opts.autopsy
      ? {
          autopsySubbuckets: auditSubbuckets(
            rows.map((r, i) => ({ ...r, autopsy: run.rows[i]!.autopsy })),
            pairAccounting(rows).credited,
          ),
        }
      : {}),
  }
  return { report, replayProcessMaxRssBytes: run.replayProcessMaxRssBytes }
}

function parseCliArgs(argv: readonly string[]) {
  try {
    return parseArgs({
      args: [...argv],
      options: {
        cassettes: { type: 'string' },
        baseline: { type: 'string' },
        bucket: { type: 'string' },
        apps: { type: 'string' },
        target: { type: 'string' },
        summary: { type: 'boolean' },
        jobs: { type: 'string' },
        'fail-on-fp': { type: 'boolean' },
        'max-age-hours': { type: 'string' },
        'fail-on-stale': { type: 'boolean' },
        'expect-pulse': { type: 'string' },
        'expect-sha': { type: 'string' },
        json: { type: 'string' },
        'write-live-md': { type: 'string' },
        'autopsy-subbuckets': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    })
  } catch (err) {
    // `node:util` parseArgs rejections (unknown option, missing value) are CLI argument errors: show the usage line.
    throw new UsageError(err instanceof Error ? err.message : String(err), { cause: err })
  }
}

async function replayCli(argv: readonly string[]): Promise<number> {
  const { values } = parseCliArgs(argv)
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const cassettes = resolveCassettes(values.cassettes)
  const apps = values.apps
    ? new Set(
        values.apps
          .split(',')
          .map(a => a.trim())
          .filter(a => a !== ''),
      )
    : null
  const maxAgeHours = parseMaxAgeHours(values['max-age-hours'])
  const expected = {
    pulse: values['expect-pulse'] ?? null,
    sha256: parseExpectSha(values['expect-sha']),
  }
  const jobs = parseJobs(values.jobs) ?? defaultJobs(values['write-live-md'] !== undefined)
  const { report, replayProcessMaxRssBytes } = await buildReport({
    cassettes,
    apps,
    bucket: values.bucket ?? null,
    target: values.target ?? null,
    baseline: values.baseline ? resolve(values.baseline) : null,
    jobs,
    autopsy: values['autopsy-subbuckets'] === true,
  })
  if (values.json) {
    const path = resolve(values.json)
    mkdirSync(dirname(path), { recursive: true })
    atomicWriteJsonSync(path, report)
  }
  const live: LiveContext = {
    head: headInfo(REPO_ROOT, report.provenance.guardianShas),
    staleness: staleness(report.provenance, Date.now(), maxAgeHours),
    freshness: bundleFreshness(report.provenance, report.bundleSha256, expected),
  }
  if (values['write-live-md'])
    atomicWriteText(resolve(values['write-live-md']), renderMarkdown(report, live))
  process.stdout.write(renderText(report, values.summary === true))
  process.stdout.write(renderFreshnessLine(report, live))
  if (report.autopsySubbuckets !== undefined)
    process.stdout.write(`${renderSubbucketLines(report.autopsySubbuckets).join('\n')}\n`)
  if (values.target !== undefined && report.replayed === 0) {
    process.stderr.write(
      `proof-gt-replay: WARNING: --target ${JSON.stringify(values.target)} matched 0 of ` +
        `${report.cassettesLoaded} cassette(s) (typo? a 0-case replay is not a green 0-FP run)\n`,
    )
  }
  // Peak RSS telemetry for the live-doc updater's 1 GiB cap (nondeterministic, so never in the `--json` report): the
  // largest replay process, and a process-tree upper bound (this process + every replay process's own peak). `ru_maxrss`
  // survives exec, so a spawner's own footprint can inflate these (never deflate them): a conservative bound.
  const mib = (bytes: number): number => Math.round(bytes / (1024 * 1024))
  const treeBytes =
    process.resourceUsage().maxRSS * 1024 + replayProcessMaxRssBytes.reduce((a, b) => a + b, 0)
  process.stdout.write(
    `proof-gt-replay: jobs=${jobs} replayProcesses=${replayProcessMaxRssBytes.length} ` +
      `replayPeakRssMiB=${mib(Math.max(0, ...replayProcessMaxRssBytes))} treePeakRssMiB=${mib(treeBytes)}\n`,
  )
  if (values['fail-on-fp'] && !report.gatePassed) {
    const why =
      report.accountingHealth.status === 'no_decoys_replayed'
        ? NO_DECOYS_TEXT
        : `fpP0=${report.fpP0} decoy(s) confirmed, ` +
          `${report.explicitlyRejectedTwins}/${report.decoysChecked} explicitly rejected`
    process.stderr.write(`proof-gt-replay: 0.0% FP gate failed: ${why}\n`)
    return 1
  }
  // Broken accounting is never opt-in: no fpP0 is trustworthy when no finding joins any decoy, so every caller is refused.
  // `no_decoys_replayed` only fails the gate above: a findings-only `--target` / `--bucket` look at one case is legitimate.
  if (report.accountingHealth.status === 'zero_twin_key_overlap') {
    process.stderr.write(`proof-gt-replay: ${accountingBrokenText(report)}\n`)
    return 1
  }
  // A stale bundle says nothing about the tree, so it is a host fault; a gate failure above stays the stronger verdict.
  if (values['fail-on-stale'] && live.freshness.kind === 'stale') {
    process.stderr.write(
      `proof-gt-replay: STALE BUNDLE (${live.freshness.reason}): no verdict on this tree; refresh the cassettes\n`,
    )
    return INFRA_FAULT_EXIT
  }
  return 0
}

/** `main`'s exit for a throw: only a kernel throw is a verdict; usage and every other throw name none. */
function errorExit(error: unknown): number {
  if (error instanceof ProofGtKernelThrew) return 2
  if (error instanceof UsageError) return PROOF_GT_REPLAY_USAGE_EXIT
  return INFRA_FAULT_EXIT
}

/** One replay run: both streams and the exit code are the process's own, so the start line below only assigns it. */
export async function main(argv: readonly string[]): Promise<number> {
  try {
    return await replayCli(argv)
  } catch (error) {
    // Only CLI argument errors get the usage line: runtime/cassette errors keep their message as the last stderr line.
    const usage = error instanceof UsageError ? `${USAGE}\n` : ''
    process.stderr.write(
      `proof-gt-replay: ${redact(error instanceof Error ? error.message : String(error))}\n${usage}`,
    )
    return errorExit(error)
  }
}

const isMain =
  process.argv[1] !== undefined &&
  existsSync(process.argv[1]) &&
  import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href
if (isMain) process.exitCode = await main(process.argv.slice(2))
