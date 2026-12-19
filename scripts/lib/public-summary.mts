#!/usr/bin/env node
/**
 * Aggregate-only `PublicSummary` output boundary (C103 M6 / seam edge E8).
 *
 * Per-case TP-generator records carry app slugs, case ids, hostnames, routes, raw error strings, and seeds. None of
 * those may reach a committed / published artifact. This module is the single boundary between the two:
 *
 *   - `publicSummary(records)` folds records into the closed `PublicSummary` ADT and renders it as JSON, Markdown,
 *     and stdout text. Every emitted key comes from a host-owned closed registry (`REGISTERED_SINGLE_HOP_RULES`,
 *     `REGISTERED_V8_FAMILIES`, `REJECT_REASON_CODES`, the fixed timing buckets); a record string outside those
 *     registries only ever increments an `unregistered` count and is never echoed. Every emitted number is a count;
 *     per-record numbers (durations, seeds) are only ever bucketed, never copied. Renderers take ONLY the ADT, so a
 *     per-case field cannot leak by construction.
 *   - `privateReport(records)` keeps full per-case diagnostics behind a separate `PrivateReport` type whose only sink
 *     is `writePrivateReport()`, which refuses any path inside the repository (off-git `--private-report` files only)
 *     and writes mode 0600.
 *
 * CLI: node scripts/lib/public-summary.mts --records <records.json> [--format json|md|stdout]
 *        [--private-report <off-git path>]
 */
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { z } from 'zod'
import {
  REJECT_REASON_CODES,
  type RejectReasonCode,
} from '../../src/server/core/ports/reject-reason-codes.ts'
import {
  REGISTERED_SINGLE_HOP_RULES,
  REGISTERED_V8_FAMILIES,
  type OracleRuleId,
  type V8OracleFamilyId,
} from '../../src/server/oracle-spec.ts'

export const PUBLIC_SUMMARY_SCHEMA = 'kovo.public-summary/v1'
export const PRIVATE_REPORT_SCHEMA = 'kovo.private-report/v1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

// ── Input records (per-case, private) ───────────────────────────────────────────────────────────────────────────

const caseOutcomeSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('confirmed') }).strict(),
  z
    .object({ kind: z.literal('rejected'), reasonCode: z.string(), error: z.string().nullable() })
    .strict(),
  z.object({ kind: z.literal('open'), error: z.string().nullable() }).strict(),
])

const caseRecordSchema = z
  .object({
    caseId: z.string(),
    appSlug: z.string(),
    host: z.string(),
    route: z.string(),
    oracleFamily: z.string(),
    arm: z.enum(['provable', 'decoy']),
    outcome: caseOutcomeSchema,
    durationMs: z.number().finite().nonnegative(),
    seed: z.number().int(),
  })
  .strict()

/** One generated case's private diagnostics. Never rendered by `publicSummary()`. */
export type CaseRecord = z.infer<typeof caseRecordSchema>
export type CaseArm = CaseRecord['arm']
export type CaseOutcome = CaseRecord['outcome']

/** Fail-closed parse of an untrusted records document (a JSON array of `CaseRecord`). */
export function parseCaseRecords(raw: unknown): readonly CaseRecord[] {
  const parsed = z.array(caseRecordSchema).safeParse(raw)
  if (!parsed.success) {
    // Report only schema paths/codes: issue messages could echo record values into logs.
    const where = parsed.error.issues.map(i => `${i.path.join('.')}:${i.code}`).join(', ')
    throw new Error(`public-summary: invalid case records (${where})`)
  }
  return parsed.data
}

// ── Public ADT (aggregate-only) ─────────────────────────────────────────────────────────────────────────────────

export type OracleFamilyKey = OracleRuleId | V8OracleFamilyId
const ORACLE_FAMILY_KEYS: readonly OracleFamilyKey[] = [
  ...REGISTERED_SINGLE_HOP_RULES,
  ...REGISTERED_V8_FAMILIES,
]
const ORACLE_FAMILY_SET: ReadonlySet<string> = new Set(ORACLE_FAMILY_KEYS)
const REJECT_REASON_SET: ReadonlySet<string> = new Set(REJECT_REASON_CODES)

function isOracleFamilyKey(v: string): v is OracleFamilyKey {
  return ORACLE_FAMILY_SET.has(v)
}
function isRegisteredRejectReason(v: string): v is RejectReasonCode {
  return REJECT_REASON_SET.has(v)
}

/** Fixed, closed duration histogram labels (telemetry bucketing; nothing is truncated or dropped). */
const TIMING_BUCKETS = [
  { key: 'lt_1s', upperMs: 1_000 },
  { key: 'lt_10s', upperMs: 10_000 },
  { key: 'lt_60s', upperMs: 60_000 },
  { key: 'lt_600s', upperMs: 600_000 },
  { key: 'ge_600s', upperMs: Number.POSITIVE_INFINITY },
] as const
export type TimingBucketKey = (typeof TIMING_BUCKETS)[number]['key']

export interface OutcomeTally {
  readonly confirmed: number
  readonly rejected: number
  readonly open: number
}

export interface ArmTally {
  readonly provable: OutcomeTally
  readonly decoy: OutcomeTally
}

/** Closed aggregate summary: counts keyed only by host-registry vocabulary. */
export interface PublicSummary {
  readonly kind: 'public_summary'
  readonly schema: typeof PUBLIC_SUMMARY_SCHEMA
  readonly totals: { readonly records: number; readonly provable: number; readonly decoy: number }
  /** Registered families with >= 1 record, in registry order. */
  readonly byOracleFamily: ReadonlyArray<readonly [OracleFamilyKey, ArmTally]>
  /** Records whose family is outside the host registry (count only; the name is never emitted). */
  readonly unregisteredFamily: ArmTally
  /** Registered host reject codes with >= 1 rejection, in registry order. */
  readonly rejectBuckets: ReadonlyArray<readonly [RejectReasonCode, number]>
  /** Rejections whose reason is not a registered host code (kernel tokens, stage templates): count only. */
  readonly unregisteredRejectReasons: number
  readonly fp: {
    readonly provableConfirmed: number
    readonly provableMissed: number
    readonly decoyFalsePositives: number
    readonly decoyRejected: number
    readonly decoyOpen: number
  }
  readonly timing: ReadonlyArray<readonly [TimingBucketKey, number]>
}

type MutableOutcomeTally = { confirmed: number; rejected: number; open: number }
type MutableArmTally = { provable: MutableOutcomeTally; decoy: MutableOutcomeTally }

function emptyArmTally(): MutableArmTally {
  return {
    provable: { confirmed: 0, rejected: 0, open: 0 },
    decoy: { confirmed: 0, rejected: 0, open: 0 },
  }
}

function timingBucketOf(durationMs: number): TimingBucketKey {
  for (const b of TIMING_BUCKETS) if (durationMs < b.upperMs) return b.key
  return 'ge_600s'
}

/** Fold per-case records into the aggregate-only ADT. */
export function summarizeRecords(records: readonly CaseRecord[]): PublicSummary {
  const families = new Map<OracleFamilyKey, MutableArmTally>()
  const unregisteredFamily = emptyArmTally()
  const rejects = new Map<RejectReasonCode, number>()
  let unregisteredRejectReasons = 0
  const timing = new Map<TimingBucketKey, number>()
  let provable = 0
  let decoy = 0

  for (const r of records) {
    if (r.arm === 'provable') provable += 1
    else decoy += 1
    let tally = unregisteredFamily
    if (isOracleFamilyKey(r.oracleFamily)) {
      tally = families.get(r.oracleFamily) ?? emptyArmTally()
      families.set(r.oracleFamily, tally)
    }
    const arm = r.arm === 'provable' ? tally.provable : tally.decoy
    const outcome = r.outcome
    switch (outcome.kind) {
      case 'confirmed':
        arm.confirmed += 1
        break
      case 'rejected':
        arm.rejected += 1
        if (isRegisteredRejectReason(outcome.reasonCode)) {
          rejects.set(outcome.reasonCode, (rejects.get(outcome.reasonCode) ?? 0) + 1)
        } else unregisteredRejectReasons += 1
        break
      case 'open':
        arm.open += 1
        break
      default:
        assertNever(outcome)
    }
    const bucket = timingBucketOf(r.durationMs)
    timing.set(bucket, (timing.get(bucket) ?? 0) + 1)
  }

  const sumArm = (pick: (t: MutableArmTally) => MutableOutcomeTally): MutableOutcomeTally => {
    const all = [...families.values(), unregisteredFamily].map(pick)
    return {
      confirmed: all.reduce((n, t) => n + t.confirmed, 0),
      rejected: all.reduce((n, t) => n + t.rejected, 0),
      open: all.reduce((n, t) => n + t.open, 0),
    }
  }
  const p = sumArm(t => t.provable)
  const d = sumArm(t => t.decoy)

  return {
    kind: 'public_summary',
    schema: PUBLIC_SUMMARY_SCHEMA,
    totals: { records: records.length, provable, decoy },
    byOracleFamily: ORACLE_FAMILY_KEYS.flatMap(k => {
      const t = families.get(k)
      return t ? [[k, t] as const] : []
    }),
    unregisteredFamily,
    rejectBuckets: REJECT_REASON_CODES.flatMap(c => {
      const n = rejects.get(c)
      return n ? [[c, n] as const] : []
    }),
    unregisteredRejectReasons,
    fp: {
      provableConfirmed: p.confirmed,
      provableMissed: p.rejected + p.open,
      decoyFalsePositives: d.confirmed,
      decoyRejected: d.rejected,
      decoyOpen: d.open,
    },
    timing: TIMING_BUCKETS.map(b => [b.key, timing.get(b.key) ?? 0] as const),
  }
}

function assertNever(x: never): never {
  throw new Error(`public-summary: unhandled variant ${JSON.stringify(x)}`)
}

// ── Renderers (input: PublicSummary ONLY) ───────────────────────────────────────────────────────────────────────

export function renderSummaryJson(s: PublicSummary): string {
  const armJson = (t: ArmTally) => ({ provable: { ...t.provable }, decoy: { ...t.decoy } })
  return `${JSON.stringify(
    {
      schema: s.schema,
      totals: s.totals,
      byOracleFamily: Object.fromEntries(s.byOracleFamily.map(([k, t]) => [k, armJson(t)])),
      unregisteredFamily: armJson(s.unregisteredFamily),
      rejectBuckets: Object.fromEntries(s.rejectBuckets),
      unregisteredRejectReasons: s.unregisteredRejectReasons,
      fp: s.fp,
      timing: Object.fromEntries(s.timing),
    },
    null,
    2,
  )}\n`
}

export function renderSummaryMarkdown(s: PublicSummary): string {
  const row = (label: string, t: ArmTally) =>
    `| ${label} | ${t.provable.confirmed} | ${t.provable.rejected} | ${t.provable.open} | ` +
    `${t.decoy.confirmed} | ${t.decoy.rejected} | ${t.decoy.open} |`
  const lines = [
    `# Public summary (\`${s.schema}\`)`,
    '',
    `Records: ${s.totals.records} (provable ${s.totals.provable}, decoy ${s.totals.decoy})`,
    '',
    '## FP accounting',
    '',
    '| Metric | Count |',
    '| --- | ---: |',
    `| Provable confirmed | ${s.fp.provableConfirmed} |`,
    `| Provable missed | ${s.fp.provableMissed} |`,
    `| Decoy false positives | ${s.fp.decoyFalsePositives} |`,
    `| Decoy rejected | ${s.fp.decoyRejected} |`,
    `| Decoy open | ${s.fp.decoyOpen} |`,
    '',
    '## By oracle family',
    '',
    '| Family | Prov. confirmed | Prov. rejected | Prov. open | Decoy confirmed | Decoy rejected | Decoy open |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
    ...s.byOracleFamily.map(([k, t]) => row(`\`${k}\``, t)),
    row('(unregistered)', s.unregisteredFamily),
    '',
    '## Reject buckets',
    '',
    '| Reason code | Count |',
    '| --- | ---: |',
    ...s.rejectBuckets.map(([c, n]) => `| \`${c}\` | ${n} |`),
    `| (unregistered) | ${s.unregisteredRejectReasons} |`,
    '',
    '## Timing',
    '',
    '| Duration bucket | Count |',
    '| --- | ---: |',
    ...s.timing.map(([k, n]) => `| \`${k}\` | ${n} |`),
    '',
  ]
  return lines.join('\n')
}

export function renderSummaryStdout(s: PublicSummary): string {
  const tally = (t: OutcomeTally) =>
    `confirmed=${t.confirmed} rejected=${t.rejected} open=${t.open}`
  const lines = [
    `public-summary schema=${s.schema} records=${s.totals.records} provable=${s.totals.provable} decoy=${s.totals.decoy}`,
    `fp provable_confirmed=${s.fp.provableConfirmed} provable_missed=${s.fp.provableMissed} ` +
      `decoy_fp=${s.fp.decoyFalsePositives} decoy_rejected=${s.fp.decoyRejected} decoy_open=${s.fp.decoyOpen}`,
    ...s.byOracleFamily.map(
      ([k, t]) => `family ${k} provable: ${tally(t.provable)} decoy: ${tally(t.decoy)}`,
    ),
    `family (unregistered) provable: ${tally(s.unregisteredFamily.provable)} decoy: ${tally(s.unregisteredFamily.decoy)}`,
    ...s.rejectBuckets.map(([c, n]) => `reject ${c}=${n}`),
    `reject (unregistered)=${s.unregisteredRejectReasons}`,
    `timing ${s.timing.map(([k, n]) => `${k}=${n}`).join(' ')}`,
  ]
  return `${lines.join('\n')}\n`
}

export interface PublicSummaryRender {
  readonly summary: PublicSummary
  readonly json: string
  readonly markdown: string
  readonly stdout: string
}

/** The aggregate-only formatter: records in, closed metrics out (JSON / Markdown / stdout). */
export function publicSummary(records: readonly CaseRecord[]): PublicSummaryRender {
  const summary = summarizeRecords(records)
  return {
    summary,
    json: renderSummaryJson(summary),
    markdown: renderSummaryMarkdown(summary),
    stdout: renderSummaryStdout(summary),
  }
}

// ── Private report (per-case; off-git only) ─────────────────────────────────────────────────────────────────────

declare const privateReportBrand: unique symbol
/** Full per-case diagnostics. Only sink: `writePrivateReport()` to an off-git path. */
export type PrivateReport = {
  readonly kind: 'private_report'
  readonly schema: typeof PRIVATE_REPORT_SCHEMA
  readonly records: readonly CaseRecord[]
} & { readonly [privateReportBrand]: true }

export function privateReport(records: readonly CaseRecord[]): PrivateReport {
  const report = { kind: 'private_report', schema: PRIVATE_REPORT_SCHEMA, records } as const
  return report as typeof report & { readonly [privateReportBrand]: true }
}

/** True when `target` resolves inside `repoRoot` (symlinks on existing ancestors resolved). */
export function isInsideRepo(target: string, repoRoot: string = REPO_ROOT): boolean {
  const real = (p: string): string => {
    let cur = resolve(p)
    const tail: string[] = []
    while (!existsSync(cur)) {
      const parent = dirname(cur)
      if (parent === cur) break
      tail.unshift(relative(parent, cur))
      cur = parent
    }
    return resolve(realpathSync(cur), ...tail)
  }
  const rel = relative(real(repoRoot), real(target))
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/** Write a private report off-git (mode 0600). Throws for any path inside the repository. */
export function writePrivateReport(
  path: string,
  report: PrivateReport,
  repoRoot: string = REPO_ROOT,
): void {
  if (isInsideRepo(path, repoRoot)) {
    throw new Error(
      'public-summary: --private-report path must be outside the repository (off-git)',
    )
  }
  writeFileSync(path, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
}

// ── CLI ─────────────────────────────────────────────────────────────────────────────────────────────────────────

type OutputFormat = 'json' | 'md' | 'stdout'
type CliArgs = {
  readonly records: string
  readonly format: OutputFormat
  readonly privateReport: string | null
}

function parseCliArgs(argv: readonly string[]): CliArgs {
  let records: string | null = null
  let format: OutputFormat = 'stdout'
  let priv: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]
    const value = argv[i + 1]
    if (value === undefined) throw new Error(`public-summary: missing value for ${flag}`)
    if (flag === '--records') records = value
    else if (flag === '--private-report') priv = value
    else if (flag === '--format') {
      if (value !== 'json' && value !== 'md' && value !== 'stdout') {
        throw new Error('public-summary: --format must be json|md|stdout')
      }
      format = value
    } else throw new Error(`public-summary: unknown argument ${flag}`)
    i += 1
  }
  if (records === null) throw new Error('public-summary: --records <records.json> is required')
  return { records, format, privateReport: priv }
}

function parseJsonDocument(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    // V8's SyntaxError message quotes input bytes; surface only the error class.
    const name = err instanceof Error ? err.name : 'unknown'
    throw new Error(`public-summary: --records file is not valid JSON (${name})`)
  }
}

function main(argv: readonly string[]): number {
  try {
    const args = parseCliArgs(argv)
    const records = parseCaseRecords(parseJsonDocument(readFileSync(args.records, 'utf8')))
    if (args.privateReport !== null) writePrivateReport(args.privateReport, privateReport(records))
    const out = publicSummary(records)
    const text =
      args.format === 'json' ? out.json : args.format === 'md' ? out.markdown : out.stdout
    process.stdout.write(text)
    return 0
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
}

const entry = process.argv[1]
if (entry && existsSync(entry) && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
