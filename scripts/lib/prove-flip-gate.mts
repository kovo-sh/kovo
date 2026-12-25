/**
 * Prove-a-Flip-Before-Enqueue (PROOF-GT-10X-RESET b): a stream dispatched with `--prove-flip <case-id-csv>` (DAG
 * `"proveFlip": [...]`) only reaches R3-05 / the merge train once `scripts/proof-gt-replay.mts --fail-on-fp` over
 * the synced Proof-GT bundle, run on the stream's merged tree on a pool node, shows EVERY requested case
 * `confirmed` with zero decoy confirmations (`fpP0 === 0`) and every clean twin explicitly rejected. Anything else
 * (a requested case rejected / absent / a decoy, a confirming decoy, no bundle, no parseable report) fails closed.
 *
 * Node CLI (the coordinator runs it through `pool-scheduler.mjs remote-gate`, never on the dispatcher host) from a
 * BASE-tree copy materialized beside the stream checkout, so a stream never grades itself: proof-gt-enqueue-gates
 * `proveFlipPinnedGateCmd`):
 *   node scripts/lib/prove-flip-gate.mts replay --cases <csv> [--cassettes <bundle>]
 *     bundle default: `$KOVO_PROOF_GT_CASSETTES_DIR/rep12-latest.jsonl.gz`, else `.../latest.jsonl.gz`
 *   node scripts/lib/prove-flip-gate.mts evaluate --cases <csv> --report <proof-gt-replay --json report>
 * Prints one `PROVE_FLIP ok=<0|1> ...` summary line, then `PROVE_FLIP_RESULT <json ProveFlipVerdict>`.
 * Exit 0 met, 1 not met / no report, 2 usage.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { PROOF_GT_REPORT_SCHEMA } from './proof-gt-pair-accounting.mts'

type Env = Readonly<Record<string, string | undefined>>
const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
/** The verdict line prefix the coordinator parses (JSON `ProveFlipVerdict` follows). */
const PROVE_FLIP_RESULT_MARKER = 'PROVE_FLIP_RESULT '
/** Bundles a `replay` without `--cassettes` tries, in order (the first present one is replayed). */
const PROVE_FLIP_BUNDLES = Object.freeze(['rep12-latest.jsonl.gz', 'latest.jsonl.gz'])
const REPLAY_SCRIPT = fileURLToPath(new URL('../proof-gt-replay.mts', import.meta.url))
const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url))
const REPLAY_BUFFER = 16 << 20
const TAIL_CHARS = 600

export class ProveFlipUsageError extends Error {}

/** `--prove-flip` CSV / DAG `proveFlip` array -> the de-duplicated case ids (throws on any malformed id). */
export function parseProveFlipCases(value: unknown, where: string): string[] {
  const raw = typeof value === 'string' ? value.split(',') : value
  if (!Array.isArray(raw))
    throw new ProveFlipUsageError(`${where}: proveFlip must be an array of case ids`)
  const ids = raw.map(v => (typeof v === 'string' ? v.trim() : v))
  const bad = ids.find(v => typeof v !== 'string' || !CASE_ID_RE.test(v))
  if (bad !== undefined)
    throw new ProveFlipUsageError(`${where}: invalid prove-flip case id ${JSON.stringify(bad)}`)
  if (ids.length === 0)
    throw new ProveFlipUsageError(`${where}: proveFlip needs at least one case id`)
  return [...new Set(ids as string[])]
}

interface ReportCase {
  readonly caseId: string
  readonly isDecoy: boolean
  readonly confirmed: boolean
  readonly rejectReason: string | null
}
/** The fields of a `proof_gt_replay_report_v2` the gate reads. */
export interface ProveFlipReport {
  readonly fpP0: number
  readonly decoysChecked: number
  readonly explicitlyRejectedTwins: number
  readonly gatePassed: boolean
  readonly totalFindings: number
  readonly cases: readonly ReportCase[]
}

const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0

/** A `proof-gt-replay.mts --json` report, or null when off-contract (the gate then fails closed). */
function parseProveFlipReport(doc: unknown): ProveFlipReport | null {
  if (!doc || typeof doc !== 'object') return null
  const d = doc as Record<string, unknown>
  if (d.schema !== PROOF_GT_REPORT_SCHEMA || !Array.isArray(d.cases)) return null
  const { fpP0, decoysChecked, explicitlyRejectedTwins, gatePassed, totalFindings } = d
  if (!isCount(fpP0) || !isCount(decoysChecked) || !isCount(explicitlyRejectedTwins)) return null
  if (typeof gatePassed !== 'boolean' || !isCount(totalFindings)) return null
  const cases: ReportCase[] = []
  for (const c of d.cases as unknown[]) {
    const r = (c ?? {}) as Record<string, unknown>
    if (
      typeof r.caseId !== 'string' ||
      typeof r.isDecoy !== 'boolean' ||
      typeof r.confirmed !== 'boolean'
    )
      return null
    const reason = typeof r.rejectReason === 'string' ? r.rejectReason : null
    cases.push({
      caseId: r.caseId,
      isDecoy: r.isDecoy,
      confirmed: r.confirmed,
      rejectReason: reason,
    })
  }
  return { fpP0, decoysChecked, explicitlyRejectedTwins, gatePassed, totalFindings, cases }
}

type ProveFlipCaseStatus = 'confirmed' | 'rejected' | 'absent' | 'decoy'
interface ProveFlipCase {
  readonly caseId: string
  readonly status: ProveFlipCaseStatus
  readonly rejectReason: string | null
}
interface ProveFlipTotals {
  readonly cases: readonly ProveFlipCase[]
  readonly confirmedTotal: number
  readonly totalFindings: number
  readonly fpP0: number
}
export type ProveFlipVerdict =
  | ({ readonly kind: 'met' } & ProveFlipTotals)
  | ({ readonly kind: 'not-met'; readonly reasons: readonly string[] } & ProveFlipTotals)
  /** No report to judge (no synced bundle, the replay crashed, an off-contract report): fails closed. */
  | { readonly kind: 'no-report'; readonly why: string }

const statusOf = (c: ReportCase | undefined): ProveFlipCaseStatus =>
  c === undefined ? 'absent' : c.isDecoy ? 'decoy' : c.confirmed ? 'confirmed' : 'rejected'

/**
 * The gate: met only when every requested case is a confirmed finding, no decoy confirmed (`fpP0 === 0`) and every
 * clean twin was explicitly rejected (the replay's own `gatePassed`).
 */
export function evaluateProveFlipGate(
  report: ProveFlipReport,
  requested: readonly string[],
): ProveFlipVerdict {
  const byId = new Map(report.cases.map(c => [c.caseId, c]))
  const cases = requested.map(caseId => {
    const c = byId.get(caseId)
    return { caseId, status: statusOf(c), rejectReason: c?.rejectReason ?? null }
  })
  const totals = {
    cases,
    confirmedTotal: report.cases.filter(c => !c.isDecoy && c.confirmed).length,
    totalFindings: report.totalFindings,
    fpP0: report.fpP0,
  }
  const reasons = [
    ...(requested.length === 0 ? ['no case ids requested'] : []),
    ...(report.fpP0 > 0 ? [`fpP0=${report.fpP0} decoy(s) confirmed`] : []),
    ...(report.fpP0 === 0 && !report.gatePassed
      ? [
          report.decoysChecked === 0
            ? 'no decoys replayed'
            : `twins not explicitly rejected ${report.explicitlyRejectedTwins}/${report.decoysChecked}`,
        ]
      : []),
    ...cases.filter(c => c.status !== 'confirmed').map(c => `${c.caseId} ${c.status}`),
  ]
  return reasons.length ? { kind: 'not-met', reasons, ...totals } : { kind: 'met', ...totals }
}

const caseField = (c: ProveFlipCase): string =>
  `${c.caseId}:${c.status}${c.status === 'rejected' && c.rejectReason ? `(${c.rejectReason})` : ''}`

/** `PROVE_FLIP ok=<0|1> cases=<id>:<status>,... confirmed=<n>/<findings> fpP0=<n>` (or `no_report=<why>`). */
export function formatProveFlipLine(v: ProveFlipVerdict): string {
  if (v.kind === 'no-report')
    return `PROVE_FLIP ok=0 no_report="${v.why.replace(/\s+/g, ' ').replaceAll('"', "'")}"`
  const ok = v.kind === 'met' ? 1 : 0
  return (
    `PROVE_FLIP ok=${ok} cases=${v.cases.map(caseField).join(',')} ` +
    `confirmed=${v.confirmedTotal}/${v.totalFindings} fpP0=${v.fpP0}`
  )
}

const STATUSES: readonly string[] = [
  'confirmed',
  'rejected',
  'absent',
  'decoy',
] satisfies ProveFlipCaseStatus[]

/** A `PROVE_FLIP_RESULT` JSON body back into a verdict; null when off-contract (the caller fails closed). */
function parseProveFlipVerdict(text: string): ProveFlipVerdict | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return null // a torn line is no verdict
  }
  const o = (v ?? {}) as Record<string, unknown>
  if (o.kind === 'no-report')
    return typeof o.why === 'string' ? { kind: 'no-report', why: o.why } : null
  if (o.kind !== 'met' && o.kind !== 'not-met') return null
  if (
    !isCount(o.confirmedTotal) ||
    !isCount(o.totalFindings) ||
    !isCount(o.fpP0) ||
    !Array.isArray(o.cases)
  )
    return null
  const cases: ProveFlipCase[] = []
  for (const c of o.cases as unknown[]) {
    const r = (c ?? {}) as Record<string, unknown>
    if (
      typeof r.caseId !== 'string' ||
      typeof r.status !== 'string' ||
      !STATUSES.includes(r.status)
    )
      return null
    const rejectReason = typeof r.rejectReason === 'string' ? r.rejectReason : null
    cases.push({ caseId: r.caseId, status: r.status as ProveFlipCaseStatus, rejectReason })
  }
  const totals = {
    cases,
    confirmedTotal: o.confirmedTotal,
    totalFindings: o.totalFindings,
    fpP0: o.fpP0,
  }
  if (o.kind === 'met')
    return cases.every(c => c.status === 'confirmed') && o.fpP0 === 0
      ? { kind: 'met', ...totals }
      : null
  const reasons = Array.isArray(o.reasons)
    ? o.reasons.filter((r): r is string => typeof r === 'string')
    : []
  return { kind: 'not-met', reasons, ...totals }
}

/** The last `PROVE_FLIP_RESULT` line of a node's output (remote-gate streams it on stderr), else null. */
export function proveFlipVerdictOf(output: string): ProveFlipVerdict | null {
  const line = output
    .split('\n')
    .filter(l => l.startsWith(PROVE_FLIP_RESULT_MARKER))
    .pop()
  return line ? parseProveFlipVerdict(line.slice(PROVE_FLIP_RESULT_MARKER.length)) : null
}

/** The bundle a `replay` reads: `--cassettes`, else the first present `PROVE_FLIP_BUNDLES` entry; null = none. */
function proveFlipBundle(env: Env, explicit: string | null): string | null {
  if (explicit !== null) return existsSync(explicit) ? explicit : null
  const dir = env[PROOF_GT_CASSETTES_ENV] || join(env.HOME || homedir(), PROOF_GT_CASSETTES_REL)
  return PROVE_FLIP_BUNDLES.map(n => join(dir, n)).find(f => existsSync(f)) ?? null
}

const tail = (s: string): string => s.trim().slice(-TAIL_CHARS)

function readReport(path: string): ProveFlipReport | null {
  try {
    return parseProveFlipReport(JSON.parse(readFileSync(path, 'utf8')))
  } catch {
    return null // unreadable / torn report: no verdict (fails closed)
  }
}

/** Replay `bundle` on THIS checkout (`--fail-on-fp --json`) and judge `cases`; never throws. */
function replayProveFlip(bundle: string, cases: readonly string[], env: Env): ProveFlipVerdict {
  const dir = mkdtempSync(join(env.KOVO_TMPDIR || tmpdir(), 'kovo-prove-flip-'))
  try {
    const out = join(dir, 'report.json')
    const args = [REPLAY_SCRIPT, '--cassettes', bundle, '--fail-on-fp', '--json', out]
    const r = spawnSync(process.execPath, args, {
      cwd: REPO_ROOT,
      env: { ...env },
      encoding: 'utf8',
      maxBuffer: REPLAY_BUFFER,
    })
    // Exit 1 is the replay's own FP gate failing (its report still judges the cases); anything else is no verdict.
    if (r.status !== 0 && r.status !== 1) {
      const why =
        r.error?.message ?? `proof-gt-replay exit ${r.status ?? r.signal}: ${tail(r.stderr ?? '')}`
      return { kind: 'no-report', why }
    }
    const report = readReport(out)
    return report
      ? evaluateProveFlipGate(report, cases)
      : { kind: 'no-report', why: `off-contract report from ${bundle}` }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** CLI body (testable). */
function runProveFlipCli(
  argv: readonly string[],
  io: { env: Env; out: (line: string) => void },
): number {
  const flag = (f: string): string | null =>
    argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : null
  const mode = argv[0]
  let cases: string[]
  try {
    cases = parseProveFlipCases(flag('--cases') ?? '', '--cases')
  } catch (err) {
    io.out(`prove-flip-gate: ${(err as Error).message}`)
    return 2
  }
  let verdict: ProveFlipVerdict
  if (mode === 'replay') {
    const explicit = flag('--cassettes')
    const bundle = proveFlipBundle(io.env, explicit)
    const tried = explicit ?? PROVE_FLIP_BUNDLES.join('|')
    verdict = bundle
      ? replayProveFlip(bundle, cases, io.env)
      : { kind: 'no-report', why: `no synced Proof-GT bundle (${tried}) on this node` }
  } else if (mode === 'evaluate' && flag('--report')) {
    const report = readReport(flag('--report')!)
    verdict = report
      ? evaluateProveFlipGate(report, cases)
      : { kind: 'no-report', why: 'unreadable --report' }
  } else {
    io.out(
      'usage: prove-flip-gate.mts replay|evaluate --cases <csv> [--cassettes <bundle>] [--report <json>]',
    )
    return 2
  }
  io.out(formatProveFlipLine(verdict))
  io.out(`${PROVE_FLIP_RESULT_MARKER}${JSON.stringify(verdict)}`)
  return verdict.kind === 'met' ? 0 : 1
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  process.exitCode = runProveFlipCli(process.argv.slice(2), {
    env: process.env,
    out: line => process.stdout.write(`${line}\n`),
  })
}
