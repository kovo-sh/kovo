#!/usr/bin/env node
// @coord-callable: run closed-loop verify-result -> distill -> ROI scoreboard
/**
 * recall-feedback-flywheel (TOC-RECALL-SYSTEM option d): closes the loop from Foundry's headless verifier
 * (`verify-queue-consumer.mjs` results) to C103's off-git Proof-GT distiller and an ROI-ranked reject-bucket scoreboard.
 *
 * One `--once` pass:
 *   1. Reads every `<cache>/verify-results/*.json` (closed decode; a malformed result fails the pass) and diffs their
 *      ids against `<cache>/flywheel-cursor.json`.
 *   2. FP veto (fail closed): any verify result with `fp > 0`, or any decoy the untouched kernel confirms on cassette
 *      replay, prints a loud `FP_VETO` line, writes nothing, never advances the cursor, and exits 3. `zero_fp` needs
 *      positive evidence: a cassette bundle with no decoys, or any decoy that replays `open` (unreplayable or
 *      undecided), leaves the FP status unknown: a loud `FP_UNKNOWN` line, nothing written, cursor kept, exit 4.
 *   3. When a new result landed (or `--force` / `--dry-run`), runs `distill()` from `proof-gt-distill.mts` in report
 *      mode (never `--write`) over `<cache>/proof-gt-cassettes/latest.jsonl.gz`, then folds the replay records through
 *      `summarizeRecords` (`PublicSummary`: closed registry keys + counts only) into the scoreboard.
 *   4. Writes `<cache>/flywheel-scoreboard.json` (and `--write-live-md <path>`) atomically, then union-merges the newly
 *      processed ids into the cursor under its file lock. `--dry-run` writes nothing.
 *
 * Privacy: every emitted key is a host-registered reject code or a fixed scoreboard field; app slugs, case ids, hosts,
 * routes and verify-result ids never reach stdout, stderr, or the scoreboard.
 *
 * Verify result (`verify-results/<id>.json`): `{ id: string, fp: int >= 0, verifiedByBucket?: { [bucket]: int >= 0 } }`
 * (other producer keys are ignored, never echoed). `verifiedByBucket` is the newly verified count per reject bucket;
 * an absent map means the job verified nothing bucket-attributable.
 *
 * CLI: node scripts/recall-feedback-flywheel.mts --once [--dry-run] [--force] [--json] [--write-live-md <path>]
 *        [--cache-dir <dir>] [--cassettes <path>] [--registry <dir>]
 * Exit: 0 ok (including "no new results"), 2 usage / input error, 3 FP_VETO, 4 FP_UNKNOWN.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  REJECT_REASON_CODES,
  type RejectReasonCode,
} from '../src/server/core/ports/reject-reason-codes.ts'
import { writeFileAtomic } from './lib/coord-backlog.mts'
import { withFileLockSync } from './lib/file-lock.mts'
import type { PublicSummary } from './lib/public-summary.mts'
import type { DistillTally } from './proof-gt-distill.mts'

/** `<cache>/flywheel-scoreboard.json` schema tag; value-stream-dbr.mts reads the board under this exact tag. */
export const SCOREBOARD_SCHEMA = 'kovo.flywheel-scoreboard/v1'
const CURSOR_SCHEMA = 'kovo.flywheel-cursor/v1'
const REGISTRY_DEFAULT = resolve(import.meta.dirname, '..', 'tests', 'parity', 'tp-scenarios')
const CURSOR_LOCK = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'flywheel-cursor',
  busyCode: 'FLYWHEEL_CURSOR_BUSY',
} as const
const USAGE =
  'usage: node scripts/recall-feedback-flywheel.mts --once [--dry-run] [--force] [--json] [--write-live-md <path>]\n' +
  '         [--cache-dir <dir>] [--cassettes <path>] [--registry <dir>]\n'

/** An input / usage error whose message is a fixed string or a file name the operator passed (safe to print). */
class FlywheelError extends Error {
  override name = 'FlywheelError'
}

interface CliArgs {
  readonly dryRun: boolean
  readonly force: boolean
  readonly json: boolean
  readonly liveMd: string | null
  readonly cacheDir: string
  readonly cassettes: string | null
  readonly registry: string
}

function parseArgs(argv: readonly string[]): CliArgs {
  let once = false
  let dryRun = false
  let force = false
  let json = false
  let liveMd: string | null = null
  let cacheDir = join(homedir(), '.cache', 'kovo')
  let cassettes: string | null = null
  let registry = REGISTRY_DEFAULT
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new FlywheelError(`${a} needs a value`)
      return resolve(v)
    }
    if (a === '--once') once = true
    else if (a === '--dry-run') dryRun = true
    else if (a === '--force') force = true
    else if (a === '--json') json = true
    else if (a === '--write-live-md') liveMd = value()
    else if (a === '--cache-dir') cacheDir = value()
    else if (a === '--cassettes') cassettes = value()
    else if (a === '--registry') registry = value()
    else throw new FlywheelError('unknown argument')
  }
  if (!once) throw new FlywheelError('--once is required (single closed-loop pass)')
  return { dryRun, force, json, liveMd, cacheDir, cassettes, registry }
}

// ---- verify results + cursor -----------------------------------------------------------------------------------------

interface VerifyResult {
  readonly id: string
  readonly fp: number
  readonly verifiedByBucket: ReadonlyMap<string, number>
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isCount = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0

function decodeResult(raw: unknown, file: string): VerifyResult {
  if (!isRecord(raw)) throw new FlywheelError(`verify result ${file} is not a JSON object`)
  if (typeof raw.id !== 'string' || raw.id === '')
    throw new FlywheelError(`verify result ${file}: id must be a non-empty string`)
  if (!isCount(raw.fp)) throw new FlywheelError(`verify result ${file}: fp must be an integer >= 0`)
  const verifiedByBucket = new Map<string, number>()
  if (raw.verifiedByBucket !== undefined) {
    if (!isRecord(raw.verifiedByBucket))
      throw new FlywheelError(`verify result ${file}: verifiedByBucket must be an object`)
    for (const [bucket, n] of Object.entries(raw.verifiedByBucket)) {
      if (!isCount(n))
        throw new FlywheelError(
          `verify result ${file}: verifiedByBucket counts must be integers >= 0`,
        )
      verifiedByBucket.set(bucket, n)
    }
  }
  return { id: raw.id, fp: raw.fp, verifiedByBucket }
}

function readResults(dir: string): VerifyResult[] {
  if (!existsSync(dir)) return []
  const out: VerifyResult[] = []
  const seen = new Set<string>()
  for (const name of readdirSync(dir)
    .filter(n => n.endsWith('.json'))
    .sort()) {
    let raw: unknown
    try {
      raw = JSON.parse(readFileSync(join(dir, name), 'utf8'))
    } catch (err) {
      throw new FlywheelError(`verify result ${name} is not valid JSON (${(err as Error).name})`)
    }
    const r = decodeResult(raw, name)
    if (seen.has(r.id))
      throw new FlywheelError(`verify result ${name} repeats an earlier result id`)
    seen.add(r.id)
    out.push(r)
  }
  return out
}

function readCursor(path: string): Set<string> {
  if (!existsSync(path)) return new Set()
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  if (
    !isRecord(raw) ||
    raw.schema !== CURSOR_SCHEMA ||
    !Array.isArray(raw.processed) ||
    !raw.processed.every(v => typeof v === 'string')
  )
    throw new FlywheelError(`cursor ${path} is not a ${CURSOR_SCHEMA} document`)
  return new Set(raw.processed as string[])
}

/** Monotone union-merge under the cursor lock: a concurrent pass can only add ids, never drop them. */
function advanceCursor(path: string, ids: readonly string[], now: Date): void {
  withFileLockSync(
    path,
    () => {
      const merged = readCursor(path)
      for (const id of ids) merged.add(id)
      const doc = {
        schema: CURSOR_SCHEMA,
        updatedAt: now.toISOString(),
        processed: [...merged].sort(),
      }
      writeFileAtomic(path, `${JSON.stringify(doc, null, 2)}\n`)
    },
    CURSOR_LOCK,
  )
}

// ---- scoreboard ------------------------------------------------------------------------------------------------------

interface BucketRow {
  readonly bucket: RejectReasonCode
  readonly liveRejects: number
  readonly verifiedDelta: number
}

export interface Scoreboard {
  readonly schema: typeof SCOREBOARD_SCHEMA
  readonly generatedAt: string
  readonly fpStatus: 'zero_fp'
  readonly verifyResults: { readonly total: number; readonly new: number }
  readonly distill: {
    readonly projected: number
    /** Confirmed cases without a credited clean twin (never distilled as `active`). */
    readonly twinGated: number
    readonly mapped: number
    readonly scenarios: number
    readonly alreadyPresent: number
    readonly newActive: number
    readonly newTddTarget: number
  }
  readonly replay: PublicSummary['fp']
  /** ROI order: most live kernel rejects first (largest recall upside), then bucket code. */
  readonly buckets: readonly BucketRow[]
  readonly unregisteredLiveRejects: number
  readonly unregisteredVerified: number
}

const REJECT_SET: ReadonlySet<string> = new Set(REJECT_REASON_CODES)
const isRejectCode = (v: string): v is RejectReasonCode => REJECT_SET.has(v)

function buildScoreboard(
  summary: PublicSummary,
  tally: DistillTally,
  fresh: readonly VerifyResult[],
  total: number,
  now: Date,
): Scoreboard {
  const live = new Map<RejectReasonCode, number>(summary.rejectBuckets)
  const verified = new Map<RejectReasonCode, number>()
  let unregisteredVerified = 0
  for (const r of fresh)
    for (const [bucket, n] of r.verifiedByBucket) {
      if (isRejectCode(bucket)) verified.set(bucket, (verified.get(bucket) ?? 0) + n)
      else unregisteredVerified += n
    }
  const buckets = [...new Set([...live.keys(), ...verified.keys()])]
    .map(bucket => ({
      bucket,
      liveRejects: live.get(bucket) ?? 0,
      verifiedDelta: verified.get(bucket) ?? 0,
    }))
    .sort((a, b) => b.liveRejects - a.liveRejects || (a.bucket < b.bucket ? -1 : 1))
  return {
    schema: SCOREBOARD_SCHEMA,
    generatedAt: now.toISOString(),
    fpStatus: 'zero_fp',
    verifyResults: { total, new: fresh.length },
    distill: {
      projected: tally.projected,
      twinGated: tally.twinGated,
      mapped: tally.mapped,
      scenarios: tally.scenarios,
      alreadyPresent: tally.alreadyPresent,
      newActive: tally.newlyDistillable.get('active') ?? 0,
      newTddTarget: tally.newlyDistillable.get('tdd_target') ?? 0,
    },
    replay: summary.fp,
    buckets,
    unregisteredLiveRejects: summary.unregisteredRejectReasons,
    unregisteredVerified,
  }
}

function scoreboardLine(s: Scoreboard): string {
  const d = s.distill
  return (
    `flywheel fp=0 results=${s.verifyResults.total} new=${s.verifyResults.new} projected=${d.projected} ` +
    `twin_gated=${d.twinGated} mapped=${d.mapped} new_active=${d.newActive} new_tdd_target=${d.newTddTarget} buckets=${s.buckets.length}\n`
  )
}

function scoreboardMarkdown(s: Scoreboard): string {
  const d = s.distill
  return [
    `# Recall feedback flywheel (${s.generatedAt})`,
    '',
    `\`${scoreboardLine(s).trim()}\``,
    '',
    `- FP status: **${s.fpStatus}** (decoy replay FP ${s.replay.decoyFalsePositives})`,
    `- Newly distillable: active ${d.newActive}, tdd_target ${d.newTddTarget} (already present ${d.alreadyPresent})`,
    '',
    '## ROI-ranked reject buckets',
    '',
    '| bucket | live rejects | newly verified |',
    '| --- | ---: | ---: |',
    ...s.buckets.map(b => `| \`${b.bucket}\` | ${b.liveRejects} | ${b.verifiedDelta} |`),
    `| (unregistered) | ${s.unregisteredLiveRejects} | ${s.unregisteredVerified} |`,
    '',
  ].join('\n')
}

// ---- FP verdict ------------------------------------------------------------------------------------------------------

/** Replay FP verdict: `zero_fp` only when at least one decoy replayed and every decoy was rejected. */
type ReplayFpVerdict =
  | { readonly kind: 'zero_fp' }
  | { readonly kind: 'false_positive'; readonly count: number }
  | {
      readonly kind: 'unknown'
      readonly reason: 'no_decoys' | 'unreplayed_decoys'
      readonly count: number
    }

function replayFpVerdict(summary: PublicSummary): ReplayFpVerdict {
  const { decoyFalsePositives, decoyOpen } = summary.fp
  if (decoyFalsePositives > 0) return { kind: 'false_positive', count: decoyFalsePositives }
  if (summary.totals.decoy === 0) return { kind: 'unknown', reason: 'no_decoys', count: 0 }
  if (decoyOpen > 0) return { kind: 'unknown', reason: 'unreplayed_decoys', count: decoyOpen }
  return { kind: 'zero_fp' }
}

function fpUnknown(reason: 'no_decoys' | 'unreplayed_decoys', count: number): number {
  process.stderr.write(
    `FP_UNKNOWN recall-feedback-flywheel: ${reason} (${count} decoy(s) without a kernel reject); ` +
      'zero FP is unproven, nothing written, cursor not advanced\n',
  )
  return 4
}

// ---- main ------------------------------------------------------------------------------------------------------------

function assertNever(x: never): never {
  throw new FlywheelError(`unhandled FP verdict ${JSON.stringify(x)}`)
}

function fpVeto(source: 'verify_result' | 'replay_decoy', count: number): number {
  process.stderr.write(
    `FP_VETO recall-feedback-flywheel: ${count} ${source} false positive(s); nothing written, cursor not advanced\n`,
  )
  return 3
}

async function main(argv: readonly string[]): Promise<number> {
  let args: CliArgs
  try {
    args = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`recall-feedback-flywheel: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  try {
    const now = new Date()
    const cursorPath = join(args.cacheDir, 'flywheel-cursor.json')
    const results = readResults(join(args.cacheDir, 'verify-results'))
    const processed = readCursor(cursorPath)
    const fresh = results.filter(r => !processed.has(r.id))
    const vetoed = (args.force ? results : fresh).filter(r => r.fp > 0)
    if (vetoed.length > 0) return fpVeto('verify_result', vetoed.length)
    if (fresh.length === 0 && !args.force && !args.dryRun) {
      process.stdout.write(
        args.json
          ? `${JSON.stringify({ status: 'no_new_results' })}\n`
          : 'flywheel no new verify results\n',
      )
      return 0
    }
    // Loaded only for a distilling pass: the veto / no-new paths stay off the kernel + seam module graph.
    const { readProofGtCassettes } = await import('./lib/proof-gt-cassette.mts')
    const { summarizeRecords } = await import('./lib/public-summary.mts')
    const { distill } = await import('./proof-gt-distill.mts')
    const cassettes = readProofGtCassettes(
      args.cassettes ?? join(args.cacheDir, 'proof-gt-cassettes', 'latest.jsonl.gz'),
    )
    const { records, tally } = await distill({ cassettes, registry: args.registry, write: false })
    const summary = summarizeRecords(records)
    const verdict = replayFpVerdict(summary)
    switch (verdict.kind) {
      case 'false_positive':
        return fpVeto('replay_decoy', verdict.count)
      case 'unknown':
        return fpUnknown(verdict.reason, verdict.count)
      case 'zero_fp':
        break
      default:
        return assertNever(verdict)
    }
    const board = buildScoreboard(summary, tally, fresh, results.length, now)
    if (!args.dryRun) {
      writeFileAtomic(
        join(args.cacheDir, 'flywheel-scoreboard.json'),
        `${JSON.stringify(board, null, 2)}\n`,
      )
      if (args.liveMd !== null) writeFileAtomic(args.liveMd, scoreboardMarkdown(board))
      advanceCursor(
        cursorPath,
        fresh.map(r => r.id),
        now,
      )
    }
    process.stdout.write(args.json ? `${JSON.stringify(board, null, 2)}\n` : scoreboardLine(board))
    return 0
  } catch (err) {
    // Cassette loader / replay errors can quote record bytes: print only the error class for them.
    const msg =
      err instanceof FlywheelError
        ? err.message
        : `failed (${err instanceof Error ? err.name : 'unknown'})`
    process.stderr.write(`recall-feedback-flywheel: ${msg}\n`)
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
