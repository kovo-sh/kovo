#!/usr/bin/env node
// @coord-callable: compute full-funnel value-stream Drum-Buffer-Rope status
/**
 * value-stream-dbr (TOC-SYSTEMS-V2: b): the full-funnel Theory-of-Constraints Drum-Buffer-Rope view over Kovo's whole
 * value stream (Soundness/CI, Proof-GT ceiling, host choreography, agentic discovery/conversion, harness resilience,
 * C103 parity). Pure accounting lives in `scripts/lib/value-stream-funnel.mts`; this CLI only loads and renders.
 *
 * Sources (live mode; every one optional — absent means `unmeasured`, never guessed; a malformed file exits 1):
 *   ~/runs/proof-gt-rep12-latest.json                       Proof-GT ceiling + fpP0, rep12 cohort (preferred)
 *   ~/runs/proof-gt-latest.json (+ proof-gt-* scorecards)  else the legacy 45-app cohort (readGate0Ceiling)
 *   ~/.cache/kovo/flywheel-scoreboard.json                  fpCount (replay.decoyFalsePositives)    (recall-feedback-flywheel)
 *   <gate state>/main-red.lock                              red main (default ~/.config/kovo)
 *   <state>/coord-backlog.jsonl                             backlog rows (default ~/.config/kovo)
 *
 *   node scripts/value-stream-dbr.mts [--input <snapshot.json>] [--json] [--write-live-md <path>]
 *                                      [--write-drum | --write-drum-file <path>]
 *
 * The flywheel board (writer: recall-feedback-flywheel.mts `Scoreboard`) carries no stage rates or stageEffort, so live
 * mode leaves those unmeasured / uniform; a board with any other schema tag is malformed (exit 1).
 * The Proof-GT cohort used (value-stream-dbr-cohort.mts) is always named: `proof_gt_cohort=` in the live Markdown,
 * `proofGtCohort` in `--json`, so the rep12 ceiling is never read as the stale 45-app one (or vice versa).
 * `--input` replaces every live source with one self-contained flat snapshot (deterministic tests/replays).
 * `--write-drum` atomically writes `{ version: 1, activeDrum, updatedAt }` (mode 0600) to the merge train's drum
 * state file (`<gate state>/value-stream-drum.json`, merge-train-drum.mts `drumStatePath`); `--write-drum-file`
 * writes it to an explicit path instead.
 * Exit 0 ok, 1 malformed input/IO failure, 2 usage.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { defaultBacklogPath, readBacklog } from './lib/coord-backlog.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { drumStatePath } from './lib/merge-train-drum.mts'
import { proofGtCohortLabel, readProofGtCohortCeiling } from './lib/value-stream-dbr-cohort.mts'
import type { ProofGtCohort } from './lib/value-stream-dbr-cohort.mts'
import { SCOREBOARD_SCHEMA, type Scoreboard } from './recall-feedback-flywheel.mts'
import {
  FLAT_RATE_FIELDS,
  FunnelInputError,
  computeValueStreamDbr,
  decodeCount,
  decodeFunnelSnapshotInput,
  decodeStageEffort,
  drumStateDoc,
} from './lib/value-stream-funnel.mts'
import type {
  FlatRateField,
  FunnelSnapshot,
  Measure,
  StageLeverageScore,
  ValueStreamDbr,
} from './lib/value-stream-funnel.mts'

/** Which Proof-GT cohort fed the ceiling (`input`: a `--input` snapshot), with its human label. */
interface CohortReport {
  readonly cohort: ProofGtCohort | 'input'
  readonly label: string
}

const FLYWHEEL_SCOREBOARD = join('.cache', 'kovo', 'flywheel-scoreboard.json')

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new FunnelInputError(`${path}: ${(err as Error).message}`)
  }
}

const maxCount = (a: Measure, b: Measure): Measure =>
  a.kind === 'unmeasured' ? b : b.kind === 'unmeasured' || a.value >= b.value ? a : b

/**
 * The FP count off the writer's real board (recall-feedback-flywheel.mts `Scoreboard`): its schema tag must match and
 * `replay.decoyFalsePositives` is required (fail closed); the board carries nothing else this view reads.
 */
function flywheelFpCount(raw: unknown, path: string, source: string): Measure {
  const board = raw as Partial<Record<keyof Scoreboard, unknown>> | null
  if (typeof board !== 'object' || board === null || Array.isArray(board))
    throw new FunnelInputError(`${path}: not a JSON object`)
  if (board.schema !== SCOREBOARD_SCHEMA)
    throw new FunnelInputError(
      `${path}: schema must be ${SCOREBOARD_SCHEMA} (got ${JSON.stringify(board.schema)})`,
    )
  const replay = board.replay
  if (typeof replay !== 'object' || replay === null || Array.isArray(replay))
    throw new FunnelInputError(`${path}: replay must be an object`)
  const fp = decodeCount(
    replay as Record<string, unknown>,
    'decoyFalsePositives',
    `${source} replay`,
  )
  if (fp.kind !== 'measured')
    throw new FunnelInputError(`${path}: replay.decoyFalsePositives is required`)
  return fp
}

/** The live snapshot from the host's local files (see header). */
function loadLiveSnapshot(env: NodeJS.ProcessEnv): {
  snap: FunnelSnapshot
  cohort: CohortReport
} {
  const home = env.HOME?.trim() || homedir()
  const ceiling = readProofGtCohortCeiling(env)
  const { gate0 } = ceiling
  if (gate0.kind === 'invalid')
    throw new FunnelInputError(`${gate0.source} (cohort ${ceiling.cohort}): ${gate0.reason}`)
  const gate0Src = `${gate0.kind === 'ok' ? gate0.source : 'proof-gt-latest.json (absent)'} [cohort=${ceiling.cohort}]`
  const proofGtCeiling: Measure =
    gate0.kind === 'ok' && gate0.totalFindings > 0
      ? { kind: 'measured', value: gate0.provable0fp / gate0.totalFindings, source: gate0Src }
      : { kind: 'unmeasured', source: gate0Src }
  const gate0Fp: Measure =
    gate0.kind === 'ok'
      ? { kind: 'measured', value: gate0.fpP0, source: gate0Src }
      : { kind: 'unmeasured', source: gate0Src }

  const boardPath = join(home, FLYWHEEL_SCOREBOARD)
  const boardSrc = existsSync(boardPath)
    ? 'flywheel-scoreboard.json'
    : 'flywheel-scoreboard.json (absent)'
  const boardFp: Measure = existsSync(boardPath)
    ? flywheelFpCount(readJson(boardPath), boardPath, boardSrc)
    : { kind: 'unmeasured', source: boardSrc }
  const noRates = `${boardSrc} (no stage rates)` // the writer's Scoreboard has none: unmeasured, never guessed
  const rates = Object.fromEntries(
    FLAT_RATE_FIELDS.map(k => [k, { kind: 'unmeasured', source: noRates }]),
  ) as Record<FlatRateField, Measure>

  const snap: FunnelSnapshot = {
    fpCount: maxCount(gate0Fp, boardFp),
    mainRed: existsSync(join(resolveKovoStatePath('gate', env), 'main-red.lock')),
    proofGtCeiling,
    ...rates,
    ...decodeStageEffort({}, boardSrc), // the board carries no stageEffort: uniform
    backlogItems: readBacklog(defaultBacklogPath(env)).map(i => ({
      id: i.id,
      track: i.track,
      priority: i.priority,
      status: i.status,
      files: i.files,
    })),
  }
  return { snap, cohort: { cohort: ceiling.cohort, label: proofGtCohortLabel(ceiling) } }
}

const pct = (m: Measure): string =>
  m.kind === 'measured' ? `${(100 * m.value).toFixed(1)}%` : 'unmeasured'
const lev = (l: StageLeverageScore): string =>
  l.kind === 'scored' ? l.value.toFixed(4) : l.kind === 'override' ? 'OVERRIDE' : 'unmeasured'

function drumReasonText(r: ValueStreamDbr['drumReason']): string {
  switch (r.kind) {
    case 'override':
      return `override:${r.cause}`
    case 'leverage':
      return `leverage:${r.value.toFixed(4)}`
    case 'unmeasured_funnel':
      return 'unmeasured_funnel'
  }
}

function renderLiveMd(
  dbr: ValueStreamDbr,
  snap: FunnelSnapshot,
  cohort: CohortReport,
  generatedAt: string,
): string {
  const recall =
    dbr.globalLiveRecall === null ? 'unmeasured' : `${(100 * dbr.globalLiveRecall).toFixed(2)}%`
  const L = [
    `<pino-facts>drum=${dbr.activeDrum} · reason=${drumReasonText(dbr.drumReason)} · buffer=${dbr.buffer.count} ` +
      `${dbr.buffer.status} · lane=${dbr.rope.mergeLaneHint} · global_live_recall=${recall} · ` +
      `proof_gt_cohort=${cohort.label} · effort=${snap.effortSource} · generated_at=${generatedAt}</pino-facts>`,
    '',
    `# Value-stream Drum-Buffer-Rope — ${generatedAt}`,
    '',
    '## Funnel Status',
    '',
    '| stage | rate | marginal leverage | drum | next pull action |',
    '|---|---|---|---|---|',
    ...dbr.stageLeverage.map(
      s =>
        `| ${s.stage} | ${pct(s.rate)} | ${lev(s.leverage)} | ${s.stage === dbr.activeDrum ? '**DRUM**' : ''} | ` +
        `${s.nextPullAction} |`,
    ),
    '',
    '## Buffer & Rope',
    '',
    `- buffer: ${dbr.buffer.count} ready lease-disjoint item(s) (${dbr.buffer.status})` +
      (dbr.buffer.readyItemIds.length ? `: ${dbr.buffer.readyItemIds.join(', ')}` : ''),
    `- priority tracks: ${dbr.rope.priorityTracks.join(', ')}`,
    `- deferred tracks: ${dbr.rope.deferredTracks.join(', ') || '-'}`,
    `- merge lane: ${dbr.rope.mergeLaneHint}`,
    `- Proof-GT cohort: ${cohort.label}`,
  ]
  return `${L.join('\n')}\n`
}

/** tmp + rename: a reader never sees a torn file. `mode` (when given) is set on the tmp file before the rename. */
function atomicWrite(path: string, text: string, mode?: number): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}`
  try {
    writeFileSync(tmp, text, mode === undefined ? undefined : { mode })
    if (mode !== undefined) chmodSync(tmp, mode) // a stale tmp keeps its old mode: set it explicitly
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

function main(argv: string[]): number {
  let values: {
    input?: string
    json?: boolean
    'write-live-md'?: string
    'write-drum'?: boolean
    'write-drum-file'?: string
  }
  try {
    ;({ values } = parseArgs({
      args: argv,
      options: {
        input: { type: 'string' },
        json: { type: 'boolean' },
        'write-live-md': { type: 'string' },
        'write-drum': { type: 'boolean' },
        'write-drum-file': { type: 'string' },
      },
      strict: true,
      allowPositionals: false,
    }))
  } catch (err) {
    process.stderr.write(`value-stream-dbr: ${(err as Error).message}\n`)
    return 2
  }
  if (values['write-drum'] && values['write-drum-file'] !== undefined) {
    process.stderr.write(
      'value-stream-dbr: --write-drum and --write-drum-file are mutually exclusive\n',
    )
    return 2
  }
  const drumPath =
    values['write-drum-file'] !== undefined
      ? resolve(values['write-drum-file'])
      : values['write-drum']
        ? drumStatePath(process.env)
        : null
  let snap: FunnelSnapshot
  let cohort: CohortReport
  try {
    ;({ snap, cohort } =
      values.input !== undefined
        ? {
            snap: decodeFunnelSnapshotInput(readJson(resolve(values.input)), values.input),
            cohort: { cohort: 'input', label: `input ${values.input}` },
          }
        : loadLiveSnapshot(process.env))
  } catch (err) {
    process.stderr.write(`value-stream-dbr: ${(err as Error).message}\n`)
    return 1
  }
  const dbr = computeValueStreamDbr(snap)
  const generatedAt = new Date().toISOString()
  try {
    if (values['write-live-md'] !== undefined)
      atomicWrite(resolve(values['write-live-md']), renderLiveMd(dbr, snap, cohort, generatedAt))
    if (drumPath !== null)
      atomicWrite(drumPath, `${JSON.stringify(drumStateDoc(dbr, generatedAt), null, 2)}\n`, 0o600)
  } catch (err) {
    process.stderr.write(`value-stream-dbr: ${(err as Error).message}\n`)
    return 1
  }
  if (values.json)
    process.stdout.write(`${JSON.stringify({ ...dbr, proofGtCohort: cohort }, null, 2)}\n`)
  else process.stdout.write(renderLiveMd(dbr, snap, cohort, generatedAt))
  return 0
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
