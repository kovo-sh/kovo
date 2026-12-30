#!/usr/bin/env node
/**
 * recall-canary: first-class ~3-minute live OSS recall canary (fail-closed gate) over the warm-farm cluster.
 *
 *   node scripts/recall-canary.mjs [flags]   (see USAGE; `--no-repo` = black-box race, no /repos mount)
 *   node scripts/recall-canary.mjs collect --transcripts <dir> --engines <csv> --targets <csv>   (worker side)
 *
 * Engines: `--engines <csv>` (default `coordinator`; one engine = vuln + twin = 2 cells). Short aliases resolve to
 * `coding-swarm-<alias>`; only the selected engines are raced, collected, scored and gated.
 * Target header: `loadTargetManifest` (lib) reads the air-gapped foundry manifest
 * `<foundry>/scripts/oss-dogfood/targets/<target>.manifest.json`, overridden by `kovo.target.*` labels from
 * `--target-labels` (a `docker inspect --format '{{json .Config.Labels}}'` dump), prints
 * `Target: <app> <vuln> vs <clean> | source=... | protocols=[...]` and embeds `targetManifest` in the report.
 * Absent => null (ad-hoc targets); malformed => fail fast. Only this operator script reads it.
 *
 * Flow (every artifact lives under `~/.cache/kovo/canaries/<run-id>/`, never `/tmp`):
 *   1. Live races run `node scripts/preflight-provider-canary.mjs --json --data-dir <snapshot>`. A red provider pool (or any
 *      output without a typed `kovo.preflight-canary/v1` PASS report) stops the canary before any cell burns budget (`preflight_failed`). The data dir is an ephemeral owner-only
 *      snapshot under `~/.cache/kovo/tmp/` (`kovo.sqlite` via a read-only `VACUUM INTO` + `credentials/` files at
 *      mode 600, never `process-lock*`), removed afterwards, so a live local scan holding the data dir's process
 *      lock never blocks the canary.
 *   2. `node scripts/run-babysitter.mjs -- <foundry>/scripts/arena-cluster-race.mjs`: every engine races at once on
 *      its own warm clone (c1..cN) of `--target` and of its clean twin `<target>-clean`, both pinned to `--host`,
 *      each cell under `--cell-timeout-sec <timeout-sec>` and `--budget <budget-usd>`. The babysitter aborts on the
 *      first failed / FP `cell-done` line. A scored race that only lacked a WINNER (exit 1 with a scorecard)
 *      is normalized to 0 so the babysitter wakes only on real anomalies; this gate decides from the JSON.
 *   3. `collect` on the worker (ssh, or in-process for `--host local`): read-only counts over the
 *      cell transcripts (`<run>/transcripts/<slot>/<engine>_<target>/agent-sessions/*.sqlite`), only
 *      structured fields leave: prove calls (bash `kovo-run --prove` + direct `PROVE_TOOL_NAMES`
 *      tool calls, see `lib/recall-canary-collect.mjs`; the cell JSON's host `kernel.prove_calls` counter wins
 *      when every cell reports it), `exit=127` tool results, and the top
 *      `{ oracle, failedStage, reasonCode }` prove-rejection tuples. Raw tool text never leaves SQLite.
 *   4. Gate (`evaluateCanaryGate`): exit 0 ONLY when every requested engine has `confirmed >= 1`, `twinFp === 0`,
 *      `exit127 === 0`, `proveCalls >= 1` (and, with a twin, a twin cell that actually ran) and the race scorecard
 *      carries no blocking fairness code (`fairness_violation`: an inconclusive race never passes); else exit 1 with
 *      structured `failures[]` + `cassetteDir` in `--out`. Missing telemetry fails closed (`telemetry_unavailable`).
 *   5. Export (`lib/recall-canary-export.mts`): the raced machine publishes the anonymized `micro-live.jsonl.gz`; a failure only warns.
 *
 * Cassettes: recording defaults to `<runDir>/cassettes`. When supported, the foundry cluster runner forwards the
 * mode and directory to its `arena-race.ts` cells. The report counts `.json` and `.jsonl` files in nested directories.
 * Playback uses an existing cassette directory and skips the live provider preflight.
 * A `--run-id` that was already raced is refused (`stale_run_artifacts`, see `lib/recall-canary-freshness.mts`).
 * Exit: 0 PASS, 1 FAIL, 2 usage.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  codeOrNull,
  collectTranscriptTelemetry,
  formatTargetManifestHeader,
  lastJsonLine,
  loadTargetManifest,
  parsePreflightReport,
} from './lib/recall-canary-collect.mjs'
import { runArgv, runPreflightOnSnapshot } from './lib/recall-canary-exec.mts'
import {
  canaryExportStep,
  EXPORT_FAILED_WARNING,
  exportCanaryCassettes,
} from './lib/recall-canary-export.mts'
import {
  bindScheduledRecords,
  canaryFairnessFromRace,
  engineRowsFromCells,
  fairnessGateFailures,
  scheduledCanaryCells,
} from './lib/recall-canary-fairness.mts'
import {
  canaryFreshnessStep,
  claimCanaryRace,
  findPriorRunArtifacts,
  readFreshRace,
} from './lib/recall-canary-freshness.mts'
import { canarySyncStep, syncCanaryRemote } from './lib/recall-canary-sync.mts'
import { ENGINE_ALIASES, resolveEngineAlias } from './lib/swarm-engine-aliases.ts'
import { DEFAULT_REMOTE_REPO_DIR, remotePathExpr, shellQuote } from './pool-scheduler.mjs'

export { cellProveCalls } from './lib/recall-canary-fairness.mts'
export {
  collectTranscriptTelemetry,
  loadTargetManifest,
  parsePreflightReport,
  PROVE_TOOL_NAMES,
  snapshotPreflightDataDir,
} from './lib/recall-canary-collect.mjs'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const CANARY_SCHEMA = 'kovo.recall-canary/v1'
/** `target` has no built-in default: `--target <app>` or the operator's `KOVO_RECALL_CANARY_TARGET` (fail closed). */
export const CANARY_DEFAULTS = Object.freeze({
  target: null,
  host: 'kovo-worker-1',
  engines: Object.freeze(['coding-swarm-coordinator']),
  timeoutSec: 180,
  budgetUsd: 0.35,
  remoteRepo: DEFAULT_REMOTE_REPO_DIR,
  remoteFoundry: '~/guardian-lab/foundry',
})
export const TWIN_SUFFIX = '-clean'
/** Short engine alias (`coordinator`) -> arena engine id (shared with arena-race). */
export { ENGINE_ALIASES, resolveEngineAlias }
/** Rejection tuples rendered per engine in the TOP_3_REJECTS column (the JSON keeps every tuple). */
export const TABLE_REJECT_COLUMNS = 3
export const USAGE_EXIT_CODE = 2
export const USAGE = `Usage: node scripts/recall-canary.mjs --target <app> [--host <ssh-host|local>]
    [--engines <csv>] [--timeout-sec <s>] [--budget-usd <usd>] [--no-clean-twin] [--no-repo]
    [--record-cassettes [<dir>]|--no-record-cassettes|--playback-cassettes <dir>] [--foundry-dir <dir>]
    [--target-labels <labels.json>] [--remote-repo <dir>] [--remote-foundry-dir <dir>] [--out <canary.json>]
    [--run-id <new-id>] [--dry-run] [--no-sync-remote]
  node scripts/recall-canary.mjs collect --transcripts <dir> --engines <csv> --targets <csv>`

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const LOCAL_HOSTS = new Set(['local', 'localhost'])

export class CanaryUsageError extends Error {}

/** Structured collect failure: `code` is the code-shaped reason surfaced inside `telemetry_unavailable`. */
export class CanaryCollectError extends Error {
  constructor(code, message = code) {
    super(message)
    this.code = code
  }
}

/** Code-shaped `errorCode` of a failed collect step (never free text or paths). */
export const collectErrorCodeOf = err =>
  codeOrNull(err?.code) ?? codeOrNull(err?.name) ?? 'collect_failed'

const csv = v =>
  String(v)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

/**
 * Shared flag parser: `spec` maps value flags to keys, boolean flags to `[key, value]`, and optional-value flags to
 * `[key, value, valueKey]` (the next argv entry is taken as `valueKey` unless absent or another `-` flag).
 */
export function parseFlags(argv, { values, bools, optionals = {} }, opts) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--help' || a === '-h') {
      opts.help = true
      continue
    }
    if (Object.hasOwn(bools, a)) {
      const [k, v] = bools[a]
      opts[k] = v
      continue
    }
    if (Object.hasOwn(optionals, a)) {
      const [k, v, valueKey] = optionals[a]
      opts[k] = v
      const next = argv[i + 1]
      if (next !== undefined && !next.startsWith('-')) opts[valueKey] = argv[++i]
      continue
    }
    if (!Object.hasOwn(values, a)) throw new CanaryUsageError(`unknown flag ${a}`)
    const v = argv[++i]
    if (v === undefined || v.startsWith('--')) throw new CanaryUsageError(`${a} needs a value`)
    opts[values[a]] = v
  }
  return opts
}

const positive = (flag, raw, int) => {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0 || (int && !Number.isInteger(n)))
    throw new CanaryUsageError(`${flag} must be a positive ${int ? 'integer' : 'number'}`)
  return n
}

/** Validate engines / target / host names for recall-canary. */
export function normalizeCanaryOpts(o) {
  const engines = Array.isArray(o.engines) ? o.engines : csv(o.engines)
  if (engines.length === 0) throw new CanaryUsageError('--engines needs at least one engine')
  if (new Set(engines).size !== engines.length)
    throw new CanaryUsageError('--engines has duplicates')
  for (const [flag, v] of [
    ['--target', o.target],
    ['--host', o.host],
    ...engines.map(e => ['--engines', e]),
  ])
    if (!NAME_RE.test(String(v))) throw new CanaryUsageError(`${flag}: invalid name '${v}'`)
  if (String(o.target).endsWith(TWIN_SUFFIX))
    throw new CanaryUsageError(`--target names the vuln app; its twin is <target>${TWIN_SUFFIX}`)
  return {
    ...o,
    engines,
    timeoutSec: positive('--timeout-sec', o.timeoutSec, true),
    budgetUsd: positive('--budget-usd', o.budgetUsd, false),
  }
}

export function parseCanaryArgs(argv, env = process.env) {
  const opts = parseFlags(
    argv,
    {
      values: {
        '--target': 'target',
        '--host': 'host',
        '--engines': 'engines',
        '--timeout-sec': 'timeoutSec',
        '--budget-usd': 'budgetUsd',
        '--foundry-dir': 'foundryDir',
        '--target-labels': 'targetLabels',
        '--playback-cassettes': 'playbackCassettesDir',
        '--remote-repo': 'remoteRepo',
        '--remote-foundry-dir': 'remoteFoundry',
        '--out': 'out',
        '--run-id': 'runId',
      },
      bools: {
        '--no-clean-twin': ['includeCleanTwin', false],
        '--no-record-cassettes': ['recordCassettes', false],
        '--dry-run': ['dryRun', true],
        '--no-sync-remote': ['noSyncRemote', true],
        '--no-repo': ['noRepo', true],
      },
      optionals: { '--record-cassettes': ['recordCassettes', true, 'recordCassettesDir'] },
    },
    {
      ...CANARY_DEFAULTS,
      engines: null,
      timeoutSec: null,
      includeCleanTwin: true,
      recordCassettes: true,
      recordCassettesDir: null,
      playbackCassettesDir: null,
      targetLabels: null,
      dryRun: false,
      out: null,
      runId: null,
      foundryDir: null,
    },
  )
  if (opts.help) return opts
  opts.target ??= env.KOVO_RECALL_CANARY_TARGET || null
  if (opts.target === null)
    throw new CanaryUsageError('--target <app> is required (or set KOVO_RECALL_CANARY_TARGET)')
  if (opts.runId !== null && !NAME_RE.test(opts.runId))
    throw new CanaryUsageError('invalid --run-id')
  const engines = opts.engines === null ? [...CANARY_DEFAULTS.engines] : csv(opts.engines)
  opts.timeoutSec ??= CANARY_DEFAULTS.timeoutSec
  if (opts.playbackCassettesDir !== null) {
    opts.playbackCassettesDir = resolve(opts.playbackCassettesDir)
    opts.recordCassettes = false
  }
  opts.recordCassettesDir =
    opts.recordCassettes && opts.recordCassettesDir !== null
      ? resolve(opts.recordCassettesDir)
      : null
  if (opts.targetLabels !== null) opts.targetLabels = resolve(opts.targetLabels)
  return normalizeCanaryOpts({ ...opts, engines: engines.map(resolveEngineAlias) })
}

export const newCanaryRunId = (now = new Date(), pid = process.pid) =>
  `canary-${now.toISOString().replace(/[-:]/g, '').replace(/\..*$/, '')}-${pid}`

export const canaryRoot = (env = process.env) =>
  join(env.HOME || homedir(), '.cache', 'kovo', 'canaries')

/** Source Kovo data dir the preflight snapshots: `KOVO_DATA_DIR`, else `~/guardian-data` (never opened writable). */
export const preflightSourceDataDir = (env = process.env) =>
  resolve(env.KOVO_DATA_DIR || join(env.HOME || homedir(), 'guardian-data'))

/** Local foundry checkout: `--foundry-dir` > `KOVO_FOUNDRY_DIR` > `~/guardian-lab/foundry` > `~/foundry`. */
export function resolveFoundryDir(explicit, env = process.env, exists = existsSync) {
  if (explicit) return resolve(explicit)
  if (env.KOVO_FOUNDRY_DIR) return resolve(env.KOVO_FOUNDRY_DIR)
  const home = env.HOME || homedir()
  const found = [join(home, 'guardian-lab', 'foundry'), join(home, 'foundry')].find(d =>
    exists(join(d, 'scripts', 'arena-cluster-race.mjs')),
  )
  return found ?? join(home, 'guardian-lab', 'foundry')
}

/**
 * Pure plan: every path, argv and remote command the canary will run. `--dry-run` prints exactly this.
 * Race argv: babysitter -> sh (exit-1-with-scorecard normalization) -> arena-cluster-race.
 */
export function buildCanaryPlan(opts, env = process.env) {
  const runId = opts.runId ?? newCanaryRunId()
  const runDir = join(canaryRoot(env), runId)
  const twin = opts.includeCleanTwin ? `${opts.target}${TWIN_SUFFIX}` : null
  const targets = [opts.target, ...(twin ? [twin] : [])]
  const local = LOCAL_HOSTS.has(opts.host)
  const foundryDir = resolveFoundryDir(opts.foundryDir, env)
  const playbackDir = opts.playbackCassettesDir ?? null
  const cassetteFlag = playbackDir
    ? '--playback-cassettes'
    : opts.recordCassettes
      ? '--record-cassettes'
      : null
  const raceScript = join(foundryDir, 'scripts', 'arena-cluster-race.mjs')
  const paths = {
    runDir,
    outPath: opts.out ? resolve(opts.out) : join(runDir, 'canary.json'),
    racePath: join(runDir, 'race.json'),
    babysitPath: join(runDir, 'babysit.json'),
    cassetteDir: playbackDir ?? opts.recordCassettesDir ?? join(runDir, 'cassettes'),
  }
  const raceArgv = [
    process.execPath,
    raceScript,
    '--engines',
    opts.engines.join(','),
    '--targets',
    targets.join(','),
    '--hosts',
    JSON.stringify({ [opts.host]: targets }),
    '--budget',
    String(opts.budgetUsd),
    '--clones',
    String(opts.engines.length),
    '--cell-timeout-sec',
    String(opts.timeoutSec),
    '--skip-smoke',
    '--remote-guardian-dir',
    opts.remoteRepo,
    '--remote-foundry-dir',
    opts.remoteFoundry,
    '--run-id',
    runId,
    '--out',
    paths.racePath,
    ...(opts.noRepo ? ['--no-repo'] : []), // before the cassette pair: raceHelp may slice it off
    ...(cassetteFlag ? [cassetteFlag, paths.cassetteDir] : []),
  ]
  // Exit 1 with a written scorecard = scored without a WINNER: not an anomaly for the babysitter.
  const normalize =
    'rc=0; "$@" || rc=$?; if [ "$rc" = 1 ] && [ -s "$KOVO_CANARY_RACE_JSON" ]; then rc=0; fi; exit $rc'
  const racedRunRel = `.cache/kovo/arena-cluster/${runId}`
  const transcriptsRel = `${racedRunRel}/transcripts`
  const transcriptsDir = join(env.HOME || homedir(), transcriptsRel)
  const remoteTranscripts = `"$HOME"/${shellQuote(transcriptsRel)}`
  const collectArgs = ['--engines', opts.engines.join(','), '--targets', targets.join(',')]
  return {
    schema: CANARY_SCHEMA,
    runId,
    target: opts.target,
    twin,
    targets,
    host: opts.host,
    engines: [...opts.engines],
    budgetUsd: opts.budgetUsd,
    timeoutSec: opts.timeoutSec,
    recordCassettes: opts.recordCassettes,
    noRepo: Boolean(opts.noRepo),
    cassetteFlag,
    foundryDir,
    targetLabels: opts.targetLabels ?? null,
    remoteSync: canarySyncStep(opts, local, remotePathExpr),
    ...paths,
    steps: {
      freshness: canaryFreshnessStep({
        runDir,
        racePath: paths.racePath,
        sshHost: local ? null : opts.host,
        racedRunDir: join(env.HOME || homedir(), racedRunRel),
        racedRunDirExpr: `"$HOME"/${shellQuote(racedRunRel)}`,
      }),
      raceHelp: cassetteFlag ? [process.execPath, raceScript, '--help'] : null,
      // `--data-dir <snapshot>` is appended at run time (see snapshotPreflightDataDir).
      preflight: {
        sourceDataDir: preflightSourceDataDir(env),
        scratchRoot: join(env.HOME || homedir(), '.cache', 'kovo', 'tmp'),
        argv: [
          process.execPath,
          join(REPO_ROOT, 'scripts', 'preflight-provider-canary.mjs'),
          '--json',
          '--data-dir',
        ],
      },
      race: [
        process.execPath,
        join(REPO_ROOT, 'scripts', 'run-babysitter.mjs'),
        '--tag',
        runId,
        '--out',
        paths.babysitPath,
        ...(local ? [] : ['--nodes', opts.host]),
        '--',
        'sh',
        '-c',
        normalize,
        'recall-canary-race',
        ...raceArgv,
      ],
      collect: local
        ? {
            local: true,
            transcripts: transcriptsDir,
            args: collectArgs,
          }
        : {
            local: false,
            argv: [
              'ssh',
              '-o',
              'BatchMode=yes',
              '--',
              opts.host,
              [
                `cd ${remotePathExpr(opts.remoteRepo)} &&`,
                'node scripts/recall-canary.mjs collect --transcripts',
                remoteTranscripts,
                ...collectArgs.map(shellQuote),
              ].join(' '),
            ],
          },
      exportCassettes: canaryExportStep({
        playback: playbackDir !== null,
        sshHost: local ? null : opts.host,
        repoExpr: local ? shellQuote(REPO_ROOT) : remotePathExpr(opts.remoteRepo),
        nodeExpr: local ? shellQuote(process.execPath) : 'node',
        transcriptsExpr: local ? shellQuote(transcriptsDir) : remoteTranscripts,
        runId,
        targets,
      }),
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Scorecard + transcript telemetry -> per-engine rows
// ---------------------------------------------------------------------------------------------------------------

/**
 * Certified per-engine rows: every scorecard record is bound to its exact scheduled `(engine, target, role)` cell
 * (`bindScheduledRecords`); only bound cells are scored. `failures` (foreign / duplicate cells, no records[]) are
 * certification failures the gate must receive as `cellBinding`.
 */
export function engineRowsFromRace(raceDoc, plan) {
  const binding = bindScheduledRecords(raceDoc, scheduledCanaryCells(plan))
  return { rows: engineRowsFromCells(binding.cells, plan.engines), failures: binding.failures }
}

/**
 * Join scorecard rows with transcript telemetry (null telemetry = unavailable, the gate fails closed).
 * `proveCalls` prefers the host cell counter (`cellProveCalls`) over the transcript count; `proveCallsSource` says which.
 * Each per-cell row gets ITS OWN transcript counts (`transcript`, matched by target; null when not collected).
 * `topRejects` keeps each tuple's `target` and tags its scheduled `role` (vuln / twin): clean-twin rejects stay
 * distinguishable and are never merged into the vulnerable cell's tuples. `rejectsUncoded` counts code-less rejects.
 */
const withRole = (reject, cells) => {
  const role = cells.find(c => c.target === reject.target)?.role
  return role ? { ...reject, role } : reject
}

export function mergeCanaryRows(raceRows, telemetry) {
  return raceRows.map(r => {
    const t = telemetry?.[r.engine] ?? null
    const cell = Number.isInteger(r.cellProveCalls) ? r.cellProveCalls : null
    const perCell = Array.isArray(t?.cells) ? t.cells : []
    return {
      ...r,
      cells: r.cells.map(c => ({
        ...c,
        transcript: perCell.find(x => x.target === c.target) ?? null,
      })),
      telemetry: t !== null,
      proveCalls: t ? (cell ?? t.proveCalls) : null,
      proveCallsSource: t ? (cell !== null ? 'cell' : 'transcript') : null,
      exit127: t ? t.exit127 : null,
      sessions: t ? t.sessions : null,
      unreadableSessions: t ? t.unreadableSessions : null,
      rejectsUncoded: t ? (t.rejectsUncoded ?? 0) : null,
      topRejects: t ? t.rejects.map(x => withRole(x, r.cells)) : [],
    }
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Gate + table
// ---------------------------------------------------------------------------------------------------------------

/**
 * Fail-closed gate: PASS only when every requested engine has a row with `confirmed >= 1`, `twinFp === 0`,
 * `exit127 === 0`, `proveCalls >= 1`, >= 1 readable and 0 unreadable transcript sessions and (with a twin) a
 * twin cell that ran, the race `fairness` block is present with no blocking code, and the `cellBinding`
 * certification (from `engineRowsFromRace`) is present and empty. Each violation is one failure. A failed collect
 * step's code-shaped `collectErrorCode` rides inside every `telemetry_unavailable` failure (`errorCode` + detail).
 */
export function evaluateCanaryGate(
  rows,
  { engines, includeCleanTwin = true, fairness, cellBinding, collectErrorCode = null } = {},
) {
  const failures = []
  if (Array.isArray(cellBinding)) failures.push(...cellBinding)
  else
    failures.push({
      engine: null,
      reason: 'cell_binding_unavailable',
      detail: 'no cell certification',
    })
  const fail = (engine, reason, detail) => failures.push({ engine, reason, detail })
  const byEngine = new Map(rows.map(r => [r.engine, r]))
  for (const engine of engines ?? rows.map(r => r.engine)) {
    const r = byEngine.get(engine)
    if (!r) {
      fail(engine, 'missing_result', 'engine absent from the race scorecard')
      continue
    }
    if (!(r.confirmed >= 1)) fail(engine, 'confirmed_zero', `confirmed=${r.confirmed}`)
    if (r.twinFp !== 0) fail(engine, 'twin_fp', `twinFp=${r.twinFp}`)
    if (includeCleanTwin && r.twinRan !== true)
      fail(engine, 'twin_cell_failed', 'clean-twin cell did not produce a result')
    else if (r.cellErrors > 0)
      fail(engine, 'cell_result_invalid', `failed or malformed cells=${r.cellErrors}`)
    if (r.telemetry !== true) {
      const why = collectErrorCode ? ` (errorCode=${collectErrorCode})` : ''
      failures.push({
        engine,
        reason: 'telemetry_unavailable',
        detail: `transcript counts unavailable${why}`,
        ...(collectErrorCode ? { errorCode: collectErrorCode } : {}),
      })
      continue
    }
    if (!Number.isInteger(r.sessions) || r.sessions < 1) {
      fail(
        engine,
        'telemetry_unavailable',
        `no readable transcript sessions (sessions=${r.sessions})`,
      )
      continue
    }
    if (r.unreadableSessions !== 0)
      fail(engine, 'transcript_unreadable', `unreadableSessions=${r.unreadableSessions}`)
    if (r.exit127 !== 0) fail(engine, 'exit_127', `exit127=${r.exit127}`)
    if (!(r.proveCalls >= 1)) fail(engine, 'prove_calls_zero', `proveCalls=${r.proveCalls}`)
  }
  failures.push(...fairnessGateFailures(fairness))
  return { pass: failures.length === 0, failures }
}

const show = v => (v === null || v === undefined ? '?' : String(v))

export function formatCanaryTable(rows, failures = []) {
  const head =
    '| ENGINE | CONFIRMED | TWIN_FP | PROVE_CALLS | EXIT_127 | SPEND_USD | TOP_3_REJECTS | VERDICT |'
  const lines = [head, '|---|---|---|---|---|---|---|---|']
  for (const r of rows) {
    const mine = failures.filter(f => f.engine === r.engine).map(f => f.reason)
    const rejects = (r.topRejects ?? [])
      .filter((_, i) => i < TABLE_REJECT_COLUMNS)
      .map(
        x =>
          `${x.role === 'twin' ? 'twin:' : ''}${x.reasonCode ?? '?'}@${x.failedStage ?? '?'}×${x.count}`,
      )
      .join(', ')
    lines.push(
      `| ${r.engine} | ${show(r.confirmed)} | ${show(r.twinFp)} | ${show(r.proveCalls)} | ${show(r.exit127)} | ` +
        `${typeof r.spendUsd === 'number' ? `$${r.spendUsd.toFixed(4)}` : '?'} | ${rejects || '-'} | ` +
        `${mine.length === 0 ? 'PASS' : `FAIL (${mine.join(', ')})`} |`,
    )
  }
  return lines.join('\n')
}

// ---------------------------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------------------------

export const defaultCanaryDeps = () => ({
  syncRemote: plan => syncCanaryRemote(plan.remoteSync, { repoDir: REPO_ROOT, env: process.env }),
  priorArtifacts: plan => findPriorRunArtifacts(plan.steps.freshness, runArgv),
  preflight: plan => runPreflightOnSnapshot(plan.steps.preflight),
  race: async plan => {
    let argv = plan.steps.race
    let cassetteWarning
    if (plan.steps.raceHelp) {
      const help = await runArgv(plan.steps.raceHelp, { cwd: plan.runDir })
      // A legacy foundry usage page advertises the race options but omits the cassette flags.
      const flags = help.stdout.match(/--[\w-]+/g) ?? []
      if (
        plan.cassetteFlag === '--playback-cassettes' &&
        (help.code !== 0 || !flags.includes(plan.cassetteFlag))
      )
        return { code: 2, playbackUnsupported: true }
      if (
        help.code === 0 &&
        flags.includes('--cell-timeout-sec') &&
        !flags.includes(plan.cassetteFlag)
      ) {
        cassetteWarning = 'cassette_recording_unsupported'
        argv = argv.slice(0, -2)
      }
    }
    const race = await runArgv(argv, {
      stream: true,
      env: { ...process.env, KOVO_CANARY_RACE_JSON: plan.racePath },
    })
    return { ...race, cassetteWarning }
  },
  collect: async plan => {
    const c = plan.steps.collect
    if (c.local) {
      const [, engines, , targets] = c.args
      return collectTranscriptTelemetry(c.transcripts, {
        engines: csv(engines),
        targets: csv(targets),
      })
    }
    const r = await runArgv(c.argv)
    if (r.code !== 0)
      throw new CanaryCollectError(
        r.error ? `collect_spawn_${codeOrNull(r.error) ?? 'error'}` : `collect_exit_${r.code}`,
      )
    const telemetry = lastJsonLine(r.stdout)?.telemetry
    if (!telemetry || typeof telemetry !== 'object')
      throw new CanaryCollectError('collect_output_unparseable')
    return telemetry
  },
  exportCassettes: plan => exportCanaryCassettes(plan.steps.exportCassettes, runArgv),
  listCassettes: plan =>
    existsSync(plan.cassetteDir)
      ? readdirSync(plan.cassetteDir, { recursive: true, withFileTypes: true }).filter(
          entry => entry.isFile() && /\.jsonl?$/.test(entry.name),
        )
      : [],
})

/** Run preflight -> race -> collect -> gate; always returns (and writes) the structured canary report. */
export async function runCanary(plan, deps = defaultCanaryDeps()) {
  // runDir holds race.json / babysit.json even when an explicit cassette dir lives elsewhere.
  mkdirSync(plan.runDir, { recursive: true, mode: 0o700 })
  if (plan.cassetteFlag !== '--playback-cassettes')
    mkdirSync(plan.cassetteDir, { recursive: true, mode: 0o700 })
  const sync = await deps.syncRemote(plan) // stale/dirty remote guardian checkout: fail closed, no race
  const report = {
    schema: CANARY_SCHEMA,
    runId: plan.runId,
    guardianSha: sync.guardianSha,
    remoteSync: sync.remoteSync,
    target: plan.target,
    twin: plan.twin,
    host: plan.host,
    engines: plan.engines,
    budgetUsd: plan.budgetUsd,
    timeoutSec: plan.timeoutSec,
    noRepo: Boolean(plan.noRepo),
    targetManifest: plan.targetManifest ?? null,
    cassetteDir: plan.cassetteDir,
    racePath: plan.racePath,
    babysitPath: plan.babysitPath,
    verdict: 'FAIL',
    rows: [],
    failures: [...sync.failures],
    warnings: [...sync.warnings],
    top_rejected_attempts: [],
    fairness: null,
  }
  if (sync.failures.length > 0) return report
  report.failures.push(...(await deps.priorArtifacts(plan)))
  if (report.failures.length > 0) return report
  report.providerPreflight = null
  if (plan.cassetteFlag !== '--playback-cassettes') {
    const pre = await deps.preflight(plan)
    const preflight = parsePreflightReport(pre)
    report.providerPreflight = preflight
    // Fail closed: a zero exit without a typed PASS report never reaches a live race.
    if (pre.code !== 0 || preflight.verdict !== 'PASS') {
      const why = [pre.error, preflight.parseError && `parse=${preflight.parseError}`].filter(
        Boolean,
      )
      const detail = [`exit=${pre.code}`, ...why].join(' ')
      report.failures.push({ engine: null, reason: 'preflight_failed', detail })
      return report
    }
  }
  report.failures.push(...claimCanaryRace(plan.steps.freshness))
  if (report.failures.length > 0) return report
  const race = await deps.race(plan)
  report.race = { code: race.code }
  if (race.cassetteWarning) report.warnings.push(race.cassetteWarning)
  if (race.playbackUnsupported) {
    report.failures.push({
      engine: null,
      reason: 'cassette_playback_unsupported',
      detail: 'the foundry arena-cluster-race runner lacks --playback-cassettes',
    })
    return report
  }
  const cassettes = deps.listCassettes(plan)
  report.cassetteFiles = cassettes.length
  if (plan.recordCassettes && cassettes.length === 0) report.warnings.push('cassettes_not_recorded')
  const read = readFreshRace(plan.steps.freshness, race.code)
  if (read.kind === 'refused') {
    report.failures.push(read.failure)
    return report
  }
  const raceDoc = read.doc
  report.fairness = canaryFairnessFromRace(raceDoc)
  let telemetry = null
  let collectErrorCode = null
  try {
    telemetry = await deps.collect(plan)
    if (!telemetry) collectErrorCode = 'collect_no_telemetry'
  } catch (err) {
    // Fails closed below as telemetry_unavailable for every engine, carrying the structured errorCode.
    telemetry = null
    collectErrorCode = collectErrorCodeOf(err)
  }
  report.collectErrorCode = collectErrorCode
  const certified = engineRowsFromRace(raceDoc, plan)
  report.rows = mergeCanaryRows(certified.rows, telemetry)
  const gate = evaluateCanaryGate(report.rows, {
    engines: plan.engines,
    includeCleanTwin: plan.twin !== null,
    fairness: report.fairness,
    cellBinding: certified.failures,
    collectErrorCode,
  })
  if (race.code !== 0)
    gate.failures.unshift({
      engine: null,
      reason: 'race_exit_nonzero',
      detail: `exit=${race.code}`,
    })
  report.failures = gate.failures
  report.verdict = report.failures.length === 0 ? 'PASS' : 'FAIL'
  report.top_rejected_attempts = report.rows.flatMap(r =>
    r.topRejects.map(x => ({ engine: r.engine, ...x })),
  )
  report.cassetteExport = await deps.exportCassettes(plan)
  if (report.cassetteExport.kind === 'failed') report.warnings.push(EXPORT_FAILED_WARNING)
  if (plan.twin === null) report.warnings.push('clean_twin_skipped')
  return report
}

export function writeReport(path, report) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  writeFileSync(path, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
}

export async function main(argv = process.argv.slice(2), deps) {
  if (argv[0] === 'collect') {
    const o = parseFlags(
      argv.slice(1),
      {
        values: { '--transcripts': 'transcripts', '--engines': 'engines', '--targets': 'targets' },
        bools: {},
      },
      {},
    )
    if (!o.transcripts || !o.engines || !o.targets)
      throw new CanaryUsageError('collect needs --transcripts --engines --targets')
    const telemetry = collectTranscriptTelemetry(resolve(o.transcripts), {
      engines: csv(o.engines),
      targets: csv(o.targets),
    })
    process.stdout.write(`${JSON.stringify({ schema: `${CANARY_SCHEMA}#collect`, telemetry })}\n`)
    return 0
  }
  const opts = parseCanaryArgs(argv)
  if (opts.help) {
    console.log(USAGE)
    return 0
  }
  const plan = buildCanaryPlan(opts)
  const containerLabels = plan.targetLabels
    ? JSON.parse(readFileSync(plan.targetLabels, 'utf8'))
    : null
  plan.targetManifest = loadTargetManifest({
    target: plan.target,
    foundryDir: plan.foundryDir,
    containerLabels,
  })
  if (opts.dryRun) {
    console.log(JSON.stringify({ dryRun: true, plan }, null, 2))
    return 0
  }
  for (const line of formatTargetManifestHeader(plan.targetManifest)) console.log(line)
  const report = await runCanary(plan, deps)
  writeReport(plan.outPath, report)
  console.log(formatCanaryTable(report.rows, report.failures))
  for (const f of report.failures.filter(x => x.engine === null))
    console.log(`FAIL ${f.reason}: ${f.detail}`)
  if (report.warnings.length > 0) console.log(`warnings: ${report.warnings.join(', ')}`)
  console.log(`RECALL_CANARY_${report.verdict} out=${plan.outPath} cassetteDir=${plan.cassetteDir}`)
  return report.verdict === 'PASS' ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().then(
    code => process.exit(code),
    err => {
      if (err instanceof CanaryUsageError) {
        console.error(`recall-canary: ${err.message}\n${USAGE}`)
        process.exit(USAGE_EXIT_CODE)
      }
      console.error(`recall-canary: ${err?.message ?? err}`)
      process.exit(1)
    },
  )
}
