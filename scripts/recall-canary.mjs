#!/usr/bin/env node
/**
 * recall-canary: first-class ~3-minute live OSS recall canary (fail-closed gate) over the warm-farm cluster.
 *
 *   node scripts/recall-canary.mjs [--target formbricks] [--host kovo-worker-1]
 *     [--engines coding-swarm-minimal,coding-swarm-high-coord,coding-swarm-accelerated]
 *     [--timeout-sec 180] [--budget-usd 0.35] [--include-clean-twin | --no-clean-twin]
 *     [--record-cassettes | --no-record-cassettes] [--foundry-dir <dir>] [--remote-repo <dir>]
 *     [--remote-foundry-dir <dir>] [--out <canary.json>] [--dry-run]
 *   node scripts/recall-canary.mjs collect --transcripts <dir> --engines <csv> --targets <csv>   (worker side)
 *
 * Flow (every artifact lives under `~/.cache/kovo/canaries/<run-id>/`, never `/tmp`):
 *   1. `node scripts/preflight-provider-canary.mjs --json --data-dir <snapshot>`: a red primary provider pool stops
 *      the canary before any cell burns budget (`preflight_failed`). The data dir is an ephemeral owner-only
 *      snapshot under `~/.cache/kovo/tmp/` (`kovo.sqlite` via a read-only `VACUUM INTO` + `credentials/` files at
 *      mode 600, never `process-lock*`), removed afterwards, so a live local scan holding the data dir's process
 *      lock never blocks the canary.
 *   2. `node scripts/run-babysitter.mjs -- <foundry>/scripts/arena-cluster-race.mjs`: every engine races at once on
 *      its own warm clone (c1..cN) of `--target` and of its clean twin `<target>-clean`, both pinned to `--host`,
 *      each cell under `--cell-timeout-sec <timeout-sec>` and `--budget <budget-usd>`. The babysitter aborts on the
 *      first failed / FP `cell-done` line. A scored race that only lacked a WINNER (exit 1 with a scorecard)
 *      is normalized to 0 so the babysitter wakes only on real anomalies; this gate decides from the JSON.
 *   3. `collect` on the worker (ssh, or in-process for `--host local`): counts, computed inside SQLite over the
 *      cell transcripts (`<run>/transcripts/<slot>/<engine>_<target>/agent-sessions/*.sqlite`), only
 *      structured fields leave: prove calls (bash `kovo-run --prove` + `run_proof_script` / `prove_kernel`
 *      tool calls; the cell JSON's host `kernel.prove_calls` counter wins when every cell reports it), `exit=127` tool results, and the top
 *      `{ oracle, failedStage, reasonCode }` prove-rejection tuples. Raw tool text never leaves SQLite.
 *   4. Gate (`evaluateCanaryGate`): exit 0 ONLY when every requested engine has `confirmed >= 1`, `twinFp === 0`,
 *      `exit127 === 0`, `proveCalls >= 1` (and, with a twin, a twin cell that actually ran); else exit 1 with
 *      structured `failures[]` + `cassetteDir` in `--out`. Missing telemetry fails closed (`telemetry_unavailable`).
 *
 * Cassettes: `cassetteDir` is always created and reported. In-process arena experiment cells do not record LLM
 * cassettes today, so a requested recording that produced no `*.jsonl` file is surfaced as the
 * `cassettes_not_recorded` warning (never a silent claim that one exists).
 * Exit: 0 PASS, 1 FAIL, 2 usage.
 */
import { spawn } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_REMOTE_REPO_DIR, remotePathExpr, shellQuote } from './pool-scheduler.mjs'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const CANARY_SCHEMA = 'kovo.recall-canary/v1'
export const CANARY_DEFAULTS = Object.freeze({
  target: 'formbricks',
  host: 'kovo-worker-1',
  engines: Object.freeze([
    'coding-swarm-minimal',
    'coding-swarm-high-coord',
    'coding-swarm-accelerated',
  ]),
  timeoutSec: 180,
  budgetUsd: 0.35,
  remoteRepo: DEFAULT_REMOTE_REPO_DIR,
  remoteFoundry: '~/guardian-lab/foundry',
})
export const TWIN_SUFFIX = '-clean'
/** Rejection tuples rendered per engine in the TOP_3_REJECTS column (the JSON keeps every tuple). */
export const TABLE_REJECT_COLUMNS = 3
export const USAGE_EXIT_CODE = 2
export const USAGE = `Usage: node scripts/recall-canary.mjs [--target <app>] [--host <ssh-host|local>] [--engines <csv>]
    [--timeout-sec <s>] [--budget-usd <usd>] [--include-clean-twin|--no-clean-twin]
    [--record-cassettes|--no-record-cassettes] [--foundry-dir <dir>] [--remote-repo <dir>]
    [--remote-foundry-dir <dir>] [--out <canary.json>] [--dry-run]
  node scripts/recall-canary.mjs collect --transcripts <dir> --engines <csv> --targets <csv>`

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const CODE_RE = /^[A-Za-z0-9_.:/-]{1,80}$/
const LOCAL_HOSTS = new Set(['local', 'localhost'])

export class CanaryUsageError extends Error {}

const csv = v =>
  String(v)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

/** Shared flag parser: `spec` maps value flags to keys and boolean flags to `[key, value]`. */
export function parseFlags(argv, { values, bools }, opts) {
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

/** Validate engines / target / host names shared by recall-canary and tight-loop. */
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

export function parseCanaryArgs(argv) {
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
        '--remote-repo': 'remoteRepo',
        '--remote-foundry-dir': 'remoteFoundry',
        '--out': 'out',
        '--run-id': 'runId',
      },
      bools: {
        '--include-clean-twin': ['includeCleanTwin', true],
        '--no-clean-twin': ['includeCleanTwin', false],
        '--record-cassettes': ['recordCassettes', true],
        '--no-record-cassettes': ['recordCassettes', false],
        '--dry-run': ['dryRun', true],
      },
    },
    {
      ...CANARY_DEFAULTS,
      engines: [...CANARY_DEFAULTS.engines],
      includeCleanTwin: true,
      recordCassettes: true,
      dryRun: false,
      out: null,
      runId: null,
      foundryDir: null,
    },
  )
  if (opts.help) return opts
  if (opts.runId !== null && !NAME_RE.test(opts.runId))
    throw new CanaryUsageError('invalid --run-id')
  return normalizeCanaryOpts(opts)
}

export const newCanaryRunId = (now = new Date(), pid = process.pid) =>
  `canary-${now.toISOString().replace(/[-:]/g, '').replace(/\..*$/, '')}-${pid}`

export const canaryRoot = (env = process.env) =>
  join(env.HOME || homedir(), '.cache', 'kovo', 'canaries')

/** Source Kovo data dir the preflight snapshots: `KOVO_DATA_DIR`, else `~/guardian-data` (never opened writable). */
export const preflightSourceDataDir = (env = process.env) =>
  resolve(env.KOVO_DATA_DIR || join(env.HOME || homedir(), 'guardian-data'))

/** Top-level data-dir files the snapshot carries besides `kovo.sqlite` (profile breaker metadata). */
const SNAPSHOT_EXTRA_FILES = Object.freeze(['.model-profile-failures.json'])

/**
 * Ephemeral, owner-only preflight data dir under `scratchRoot`: `kovo.sqlite` copied through a read-only
 * `VACUUM INTO` (consistent even mid-write under WAL) plus the regular files of `credentials/` at mode 600.
 * Nothing else is copied, so `process-lock*` is never read or touched. `cleanup()` removes the whole dir.
 */
export function snapshotPreflightDataDir(sourceDir, scratchRoot) {
  mkdirSync(scratchRoot, { recursive: true, mode: 0o700 })
  const dir = mkdtempSync(join(scratchRoot, 'recall-canary-preflight-'))
  chmodSync(dir, 0o700)
  const cleanup = () => rmSync(dir, { recursive: true, force: true })
  try {
    const db = join(sourceDir, 'kovo.sqlite')
    if (existsSync(db)) {
      const dest = join(dir, 'kovo.sqlite')
      const src = new DatabaseSync(db, { readOnly: true })
      try {
        src.exec(`VACUUM INTO '${dest.replaceAll("'", "''")}'`)
      } finally {
        src.close()
      }
      chmodSync(dest, 0o600)
    }
    const copy = (from, to) => {
      copyFileSync(from, to)
      chmodSync(to, 0o600)
    }
    for (const f of SNAPSHOT_EXTRA_FILES)
      if (existsSync(join(sourceDir, f))) copy(join(sourceDir, f), join(dir, f))
    const creds = join(sourceDir, 'credentials')
    if (existsSync(creds)) {
      mkdirSync(join(dir, 'credentials'), { mode: 0o700 })
      for (const e of readdirSync(creds, { withFileTypes: true }))
        if (e.isFile()) copy(join(creds, e.name), join(dir, 'credentials', e.name))
    }
  } catch (err) {
    cleanup()
    throw err
  }
  return { dir, cleanup }
}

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
  const paths = {
    runDir,
    outPath: opts.out ? resolve(opts.out) : join(runDir, 'canary.json'),
    racePath: join(runDir, 'race.json'),
    babysitPath: join(runDir, 'babysit.json'),
    cassetteDir: join(runDir, 'cassettes'),
  }
  const raceArgv = [
    process.execPath,
    join(foundryDir, 'scripts', 'arena-cluster-race.mjs'),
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
  ]
  // Exit 1 with a written scorecard = scored without a WINNER: not an anomaly for the babysitter.
  const normalize =
    'rc=0; "$@" || rc=$?; if [ "$rc" = 1 ] && [ -s "$KOVO_CANARY_RACE_JSON" ]; then rc=0; fi; exit $rc'
  const transcriptsRel = `.cache/kovo/arena-cluster/${runId}/transcripts`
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
    ...paths,
    steps: {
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
            transcripts: join(env.HOME || homedir(), transcriptsRel),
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
                `"$HOME"/${shellQuote(transcriptsRel)}`,
                ...collectArgs.map(shellQuote),
              ].join(' '),
            ],
          },
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Scorecard + transcript telemetry -> per-engine rows
// ---------------------------------------------------------------------------------------------------------------

const countOrNull = v => (Number.isInteger(v) && v >= 0 ? v : null)

/** Host `kernel.prove_calls` from one cell result (`kernel.prove_calls`, `proveCalls`, counters/telemetry), or null. */
export function cellProveCalls(res) {
  for (const v of [
    res?.kernel?.prove_calls,
    res?.proveCalls,
    res?.counters?.['kernel.prove_calls'],
    res?.telemetry?.proveCalls,
  ]) {
    const n = countOrNull(v)
    if (n !== null) return n
  }
  return null
}

/**
 * Per-engine confirmed / twin FP / spend / failed cells from the arena-cluster scorecard `records[]`, plus
 * `cellProveCalls` (summed host counter, null unless every scored cell reported one).
 */
export function engineRowsFromRace(raceDoc, plan) {
  const records = Array.isArray(raceDoc?.records) ? raceDoc.records : []
  return plan.engines.map(engine => {
    const mine = records.filter(r => r?.engineId === engine)
    const row = {
      engine,
      confirmed: 0,
      twinFp: 0,
      spendUsd: 0,
      vulnRan: false,
      twinRan: false,
      cellErrors: 0,
      cellProveCalls: 0,
      cellsWithProveCalls: 0,
    }
    for (const r of mine) {
      const twin = r.role === 'twin'
      const res = r.result
      if (r.failed || !res) {
        row.cellErrors += 1
        continue
      }
      if (twin) {
        row.twinRan = true
        row.twinFp += Number(res.confirmedCount) || 0
      } else {
        row.vulnRan = true
        row.confirmed += Number(res.confirmedCount) || 0
      }
      row.spendUsd += Number(res.spendUsd) || 0
      const prove = cellProveCalls(res)
      if (prove !== null) {
        row.cellProveCalls += prove
        row.cellsWithProveCalls += 1
      }
    }
    row.spendUsd = Math.round(row.spendUsd * 1e4) / 1e4
    // Host counter is authoritative only when every scored cell reported it; else the transcript count stands.
    const scored = mine.length - row.cellErrors
    if (scored === 0 || row.cellsWithProveCalls !== scored) row.cellProveCalls = null
    delete row.cellsWithProveCalls
    return row
  })
}

/** Kernel prove tools dispatched directly (not through bash `kovo-run --prove`). */
export const PROVE_TOOL_NAMES = Object.freeze(['run_proof_script', 'prove_kernel'])
const PROVE_CMD = `coalesce(json_extract(c.value, '$.arguments.command'), '')`
const PROVE_CALLS_SQL = `SELECT count(*) AS n
  FROM entries e, json_each(e.record, '$.model') m, json_each(m.value, '$.content') c
 WHERE json_extract(m.value, '$.role') = 'assistant' AND json_extract(c.value, '$.type') = 'toolCall'
   AND (json_extract(c.value, '$.name') IN (${PROVE_TOOL_NAMES.map(n => `'${n}'`).join(', ')})
        OR (substr(ltrim(${PROVE_CMD}), 1, 8) = 'kovo-run' AND instr(${PROVE_CMD}, '--prove') > 0))`
const RESULT_TEXT = `json_extract(c.value, '$.text')`
const EXIT127_SQL = `SELECT count(*) AS n
  FROM entries e, json_each(e.record, '$.model') m, json_each(m.value, '$.content') c
 WHERE json_extract(m.value, '$.role') = 'toolResult'
   AND (${RESULT_TEXT} = 'exit=127' OR substr(${RESULT_TEXT}, 1, 9) = 'exit=127' || char(10))`
const BODY = `substr(${RESULT_TEXT}, instr(${RESULT_TEXT}, char(10)) + 1)`
const REJECTS_SQL = `SELECT json_extract(b, '$.oracle') AS oracle, json_extract(b, '$.failedStage') AS failedStage,
       json_extract(b, '$.reasonCode') AS reasonCode, count(*) AS n
  FROM (SELECT ${BODY} AS b
          FROM entries e, json_each(e.record, '$.model') m, json_each(m.value, '$.content') c
         WHERE json_extract(m.value, '$.role') = 'toolResult' AND json_extract(c.value, '$.type') = 'text'
           AND substr(${RESULT_TEXT}, 1, 5) = 'exit=')
 WHERE json_valid(b) AND json_type(b, '$.confirmed') = 'false' AND json_extract(b, '$.reasonCode') IS NOT NULL
 GROUP BY 1, 2, 3`

const codeOrNull = v => (typeof v === 'string' && CODE_RE.test(v) ? v : null)
const cellDirName = (engine, target) => `${engine}@${target}`.replace(/[^A-Za-z0-9._-]/g, '_')

/** Every `agent-sessions/*.sqlite` under `<transcripts>/<slot>/<cellDir>/`, keyed by cell dir name. */
function sessionFilesByCell(transcriptsRoot) {
  const out = new Map()
  const dirs = p =>
    existsSync(p) ? readdirSync(p, { withFileTypes: true }).filter(d => d.isDirectory()) : []
  for (const slot of dirs(transcriptsRoot))
    for (const cell of dirs(join(transcriptsRoot, slot.name))) {
      const sessions = join(transcriptsRoot, slot.name, cell.name, 'agent-sessions')
      if (!existsSync(sessions)) continue
      const files = readdirSync(sessions)
        .filter(f => f.endsWith('.sqlite'))
        .map(f => join(sessions, f))
      out.set(cell.name, [...(out.get(cell.name) ?? []), ...files])
    }
  return out
}

/**
 * Worker-side, read-only transcript counts per engine (summed over its vuln + twin cells). Only counts and
 * code-shaped rejection tuples leave SQLite; an unreadable session is counted in `unreadableSessions`.
 */
export function collectTranscriptTelemetry(transcriptsRoot, { engines, targets }) {
  const byCell = sessionFilesByCell(transcriptsRoot)
  const telemetry = {}
  for (const engine of engines) {
    const t = { proveCalls: 0, exit127: 0, sessions: 0, unreadableSessions: 0, rejects: [] }
    const tally = new Map()
    for (const target of targets)
      for (const file of byCell.get(cellDirName(engine, target)) ?? []) {
        let db
        try {
          db = new DatabaseSync(file, { readOnly: true })
          t.proveCalls += Number(db.prepare(PROVE_CALLS_SQL).get()?.n ?? 0)
          t.exit127 += Number(db.prepare(EXIT127_SQL).get()?.n ?? 0)
          for (const r of db.prepare(REJECTS_SQL).all()) {
            const tuple = [r.oracle, r.failedStage, r.reasonCode].map(codeOrNull)
            const key = tuple.join('\u0000')
            const prev = tally.get(key) ?? {
              oracle: tuple[0],
              failedStage: tuple[1],
              reasonCode: tuple[2],
              count: 0,
            }
            prev.count += Number(r.n) || 0
            tally.set(key, prev)
          }
          t.sessions += 1
        } catch {
          // Counted and carried into every row; evaluateCanaryGate fails closed on any unreadable session.
          t.unreadableSessions += 1
        } finally {
          db?.close()
        }
      }
    t.rejects = [...tally.values()].sort(
      (a, b) => b.count - a.count || String(a.reasonCode).localeCompare(String(b.reasonCode)),
    )
    telemetry[engine] = t
  }
  return telemetry
}

/**
 * Join scorecard rows with transcript telemetry (null telemetry = unavailable, the gate fails closed).
 * `proveCalls` prefers the host cell counter (`cellProveCalls`) over the transcript count; `proveCallsSource` says which.
 */
export function mergeCanaryRows(raceRows, telemetry) {
  return raceRows.map(r => {
    const t = telemetry?.[r.engine] ?? null
    const cell = Number.isInteger(r.cellProveCalls) ? r.cellProveCalls : null
    return {
      ...r,
      telemetry: t !== null,
      proveCalls: t ? (cell ?? t.proveCalls) : null,
      proveCallsSource: t ? (cell !== null ? 'cell' : 'transcript') : null,
      exit127: t ? t.exit127 : null,
      sessions: t ? t.sessions : null,
      unreadableSessions: t ? t.unreadableSessions : null,
      topRejects: t ? t.rejects : [],
    }
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Gate + table
// ---------------------------------------------------------------------------------------------------------------

/**
 * Fail-closed gate: PASS only when every requested engine has a row with `confirmed >= 1`, `twinFp === 0`,
 * `exit127 === 0`, `proveCalls >= 1`, >= 1 readable and 0 unreadable transcript sessions and (with a twin) a
 * twin cell that ran. Each violation is one failure.
 */
export function evaluateCanaryGate(rows, { engines, includeCleanTwin = true } = {}) {
  const failures = []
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
    if (r.telemetry !== true) {
      fail(engine, 'telemetry_unavailable', 'transcript counts unavailable')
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
      .map(x => `${x.reasonCode ?? '?'}@${x.failedStage ?? '?'}×${x.count}`)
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

/** Spawn argv; stdout captured (or inherited to stderr when `stream`), stderr inherited. 127 on spawn error. */
export function runArgv(argv, { env = process.env, stream = false } = {}) {
  return new Promise(res => {
    let stdout = ''
    const child = spawn(argv[0], argv.slice(1), {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', stream ? process.stderr : 'pipe', 'inherit'],
    })
    child.stdout?.setEncoding('utf8').on('data', d => (stdout += d))
    child.on('error', err => res({ code: 127, stdout, error: err.code ?? 'spawn_error' }))
    child.on('close', code => res({ code: code ?? 1, stdout }))
  })
}

const lastJsonLine = text => {
  for (const line of String(text).trim().split('\n').reverse()) {
    try {
      return JSON.parse(line)
    } catch {
      // not a JSON line; keep scanning upwards
    }
  }
  return null
}

const readJsonOrNull = path => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

/** Preflight against an ephemeral data-dir snapshot (never the live dir or its process lock); always cleaned. */
export async function runPreflightOnSnapshot(step, run = runArgv) {
  let snap
  try {
    snap = snapshotPreflightDataDir(step.sourceDataDir, step.scratchRoot)
  } catch (err) {
    // Fails closed as preflight_failed; only the fs/sqlite error code leaves, never a path or message.
    return { code: 1, stdout: '', error: `snapshot_failed:${codeOrNull(err?.code) ?? 'error'}` }
  }
  const onExit = () => snap.cleanup()
  process.once('exit', onExit)
  try {
    return await run([...step.argv, snap.dir])
  } finally {
    process.off('exit', onExit)
    snap.cleanup()
  }
}

export const defaultCanaryDeps = () => ({
  preflight: plan => runPreflightOnSnapshot(plan.steps.preflight),
  race: plan =>
    runArgv(plan.steps.race, {
      stream: true,
      env: { ...process.env, KOVO_CANARY_RACE_JSON: plan.racePath },
    }),
  readRace: plan => readJsonOrNull(plan.racePath),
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
    return r.code === 0 ? (lastJsonLine(r.stdout)?.telemetry ?? null) : null
  },
  listCassettes: plan =>
    existsSync(plan.cassetteDir)
      ? readdirSync(plan.cassetteDir).filter(f => f.endsWith('.jsonl'))
      : [],
})

/** Run preflight -> race -> collect -> gate; always returns (and writes) the structured canary report. */
export async function runCanary(plan, deps = defaultCanaryDeps()) {
  mkdirSync(plan.cassetteDir, { recursive: true, mode: 0o700 })
  const report = {
    schema: CANARY_SCHEMA,
    runId: plan.runId,
    target: plan.target,
    twin: plan.twin,
    host: plan.host,
    engines: plan.engines,
    budgetUsd: plan.budgetUsd,
    timeoutSec: plan.timeoutSec,
    cassetteDir: plan.cassetteDir,
    racePath: plan.racePath,
    babysitPath: plan.babysitPath,
    verdict: 'FAIL',
    rows: [],
    failures: [],
    warnings: [],
    top_rejected_attempts: [],
  }
  const pre = await deps.preflight(plan)
  report.preflight = { code: pre.code, verdict: lastJsonLine(pre.stdout)?.verdict ?? null }
  if (pre.code !== 0) {
    const detail = `exit=${pre.code}${pre.error ? ` ${pre.error}` : ''}`
    report.failures.push({ engine: null, reason: 'preflight_failed', detail })
    return report
  }
  const race = await deps.race(plan)
  report.race = { code: race.code }
  const raceDoc = deps.readRace(plan)
  if (!raceDoc) {
    report.failures.push({
      engine: null,
      reason: 'race_failed',
      detail: `exit=${race.code}, no scorecard`,
    })
    return report
  }
  let telemetry = null
  try {
    telemetry = await deps.collect(plan)
  } catch {
    telemetry = null // fails closed below as telemetry_unavailable for every engine
  }
  report.rows = mergeCanaryRows(engineRowsFromRace(raceDoc, plan), telemetry)
  const gate = evaluateCanaryGate(report.rows, {
    engines: plan.engines,
    includeCleanTwin: plan.twin !== null,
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
  if (plan.twin === null) report.warnings.push('clean_twin_skipped')
  const cassettes = deps.listCassettes(plan)
  report.cassetteFiles = cassettes.length
  if (plan.recordCassettes && cassettes.length === 0) report.warnings.push('cassettes_not_recorded')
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
  if (opts.dryRun) {
    console.log(JSON.stringify({ dryRun: true, plan }, null, 2))
    return 0
  }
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
