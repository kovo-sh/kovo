#!/usr/bin/env node
/**
 * recall-factory-watchdog (`$0`, deterministic, zero LLM calls, zero SSH): the anomaly-only replacement for hourly
 * LLM pulse crons. Silent (no output, exit 0) while every lane is healthy; on an anomaly it POSTs ONE plain summary to
 * the Pino coordinator room (`<pino-url>/api/rooms/coordinator/chat`, body `{ text }`), at most once per
 * `--cooldown-sec` per alert unless the alert's fingerprint changes.
 *
 * Inputs (each decodes on its own: absent -> no signal; present but malformed -> WATCHDOG_INPUT_UNREADABLE, fail closed):
 *   - `<runs>/kernel-fp-fuzz-latest.json` `{ ok: boolean }`                  -> KERNEL_FP_FUZZ_FAILED when `ok === false`
 *   - `<runs>/org-bench-scoreboard.md` `<pino-facts>` headline (the producer's own parser, local file only) and
 *     `<state>/recall-flywheel-state.json` `lastCanary10.decoyFp`             -> LIVE_FP_DETECTED when either is >= 1
 *   - `<gate>/main-red.lock` (the one red-main lock, read via main-red-lock-ownership.mts) -> RED_LOCK_STALE once the
 *     lock (same lockId token) has been active longer than `--red-lock-max-age-sec`
 *   - `<state>/fleet-saturation-ticks.json` (lib/fleet-standstill.mts, written by fleet-saturation-check.mts) -> FLEET_STALLED
 *     on a standstill of the ticket worker or violatingTicks >= 2, FLEET_CHECK_FAILED after two failed checks in a row
 *   - `<runs>/recall-factory-12h-state.json` `{ startedAt, morningReportWritten? }` -> MORNING_BRIEF_DUE once
 *     `now >= startedAt + 12h` and `morningReportWritten !== true`
 * `<state>` is `resolveKovoStateDir()` and `<gate>` `resolveKovoStatePath('gate')`; `--state-dir` points both there.
 *
 * Ledger `<state>/watchdog-alerts.json` (atomic tmp + rename): `alerts: alertKey -> { lastSentAt, fingerprint }`
 * (resolved alerts are pruned, so a recurrence fires at once) and the first sighting of the current red-lock token.
 * Each non-dry-run tick first re-runs `<runs>/recall-factory-12h-live.mjs` when present (non-fatal).
 *
 * Exit: 0 healthy / alerts handled, 1 POST, ledger or input I/O failure, 2 usage.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import { decodeTicks, FAILED_CHECKS, formatFailures, TICKS_FILE } from './lib/fleet-standstill.mts'
import type { SaturationTicks } from './lib/fleet-standstill.mts'
import { resolveKovoStateDir, resolveKovoStatePath, suiteStateEnv } from './lib/kovo-state-dir.mts'
import { readRedLock } from './lib/main-red-lock-ownership.mts'
import { assertNever } from './lib/merge-infra-verdict.mts'
import { ORG_BENCH_SCOREBOARD, readOrgBenchRecall } from './lib/north-star-recall.mts'

const KERNEL_FP_FUZZ = 'kernel-fp-fuzz-latest.json'
const FLYWHEEL_STATE = 'recall-flywheel-state.json'
const RED_LOCK = 'main-red.lock'
/** fleet-saturation-check.mts VIOLATION_TICKS: a streak is reported once it spans more than one tick. */
const FLEET_STALL_TICKS = 2
const FACTORY_STATE = 'recall-factory-12h-state.json'
const FACTORY_LIVE = 'recall-factory-12h-live.mjs'
const LEDGER = 'watchdog-alerts.json'
const LEDGER_SCHEMA = 'kovo.recall-factory-watchdog-alerts/v1'
const ROOM_PATH = '/api/rooms/coordinator/chat'
const MORNING_BRIEF_AFTER_MS = 12 * 60 * 60 * 1000
/** Physical read ceiling: a larger JSON input reads as unreadable (never partially parsed). */
const INPUT_JSON_BYTES = 1024 * 1024
const POST_TIMEOUT_MS = 10_000
const LIVE_REFRESH_TIMEOUT_MS = 60_000
const LEDGER_FILE_MODE = 0o600
const USAGE =
  'Usage: node scripts/recall-factory-watchdog.mts [--dry-run] [--json] [--state-dir <path>] [--runs-dir <path>]\n' +
  '  [--pino-url <url>] [--cooldown-sec <n>] [--red-lock-max-age-sec <n>]\n' +
  'Silent on green; posts one anomaly summary to the Pino coordinator room (cooldown per alert fingerprint).\n'

// ------------------------------------------------------------------------------------------------
// Snapshot (decoded disk state) and the pure evaluator
// ------------------------------------------------------------------------------------------------

/** One decoded input. `invalid` is never read as healthy: it raises WATCHDOG_INPUT_UNREADABLE. */
export type WatchdogInput<T> =
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly source: string; readonly reason: string }
  | { readonly kind: 'ok'; readonly source: string; readonly value: T }

export interface WatchdogSnapshot {
  readonly nowMs: number
  readonly kernelFpFuzz: WatchdogInput<{ readonly ok: boolean }>
  readonly scoreboard: WatchdogInput<{ readonly decoyFp: number }>
  /** `decoyFp: null` = the flywheel state has no measured Canary-10 decoy count yet. */
  readonly flywheel: WatchdogInput<{ readonly decoyFp: number | null }>
  readonly redLock: WatchdogInput<{ readonly token: string; readonly activeSinceMs: number }>
  readonly fleet: WatchdogInput<SaturationTicks>
  readonly morningBrief: WatchdogInput<{
    readonly startedAtMs: number
    readonly morningReportWritten: boolean
  }>
}

export type WatchdogAlertCode =
  | 'KERNEL_FP_FUZZ_FAILED'
  | 'LIVE_FP_DETECTED'
  | 'RED_LOCK_STALE'
  | 'FLEET_STALLED'
  | 'FLEET_CHECK_FAILED'
  | 'MORNING_BRIEF_DUE'
  | 'WATCHDOG_INPUT_UNREADABLE'

export interface WatchdogAlert {
  readonly code: WatchdogAlertCode
  /** Cooldown ledger key (the code, or `code:source` for per-input alerts). */
  readonly key: string
  /** The anomaly's identity: a changed fingerprint re-fires inside the cooldown. */
  readonly fingerprint: string
  readonly summary: string
}

export interface WatchdogEvaluation {
  readonly healthy: boolean
  readonly alerts: readonly WatchdogAlert[]
}

export interface WatchdogOptions {
  readonly redLockMaxAgeSec: number
}

const unreadable = (source: string, reason: string): WatchdogAlert => ({
  code: 'WATCHDOG_INPUT_UNREADABLE',
  key: `WATCHDOG_INPUT_UNREADABLE:${source}`,
  fingerprint: reason,
  summary: `${source} is unreadable (${reason}); its lane is unmonitored until it is fixed.`,
})

/** The `ok` value, or null after recording an unreadable-input alert (absent inputs carry no signal). */
function okValue<T>(input: WatchdogInput<T>, alerts: WatchdogAlert[]): T | null {
  switch (input.kind) {
    case 'absent':
      return null
    case 'invalid':
      alerts.push(unreadable(input.source, input.reason))
      return null
    case 'ok':
      return input.value
    default:
      return assertNever(input)
  }
}

const iso = (ms: number) => new Date(ms).toISOString()

/** Pure: the anomalies in one snapshot. No I/O, no clock (`snapshot.nowMs`). */
export function evaluateWatchdogState(
  snapshot: WatchdogSnapshot,
  opts: WatchdogOptions,
): WatchdogEvaluation {
  const alerts: WatchdogAlert[] = []
  const fuzz = okValue(snapshot.kernelFpFuzz, alerts)
  if (fuzz && !fuzz.ok)
    alerts.push({
      code: 'KERNEL_FP_FUZZ_FAILED',
      key: 'KERNEL_FP_FUZZ_FAILED',
      fingerprint: 'ok=false',
      summary: `kernel FP fuzz failed (${KERNEL_FP_FUZZ} ok=false).`,
    })

  const board = okValue(snapshot.scoreboard, alerts)
  const fly = okValue(snapshot.flywheel, alerts)
  const boardFp = board?.decoyFp ?? 0
  const flyFp = fly?.decoyFp ?? 0
  if (boardFp >= 1 || flyFp >= 1) {
    const parts = [
      ...(boardFp >= 1 ? [`org-bench scoreboard ${boardFp} decoy FP`] : []),
      ...(flyFp >= 1 ? [`Canary-10 ${flyFp} clean-twin/decoy FP`] : []),
    ]
    alerts.push({
      code: 'LIVE_FP_DETECTED',
      key: 'LIVE_FP_DETECTED',
      fingerprint: `scoreboard=${boardFp};canary10=${flyFp}`,
      summary: `live false positive(s): ${parts.join('; ')} (gate requires 0).`,
    })
  }

  const lock = okValue(snapshot.redLock, alerts)
  if (lock) {
    const ageSec = Math.floor((snapshot.nowMs - lock.activeSinceMs) / 1000)
    if (ageSec > opts.redLockMaxAgeSec)
      alerts.push({
        code: 'RED_LOCK_STALE',
        key: 'RED_LOCK_STALE',
        fingerprint: lock.token,
        summary: `main red-lock ${lock.token} active ${Math.floor(ageSec / 60)}m (since ${iso(lock.activeSinceMs)}).`,
      })
  }

  const fleet = okValue(snapshot.fleet, alerts)
  if (fleet && (fleet.standstill || fleet.violatingTicks >= FLEET_STALL_TICKS))
    alerts.push({
      code: 'FLEET_STALLED',
      key: 'FLEET_STALLED',
      // One identity however it is seen: a changed reason or a second symptom is no new standstill.
      fingerprint: 'stalled',
      summary:
        fleet.standstill?.text ??
        `fleet idle beside open backlog for ${fleet.violatingTicks} saturation ticks (since ${fleet.since ?? 'unknown'}).`,
    })
  if (fleet?.failures && fleet.failures.count >= FAILED_CHECKS)
    alerts.push({
      code: 'FLEET_CHECK_FAILED',
      key: 'FLEET_CHECK_FAILED',
      fingerprint: `since=${fleet.failures.since}`,
      summary: formatFailures(fleet.failures),
    })

  const brief = okValue(snapshot.morningBrief, alerts)
  if (brief && !brief.morningReportWritten) {
    const dueAtMs = brief.startedAtMs + MORNING_BRIEF_AFTER_MS
    if (snapshot.nowMs >= dueAtMs)
      alerts.push({
        code: 'MORNING_BRIEF_DUE',
        key: 'MORNING_BRIEF_DUE',
        fingerprint: `startedAt=${iso(brief.startedAtMs)}`,
        summary: `12h recall-factory morning executive brief due since ${iso(dueAtMs)} (not yet written).`,
      })
  }
  return { healthy: alerts.length === 0, alerts }
}

// ------------------------------------------------------------------------------------------------
// Cooldown ledger (pure planning + atomic persistence)
// ------------------------------------------------------------------------------------------------

export interface AlertRecord {
  readonly lastSentAt: string
  readonly fingerprint: string
}

export interface WatchdogLedger {
  readonly schema: typeof LEDGER_SCHEMA
  readonly alerts: Readonly<Record<string, AlertRecord>>
  /** First sighting of the current red-lock token (a re-stamp of the same lock keeps it; a new lock resets it). */
  readonly redLock: { readonly token: string; readonly firstSeenAt: string } | null
}

const emptyLedger = (): WatchdogLedger => ({ schema: LEDGER_SCHEMA, alerts: {}, redLock: null })

export interface SendPlan {
  readonly due: readonly WatchdogAlert[]
  readonly suppressed: readonly WatchdogAlert[]
}

/** Pure: an alert is due when never sent, its fingerprint changed, or its cooldown elapsed. */
export function planAlertSends(
  alerts: readonly WatchdogAlert[],
  ledger: WatchdogLedger,
  nowMs: number,
  cooldownSec: number,
): SendPlan {
  const due: WatchdogAlert[] = []
  const suppressed: WatchdogAlert[] = []
  for (const alert of alerts) {
    const prev = ledger.alerts[alert.key]
    const fresh =
      !prev ||
      prev.fingerprint !== alert.fingerprint ||
      nowMs - Date.parse(prev.lastSentAt) >= cooldownSec * 1000
    ;(fresh ? due : suppressed).push(alert)
  }
  return { due, suppressed }
}

/** Pure: the next ledger. Sent alerts are stamped, still-active suppressed ones kept, resolved ones pruned. */
export function nextLedger(
  ledger: WatchdogLedger,
  active: readonly WatchdogAlert[],
  sent: readonly WatchdogAlert[],
  redLock: WatchdogLedger['redLock'],
  nowMs: number,
): WatchdogLedger {
  const alerts: Record<string, AlertRecord> = {}
  for (const a of active) {
    const prev = ledger.alerts[a.key]
    if (prev) alerts[a.key] = prev
  }
  for (const a of sent) alerts[a.key] = { lastSentAt: iso(nowMs), fingerprint: a.fingerprint }
  return { schema: LEDGER_SCHEMA, alerts, redLock }
}

/** Plain-text room message (no leading `@`: Pino would route it to another room). */
export function formatAlertMessage(alerts: readonly WatchdogAlert[]): string {
  const head = `[Recall factory watchdog] ${alerts.length} anomal${alerts.length === 1 ? 'y' : 'ies'}:`
  return [head, ...alerts.map(a => `- ${a.code}: ${a.summary}`)].join('\n')
}

// ------------------------------------------------------------------------------------------------
// Disk readers (I/O)
// ------------------------------------------------------------------------------------------------

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

function readJsonInput<T>(
  path: string,
  decode: (root: Record<string, unknown>) => T | string,
): WatchdogInput<T> {
  if (!existsSync(path)) return { kind: 'absent' }
  const source = path
  try {
    const st = statSync(path)
    if (!st.isFile()) return { kind: 'invalid', source, reason: 'not a regular file' }
    if (st.size > INPUT_JSON_BYTES)
      return { kind: 'invalid', source, reason: `exceeds ${INPUT_JSON_BYTES} bytes` }
    const root: unknown = JSON.parse(readFileSync(path, 'utf8'))
    if (!isRecord(root)) return { kind: 'invalid', source, reason: 'root must be an object' }
    const value = decode(root)
    return typeof value === 'string'
      ? { kind: 'invalid', source, reason: value }
      : { kind: 'ok', source, value }
  } catch (err) {
    return {
      kind: 'invalid',
      source,
      reason: err instanceof SyntaxError ? 'not valid JSON' : errText(err),
    }
  }
}

const readKernelFpFuzz = (path: string) =>
  readJsonInput(path, o => (typeof o.ok === 'boolean' ? { ok: o.ok } : '`ok` must be a boolean'))

async function readScoreboard(path: string): Promise<WatchdogSnapshot['scoreboard']> {
  // `{}` env: never the producer's optional SSH fallback (this watchdog stays local-only).
  const read = await readOrgBenchRecall(path, {})
  switch (read.kind) {
    case 'absent':
      return read
    case 'invalid':
      return { kind: 'invalid', source: path, reason: read.reason }
    case 'ok':
      return { kind: 'ok', source: path, value: { decoyFp: read.decoyFp } }
    default:
      return assertNever(read)
  }
}

const readFlywheel = (path: string) =>
  readJsonInput(path, o => {
    if (o.lastCanary10 === undefined) return { decoyFp: null }
    if (!isRecord(o.lastCanary10)) return '`lastCanary10` must be an object'
    const fp = o.lastCanary10.decoyFp
    if (fp === undefined) return { decoyFp: null }
    return isCount(fp) ? { decoyFp: fp } : '`lastCanary10.decoyFp` must be a count'
  })

const readMorningBrief = (path: string) =>
  readJsonInput(path, o => {
    const startedAtMs = typeof o.startedAt === 'string' ? Date.parse(o.startedAt) : Number.NaN
    if (!Number.isFinite(startedAtMs)) return '`startedAt` must be an ISO timestamp'
    if (o.morningReportWritten !== undefined && typeof o.morningReportWritten !== 'boolean')
      return '`morningReportWritten` must be a boolean'
    return { startedAtMs, morningReportWritten: o.morningReportWritten === true }
  })

/** The red lock and its activation time: the earlier of its mtime and the ledger's first sighting of its token. */
function readRedLockInput(
  redLockPath: string,
  ledger: WatchdogLedger,
): { input: WatchdogSnapshot['redLock']; seen: WatchdogLedger['redLock'] } {
  try {
    const lock = readRedLock(redLockPath)
    if (!lock) return { input: { kind: 'absent' }, seen: null }
    const mtimeMs = statSync(redLockPath).mtimeMs
    const prior =
      ledger.redLock?.token === lock.token ? Date.parse(ledger.redLock.firstSeenAt) : mtimeMs
    const activeSinceMs = Math.min(prior, mtimeMs)
    return {
      input: { kind: 'ok', source: redLockPath, value: { token: lock.token, activeSinceMs } },
      seen: { token: lock.token, firstSeenAt: iso(activeSinceMs) },
    }
  } catch (err) {
    return {
      input: { kind: 'invalid', source: redLockPath, reason: errText(err) },
      seen: ledger.redLock,
    }
  }
}

/** Missing -> empty; unreadable -> hard error (never silently reset the cooldown ledger and re-spam the room). */
function readLedger(path: string): WatchdogLedger {
  if (!existsSync(path)) return emptyLedger()
  const root: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const refuse = (why: string) => new Error(`${path}: ${why}; refusing to overwrite it`)
  if (!isRecord(root) || root.schema !== LEDGER_SCHEMA || !isRecord(root.alerts))
    throw refuse('unexpected schema')
  const alerts: Record<string, AlertRecord> = {}
  for (const [key, rec] of Object.entries(root.alerts)) {
    if (!isRecord(rec) || typeof rec.lastSentAt !== 'string' || typeof rec.fingerprint !== 'string')
      throw refuse(`malformed alert record ${key}`)
    if (!Number.isFinite(Date.parse(rec.lastSentAt))) throw refuse(`bad lastSentAt for ${key}`)
    alerts[key] = { lastSentAt: rec.lastSentAt, fingerprint: rec.fingerprint }
  }
  const lock = root.redLock
  if (lock === null) return { schema: LEDGER_SCHEMA, alerts, redLock: null }
  if (!isRecord(lock) || typeof lock.token !== 'string' || typeof lock.firstSeenAt !== 'string')
    throw refuse('malformed redLock')
  if (!Number.isFinite(Date.parse(lock.firstSeenAt))) throw refuse('bad redLock.firstSeenAt')
  return {
    schema: LEDGER_SCHEMA,
    alerts,
    redLock: { token: lock.token, firstSeenAt: lock.firstSeenAt },
  }
}

function writeLedger(ledgerPath: string, ledger: WatchdogLedger): void {
  mkdirSync(dirname(ledgerPath), { recursive: true })
  writeFileAtomic(ledgerPath, `${JSON.stringify(ledger, null, 2)}\n`, LEDGER_FILE_MODE)
}

/** Re-run the operator's 12h live dashboard when present; a failure is reported on stderr, never fatal. */
function refreshFactoryLive(runsDir: string): void {
  const script = join(runsDir, FACTORY_LIVE)
  if (!existsSync(script)) return
  const r = spawnSync(process.execPath, [script], {
    cwd: runsDir,
    stdio: ['ignore', 'ignore', 'pipe'],
    encoding: 'utf8',
    timeout: LIVE_REFRESH_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  })
  if (r.status !== 0) {
    const why = r.error ? errText(r.error) : r.signal ? `signal ${r.signal}` : `exit ${r.status}`
    process.stderr.write(`RECALL_FACTORY_LIVE_REFRESH_FAILED script=${script} ${why}\n`)
  }
}

async function postToRoom(pinoUrl: string, text: string): Promise<void> {
  const url = new URL(ROOM_PATH, pinoUrl)
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text }),
    signal: AbortSignal.timeout(POST_TIMEOUT_MS),
  })
  if (!res.ok) throw new Error(`POST ${url.href} -> HTTP ${res.status}`)
}

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

interface Cli {
  readonly dryRun: boolean
  readonly json: boolean
  readonly stateDir: string
  readonly gateDir: string
  readonly runsDir: string
  readonly pinoUrl: string
  readonly cooldownSec: number
  readonly redLockMaxAgeSec: number
}

function seconds(raw: string, flag: string): number {
  const n = Number(raw)
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(n))
    throw new UsageError(`${flag} must be a non-negative integer`)
  return n
}

class UsageError extends Error {}

function parseCli(argv: readonly string[], env: NodeJS.ProcessEnv): Cli {
  let values
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      strict: true,
      options: {
        'dry-run': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
        'state-dir': { type: 'string' },
        'runs-dir': { type: 'string' },
        'pino-url': { type: 'string', default: 'http://127.0.0.1:8787' },
        'cooldown-sec': { type: 'string', default: '3600' },
        'red-lock-max-age-sec': { type: 'string', default: '900' },
        help: { type: 'boolean', default: false },
      },
    }))
  } catch (err) {
    throw new UsageError(errText(err))
  }
  if (values.help) throw new UsageError('')
  // An explicit --state-dir points the state root AND the gate dir (main-red.lock) there, like fleet-snapshot.
  const stateEnv = values['state-dir']
    ? { ...env, ...suiteStateEnv(resolve(values['state-dir'])) }
    : env
  try {
    new URL(values['pino-url'])
  } catch {
    throw new UsageError(`--pino-url is not a URL: ${values['pino-url']}`)
  }
  return {
    dryRun: values['dry-run'],
    json: values.json,
    stateDir: resolveKovoStateDir(stateEnv),
    gateDir: resolveKovoStatePath('gate', stateEnv),
    runsDir: resolve(values['runs-dir'] ?? join(env.HOME || homedir(), 'runs')),
    pinoUrl: values['pino-url'],
    cooldownSec: seconds(values['cooldown-sec'], '--cooldown-sec'),
    redLockMaxAgeSec: seconds(values['red-lock-max-age-sec'], '--red-lock-max-age-sec'),
  }
}

type Action = 'silent' | 'posted' | 'suppressed' | 'dry-run'

export async function main(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let cli: Cli
  try {
    cli = parseCli(argv, env)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`${err.message ? `${err.message}\n` : ''}${USAGE}`)
    return 2
  }
  const ledgerPath = join(cli.stateDir, LEDGER)
  let ledger: WatchdogLedger
  try {
    ledger = readLedger(ledgerPath)
  } catch (err) {
    process.stderr.write(`RECALL_FACTORY_WATCHDOG_LEDGER_UNREADABLE ${errText(err)}\n`)
    return 1
  }
  if (!cli.dryRun) refreshFactoryLive(cli.runsDir)

  const nowMs = Date.now()
  const red = readRedLockInput(join(cli.gateDir, RED_LOCK), ledger)
  const snapshot: WatchdogSnapshot = {
    nowMs,
    kernelFpFuzz: readKernelFpFuzz(join(cli.runsDir, KERNEL_FP_FUZZ)),
    scoreboard: await readScoreboard(join(cli.runsDir, ORG_BENCH_SCOREBOARD)),
    flywheel: readFlywheel(join(cli.stateDir, FLYWHEEL_STATE)),
    redLock: red.input,
    fleet: readJsonInput(join(cli.stateDir, TICKS_FILE), decodeTicks),
    morningBrief: readMorningBrief(join(cli.runsDir, FACTORY_STATE)),
  }
  const { healthy, alerts } = evaluateWatchdogState(snapshot, {
    redLockMaxAgeSec: cli.redLockMaxAgeSec,
  })
  const plan = planAlertSends(alerts, ledger, nowMs, cli.cooldownSec)
  const action: Action = healthy
    ? 'silent'
    : cli.dryRun
      ? 'dry-run'
      : plan.due.length
        ? 'posted'
        : 'suppressed'
  const message = plan.due.length ? formatAlertMessage(plan.due) : null

  if (!cli.dryRun) {
    try {
      if (action === 'posted' && message) await postToRoom(cli.pinoUrl, message)
    } catch (err) {
      process.stderr.write(`RECALL_FACTORY_WATCHDOG_POST_FAILED ${errText(err)}\n`)
      return 1
    }
    const sent = action === 'posted' ? plan.due : []
    const next = nextLedger(ledger, alerts, sent, red.seen, nowMs)
    if (JSON.stringify(next) !== JSON.stringify(ledger)) writeLedger(ledgerPath, next)
  }

  if (cli.json) {
    const out = {
      action,
      healthy,
      alerts,
      sent: action === 'posted' ? plan.due.map(a => a.key) : [],
      suppressed: plan.suppressed.map(a => a.key),
      ...(action === 'dry-run' ? { wouldPost: message } : {}),
    }
    process.stdout.write(`${JSON.stringify(out)}\n`)
  } else if ((action === 'posted' || action === 'dry-run') && message) {
    process.stdout.write(`${action === 'dry-run' ? '[dry-run] ' : ''}${message}\n`)
  }
  return 0
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
