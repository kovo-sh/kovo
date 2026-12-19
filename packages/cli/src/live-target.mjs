// Live-target consent for `kovo scan`. Kovo's ladder is: (1) a local lab with fakes, (2) a local lab with some real
// services in test mode, (3) as a last resort a live deployment (staging preferred). A scan origin is a `local_lab`
// target only when Kovo itself booted it (a `<kovoHome>/labs/*.json` record); every other origin is `live`, and the
// first scan against it stops with `needs_human` until the user's own answer is recorded by `kovo target confirm`.
// One confirmation is kept, for one origin: confirming another URL replaces it, so changing the URL clears it.
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { readLabRecord } from './lab-boot.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { resolveHome } from './rpc.mjs'
import { CliError } from './util.mjs'

const LIVE_TARGET_FILE = 'live-target.json'
/**
 * `--max-rps` default for live targets. Mirrors the server's registered `defaultMaxRpsPerOrigin` in
 * src/domain/primitives.ts (this zero-dependency package cannot import src/); tests/cli-live-target.test.ts pins it.
 */
export const LIVE_DEFAULT_MAX_RPS = 10
/** Spend preset for live targets unless the user picks `--budget` / `--budget-usd`. */
export const LIVE_DEFAULT_BUDGET_PRESET = 'quick'
const MAX_REASON_CHARS = 500

/**
 * @typedef {{kind:'staging', origin:string, confirmedAt:string, ownerConfirmed:true}
 *   | {kind:'production', origin:string, confirmedAt:string, ownerConfirmed:true, stagingUnavailableReason:string}}
 *   LiveConfirmation the user's own answer, recorded by `kovo target confirm`
 * @typedef {{kind:'local_lab'} | {kind:'live', confirmation:LiveConfirmation}} ScanTarget
 * @typedef {ScanTarget
 *   | {kind:'needs_confirmation', origin:string, previous:LiveConfirmation|null}
 *   | {kind:'too_many_live', origins:string[]}} ScanTargetGate
 */

/** Normalize a user-given URL to its origin; `label` names the flag or argument in the error. */
export function normalizeOrigin(raw, label = '--origin') {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`${label} must be an absolute http(s) URL (got "${raw}").`)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new CliError(`${label} must use http:// or https://.`)
  return parsed.origin
}

const targetPath = home => join(home, LIVE_TARGET_FILE)

/** @param {unknown} rec @returns {rec is LiveConfirmation} */
function validConfirmation(rec) {
  if (rec === null || typeof rec !== 'object') return false
  const r = /** @type {Record<string, unknown>} */ (rec)
  const base = typeof r.origin === 'string' && r.origin !== '' && typeof r.confirmedAt === 'string' && r.ownerConfirmed === true
  if (r.kind === 'staging') return base && Object.keys(r).length === 4
  if (r.kind === 'production') return base && typeof r.stagingUnavailableReason === 'string' && r.stagingUnavailableReason !== ''
  return false
}

/** The recorded confirmation, or null. A malformed file is an error, never read as consent. @returns {LiveConfirmation | null} */
function readConfirmation(home) {
  const file = targetPath(home)
  if (!existsSync(file)) return null
  const parsed = JSON.parse(readPrivateFile(file))
  if (!validConfirmation(parsed)) {
    throw new CliError(`${file} is not a valid live-target confirmation.`, {
      hint: 'Ask the user again, then run `kovo target confirm <url> --environment staging|production --owner-confirmed`.',
    })
  }
  return parsed
}

/** Origins and project ids of the labs Kovo booted (`<kovoHome>/labs/*.json`). */
function bootedLabs(home) {
  const dir = join(home, 'labs')
  if (!existsSync(dir)) return { origins: new Set(), projectIds: new Set() }
  const records = readdirSync(dir)
    .filter(name => name.endsWith('.json'))
    .map(name => readLabRecord(home, name.slice(0, -'.json'.length)))
    .filter(rec => rec !== null)
  return { origins: new Set(records.map(r => r.origin).filter(Boolean)), projectIds: new Set(records.map(r => r.projectId)) }
}

/**
 * Decide whether a scan may start. `origins` are the normalized origins the scan will approve (its `--origin` values,
 * or the reused project's first-party assets); `projectId` is `--project` (or null).
 * @param {string} home @param {{origins:string[], projectId:string|null}} scan @returns {ScanTargetGate}
 */
export function gateScanTarget(home, scan) {
  const labs = bootedLabs(home)
  if (scan.projectId !== null && labs.projectIds.has(scan.projectId)) return { kind: 'local_lab' }
  const live = [...new Set(scan.origins)].filter(origin => !labs.origins.has(origin))
  if (live.length === 0) return { kind: 'local_lab' }
  if (live.length > 1) return { kind: 'too_many_live', origins: live }
  const confirmation = readConfirmation(home)
  if (confirmation !== null && confirmation.origin === live[0]) return { kind: 'live', confirmation }
  return { kind: 'needs_confirmation', origin: live[0], previous: confirmation }
}

/**
 * The one question the agent relays verbatim before the first scan of a live origin.
 * @param {string} origin @param {{maxRps:number, budgetUsd:number}} limits
 */
export function confirmationQuestion(origin, limits) {
  return [
    `Kovo is about to test the live app at ${origin}. Is it staging or production?`,
    'Do you own or have written permission to test this app?',
    `If yes, Kovo will send test requests to ${origin} (at most ${limits.maxRps} requests per second),`,
    'sign in only with test accounts made for this test (never your own real account),',
    `and spend at most $${limits.budgetUsd} on OpenRouter.`,
    'On staging, Kovo may create and change test data in this app.',
    'On production, Kovo runs read-only (the server refuses requests that change data),',
    'and you need to tell me why staging is not available.',
  ].join(' ')
}

/**
 * Remediation for a `needs_confirmation` gate: the exact staging command, and the production one, which needs the
 * user's own reason. @param {string} origin
 */
export function confirmationRemediation(origin) {
  return [
    {
      text: 'Only after the user says it is staging and that they own it or have written permission to test it:',
      command: `kovo target confirm ${origin} --environment staging --owner-confirmed --json`,
    },
    {
      text:
        'Only after the user says it is production, that they own it or have written permission, and why staging is ' +
        `not available: kovo target confirm ${origin} --environment production --owner-confirmed ` +
        '--staging-unavailable "<the user\'s reason, in their words>" --json',
      command: null,
    },
  ]
}

function targetEnvelope(ctx, flags, started, status, data, remediation) {
  if (!flags.json) {
    ;(status === 'ok' ? ctx.out : ctx.err)(data.message)
    for (const fix of remediation) ctx.err(fix.command ? `  ${fix.text} ${fix.command}` : `  ${fix.text}`)
    return AGENT_EXIT_CODES[status]
  }
  return emitAgentEnvelope({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: data.command,
    status,
    exitCode: AGENT_EXIT_CODES[status],
    data,
    warnings: [],
    remediation,
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)) },
  }, { write: ctx.write })
}

function liveDefaults() {
  return { maxRps: LIVE_DEFAULT_MAX_RPS, budgetPreset: LIVE_DEFAULT_BUDGET_PRESET }
}

/** @returns {LiveConfirmation} */
function parseConfirm(flags, positionals, nowMs) {
  const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })
  const example = 'kovo target confirm https://staging.example.com --environment staging --owner-confirmed'
  if (positionals.length !== 1) throw usage('Give the app URL: `kovo target confirm <url> ...`.', example)
  const origin = normalizeOrigin(positionals[0], '<url>')
  if (flags.environment !== 'staging' && flags.environment !== 'production') {
    throw usage(`--environment must be staging or production (got "${flags.environment ?? ''}").`, example)
  }
  if (flags['owner-confirmed'] !== true) {
    throw usage(
      '--owner-confirmed records the user\'s own "yes" to "Do you own or have written permission to test this app?". ' +
        'Ask the user and wait for their answer; never assume it.',
      example,
    )
  }
  const confirmedAt = new Date(nowMs).toISOString()
  const reason = String(flags['staging-unavailable'] ?? '').trim()
  if (flags.environment === 'staging') {
    if (flags['staging-unavailable'] !== undefined) throw usage('--staging-unavailable is only for --environment production.', example)
    return { kind: 'staging', origin, confirmedAt, ownerConfirmed: true }
  }
  if (reason === '' || reason.length > MAX_REASON_CHARS) {
    throw usage(
      `Production needs the user's reason why staging is not available: --staging-unavailable "<reason>" ` +
        `(1-${MAX_REASON_CHARS} characters).`,
      `kovo target confirm ${origin} --environment production --owner-confirmed --staging-unavailable "<reason>"`,
    )
  }
  return { kind: 'production', origin, confirmedAt, ownerConfirmed: true, stagingUnavailableReason: reason }
}

/** `kovo target confirm <url> --environment staging|production --owner-confirmed [--staging-unavailable <reason>]`. */
export async function cmdTargetConfirm(ctx, flags, positionals) {
  const started = ctx.now()
  const home = resolveHome(ctx, flags.dir)
  let confirmation
  try {
    confirmation = parseConfirm(flags, positionals, ctx.now())
  } catch (error) {
    if (!(error instanceof CliError) || !flags.json) throw error
    const message = error.hint ? `${error.message} Example: ${error.hint}` : error.message
    return targetEnvelope(ctx, flags, started, error.exitCode === 8 ? 'usage' : 'error', { command: 'target confirm', message }, [])
  }
  const previous = readConfirmationOrNull(home)
  mkdirSync(home, { recursive: true })
  writePrivateFile(targetPath(home), `${JSON.stringify(confirmation, null, 2)}\n`)
  const replaced =
    previous !== null && previous.origin !== confirmation.origin ? ` It replaces the confirmation for ${previous.origin}.` : ''
  const mode = confirmation.kind === 'production'
    ? 'Production scans run read-only and refuse --tier 3.'
    : 'Kovo may create and change test data in this app.'
  const message =
    `Recorded: the user owns or may test ${confirmation.origin} (${confirmation.kind}).${replaced} ${mode} ` +
    `Scans default to ${LIVE_DEFAULT_MAX_RPS} requests per second and the ${LIVE_DEFAULT_BUDGET_PRESET} spend preset; ` +
    'use test accounts only.'
  return targetEnvelope(ctx, flags, started, 'ok', { command: 'target confirm', target: confirmation, defaults: liveDefaults(), message }, [
    { text: 'Start the scan', command: `kovo scan --origin ${confirmation.origin} --json` },
  ])
}

/** A replaced record may be one an older CLI wrote; it is only reported, never trusted. */
function readConfirmationOrNull(home) {
  try {
    return readConfirmation(home)
  } catch (error) {
    if (error instanceof CliError || error instanceof SyntaxError) return null
    throw error
  }
}

/** `kovo target show`: the recorded live-target confirmation, if any. */
export async function cmdTargetShow(ctx, flags) {
  const started = ctx.now()
  const confirmation = readConfirmation(resolveHome(ctx, flags.dir))
  const message = confirmation === null
    ? 'No live target is confirmed. Scans of Kovo\'s local lab need no confirmation.'
    : `Confirmed live target: ${confirmation.origin} (${confirmation.kind}), at ${confirmation.confirmedAt}.`
  return targetEnvelope(ctx, flags, started, 'ok', { command: 'target show', target: confirmation, defaults: liveDefaults(), message }, [])
}

/** `kovo target clear`: forget the recorded confirmation (the next live scan asks again). */
export async function cmdTargetClear(ctx, flags) {
  const started = ctx.now()
  rmSync(targetPath(resolveHome(ctx, flags.dir)), { force: true })
  const message = 'Cleared the live-target confirmation. The next scan of a live app asks the user again.'
  return targetEnvelope(ctx, flags, started, 'ok', { command: 'target clear', target: null, message }, [])
}
