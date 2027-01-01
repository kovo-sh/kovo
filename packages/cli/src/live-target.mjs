// Live-target consent for `kovo scan`. Kovo's ladder is: (1) a local lab with fakes, (2) a local lab with some real
// services in test mode, (3) as a last resort a live deployment (staging preferred). A scan origin is a `local_lab`
// target only when Kovo itself booted it (a `<kovoHome>/labs/*.json` record); every other origin is `live`, and the
// first scan against it stops with `needs_human` until the user's own answer is recorded by `kovo target confirm`.
// One confirmation is kept, for one origin: confirming another URL replaces it, so changing the URL clears it.
// The same answer records how the user wants risky requests handled during the scan (`--approvals review|auto`).
import { existsSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { AGENT_SCHEMA_VERSION, agentExitCode, emitAgentEnvelope } from './agent-envelope.mjs'
import { isPublicDnsShape } from './lab-compose-policy.mjs'
import { isOwnLabHost } from './lab-engine.mjs'
import { labRecords } from './lab-record.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { resolveHome } from './rpc.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, isLoopbackHostname } from './util.mjs'

const LIVE_TARGET_FILE = 'live-target.json'
/**
 * `--max-rps` default for live targets. Mirrors the server's registered `defaultMaxRpsPerOrigin` in
 * src/domain/primitives.ts (this zero-dependency package cannot import src/); tests/cli-live-target.test.ts pins it.
 */
export const LIVE_DEFAULT_MAX_RPS = 10
/**
 * Named spend caps (USD). Mirrors `budgetPresets` in src/domain/primitives.ts (this zero-dependency
 * package cannot import src/); tests/budget-presets.test.ts pins the two tables equal.
 */
export const BUDGET_PRESETS = Object.freeze({ quick: 10, standard: 25, deep: 50 })
/** Spend preset for a lab scan (the server default) unless the user picks `--budget` / `--budget-usd`. */
export const LAB_DEFAULT_BUDGET_PRESET = 'standard'
/** Spend preset for live targets unless the user picks `--budget` / `--budget-usd`. */
export const LIVE_DEFAULT_BUDGET_PRESET = 'quick'
const MAX_REASON_CHARS = 500
const REASON_PLACEHOLDER = "<the user's reason>"
/**
 * The user's up-front answer to "review every risky request, or auto?" mapped to the server's approval policy
 * (`approvalPolicies` in src/domain/approval.ts). A live app never runs `yolo`.
 */
const LIVE_APPROVAL_POLICIES = Object.freeze({ review: 'strict', auto: 'auto_review' })
const APPROVAL_MODES = Object.freeze(Object.keys(LIVE_APPROVAL_POLICIES))
/** The approvals question, word for word (docs/llms-install/live-app.md quotes it). */
const APPROVALS_QUESTION =
  'Should Kovo ask you about every risky request (review all), or approve the low-risk ones itself and ask you ' +
  'only about the rest (auto)?'

/**
 * @typedef {'review' | 'auto'} ApprovalMode `review`: the user approves every risky request (`strict`); `auto`: Kovo
 *   approves the low-risk ones itself and asks about the rest (`auto_review`)
 * @typedef {{kind:'staging', origin:string, confirmedAt:string, ownerConfirmed:true, approvals:ApprovalMode}
 *   | {kind:'production', origin:string, confirmedAt:string, ownerConfirmed:true, approvals:ApprovalMode,
 *      stagingUnavailableReason:string}}
 *   LiveConfirmation the user's own answer, recorded by `kovo target confirm`
 * @typedef {{kind:'none'} | {kind:'approvals_missing', origin:string} | {kind:'confirmed', confirmation:LiveConfirmation}}
 *   StoredTarget the recorded answer; a record an older CLI wrote without `approvals` is never consent to scan
 * @typedef {{kind:'local_lab', projectId:string|null, origins:string[]}
 *   | {kind:'live', confirmation:LiveConfirmation}} ScanTarget
 *   `local_lab.origins` are the `--origin` values with a lab's forwarded host port (`127.0.0.1:<port>`) rewritten to
 *   the lab origin Kovo reaches; `projectId` is `--project`, else the project of the lab the origins belong to. In a lab they say
 *   which lab, never which part of it (`scan-scope.mjs`).
 * @typedef {ScanTarget
 *   | {kind:'needs_confirmation', origin:string, previousOrigin:string|null}
 *   | {kind:'unscannable_live', origin:string}
 *   | {kind:'too_many_live', origins:string[]}
 *   | {kind:'too_many_labs', origins:string[]}} ScanTargetGate `too_many_labs.origins`: the app's address of each
 */

/** Normalize a user-given URL to its origin; `label` names the flag or argument in the (usage) error. */
export function normalizeOrigin(raw, label = '--origin') {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`${label} must be an absolute http(s) URL (got "${raw}").`, { exitCode: 8 })
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CliError(`${label} must use http:// or https://.`, { exitCode: 8 })
  }
  return parsed.origin
}

const DNS_NAME = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/
/**
 * Whether the server accepts `origin` as a live (public) project seed: an HTTPS DNS name with a dot, no port and no
 * IP. Mirrors `parsePublicOrigin` in src/domain/project-inputs.ts (this zero-dependency package cannot import src/);
 * tests/cli-live-target.test.ts pins the two rules equal. @param {string} origin a `normalizeOrigin` result
 */
function serverAcceptsLiveOrigin(origin) {
  const url = new URL(origin)
  return url.protocol === 'https:' && url.port === '' && DNS_NAME.test(url.hostname) && !/^[\d.]+$/.test(url.hostname)
}

/** The usage error for a live origin the server refuses; `kovo lab boot` runs a local app in Kovo's own lab. */
export function unscannableLiveMessage(origin) {
  return (
    `Kovo can scan a live app only at a public HTTPS name without a port, such as https://staging.example.com ` +
    `(got ${origin}). To test an app on this computer, run it in Kovo's lab with \`kovo lab boot --json\` and scan ` +
    'the origin it returns.'
  )
}

/** How a name ends that is only known on this computer or in its own network. The server does not look at that. */
const OWN_NAMES = Object.freeze(['.localhost', '.local', '.internal', '.home.arpa'])
/**
 * Why setup does not take `raw` as the address of an app that runs, and what to do; null when nothing speaks against it.
 * @param {string} raw
 * @returns {import('./folder-place.mjs').FolderRefusal | null}
 */
export function appUrlRefusal(raw) {
  const refused = (reason, hint) => ({ kind: /** @type {const} */ ('refused'), reason, hint })
  const url = URL.canParse(raw) ? new URL(raw) : null
  const example = 'Use e.g. https://staging.example.com.'
  if (url === null) return refused('Not a URL.', example)
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password)
    return refused('The URL must be http(s) without credentials.', example)
  if (serverAcceptsLiveOrigin(url.origin) && !OWN_NAMES.some(end => url.hostname.endsWith(end))) return null
  return refused(
    'Kovo can test an app that already runs only at a public HTTPS name without a port, such as https://staging.example.com, ' +
      `and not at ${url.origin}.`,
    'For an app on this computer, run `kovo setup --json --app-folder <path>` with the folder of the app: Kovo starts it itself.',
  )
}

const targetPath = home => join(home, LIVE_TARGET_FILE)

/**
 * Whether `r` is a confirmation record, given the keys its `approvals` field adds (`approvalKeys`: 1 for a current
 * record, 0 for one an older CLI wrote). @param {Record<string, unknown>} r @param {0 | 1} approvalKeys
 */
function validRecord(r, approvalKeys) {
  const base = typeof r.origin === 'string' && r.origin !== '' && typeof r.confirmedAt === 'string' && r.ownerConfirmed === true
  if (r.kind === 'staging') return base && Object.keys(r).length === 4 + approvalKeys
  if (r.kind === 'production') {
    return base && typeof r.stagingUnavailableReason === 'string' && r.stagingUnavailableReason !== '' &&
      Object.keys(r).length === 5 + approvalKeys
  }
  return false
}

/** The recorded answer. A malformed file is an error, never read as consent. @returns {StoredTarget} */
function readStoredTarget(home) {
  const file = targetPath(home)
  if (!existsSync(file)) return { kind: 'none' }
  const parsed = JSON.parse(readPrivateFile(file))
  const r = parsed !== null && typeof parsed === 'object' ? /** @type {Record<string, unknown>} */ (parsed) : {}
  if (!Object.hasOwn(r, 'approvals') && validRecord(r, 0)) return { kind: 'approvals_missing', origin: String(r.origin) }
  if (!APPROVAL_MODES.includes(/** @type {string} */ (r.approvals)) || !validRecord(r, 1)) {
    throw new CliError(`${file} is not a valid live-target confirmation.`, {
      hint: 'Ask the user again, then run `kovo target confirm <url> --environment staging|production --owner-confirmed ' +
        '--approvals review|auto`.',
    })
  }
  return { kind: 'confirmed', confirmation: /** @type {LiveConfirmation} */ (parsed) }
}

/** The server approval policy for a confirmed live target (never `yolo`). @param {LiveConfirmation} confirmation */
export function liveApprovalPolicy(confirmation) {
  return LIVE_APPROVAL_POLICIES[confirmation.approvals]
}

/** @typedef {ReturnType<typeof labRecords>[number]} BootedLab */

/**
 * The lab that has this address: the app's own, or any other one under a name that only this lab has (its Supabase gateway).
 * @param {BootedLab[]} labs @param {string} origin @returns {BootedLab | null}
 */
export function ownerLab(labs, origin) {
  if (!URL.canParse(origin)) return null
  const { hostname } = new URL(origin)
  return labs.find(({ record }) => record.origin === origin) ??
    labs.find(({ project }) => canBeLabAsset(origin) && isOwnLabHost(project, hostname)) ?? null
}

/**
 * The lab an origin belongs to, and the origin as Kovo reaches it: a loopback port that the lab forwards from the host (`hostPorts`)
 * is the app's lab origin. @param {BootedLab[]} labs @param {string} origin @returns {{ origin: string, lab: BootedLab | null }}
 */
function labFor(labs, origin) {
  const owner = ownerLab(labs, origin)
  if (owner !== null) return { origin, lab: owner }
  const url = new URL(origin)
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
  const forwarded = url.protocol === 'http:' && isLoopbackHostname(url.hostname)
  const lab = labs.find(({ record }) => forwarded && record.origin !== '' && record.hostPorts.includes(port)) ?? null
  return { origin: lab?.record.origin ?? origin, lab }
}

/**
 * Whether an asset of a lab's project can be another container of that lab (its gateway, an API) or this computer. The lab
 * record names the app's origin only, and the lab policy gives no container a public DNS name. @param {string} origin
 */
function canBeLabAsset(origin) {
  const { hostname } = new URL(origin)
  return isLoopbackHostname(hostname) || !isPublicDnsShape(hostname)
}

/**
 * Decide whether a scan may start. `origins` are the normalized `--origin` values and `projectAssets` the reused
 * project's first-party asset origins (the scan approves both); `projectId` is `--project` (or null). A lab's project never
 * makes a live origin a lab one: it only vouches for its registered assets that {@link canBeLabAsset}.
 * @param {string} home @param {{origins:string[], projectAssets:string[], projectId:string|null}} scan
 * @returns {ScanTargetGate}
 */
export function gateScanTarget(home, scan) {
  const labs = labRecords(home)
  const matched = [...scan.origins, ...scan.projectAssets].map(origin => labFor(labs, origin))
  const named = matched.slice(0, scan.origins.length)
  const labOrigins = [...new Set(named.map(m => m.origin))]
  const firstLab = matched.find(m => m.lab !== null)?.lab?.record ?? null
  const ownLab = labs.find(({ record }) => record.projectId === scan.projectId) ?? null
  // One lab, one project: the address of a second lab would become the first one's.
  const asked = [ownLab, ...named.map(m => m.lab)].filter(lab => lab !== null)
  const each = new Map(asked.map(({ record }) => [record.projectId, record.origin]))
  if (each.size > 1) return { kind: 'too_many_labs', origins: [...each.values()] }
  const labAssets = new Set(scan.projectId !== null && ownLab !== null ? scan.projectAssets.filter(canBeLabAsset) : [])
  const live = [...new Set(matched.filter(m => m.lab === null && !labAssets.has(m.origin)).map(m => m.origin))]
  if (live.length === 0) return { kind: 'local_lab', projectId: scan.projectId ?? firstLab?.projectId ?? null, origins: labOrigins }
  if (live.length > 1) return { kind: 'too_many_live', origins: live }
  if (!serverAcceptsLiveOrigin(live[0])) return { kind: 'unscannable_live', origin: live[0] }
  const stored = readStoredTarget(home)
  if (stored.kind === 'confirmed' && stored.confirmation.origin === live[0]) {
    return { kind: 'live', confirmation: stored.confirmation }
  }
  const previousOrigin =
    stored.kind === 'confirmed' ? stored.confirmation.origin : stored.kind === 'approvals_missing' ? stored.origin : null
  return { kind: 'needs_confirmation', origin: live[0], previousOrigin }
}

/**
 * The one question the agent relays verbatim before the first scan of a live origin.
 * @param {string} origin @param {{maxRps:number, budgetUsd:number}} limits @param {string} provider the name of the one that is paid
 */
export function confirmationQuestion(origin, limits, provider) {
  return [
    `Kovo is about to test the live app at ${origin}. Is it staging or production?`,
    'Do you own or have written permission to test this app?',
    `If yes, Kovo will send test requests to ${origin} (at most ${limits.maxRps} requests per second),`,
    'sign in only with test accounts made for this test (never your own real account),',
    `and spend at most $${limits.budgetUsd} on ${provider}.`,
    'On staging, Kovo may create and change test data in this app.',
    'On production, Kovo runs read-only (the server refuses requests that change data),',
    'and you need to tell me why staging is not available.',
    APPROVALS_QUESTION,
    'In auto mode Kovo still always asks you before a request that may delete data, send email or text messages,',
    'make a payment, or change an account, role or permission,',
    'and you can review every request it approved itself after the run.',
  ].join(' ')
}

/**
 * Remediation for a `needs_confirmation` gate: the exact staging command, and the production one, which needs the
 * user's own reason. @param {{ platform: string }} ctx @param {string} origin
 */
export function confirmationRemediation(ctx, origin) {
  const said = { review: 'review all', auto: 'auto' }
  return APPROVAL_MODES.flatMap(mode => [
    {
      text:
        'Only after the user says it is staging, that they own it or have written permission to test it, ' +
        `and chose ${said[mode]}:`,
      command: kovoCommand(['target', 'confirm', origin, '--environment', 'staging', '--owner-confirmed', '--approvals', mode, '--json'], ctx),
    },
    {
      text:
        'Only after the user says it is production, that they own it or have written permission, why staging is ' +
        `not available, and chose ${said[mode]}. Replace the placeholder with their reason, in their words:`,
      command:
        `${kovoCommand(['target', 'confirm', origin, '--environment', 'production', '--owner-confirmed', '--approvals', mode], ctx)} ` +
        `--staging-unavailable "${REASON_PLACEHOLDER}" --json`,
    },
  ])
}

function targetEnvelope(ctx, flags, started, status, data, remediation) {
  if (!flags.json) {
    ;(status === 'ok' ? ctx.out : ctx.err)(data.message)
    for (const fix of remediation) ctx.err(fix.command ? `  ${fix.text} ${fix.command}` : `  ${fix.text}`)
    return agentExitCode(data.command, status)
  }
  return emitAgentEnvelope({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: data.command,
    status,
    exitCode: agentExitCode(data.command, status),
    data,
    warnings: [],
    remediation: remediation.map(fix => ({ code: 'next_step', message: fix.text, command: fix.command })),
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  }, { write: ctx.write })
}

function liveDefaults() {
  return { maxRps: LIVE_DEFAULT_MAX_RPS, budgetPreset: LIVE_DEFAULT_BUDGET_PRESET }
}

/** @returns {LiveConfirmation} */
function parseConfirm(flags, positionals, nowMs) {
  const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })
  const example =
    'kovo target confirm https://staging.example.com --environment staging --owner-confirmed --approvals review'
  if (positionals.length !== 1) throw usage('Give the app URL: `kovo target confirm <url> ...`.', example)
  const origin = normalizeOrigin(positionals[0], '<url>')
  if (!serverAcceptsLiveOrigin(origin)) throw usage(unscannableLiveMessage(origin), example)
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
  if (!APPROVAL_MODES.includes(flags.approvals)) {
    throw usage(
      `--approvals must be review or auto (got "${flags.approvals ?? ''}"). It records the user's own answer to ` +
        `"${APPROVALS_QUESTION}" Ask the user and wait for their answer; never pick it yourself.`,
      example,
    )
  }
  /** @type {ApprovalMode} */
  const approvals = flags.approvals
  const confirmedAt = new Date(nowMs).toISOString()
  const reason = String(flags['staging-unavailable'] ?? '').trim()
  if (flags.environment === 'staging') {
    if (flags['staging-unavailable'] !== undefined) throw usage('--staging-unavailable is only for --environment production.', example)
    return { kind: 'staging', origin, confirmedAt, ownerConfirmed: true, approvals }
  }
  if (reason === REASON_PLACEHOLDER) {
    throw usage(`Replace ${REASON_PLACEHOLDER} with the reason the user gave you, in their words. Ask them if they did not.`, example)
  }
  if (reason === '' || reason.length > MAX_REASON_CHARS) {
    throw usage(
      `Production needs the user's reason why staging is not available: --staging-unavailable "<reason>" ` +
        `(1-${MAX_REASON_CHARS} characters).`,
      `${kovoCommand(['target', 'confirm', origin, '--environment', 'production', '--owner-confirmed', '--approvals', approvals])} ` +
        '--staging-unavailable "<reason>"',
    )
  }
  return { kind: 'production', origin, confirmedAt, ownerConfirmed: true, approvals, stagingUnavailableReason: reason }
}

/**
 * `kovo target confirm <url> --environment staging|production --owner-confirmed --approvals review|auto
 * [--staging-unavailable <reason>]`.
 */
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
  const approvals = confirmation.approvals === 'review'
    ? 'Kovo asks the user about every risky request.'
    : 'Kovo approves low-risk requests itself and asks the user about the rest; `kovo runs inspect <run-id> --json` ' +
      'lists what it approved.'
  const message =
    `Recorded: the user owns or may test ${confirmation.origin} (${confirmation.kind}).${replaced} ${mode} ${approvals} ` +
    `Scans default to ${LIVE_DEFAULT_MAX_RPS} requests per second and the ${LIVE_DEFAULT_BUDGET_PRESET} spend preset; ` +
    'use test accounts only.'
  const data = {
    command: 'target confirm', target: confirmation, approvalPolicy: liveApprovalPolicy(confirmation), defaults: liveDefaults(), message,
  }
  return targetEnvelope(ctx, flags, started, 'ok', data, [
    { text: 'Start the scan', command: kovoCommand(['scan', '--origin', confirmation.origin, '--json'], ctx) },
  ])
}

/** A replaced record may be one an older CLI wrote; it is only reported, never trusted. */
function readConfirmationOrNull(home) {
  try {
    const stored = readStoredTarget(home)
    if (stored.kind === 'none') return null
    return stored.kind === 'confirmed' ? stored.confirmation : { origin: stored.origin }
  } catch (error) {
    if (error instanceof CliError || error instanceof SyntaxError) return null
    throw error
  }
}

/** `kovo target show`: the recorded live-target confirmation, if any. */
export async function cmdTargetShow(ctx, flags) {
  const started = ctx.now()
  const stored = readStoredTarget(resolveHome(ctx, flags.dir))
  const confirmation = stored.kind === 'confirmed' ? stored.confirmation : null
  const message = stored.kind === 'confirmed'
    ? `Confirmed live target: ${stored.confirmation.origin} (${stored.confirmation.kind}, approvals ` +
      `${stored.confirmation.approvals}), at ${stored.confirmation.confirmedAt}.`
    : stored.kind === 'approvals_missing'
      ? `${stored.origin} was confirmed before Kovo asked about approvals; the next scan asks the user again.`
      : 'No live target is confirmed. Scans of Kovo\'s local lab need no confirmation.'
  return targetEnvelope(ctx, flags, started, 'ok', { command: 'target show', target: confirmation, defaults: liveDefaults(), message }, [])
}

/** `kovo target clear`: forget the recorded confirmation (the next live scan asks again). */
export async function cmdTargetClear(ctx, flags) {
  const started = ctx.now()
  rmSync(targetPath(resolveHome(ctx, flags.dir)), { force: true })
  const message = 'Cleared the live-target confirmation. The next scan of a live app asks the user again.'
  return targetEnvelope(ctx, flags, started, 'ok', { command: 'target clear', target: null, message }, [])
}
