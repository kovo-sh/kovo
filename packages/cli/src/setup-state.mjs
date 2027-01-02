// `kovo setup` resumable step machine: Kovo (not the coding agent) owns progress in `<kovoHome>/setup-state.json`.
// Pure transitions (`applyOutcome`, `nextStep`, `statusData`) plus atomic owner-only persistence (`load`, `advance`,
// `runStep`). Re-running a step that is already `done` is skipped, so resume is idempotent.
import { randomUUID } from 'node:crypto'
import { mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { validChat } from './agent-chat.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { isOpenRouter, isPlace, MODEL_PROVIDERS, placeInUse } from './model-providers.mjs'
import { readPrivateFile } from './private-file.mjs'
import { CliError } from './util.mjs'

/** Ordered setup steps. @type {readonly SetupStep[]} */
export const SETUP_STEPS = Object.freeze([
  'preflight',
  'runtime',
  'start',
  'model_key',
  'app',
  'lab_boot',
  'ready',
])
export const SETUP_STATE_FILE = 'setup-state.json'
export const SETUP_STATE_VERSION = 1
/** An older Kovo kept here which live app the user let it scan. Kovo scans only labs now. */
const LIVE_TARGET_FILE = 'live-target.json'

/** Exact command that performs (or resumes) each step. */
export const STEP_COMMANDS = Object.freeze({
  preflight: 'kovo setup --json',
  runtime: 'kovo setup --json',
  start: 'kovo setup --json',
  model_key: 'kovo setup --json',
  app: 'kovo setup --json',
  lab_boot: 'kovo lab boot --json',
  ready: 'kovo setup --json',
})

/** Steps the user may skip and finish later (`kovo setup --skip-model-key`), with the command that finishes them. */
export const SKIPPABLE_STEPS = Object.freeze({ model_key: 'kovo setup --json --model-key' })

/**
 * @typedef {'preflight'|'runtime'|'start'|'model_key'|'app'|'lab_boot'|'ready'} SetupStep
 * @typedef {{text: string, command: string | null}} Remediation
 * @typedef {{kind:'repo', path:string} | {kind:'folder', path:string} | {kind:'github', url:string, path:string}} SetupApp
 * @typedef {({status:'pending'}
 *   | {status:'done', at:string, details:Record<string, unknown>}
 *   | {status:'skipped', at:string, reason:string, command:string}
 *   | {status:'needs_human', at:string, reason:string, action:string}
 *   | {status:'failed', at:string, reason:string, remediation:Remediation[], command?:string}) & {tookMs?:number}} StepRecord `failed.command`:
 *   what runs the step again after this failure; absent: the step's own command ({@link stepCommand}). `tookMs`:
 *   how long Kovo has worked on the step so far, without the time it waited for somebody; absent: not known
 * @typedef {{bootId:string, choice:'pending'|'now'|'later', chat?:import('./agent-chat.mjs').AgentChat}} SetupRestart `chat`: the
 *   chat whose agent asked for the restart, until an agent calls again after it (`setup-windows.mjs`)
 * @typedef {'ask'|'skip'} ModelKeyChoice `skip`: the user chose "later" for the key (survives a Windows restart)
 * @typedef {'vm'|'native'} RuntimeSetting `kovo setup --runtime` (Linux): the Kovo VM (default) or native Docker
 * @typedef {{setting:'vm', engine:'vm'} | {setting:'vm', engine:'native', fallback:string}
 *   | {setting:'native', engine:'native'}} RuntimeSelection the Linux sandbox setup chose; `fallback` says why the
 *   default VM could not run (no usable /dev/kvm)
 * @typedef {{stage:import('./openrouter-auth.mjs').SignInStage, reason:string, at:string,
 *   provider?:import('./model-providers.mjs').ProviderId}} SignInFailure the last key that did not get into Kovo (redacted text);
 *   `provider`: whose key it was, absent for OpenRouter
 * @typedef {{kind:'agent', since:string} | {kind:'human'}} SetupDriver who has driven setup so far: `agent` once any
 *   agent-surface call (`kovo setup --json`) ran since `since`, else `human` (only plain terminal `kovo setup` calls)
 * @typedef {({kind:'current'} | {kind:'folder', path:string} | {kind:'github', url:string})
 *   & {cwd:string}} NamedApp the app an `--app-*` option named; `cwd`: the folder that call ran in
 * @typedef {'restore'|'boot'|'stopped'} LabReturn what brings the lab of the chosen app up: setup restores it, or `kovo lab boot`;
 *   `stopped`: the user stopped it, so that is for them to say
 * @typedef {{provider:string, from:string, mark:string}} AskedKey a found key: whose, where it is, its mark (`found-model-key.mjs`)
 * @typedef {{version:1, startedAt:string, restartPending:boolean, restart?:SetupRestart, app:SetupApp|null,
 *   modelKeyChoice?:ModelKeyChoice, runtime?:RuntimeSelection, signInFailure?:SignInFailure, driver?:SetupDriver,
 *   labBootedAt?:string, labBoots?:Record<string, string>, leftLabs?:string[], keptKey?:Record<string, unknown>,
 *   passedKeys?:string[], askedKey?:AskedKey, namedApp?:NamedApp, hadAddress?:true, modelProvider?:import('./model-providers.mjs').ModelPlace,
 *   declinedKeyPlace?:import('./model-providers.mjs').ModelPlace, usedModels?:import('./model-providers.mjs').UsedModels, setupId?:string,
 *   declinedKey?:Record<string, unknown>, isFirst?:true,
 *   steps:Record<SetupStep, StepRecord>}} SetupState
 *   `runtime` is absent until Linux setup selects its sandbox; `signInFailure` is absent unless a browser sign-in
 *   failed since the key step last finished; `labBootedAt` is when the app's lab last booted, while its boot
 *   step is open again (`reopenLostSandbox`, `withOtherApp`); `labBoots` is when the labs of other apps last booted, by folder; `leftLabs` are the folders of apps the user moved on from whose lab setup
 *   still has to stop (`withOtherApp`); `driver` is absent only in state files written before it was recorded;
 *   `keptKey` is what the key step had recorded when a plain uninstall kept the server's data, with the key in it, until the key
 *   step has run again; `declinedKeyPlace` says whose that key was, once the user has said no to it, until a key is saved;
 *   `declinedKey` is the `keptKey` of before that no, for a yes that takes it back, until a key is saved or Kovo is uninstalled;
 *   `usedModels` are the profile ids of the models that were in use at the providers Kovo has left, for the way back;
 *   `passedKeys` are the marks of each key that was there but does not count, because its provider refused it
 *   or the user wants another one (`found-model-key.mjs`), until the user takes that back or skips the key;
 *   `askedKey` is the found key of the last question, the only one a later `--found-key yes` is about, until a key is saved;
 *   `modelProvider` is the provider the user asked for with `--model-provider`, until a key of it is saved (the key step's details say
 *   which one is in use);
 *   `namedApp` is the app an option named, until the app step has run;
 *   `hadAddress`: an older Kovo took the address of a running app, until an app is chosen ({@link HAD_ADDRESS});
 *   `isFirst`: the first setup in this home, which a reset ends and an uninstall does not (`serverMayHaveKey` in `model-key-state.mjs`);
 *   `setupId` names this setup together with the server it has ({@link withNewId}); absent for the first one
 * @typedef {{kind:'done', details?:Record<string, unknown>, app?:SetupApp}
 *   | {kind:'pending'}
 *   | {kind:'skipped', reason:string}
 *   | {kind:'needs_human', reason:string, action:string}
 *   | {kind:'restart_required', reason:string, action:string}
 *   | {kind:'failed', reason:string, remediation:Remediation[], command?:string}} StepOutcome `command`: see {@link StepRecord}
 */

/** `<kovoHome>/setup-state.json`. */
export function setupStatePath(kovoHome) {
  return join(kovoHome, SETUP_STATE_FILE)
}

/** @param {number} nowMs @returns {SetupState} */
export function initialSetupState(nowMs) {
  const steps = /** @type {Record<SetupStep, StepRecord>} */ ({})
  for (const step of SETUP_STEPS) steps[step] = { status: 'pending' }
  return {
    version: SETUP_STATE_VERSION,
    startedAt: new Date(nowMs).toISOString(),
    restartPending: false,
    app: null,
    modelKeyChoice: 'ask',
    driver: { kind: 'human' },
    steps,
  }
}

function assertStep(step) {
  if (!SETUP_STEPS.includes(step))
    throw new CliError(`Unknown setup step: ${String(step)}`, { exitCode: 8 })
}

/** A step later steps may follow: done, or skipped by the user. */
export const isPassed = rec => rec.status === 'done' || rec.status === 'skipped'

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isStr = v => typeof v === 'string' && v.length > 0

/**
 * The Kovo project setup's lab boot registered for `repo`, so a re-boot after `kovo lab down` (or a lost lab record)
 * reuses it instead of registering a new project. @param {SetupState} state @param {string} repo
 * @returns {string | null}
 */
export function labProjectId(state, repo) {
  const rec = state.steps.lab_boot
  if (rec.status !== 'done' || state.app?.path !== repo) return null
  const id = isObj(rec.details) ? rec.details.projectId : undefined
  return isStr(id) ? id : null
}

function validRemediation(list) {
  return (
    Array.isArray(list) &&
    list.every(r => isObj(r) && isStr(r.text) && (r.command === null || isStr(r.command)))
  )
}

function validApp(app) {
  if (!isObj(app)) return false
  switch (app.kind) {
    case 'repo':
    case 'folder':
      return isStr(app.path)
    case 'github':
      return isStr(app.url) && isStr(app.path)
    default:
      return false
  }
}

function validRuntime(sel) {
  if (!isObj(sel)) return false
  if (sel.setting === 'native') return sel.engine === 'native' && Object.keys(sel).length === 2
  if (sel.setting !== 'vm') return false
  if (sel.engine === 'vm') return Object.keys(sel).length === 2
  return sel.engine === 'native' && isStr(sel.fallback) && Object.keys(sel).length === 3
}

export const SIGN_IN_STAGES = Object.freeze(['key_input', 'callback', 'link_ended', 'code_exchange', 'key_check', 'key_save'])

function validSignInFailure(f) {
  if (!isObj(f)) return false
  const { stage, reason, at, provider, ...more } = f
  const known = provider === undefined || MODEL_PROVIDERS.some(({ id }) => id === provider)
  return SIGN_IN_STAGES.includes(stage) && isStr(reason) && isStr(at) && known && Object.keys(more).length === 0
}

function validDriver(d) {
  if (!isObj(d)) return false
  if (d.kind === 'human') return Object.keys(d).length === 1
  return d.kind === 'agent' && isStr(d.since) && Object.keys(d).length === 2
}

/** One without a mark, as Kovo wrote it for a short time, is no key that is there: setup asks again. */
function validAskedKey(key) {
  return isObj(key) && Object.values(key).every(isStr)
}

function validNamedApp(app) {
  if (!isObj(app) || !isStr(app.cwd)) return false
  switch (app.kind) {
    case 'current':
      return true
    case 'folder':
      return isStr(app.path)
    case 'github':
      return isStr(app.url)
    default:
      return false
  }
}

function validRecord(rec) {
  if (!isObj(rec)) return false
  if (rec.tookMs !== undefined && !(Number.isSafeInteger(rec.tookMs) && rec.tookMs >= 0)) return false
  switch (rec.status) {
    case 'pending':
      return true
    case 'done':
      return isStr(rec.at) && isObj(rec.details)
    case 'skipped':
      return isStr(rec.at) && isStr(rec.reason) && isStr(rec.command)
    case 'needs_human':
      return isStr(rec.at) && isStr(rec.reason) && isStr(rec.action)
    case 'failed':
      return isStr(rec.at) && isStr(rec.reason) && validRemediation(rec.remediation) && (rec.command === undefined || isStr(rec.command))
    default:
      return false
  }
}

/** Structural validation of a parsed state file; returns a reason string when invalid, else null. */
export function validateSetupState(value) {
  if (!isObj(value)) return 'not an object'
  if (value.version !== SETUP_STATE_VERSION) return `unsupported version ${String(value.version)}`
  if (!isStr(value.startedAt)) return 'missing startedAt'
  if (typeof value.restartPending !== 'boolean') return 'missing restartPending'
  if (value.restart !== undefined && (!isObj(value.restart) || !isStr(value.restart.bootId) ||
    !['pending', 'now', 'later'].includes(value.restart.choice) ||
    (value.restart.chat !== undefined && !validChat(value.restart.chat)))) return 'invalid restart record'
  if (value.app !== null && !validApp(value.app)) return 'invalid app'
  // Absent in state files written before the choice was persisted (read as `ask`).
  if (value.modelKeyChoice !== undefined && !['ask', 'skip'].includes(value.modelKeyChoice))
    return 'invalid modelKeyChoice'
  if (value.runtime !== undefined && !validRuntime(value.runtime)) return 'invalid runtime'
  if (value.signInFailure !== undefined && !validSignInFailure(value.signInFailure)) return 'invalid signInFailure'
  if (value.driver !== undefined && !validDriver(value.driver)) return 'invalid driver'
  if (value.labBootedAt !== undefined && !isStr(value.labBootedAt)) return 'invalid labBootedAt'
  if (value.labBoots !== undefined && !(isObj(value.labBoots) && Object.values(value.labBoots).every(isStr))) return 'invalid labBoots'
  if (value.leftLabs !== undefined && !(Array.isArray(value.leftLabs) && value.leftLabs.every(isStr))) return 'invalid leftLabs'
  if (value.keptKey !== undefined && !isObj(value.keptKey)) return 'invalid keptKey'
  if (value.isFirst !== undefined && value.isFirst !== true) return 'invalid isFirst'
  if (value.declinedKey !== undefined && !isObj(value.declinedKey)) return 'invalid declinedKey'
  if (value.declinedKeyPlace !== undefined && !isPlace(value.declinedKeyPlace)) return 'invalid declinedKeyPlace'
  if (value.usedModels !== undefined && !(isObj(value.usedModels) && Object.values(value.usedModels).every(isStr))) return 'invalid usedModels'
  if (value.passedKeys !== undefined && !(Array.isArray(value.passedKeys) && value.passedKeys.every(isStr))) return 'invalid passedKeys'
  if (value.askedKey !== undefined && !validAskedKey(value.askedKey)) return 'invalid askedKey'
  if (value.namedApp !== undefined && !validNamedApp(value.namedApp)) return 'invalid namedApp'
  if (value.hadAddress !== undefined && value.hadAddress !== true) return 'invalid hadAddress'
  if (value.modelProvider !== undefined && !isPlace(value.modelProvider)) return 'invalid modelProvider'
  if (value.setupId !== undefined && !isStr(value.setupId)) return 'invalid setupId'
  if (!isObj(value.steps)) return 'missing steps'
  for (const step of SETUP_STEPS)
    if (!validRecord(value.steps[step])) return `invalid step record: ${step}`
  const extra = Object.keys(value.steps).filter(k => !SETUP_STEPS.includes(k))
  if (extra.length) return `unknown steps: ${extra.join(', ')}`
  // A done step after an unfinished one is unreachable through `applyOutcome`.
  const firstOpen = SETUP_STEPS.findIndex(s => !isPassed(value.steps[s]))
  if (firstOpen >= 0 && SETUP_STEPS.slice(firstOpen + 1).some(s => isPassed(value.steps[s])))
    return 'steps done out of order'
  const badSkip = SETUP_STEPS.find(s => value.steps[s].status === 'skipped' && !(s in SKIPPABLE_STEPS))
  if (badSkip) return `step cannot be skipped: ${badSkip}`
  if (value.steps.app.status === 'done' && value.app === null) return 'app step done without an app'
  return null
}

/**
 * Pure transition: record `outcome` for `step`. Steps complete strictly in order; an earlier unfinished step throws.
 * A `restart_required` outcome (Windows only; a Linux restart is a plain `needs_human`) parks the step as `needs_human` and sets `restartPending`; the next outcome for that
 * step clears it. A `pending` outcome (the step waits for the agent's own next move) clears an earlier failure.
 * @param {SetupState} state @param {SetupStep} step @param {StepOutcome} outcome @param {number} nowMs
 * @param {number | null} [workedMs] how long Kovo has worked on the step for this outcome; null: not known. A step that had passed
 *   keeps its time
 * @returns {SetupState}
 */
export function applyOutcome(state, step, outcome, nowMs, workedMs = null) {
  assertStep(step)
  const idx = SETUP_STEPS.indexOf(step)
  const blocker = SETUP_STEPS.slice(0, idx).find(s => !isPassed(state.steps[s]))
  if (blocker)
    throw new CliError(`Setup step "${step}" cannot run before "${blocker}" is done.`, {
      exitCode: 8,
    })
  const at = new Date(nowMs).toISOString()
  const restartWasPending = state.restartPending && state.steps[step].status === 'needs_human'
  let record
  let restartPending = restartWasPending ? false : state.restartPending
  let app = state.app
  switch (outcome.kind) {
    case 'done': {
      if (step === 'app') {
        if (!validApp(outcome.app))
          throw new CliError('The app step needs a valid app selection.', { exitCode: 8 })
        app = outcome.app
      } else if (outcome.app !== undefined) {
        throw new CliError(`Only the app step records an app (got one for "${step}").`, {
          exitCode: 8,
        })
      }
      record = { status: 'done', at, details: isObj(outcome.details) ? outcome.details : {} }
      break
    }
    case 'pending':
      record = { status: 'pending' }
      break
    case 'skipped':
      if (!(step in SKIPPABLE_STEPS))
        throw new CliError(`Setup step "${step}" cannot be skipped.`, { exitCode: 8 })
      record = { status: 'skipped', at, reason: outcome.reason, command: SKIPPABLE_STEPS[step] }
      break
    case 'needs_human':
      record = { status: 'needs_human', at, reason: outcome.reason, action: outcome.action }
      break
    case 'restart_required':
      record = { status: 'needs_human', at, reason: outcome.reason, action: outcome.action }
      restartPending = true
      break
    case 'failed':
      if (!validRemediation(outcome.remediation))
        throw new CliError('A failed step needs a remediation list.', { exitCode: 8 })
      record = { status: 'failed', at, reason: outcome.reason, remediation: outcome.remediation }
      if (outcome.command !== undefined) record.command = outcome.command
      break
    default:
      throw new CliError(`Unknown step outcome: ${String(/** @type {any} */ (outcome).kind)}`, {
        exitCode: 8,
      })
  }
  const before = state.steps[step]
  const tookMs = workedMs === null || isPassed(before) ? before.tookMs : (before.tookMs ?? 0) + workedMs
  if (tookMs !== undefined) record.tookMs = tookMs
  if (!validRecord(record))
    throw new CliError(`Invalid outcome for setup step "${step}".`, { exitCode: 8 })
  // A saved or skipped key settles the last sign-in failure.
  const { signInFailure, ...kept } = state
  const settled = step === 'model_key' && isPassed(record)
  const base = settled || signInFailure === undefined ? { ...kept } : { ...kept, signInFailure }
  if (step === 'lab_boot' && isPassed(record)) delete base.labBootedAt
  if (settled) delete base.keptKey
  if (settled && record.status === 'skipped') delete base.passedKeys
  if (settled && record.status === 'done') delete base.askedKey
  // After a "later" it is still the one the user wants.
  if (settled && record.status === 'done') delete base.modelProvider
  if (settled && record.status === 'done') delete base.declinedKey
  if (settled && record.status === 'done') delete base.declinedKeyPlace
  if (step === 'app' && record.status !== 'pending') delete base.namedApp
  if (step === 'app' && isPassed(record)) delete base.hadAddress
  return { ...base, restartPending, app, steps: { ...state.steps, [step]: record } }
}

/** Why setup asks for the app again (`hadAddress`). */
export const HAD_ADDRESS = 'Kovo tests only apps that it runs itself, and this setup had the address of a running app instead.'

/**
 * Pure migration: an older Kovo took the address of a running app, which no scan accepts, so the app step is open again and says why.
 * @param {any} raw a parsed state file, not yet validated @returns {any} `raw` itself when it holds no address
 */
function withoutAddress(raw) {
  if (!isObj(raw) || !isObj(raw.steps) || (raw.app?.kind !== 'url' && raw.namedApp?.kind !== 'running_url')) return raw
  const { namedApp: _, ...chosen } = raw
  // The user has changed to a folder since.
  if (isObj(raw.app) && raw.app.kind !== 'url') return chosen
  // When that app was registered says nothing of a lab.
  const { labBootedAt: __, ...rest } = chosen
  const app = { status: 'needs_human', at: raw.startedAt, reason: `${HAD_ADDRESS} Which app should Kovo test?`, action: 'Choose the app to test.' }
  const open = { app, lab_boot: { status: 'pending' }, ready: { status: 'pending' } }
  return { ...rest, app: null, hadAddress: true, steps: { ...raw.steps, ...open } }
}

/**
 * Load the state file, and clear what an older Kovo kept about a live app there and beside it. A missing file is a fresh state. A corrupt or unreadable file fails closed with a reset hint
 * rather than silently restarting setup.
 * @param {string} kovoHome @param {number} nowMs @returns {SetupState}
 */
export function loadSetupState(kovoHome, nowMs) {
  const path = setupStatePath(kovoHome)
  rmSync(join(kovoHome, LIVE_TARGET_FILE), { force: true })
  let raw
  try {
    raw = readPrivateFile(path)
  } catch (error) {
    if (error && error.code === 'ENOENT') return { ...initialSetupState(nowMs), isFirst: true }
    throw new CliError(`Cannot read ${path}: ${error.message}`, {
      hint: 'kovo setup --reset --json',
    })
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new CliError(`${path} is not valid JSON.`, { hint: 'kovo setup --reset --json' })
  }
  const state = withoutAddress(parsed)
  const invalid = validateSetupState(state)
  if (invalid)
    throw new CliError(`${path} is invalid (${invalid}).`, { hint: 'kovo setup --reset --json' })
  if (state !== parsed) saveSetupState(kovoHome, state)
  return state
}

/**
 * From here on what a job or a sign-in has reported is about another setup, or about another server (`reports.mjs`): the user begins anew,
 * or Kovo leaves its sandbox or has lost it. @param {SetupState} state @returns {SetupState}
 */
export const withNewId = state => ({ ...state, setupId: randomUUID() })

/**
 * For a report that is written now: what it is about. Empty for the first setup; null when the state cannot be read, so that nobody knows.
 * @param {string} home @returns {{ setupId?: string } | null}
 */
export function aboutNow(home) {
  try {
    const { setupId } = loadSetupState(home, 0)
    return setupId === undefined ? {} : { setupId }
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * Is this report about another setup, or server, than `now`? Not while nobody knows which one is here.
 * @param {{ setupId?: string }} report @param {{ setupId?: string } | null} now
 */
export const isOfOther = (report, now) => now !== null && report.setupId !== now.setupId

/** Durable owner-only write (tmp file mode 600, fsync, rename, directory fsync): a crash never loses progress. */
export function saveSetupState(kovoHome, state) {
  const invalid = validateSetupState(state)
  if (invalid) throw new CliError(`Refusing to save an invalid setup state (${invalid}).`)
  mkdirSync(kovoHome, { recursive: true, mode: 0o700 })
  writeFileDurable(setupStatePath(kovoHome), `${JSON.stringify(state, null, 2)}\n`, 0o600)
}

/** Load, apply `outcome` to `step`, persist atomically; returns the new state. `workedMs`: see {@link applyOutcome}. */
export function advance(kovoHome, step, outcome, nowMs, workedMs = null) {
  const next = applyOutcome(loadSetupState(kovoHome, nowMs), step, outcome, nowMs, workedMs)
  saveSetupState(kovoHome, next)
  return next
}

/**
 * Forget setup's progress after an uninstall that kept Kovo's data, but not what a later install would ask for again: the saved
 * key, which is in that data, or whose key the user has refused, or their "later", and with `sandboxKept` which Linux sandbox Kovo ran on, because
 * a later install must not choose the other one. The data decides then, so a fallback to native Docker is kept like a choice of it.
 * @param {string} kovoHome @param {number} nowMs @param {boolean} sandboxKept
 */
export function resetKeepingAnswers(kovoHome, nowMs, sandboxKept) {
  const before = loadSetupState(kovoHome, nowMs)
  const key = before.steps.model_key
  const { declinedKeyPlace } = before
  const keptKey = declinedKeyPlace !== undefined ? undefined : key.status === 'done' ? key.details : before.keptKey
  const engine = linuxEngine(before)
  const answers = {
    ...(before.modelKeyChoice === 'skip' ? { modelKeyChoice: before.modelKeyChoice } : {}),
    ...(keptKey === undefined ? {} : { keptKey }),
    ...(declinedKeyPlace === undefined ? {} : { declinedKeyPlace }),
    ...(before.usedModels === undefined ? {} : { usedModels: before.usedModels }),
    ...(sandboxKept && (before.runtime !== undefined || isPassed(before.steps.runtime)) ? { runtime: { setting: engine, engine } } : {}),
  }
  // With nothing to keep the home is as before setup, also for `kovo up`. That it was not the first is then in `noteKeyWord` alone.
  if (Object.keys(answers).length === 0) rmSync(setupStatePath(kovoHome), { force: true })
  else saveSetupState(kovoHome, { ...initialSetupState(nowMs), isFirst: before.isFirst, ...answers })
}

/**
 * Run `step` unless it is already done (idempotent resume). `run` receives the current state and returns an outcome.
 * @param {string} kovoHome @param {SetupStep} step @param {(state: SetupState) => Promise<StepOutcome>|StepOutcome} run
 * @param {() => number} now
 * @returns {Promise<{kind:'skipped', state:SetupState} | {kind:'ran', outcome:StepOutcome, state:SetupState}>}
 */
export async function runStep(kovoHome, step, run, now) {
  assertStep(step)
  const state = loadSetupState(kovoHome, now())
  if (isPassed(state.steps[step])) return { kind: 'skipped', state }
  const outcome = await run(state)
  return { kind: 'ran', outcome, state: advance(kovoHome, step, outcome, now()) }
}

/**
 * The model-key choice this run honors: an explicit flag wins (and is persisted by the caller), else the choice an
 * earlier run recorded, so a `--skip-model-key` given before a Windows restart still applies after it.
 * @param {{'skip-model-key'?: unknown, 'key-stdin'?: unknown, 'model-key'?: unknown, 'found-key'?: unknown,
 *   'model-provider'?: unknown}} flags
 * @param {SetupState} state
 * @returns {ModelKeyChoice}
 */
export function modelKeyChoice(flags, state) {
  if (flags['skip-model-key']) return 'skip'
  if (flags['key-stdin'] || flags['model-key'] || flags['found-key'] || flags['model-provider']) return 'ask'
  return state.modelKeyChoice ?? 'ask'
}

/**
 * Who drives setup from now on. An agent-surface call marks the state agent-driven for good (until `--reset`); a
 * state file written before the driver was recorded reads as agent-driven, so setup never runs past a step an agent
 * may still be waiting to drive. Pure. @param {SetupState} state @param {'agent'|'terminal'|'resume_window'} surface
 * @param {number} nowMs @returns {SetupState} `state` itself when nothing changes
 */
export function recordDriver(state, surface, nowMs) {
  if (surface !== 'agent' || state.driver?.kind === 'agent') return state
  return { ...state, driver: { kind: 'agent', since: new Date(nowMs).toISOString() } }
}

/** True when an agent has driven setup (or the state predates the record). @param {SetupState} state */
export function agentDriven(state) {
  const driver = state.driver ?? { kind: 'agent' }
  switch (driver.kind) {
    case 'agent':
      return true
    case 'human':
      return false
    default:
      throw new CliError(`Unexpected setup driver: ${String(/** @type {any} */ (driver).kind)}`)
  }
}

/**
 * The Linux sandbox engine Kovo drives: the selected one, else native Docker (setup has not selected one yet, or the
 * sandbox was installed before the Kovo VM existed). @param {SetupState} state @returns {'vm'|'native'}
 */
export function linuxEngine(state) {
  return state.runtime?.engine ?? 'native'
}

/**
 * The Linux sandbox the state file names, for a reset that is about to delete that file.
 * @param {string} kovoHome @param {number} nowMs
 * @returns {{ kind: 'none' } | { kind: 'recorded', engine: 'vm' | 'native', installed: boolean } | { kind: 'unreadable' }}
 *   `installed`: its install has finished
 */
export function recordedSandbox(kovoHome, nowMs) {
  let state
  try {
    state = loadSetupState(kovoHome, nowMs)
  } catch (error) {
    if (error instanceof CliError) return { kind: 'unreadable' }
    throw error
  }
  const installed = isPassed(state.steps.runtime)
  return state.runtime === undefined && !installed ? { kind: 'none' } : { kind: 'recorded', engine: linuxEngine(state), installed }
}

/** The Linux engine recorded in `<kovoHome>/setup-state.json` (native Docker when there is no file yet). */
export function selectedLinuxEngine(kovoHome) {
  // The clock only stamps a fresh in-memory state, which is never saved here.
  return linuxEngine(loadSetupState(kovoHome, 0))
}

/**
 * Pure transition: record the Linux sandbox selection for `setting` (`kvm`: the /dev/kvm probe, consulted only for
 * the VM). When the ENGINE changes after the runtime step passed, the runtime step and every later one return to
 * pending (the app choice is kept), so setup installs and starts Kovo on the new engine.
 * @param {SetupState} state @param {RuntimeSetting} setting
 * @param {{kind:'kvm'} | {kind:'no_kvm', reason:string}} kvm
 * @returns {SetupState}
 */
export function selectRuntime(state, setting, kvm) {
  /** @type {RuntimeSelection} */
  const runtime =
    setting === 'native'
      ? { setting: 'native', engine: 'native' }
      : kvm.kind === 'kvm'
        ? { setting: 'vm', engine: 'vm' }
        : { setting: 'vm', engine: 'native', fallback: kvm.reason }
  const reopen = isPassed(state.steps.runtime) && linuxEngine(state) !== runtime.engine
  return { ...(reopen ? reopenFrom(state, 'runtime') : state), runtime }
}

/**
 * `first` and every later step are open again; the app, the "later" for the key and its provider stay.
 * @param {SetupState} state @param {SetupStep} first @returns {SetupState}
 */
function reopenFrom(state, first) {
  const steps = { ...state.steps }
  for (const step of SETUP_STEPS.slice(SETUP_STEPS.indexOf(first))) steps[step] = { status: 'pending' }
  const { restart, ...rest } = state
  const place = state.steps.model_key.status === 'done' ? placeInUse(state) : null
  const choice = place === null || isOpenRouter(place) ? {} : { modelProvider: place }
  return { ...choice, ...rest, steps, restartPending: false }
}

/**
 * {@link reopenFrom} that keeps when the lab last booted, so a lab whose files are unchanged since is booted again without asking
 * ({@link lastLabBoot}). @param {SetupState} state @param {SetupStep} first @returns {SetupState}
 */
function reopenWithLab(state, first) {
  const { lab_boot: boot } = state.steps
  const labBootedAt = boot.status === 'done' ? boot.at : state.labBootedAt
  return { ...reopenFrom(state, first), ...(labBootedAt === undefined ? {} : { labBootedAt }) }
}

/**
 * Pure transition: setup tests `app` from now on. The sandbox, Kovo and the model key stay as they are; the lab and the end of
 * setup are open again, and the lab of the app before is left to stop. When each app's lab last booted is kept, so going back
 * to an app whose lab files are unchanged boots it without asking ({@link lastLabBoot}).
 * @param {SetupState} state @param {SetupApp} app @param {number} nowMs @returns {SetupState}
 */
export function withOtherApp(state, app, nowMs) {
  const { labBootedAt: _, hadAddress: __, namedApp: ___, leftLabs = [], labBoots: before = {}, ...rest } = state
  const last = lastLabBoot(state).steps.lab_boot
  const labBoots = state.app === null || last.status !== 'done' ? before : { ...before, [state.app.path]: last.at }
  const labBootedAt = labBoots[app.path]
  const paths = [...leftLabs, ...(state.app === null ? [] : [state.app.path])]
  const left = [...new Set(paths)].filter(path => path !== app.path)
  /** @type {SetupState['steps']} */
  const steps = { ...state.steps, lab_boot: { status: 'pending' }, ready: { status: 'pending' } }
  const { tookMs } = steps.app
  // A question about the app that is open until now has its answer.
  steps.app = isPassed(steps.app)
    ? { status: 'done', at: new Date(nowMs).toISOString(), details: {} }
    : { status: 'pending', ...(tookMs === undefined ? {} : { tookMs }) }
  return {
    ...rest,
    app,
    steps,
    ...(labBootedAt === undefined ? {} : { labBootedAt }),
    ...(Object.keys(labBoots).length === 0 ? {} : { labBoots }),
    ...(left.length === 0 ? {} : { leftLabs: left }),
  }
}

/**
 * Pure transition: the lab of `path` is stopped. @param {SetupState} state @param {string} path @returns {SetupState}
 */
export function withoutLeftLab(state, path) {
  const { leftLabs = [], ...rest } = state
  const left = leftLabs.filter(other => other !== path)
  return left.length === 0 ? rest : { ...rest, leftLabs: left }
}

/**
 * Pure transition: the sandbox and everything in it are gone (the server, its saved key, the lab), so setup goes through the
 * normal steps again from `runtime` on, with the same choice of sandbox.
 * @param {SetupState} state @param {string} platform @returns {SetupState}
 */
export function reopenLostSandbox(state, platform) {
  return {
    ...reopenWithLab(state, 'runtime'),
    // A sandbox from before Kovo had its VM is native Docker, without a recorded choice.
    ...(platform === 'linux' && state.runtime === undefined ? { runtime: { setting: 'native', engine: 'native' } } : {}),
  }
}

/**
 * Leave setup's notes to the version before an update. With `isKeyGone` its server has no model key, so the key step is open again: it
 * would else say that Kovo is ready, and not save the key it is given. A failed sign-in goes when it names its provider, because a version
 * from before that field refuses the whole file. Everything else that is new it reads over. Once more does nothing.
 * @param {string} home @param {boolean} isKeyGone @returns {boolean} does setup ask for the key, from this call or from one before it?
 */
export function leaveNotesToEarlier(home, isKeyGone) {
  let state
  try {
    state = loadSetupState(home, 0)
  } catch (error) {
    // Notes that cannot be read: each version says that itself.
    if (error instanceof CliError) return false
    throw error
  }
  const { signInFailure, ...rest } = state
  const readable = signInFailure?.provider === undefined ? state : rest
  const isReopened = isKeyGone && state.steps.model_key.status === 'done'
  const next = isReopened ? { ...reopenWithLab(readable, 'model_key'), modelKeyChoice: /** @type {const} */ ('ask') } : readable
  if (next !== state) saveSetupState(home, next)
  const { start, model_key: key } = next.steps
  return isKeyGone && isPassed(start) && !isPassed(key) && next.modelKeyChoice !== 'skip'
}

/**
 * `state` with the last boot of the app's lab as its record, also when the boot step is open again since.
 * @param {SetupState} state @returns {SetupState}
 */
export function lastLabBoot(state) {
  if (state.labBootedAt === undefined) return state
  return { ...state, steps: { ...state.steps, lab_boot: { status: 'done', at: state.labBootedAt, details: {} } } }
}

/**
 * When the lab of the app in `repo` last booted, as setup remembers it; null when it does not.
 * @param {SetupState} state @param {string} repo @returns {string | null}
 */
export function labBootedAt(state, repo) {
  const last = state.app?.path === repo ? lastLabBoot(state).steps.lab_boot : null
  return last?.status === 'done' ? last.at : (state.labBoots?.[repo] ?? null)
}

/** First step that is not done, or null when setup is complete. @param {SetupState} state @returns {SetupStep|null} */
export function nextStep(state) {
  return SETUP_STEPS.find(step => !isPassed(state.steps[step])) ?? null
}

/**
 * @typedef {{ kind: 'run', step: SetupStep, command: string }
 *   | { kind: 'needs_human', step: SetupStep, reason: string, action: string, command: string }
 *   | { kind: 'running', step: SetupStep, command: string }} StoppedNext what moves a stopped setup on (never `complete`)
 */

/**
 * `data` of an envelope that reports Kovo or the lab not running. Every step may have passed once, so `statusData`
 * alone could still say `complete`: this never does, and `next` says what to do.
 * @param {SetupState} state @param {StoppedNext} next
 */
export const stoppedData = (state, next) => ({ ...progressData(state), complete: false, next })

/**
 * The command that performs `step` for the chosen app. Only a lab that has to boot is booted by a command of its own: setup itself
 * restores a lab that is kept (a boot would run its seeds again on its data).
 * @param {SetupState} state @param {SetupStep} step @param {LabReturn} lab @returns {string}
 */
const stepCommand = (state, step, lab) =>
  STEP_COMMANDS[step === 'lab_boot' && lab === 'restore' ? 'app' : step]

/** Per-step status and what is done. @param {SetupState} state */
function progressData(state) {
  const done = SETUP_STEPS.filter(s => state.steps[s].status === 'done')
  const skipped = SETUP_STEPS.filter(s => state.steps[s].status === 'skipped')
  const pending = SETUP_STEPS.filter(s => !isPassed(state.steps[s]))
  const steps = SETUP_STEPS.map(s => ({ step: s, ...state.steps[s] }))
  return {
    startedAt: state.startedAt,
    restartPending: state.restartPending,
    app: state.app,
    runtime: state.runtime ?? null,
    signInFailure: state.signInFailure ?? null,
    done,
    skipped,
    pending,
    steps,
  }
}

/**
 * `data` for `kovo status --json`: {@link progressData} and a discriminated `next` with the exact command.
 * @param {SetupState} state @param {LabReturn} lab `labReturn` of `setup-revival.mjs`
 */
export function statusData(state, lab) {
  const step = nextStep(state)
  const base = progressData(state)
  if (step === null) return { ...base, complete: true, next: { kind: 'complete' } }
  const rec = state.steps[step]
  // A boot that failed was asked for, or had no lab to restore: its own retry goes on.
  const command = rec.status === 'failed' ? (rec.command ?? stepCommand(state, step, 'boot')) : stepCommand(state, step, lab)
  switch (rec.status) {
    case 'pending':
      return { ...base, complete: false, next: { kind: 'run', step, command } }
    case 'needs_human':
      if (state.restartPending)
        return {
          ...base,
          complete: false,
          next: { kind: 'restart', step, reason: rec.reason, action: rec.action, command },
        }
      return {
        ...base,
        complete: false,
        next: { kind: 'needs_human', step, reason: rec.reason, action: rec.action, command },
      }
    case 'failed':
      return {
        ...base,
        complete: false,
        next: { kind: 'failed', step, reason: rec.reason, remediation: rec.remediation, command },
      }
    case 'done':
    case 'skipped':
      throw new CliError(`Step ${step} is already ${rec.status}.`)
    default:
      throw new CliError(`Unexpected step status: ${String(/** @type {any} */ (rec).status)}`)
  }
}

export const RESUME = 'kovo setup --json --resume'
export const remediation = (text, command = RESUME) => ({ text, command })
/**
 * The same `kovo …` command with `--json` (a `--json` invocation's remediation keeps the agent on the JSON contract).
 * @param {string | null} command @returns {string | null}
 */
export function withJsonFlag(command) {
  if (typeof command !== 'string' || !command.startsWith('kovo ')) return command
  return command.split(' ').includes('--json') ? command : `${command} --json`
}
