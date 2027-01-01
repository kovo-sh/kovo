// @ts-check
// `kovo setup` step helpers: remediation shapes, the model_key step (piped key or background browser sign-in) and
// runtime outcomes (live-state recovery of a done `start` and lab lives in `setup-revival.mjs`).
import { WAIT_COMMAND } from './agent-wait.mjs'
import { redactText } from './fix-prompt.mjs'
import { keyMark } from './found-model-key.mjs'
import { noteKeyRefused } from './key-line.mjs'
import { isRemoteSession } from './openrouter-auth.mjs'
import { keyReceived } from './model-key-state.mjs'
import {
  isOpenRouter,
  KEY_STEP,
  keyName,
  keyStepTitle,
  OPENROUTER_PLACE,
  placeRecord,
  recordedPlace,
  wantedPlace,
} from './model-providers.mjs'
import {
  dropPendingKey,
  pendingKeyPlace,
  pendingKeyRecord,
  signInNow,
} from './openrouter-signin.mjs'
import { resolveConnection } from './rpc.mjs'
import { joinNotices, restartNotice } from './runtime/sick-vm.mjs'
import {
  isPassed,
  loadSetupState,
  remediation,
  RESUME,
  SKIPPABLE_STEPS,
  STEP_COMMANDS,
  stoppedData,
} from './setup-state.mjs'
import { failedProvider, recordSignInFailure, signInFailureMessage } from './signin-failure.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { assertNever, CliError } from './util.mjs'

export { remediation, RESUME }
export const STEP_COMMAND_RESUME = 'kovo setup --json'
export const normalizeRemediation = items =>
  items.map(item => remediation(item.text ?? item.title ?? item.why, item.command))
export const completed = details => ({ kind: /** @type {const} */ ('done'), details })
export const failed = (reason, fixes) => ({
  kind: /** @type {const} */ ('failed'),
  reason,
  remediation: fixes,
})
export const needsHuman = (reason, action) => ({
  kind: /** @type {const} */ ('needs_human'),
  reason,
  action,
})
export const FINISH_MODEL_KEY = SKIPPABLE_STEPS.model_key
export function skippedFixes(state) {
  return state.steps.model_key.status === 'skipped'
    ? [
        remediation(
          `Add the ${keyName(wantedPlace(state))} now, or later in the dashboard`,
          FINISH_MODEL_KEY,
        ),
      ]
    : []
}
/** @param {import('./model-providers.mjs').ModelPlace} place */
const skipModelKey = place =>
  remediation(
    `Skip for now and add the ${keyName(place)} later in the dashboard`,
    'kovo setup --json --skip-model-key',
  )
export const AFTER_SIGN_IN = 'Check again after the browser sign-in'
export const AFTER_TYPED_KEY = 'Check again after you typed the key'
/**
 * What an agent does once the user has the link, or the line for the key. A person at a terminal reads `byHand` instead.
 * @param {string} command the setup call that takes the key up @param {string} text what a person reads
 */
export const waitForKey = (command, text) => ({
  ...remediation('This ends by itself when the key is there', WAIT_COMMAND),
  byHand: remediation(text, command),
})
/** What an agent does while a job of Kovo's is at work. */
export const WAIT_FIX = remediation('Wait until it is over or needs you', WAIT_COMMAND)
/** `next` of the answer that goes with {@link waitForKey}. @param {string} reason @param {string} action */
const waitNext = (reason, action) => {
  const [kind, step] = /** @type {const} */ (['needs_human', 'model_key'])
  return { kind, step, reason, action, command: WAIT_COMMAND }
}
/**
 * @param {{ text: string, command: string | null }} first the call that sees the key: the same one `next.command` names
 * @param {import('./model-providers.mjs').ModelPlace} place
 */
const modelKeyFixes = (first, place) => [
  first,
  remediation(
    isOpenRouter(place)
      ? 'Give Kovo an existing OpenRouter key instead'
      : `Give Kovo another ${keyName(place)}`,
    'kovo setup --json --key-stdin',
  ),
  skipModelKey(place),
]

/** What an agent does with the code that the user brings; they answer in the chat, so it waits for nothing. */
export const PASTE_CODE = {
  ...remediation(
    'Once the user has pasted the code into the chat, run this with it',
    'kovo setup --json --signin-code <code>',
  ),
  byHand: remediation(
    'Give Kovo the code from another terminal',
    'kovo setup --json --signin-code <code>',
  ),
}

/**
 * An open sign-in link. @param {string} reason
 * @param {{ action: string, url: string, way: import('./openrouter-signin.mjs').SignInWay }} link
 * @param {string} command @param {import('./model-providers.mjs').ModelPlace} place
 */
const linkOutcome = (reason, { action, url, way }, command, place) => ({
  ...needsHuman(reason, action),
  fixes: modelKeyFixes(way === 'code' ? PASTE_CODE : waitForKey(command, AFTER_SIGN_IN), place),
  data: { signInUrl: url, ...(way === 'code' ? {} : { next: waitNext(reason, action) }) },
})

/**
 * The URL of a browser sign-in listener that is still waiting, else null. Over SSH (without `--browser-signin`) a
 * localhost link would open on the wrong computer, so none is offered. One whose page shows a code needs its explanation, which the
 * next setup call gives with the link.
 * @param {import('./setup-jobs.mjs').JobCtx} ctx @param {string} home @param {object} flags
 * @returns {string | null}
 */
export function liveSignInUrl(ctx, home, flags) {
  if (isRemoteSession(ctx.env) && !flags['browser-signin']) return null
  const state = signInNow(home, ctx.now())
  return state?.kind === 'waiting' && state.way !== 'code' ? state.url : null
}

/**
 * @param {string | null} liveUrl a still-waiting browser sign-in link, offered when the result carries none
 * @param {string} [command] the call that picks the key up: `FINISH_MODEL_KEY` once the key step has passed, where a plain
 *   setup call no longer looks for a key
 * @param {import('./model-providers.mjs').ModelPlace} [place] whose key it is about
 */
export function modelOutcome(
  result,
  liveUrl,
  command = STEP_COMMAND_RESUME,
  place = OPENROUTER_PLACE,
) {
  if (result.kind === 'ready') {
    // A low credit is still a saved key: the step is done and `model-credit.mjs` carries the warning.
    const { source, profileId, profileName, model, credit } = result
    return completed({
      source,
      profileId,
      profileName,
      model,
      credit,
      ...placeRecord(recordedPlace(result)),
    })
  }
  if (result.kind === 'needs_human') {
    if (result.url !== null) return linkOutcome(result.reason, result, command, place)
    // A sign-in link gives an OpenRouter key only.
    const url = isOpenRouter(place) ? liveUrl : null
    const reason =
      url !== null ? `${result.reason} Or sign in to OpenRouter at ${url}` : result.reason
    return {
      ...needsHuman(reason, result.action),
      // Kovo still has to say why the key given to this call was refused, so a wait would end at once.
      fixes: modelKeyFixes(
        remediation(
          isOpenRouter(place) ? AFTER_SIGN_IN : `Ask for the ${keyName(place)} again`,
          command,
        ),
        place,
      ),
      data: { signInUrl: url },
    }
  }
  if (result.kind === 'key_line') {
    // Once the step has passed, only this command takes up a key. A `kovo wait` for it waits all the same (`key-line.mjs`).
    const waits = command === STEP_COMMAND_RESUME
    const after = 'Check again after the user ran it'
    return {
      ...needsHuman(result.reason, result.action),
      fixes: [
        // The USER types this line in their own terminal: it reads the key from the keyboard, never from the agent.
        // The message already says where the key comes from and what the prompt does.
        remediation(
          'The user (not the agent) runs this in their own terminal: relay it in full, then wait',
          result.command,
        ),
        waits ? waitForKey(command, after) : remediation(after, command),
        skipModelKey(place),
      ],
      data: {
        signInUrl: null,
        ...(result.remote ? { remote: true } : {}),
        ...(waits ? { next: waitNext(result.reason, result.action) } : {}),
      },
    }
  }
  // The window after a Windows restart: the user reads about the sign-in where their agent can explain it.
  if (result.kind === 'in_chat') {
    const [what, gives] = isOpenRouter(place)
      ? ['OpenRouter sign-in', 'link']
      : [keyName(place), 'line to type']
    const back = `Go back to your coding agent: it explains why Kovo needs it and gives you the ${gives}.`
    return {
      ...needsHuman(`The ${what} is next. ${back}`, back),
      fixes: [],
      data: { signInUrl: null },
    }
  }
  // Its own envelope: the recorded failure first, then the explanation with the fresh listener's URL.
  if (result.kind === 'retry') {
    const link = linkOutcome(
      `${signInFailureMessage(result.failure)} ${result.reason}`,
      result,
      command,
      place,
    )
    return { ...link, data: { ...link.data, signIn: { kind: 'retry', failure: result.failure } } }
  }
  const fixes = normalizeRemediation(result.remediation).map(fix =>
    fix.command === STEP_COMMAND_RESUME ? { ...fix, command } : fix,
  )
  return failed(result.reason, [...fixes, skipModelKey(place)])
}

/**
 * `data` of a call that was to add the key after its step had passed (skipped, or saved without credit) and did not. Every
 * step may have passed, so the state alone could say `complete`: this names the key as what is still open.
 * @param {import('./setup-state.mjs').SetupState} state
 * @param {{ kind: 'needs_human', reason: string, action: string, data?: object } | { kind: 'failed', data?: object }} outcome
 */
export function keyRedoData(state, outcome) {
  const redo = { step: /** @type {const} */ ('model_key'), command: FINISH_MODEL_KEY }
  const next =
    outcome.kind === 'needs_human'
      ? { kind: outcome.kind, ...redo, reason: outcome.reason, action: outcome.action }
      : { kind: /** @type {const} */ ('run'), ...redo }
  return { ...stoppedData(state, next), ...outcome.data }
}

/**
 * Where this run's model key comes from, in precedence order: a key typed at `--key-prompt` or piped into `--key-stdin` in
 * this call (both are kept by now), a key kept earlier, one that was there already, else a browser sign-in.
 * @param {string} home @param {{'key-prompt'?: unknown, 'key-stdin'?: unknown}} flags
 * @param {import('./found-model-key.mjs').FoundKey} found
 * @returns {'staged'|'typed'|'piped'|'env'|'found'|'browser'}
 */
export function modelKeySource(home, flags, found) {
  if (flags['key-prompt']) return 'typed'
  if (flags['key-stdin']) return 'piped'
  if (keyReceived(home)) return 'staged'
  switch (found.kind) {
    case 'environment':
      return 'env'
    case 'kept':
    case 'tool':
    case 'other_provider':
      return 'found'
    case 'none':
      return 'browser'
    default:
      return assertNever(found, 'model key')
  }
}

/**
 * The model_key progress line for a key source: only a browser sign-in mentions the browser.
 * @param {ReturnType<typeof modelKeySource>} source @param {import('./model-providers.mjs').ModelPlace} [place]
 */
export function modelKeyProgress(source, place = OPENROUTER_PLACE) {
  const key = keyName(place)
  const signsIn = isOpenRouter(place)
  switch (source) {
    case 'staged':
      return `Saving the ${key} Kovo received from your ${signsIn ? 'browser sign-in or your ' : ''}terminal`
    case 'typed':
      return `Saving the ${key} you typed`
    case 'piped':
      return `Saving the ${key} from standard input`
    case 'env':
      return `Saving the ${key} from ${signsIn ? 'OPENROUTER_API_KEY' : 'the environment'}`
    case 'found':
      // It can be of any provider, and the question about it is still to come.
      return KEY_STEP
    case 'browser':
      return `${keyStepTitle(place)}${signsIn ? ' (sign-in continues in the browser)' : ''}`
    default:
      throw new CliError(`Unexpected OpenRouter key source: ${String(source)}`)
  }
}

/**
 * Save the kept key through the server that runs now. A key the server itself does not take is dropped, or every later call would
 * try it again; when the server was not reached, the key stays. `mark`: of the key, if the record has one.
 * @param {object} ctx @param {string} home @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @param {Parameters<typeof import('./openrouter-auth.mjs').saveOpenRouter>[3]} before
 */
export async function saveKeptKey(ctx, home, deps, before) {
  const conn = localConnection(ctx, home)
  const kept = pendingKeyRecord(home)
  const place = pendingKeyPlace(home)
  const staged = await deps.readStagedModel(ctx, home)
  // What a record without a key is worth, the save says.
  const mark = typeof staged.key === 'string' ? keyMark(staged.key) : undefined
  const saved = await deps.saveOpenRouter(ctx, conn, { ...staged, place }, before)
  if (saved.kind !== 'blocked' || !saved.answered) return { ...saved, mark }
  dropPendingKey(home, kept)
  // With the step passed, an earlier key (or the "later") is still what counts.
  const failure = {
    stage: saved.stage,
    reason: saved.reason,
    at: new Date(ctx.now()).toISOString(),
    ...failedProvider(place),
  }
  if (isPassed(loadSetupState(home, ctx.now()).steps.model_key)) noteKeyRefused(home, failure)
  else recordSignInFailure(home, failure, ctx.now())
  const signsIn = isOpenRouter(place)
  return {
    ...saved,
    mark,
    reason: `${saved.reason} Kovo did not keep that key: ${signsIn ? 'sign in again, or give another one' : 'give another one'}.`,
    remediation: [
      {
        title: signsIn ? 'Sign in to OpenRouter again' : `Give another ${keyName(place)}`,
        command: STEP_COMMAND_RESUME,
      },
    ],
  }
}

/**
 * @typedef {Awaited<ReturnType<typeof import('./runtime/linux.mjs').install | typeof import('./runtime/macos.mjs').install
 *   | typeof import('./runtime/windows.mjs').install
 *   | ReturnType<typeof import('./runtime/linux-vm-runtime.mjs').createVmRuntime>['install']>>} InstallResult every sandbox's
 * @typedef {Exclude<InstallResult, { kind: 'ready' }> | { kind: 'missing', plan: string }} RuntimeIssue why the sandbox does
 *   not run; `missing`: starting it found it not installed
 * @typedef {{ kind: 'ready', engine: string, reuse?: import('./runtime/macos.mjs').Reuse, notice?: string }} RuntimeReady
 */

/**
 * Map a non-ready runtime result to the envelope of `step` (shared by `start` and live-state recovery).
 * @param {Function} emit @param {import('./setup-state.mjs').SetupState} state @param {import('./setup-state.mjs').SetupStep} step
 * @param {RuntimeIssue} result
 */
export function emitRuntimeIssue(emit, state, step, result) {
  const issue = runtimeOutcome(result)
  if (issue.kind === 'done') throw new CliError('Unexpected ready sandbox: it is no issue.')
  const command = STEP_COMMANDS[step]
  const next =
    issue.kind === 'failed'
      ? { kind: /** @type {const} */ ('run'), step, command }
      : {
          kind: /** @type {const} */ ('needs_human'),
          step,
          reason: issue.reason,
          action: issue.action,
          command,
        }
  return emit(
    issue.kind === 'failed' ? 'env_missing' : 'needs_human',
    issue.reason,
    { ...stoppedData(state, next), ...('data' in issue ? issue.data : {}) },
    issue.kind === 'failed'
      ? issue.remediation
      : 'fixes' in issue
        ? issue.fixes
        : [remediation(issue.action)],
  )
}

/**
 * A sandbox result as a setup step outcome: what an install returned, what its background job stored, or why the engine
 * did not start.
 * @param {RuntimeReady | RuntimeIssue | import('./setup-jobs.mjs').JobError} result
 */
export function runtimeOutcome(result) {
  switch (result.kind) {
    case 'ready': {
      // A runtime that reused a sandbox from an earlier install, restarted it, or ends at logout, says so (`details.notice`), never silently.
      const { reuse } = result
      const notice = joinNotices([
        restartNotice(result),
        reuse && reuse.kind !== 'fresh' ? reuse.notice : result.notice,
      ])
      return completed(
        notice === undefined ? { engine: result.engine } : { engine: result.engine, notice },
      )
    }
    case 'blocked':
      // With a root script the reason lists its changes and their undo: never cut short.
      if ('script' in result) {
        const reason = redactText(result.reason, { max: Number.POSITIVE_INFINITY })
        return {
          ...failed(reason, normalizeRemediation(result.remediation)),
          data: { sandboxScript: result.script },
        }
      }
      return failed(redactText(result.reason), normalizeRemediation(result.remediation))
    case 'needs_human':
      return {
        ...needsHuman(result.reason, result.action),
        // Only the Linux runtime hands the user a root script, and other routes (`later`) whose commands cannot run yet.
        fixes: [
          remediation(result.action, result.resumeCommand),
          ...normalizeRemediation('later' in result ? result.later : []),
        ],
        ...('script' in result ? { data: { sandboxScript: result.script } } : {}),
      }
    case 'restart_required':
      // Linux says why, and the next setup call simply runs the step again. Only Windows gets the restart hand-off
      // (`handleRestart`: restart choices, a logon task that resumes setup).
      if ('reason' in result)
        return {
          ...needsHuman(result.reason, result.action),
          fixes: [remediation(result.action, result.resumeCommand)],
        }
      return {
        kind: /** @type {const} */ ('restart_required'),
        reason: 'Windows needs a restart to finish preparing the sandbox.',
        action: 'Restart now or later.',
      }
    case 'missing':
      return failed(`Kovo's sandbox is not installed on this computer. ${result.plan}`, [
        remediation('Finish preparing the sandbox', STEP_COMMAND_RESUME),
      ])
    case 'error':
      // The background job threw. Never cut: the cause is at the end of its message.
      return failed(redactText(result.reason, { max: Number.POSITIVE_INFINITY }), [
        ...(result.fixes ?? []),
        remediation('Try again', STEP_COMMAND_RESUME),
      ])
    default:
      return assertNever(result, 'sandbox runtime result')
  }
}

/** The local stack connection (never a KOVO_URL override: setup sends it the provider key). */
export function localConnection(ctx, home) {
  // Setup installs a local stack. Do not send its provider key to a KOVO_URL override.
  const config = resolveStackConfig(ctx, home)
  return {
    ...resolveConnection({ ...ctx, env: {} }, { home, url: config.url, token: undefined }),
    origin: config.origin,
  }
}
