// Windows-only parts of `kovo setup`: the restart hand-off (key + app front-loaded without blocking, images prefetched
// in the background, then always the "Restart now / Later" choice), the visible "Kovo setup" resume window surface
// (its toasts), and copying the lab repo to where the sandbox reads it.
import { existsSync } from 'node:fs'
import { redactText } from './fix-prompt.mjs'
import { prepareEmulateBuild } from './lab-emulate.mjs'
import { onKovoVm } from './lab-vm.mjs'
import { isPidAlive, pendingKeyFile, readSignInState, waitingResult } from './openrouter-signin.mjs'
import { pickNamedApp } from './named-app.mjs'
import { emitKeySaved, emitTypedKeyIssue } from './setup-key-prompt.mjs'
import { mayUseKeptKey } from './setup-kept-key.mjs'
import { PERSON_NEXT, readyReader } from './setup-ready.mjs'
import { liveSignInUrl, normalizeRemediation, modelOutcome } from './setup-recovery.mjs'
import { isPassed, loadSetupState, saveSetupState, statusData } from './setup-state.mjs'
import { recordSignInFailure } from './signin-failure.mjs'
import { resolveStackConfig } from './stack.mjs'
import { CliError } from './util.mjs'

const SAVE_WORK = 'Save your work in other apps first'

/** The restart question an agent relays, from `kovo setup --json` and `kovo status --json` alike. */
export const RESTART_QUESTION = `Windows needs to restart to finish Kovo. ${SAVE_WORK}: Restart now restarts Windows at once. ` +
  'Choose Restart now or Later.'

export const restartChoices = [
  { text: 'Restart now', command: 'kovo setup --restart-now' },
  { text: 'Restart later', command: 'kovo setup --restart-later' },
]

/**
 * How this setup run talks to a person: an agent's `--json` call, a terminal, or the "Kovo setup" window the logon
 * task opens after a restart (resume.ps1 marks it with KOVO_SETUP_WINDOW=1). The window never prompts: anything
 * that needs the user becomes a toast plus the window's final message.
 * @typedef {{ kind: 'agent' } | { kind: 'terminal' } | { kind: 'resume_window' }} SetupSurface
 * @returns {SetupSurface}
 */
export function setupSurface(ctx, flags, tty) {
  if (flags.json) return { kind: 'agent' }
  if (ctx.platform === 'win32' && ctx.env.KOVO_SETUP_WINDOW === '1') return { kind: 'resume_window' }
  return tty ? { kind: 'terminal' } : { kind: 'agent' }
}

/** Step machine progress line for the resume window: `[3/7] Starting Kovo ...`. */
export function windowProgressLine(steps, step, text) {
  return `  [${steps.indexOf(step) + 1}/${steps.length}] ${text}`
}

/**
 * The resume window prints every line under its "  Kovo setup" banner with the same 2-space margin, so setup's final
 * message and next steps line up with the `[3/7] ...` step lines instead of starting flush-left. The console would
 * wrap a long line flush-left, so lines are word-wrapped to the window's width (`columns`; null: not a console).
 * @template {{ out: (line: string) => void, err: (line: string) => void }} C
 * @param {C} ctx @param {number | null} columns @returns {C}
 */
export function windowOutput(ctx, columns) {
  const indent = print => line => print(String(line).split('\n').flatMap(part => marginLines(part, columns)).join('\n'))
  return { ...ctx, out: indent(ctx.out), err: indent(ctx.err) }
}

/** One output line as margin-indented console lines no wider than `columns - 1` (a word longer than that is split). */
function marginLines(part, columns) {
  if (!part) return [part]
  const lead = /^ */.exec(part)[0]
  const margin = `  ${lead}`
  const width = columns === null ? Infinity : Math.max(20, columns - 1 - margin.length)
  const lines = []
  let line = ''
  for (const word of part.slice(lead.length).split(' ')) {
    for (let rest = word; ; ) {
      const joined = line ? `${line} ${rest}` : rest
      if (joined.length <= width) {
        line = joined
        break
      }
      if (line) {
        lines.push(line)
        line = ''
        continue
      }
      lines.push(rest.slice(0, width))
      rest = rest.slice(width)
      if (!rest) break
    }
  }
  if (line) lines.push(line)
  return lines.map(l => `${margin}${l}`)
}

/** Longest toast body; a longer stop message (e.g. one carrying an engine log) is cut to its first sentence. */
const TOAST_MAX = 200

/**
 * A toast shows a short plain sentence, never raw log text cut mid-word: the whole message when it is short, else
 * its first sentence, else a pointer to the window (which prints the full message).
 * @param {string} message @returns {string}
 */
export function toastText(message) {
  const text = redactText(message).trim()
  if (text.length <= TOAST_MAX) return text
  const first = /^(.+?[.!?])(?=\s)/s.exec(text)?.[1]
  return first && first.length <= TOAST_MAX ? first : 'The Kovo setup window shows what went wrong.'
}

/**
 * The ready toast after a restart. With an agent driving, setup ends in the chat, so it sends the user back there (no
 * dashboard opens); with no agent it says what to run next in a terminal.
 */
const BACK_TO_AGENT = 'Go back to your coding agent to continue.'
const READY_TITLE = 'Kovo is ready'
const READY_BODY = Object.freeze({
  person_with_agent: BACK_TO_AGENT,
  person: PERSON_NEXT,
})

/**
 * The resume window's final word: once setup is complete, a toast with the next step (back to the coding agent when
 * one drives setup, see `readyReader`); when the agent moves next (an unfinished `ok`, a lab file to write), a toast that
 * sends the user there, like the window's own last line (`resume.ps1`); on any other stop (needs_human, error, env_missing,
 * lab_boot_failed, ...), a toast (attributed to "Kovo") with the message the window prints, whose click opens the sign-in
 * page when one is waiting.
 * @param {{ status: string, message: string, data: Record<string, any> }} stop
 * @param {string} home the Kovo home (its setup state says who drives setup)
 */
export async function notifyStopped(ctx, deps, stop, home) {
  if (stop.status === 'lab_file_needed' || (stop.status === 'ok' && stop.data?.complete !== true))
    return deps.notify(ctx, 'Kovo is running', BACK_TO_AGENT)
  if (stop.status === 'ok') {
    const reader = readyReader('resume_window', loadSetupState(home, ctx.now()))
    if (reader === 'agent') throw new CliError('The resume window is never read by an agent.')
    return deps.notify(ctx, READY_TITLE, READY_BODY[reader])
  }
  const title = stop.status === 'needs_human' ? 'Kovo setup needs you' : 'Kovo setup stopped'
  const url = typeof stop.data?.signInUrl === 'string' ? stop.data.signInUrl : undefined
  return deps.notify(ctx, title, toastText(stop.message), url)
}

/**
 * @typedef {{ kind: 'host' | 'distro' | 'vm', path: string }} LabCopy the repo as the engine reads it
 * @typedef {LabCopy | { kind: 'blocked', reason: string, remediation: object[] }} LabSource
 */

/**
 * Put the repo where the lab's engine reads it, and say where that is. On the kovo WSL distro the repo is copied into the
 * distro's own filesystem (reading C: through /mnt was 15-20x slower); the Linux Kovo VM shares no host files, so it is
 * mirrored at the same path in the guest; everywhere else the host path is used as is. Kovo's Emulate build context is
 * written into the host repo first (`prepareEmulateBuild`), so every copy carries the current one.
 *
 * A lab boot calls this once, after its other writes to `.kovo/` (`lab-boot.mjs` `labSource`): the boot has no other way to
 * a path for the engine, so no boot builds from a copy older than those writes. A restore calls it only when the copy is
 * older than a write (`lab-files.mjs` `trackLabWrites`). A running lab bind-mounts the copy, so a poll never calls it.
 * @param {(where: string) => void} onCopy called when a copy starts
 * @returns {Promise<LabSource>}
 */
export async function labSource(ctx, deps, runtime, repo, onCopy) {
  const emulate = prepareEmulateBuild(repo)
  if (emulate.kind === 'failed')
    return { kind: 'blocked', reason: emulate.reason, remediation: [{ title: 'Retry the lab boot', command: 'kovo lab boot --json' }] }
  if (onKovoVm(ctx)) {
    onCopy('the Kovo VM')
    const mirrored = await deps.mirrorLabRepo(ctx, repo)
    return mirrored.kind === 'mirrored' ? { kind: 'vm', path: repo } : { kind: 'blocked', reason: mirrored.reason, remediation: [] }
  }
  if (ctx.platform !== 'win32') return { kind: 'host', path: repo }
  const engine = await runtime.ensureRunning()
  if (engine.kind !== 'ready') {
    const reason = engine.reason ?? 'The Kovo sandbox is not running.'
    return { kind: 'blocked', reason, remediation: [{ title: 'Finish preparing the sandbox', command: 'kovo setup --json' }] }
  }
  if (engine.engine !== 'wsl-kovo') return { kind: 'host', path: repo }
  onCopy('the Kovo sandbox')
  const imported = await deps.importRepo(ctx, repo)
  return imported.kind === 'imported' ? { kind: 'distro', path: imported.distroPath } : imported
}

/**
 * Model key without blocking the restart prompt: a staged key, a piped (or typed) key, or a background browser
 * sign-in that stages the DPAPI key itself. Anything unfinished is `pending` with its model_key outcome; the model_key
 * step settles it after restart. A key OpenRouter refused carries the sign-in failure (`failure`) to record.
 * @returns {Promise<{ kind: 'staged' } | { kind: 'pending', outcome: ReturnType<typeof modelOutcome>,
 *   failure: { stage: string, reason: string } | null }>}
 */
async function frontLoadModelKey(ctx, flags, deps, home) {
  const openUrl = url => deps.openBrowser(ctx, url)
  const direct = flags['key-stdin'] || String(ctx.env.OPENROUTER_API_KEY ?? '').trim()
  const prepared = direct
    ? await deps.prepareOpenRouter(ctx, { keyStdin: flags['key-stdin'], openUrl })
    : await deps.browserSignIn(ctx, home, {
        sink: 'stage', conn: null, openUrl, forceBrowser: Boolean(flags['browser-signin']),
      })
  if (prepared.kind === 'prepared') {
    await deps.stageModel(ctx, home, prepared)
    return { kind: 'staged' }
  }
  if (prepared.kind === 'staged') return { kind: 'staged' }
  const failure = prepared.kind === 'needs_human' || prepared.kind === 'blocked'
    ? { stage: prepared.stage, reason: prepared.reason }
    : null
  return { kind: 'pending', outcome: modelOutcome(prepared, liveSignInUrl(ctx, home, flags)), failure }
}

/** Pull (engine already usable, e.g. Docker Desktop) or prefetch in the background (engine arrives after restart). */
async function prepareImages(ctx, deps, runtime, home) {
  const config = resolveStackConfig(ctx, home, {}, { forUp: true })
  const available = await runtime.detect()
  if (available.kind === 'ready') {
    await deps.pullStackImages({ ...ctx, stackRuntime: available }, config, { json: true })
    return { kind: 'pulled' }
  }
  return deps.startImagePrefetch(ctx, { home, images: [config.kovoImage, config.workerImage] })
}

/**
 * The runtime returned restart_required. Front-load the model key and the app pick (both non-blocking), start the
 * image download, then always reach "Restart now / Later". The normal step order resumes after the restart.
 * A key typed at `--key-prompt` is settled first: a refused key is recorded and stops here, and with an agent driving
 * setup a kept key stops here too (the agent asks the app and restart questions); with no agent, setup goes on.
 * @param {import('./setup-key-prompt.mjs').KeyPromptMode} keyPrompt
 */
export async function handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt) {
  const warnings = []
  const data = {}
  /** What the agent relays from `message` before the restart: the live sign-in link, then the app question. */
  const asks = []
  // A key that an earlier install saved is looked for once Kovo runs.
  if (!existsSync(pendingKeyFile(home)) && !flags['skip-model-key'] && !mayUseKeptKey(home, state, flags)) {
    show('model_key', true)
    const key = await frontLoadModelKey(ctx, flags, deps, home)
    // The sign-in records (or supersedes) its failure in the state file: later saves must not write it back.
    state = loadSetupState(home, ctx.now())
    if (key.kind === 'pending' && keyPrompt.kind !== 'none') {
      // `kovo status --json` reports the refused typed key (data.signInFailure, the model_key step) until it is fixed.
      if (key.failure) state = recordSignInFailure(home, { ...key.failure, at: new Date(ctx.now()).toISOString() }, ctx.now())
      return emitTypedKeyIssue(ctx, emit, flags, state, key.outcome)
    }
    if (key.kind === 'pending') {
      asks.push(redactText(key.outcome.reason))
      data.signInUrl = key.outcome.data?.signInUrl ?? null
    }
  }
  if (keyPrompt.kind === 'save_and_stop') return emitKeySaved(emit, flags, state, statusData(state, 'boot'))
  if (!state.app) {
    show('app', true)
    const pick = await pickNamedApp({ ...ctx, env: { ...ctx.env, KOVO_HOME: home } }, state, flags, deps, interactive)
    if (pick.kind === 'selected') {
      state = { ...state, app: pick.app }
      saveSetupState(home, state)
    } else {
      asks.push(pick.reason)
      data.candidates = pick.candidates
    }
  }
  let choice = flags['restart-now'] ? 'now' : flags['restart-later'] ? 'later' : state.restart.choice
  if (interactive && choice === 'pending') {
    const answer = await deps.ask(`Windows needs to restart to finish Kovo. ${SAVE_WORK}. [1] Restart now  [2] Later\n> `)
    if (answer === '1') choice = 'now'
    if (answer === '2') choice = 'later'
  }
  try {
    const images = await prepareImages(ctx, deps, runtime, home)
    data.images = images.kind
  } catch (error) {
    warnings.push({ code: 'image_pull_deferred', message: redactText(error.message ?? error) })
  }
  if (choice !== 'pending') {
    state = { ...state, restart: { ...state.restart, choice } }
    saveSetupState(home, state)
  }
  if (choice === 'now' && (flags['restart-now'] || interactive)) {
    const result = await deps.restartNow(ctx)
    if (result.kind === 'blocked') {
      return emit('error', redactText(result.reason), { ...statusData(state, 'boot'), ...data }, normalizeRemediation(result.remediation), warnings)
    }
    const restarting = 'Windows is restarting. Kovo setup opens again when you sign in.'
    return emit('needs_human', restarting, { ...statusData(state, 'boot'), ...data }, [], warnings)
  }
  const restart =
    choice === 'later'
      ? 'Restart Windows when you are ready. Kovo setup opens again when you sign in and shows a notification when Kovo is ready.'
      : RESTART_QUESTION
  return emit('needs_human', [...asks, restart].join(' '), { ...statusData(state, 'boot'), ...data }, restartChoices, warnings)
}

/**
 * `kovo status --json` while a Windows restart is pending: the front-loaded browser sign-in that is still waiting
 * (live listener, link not expired), so a resumed agent can share its link again without running setup.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {number} nowMs
 * @returns {{ kind: 'waiting', reason: string, url: string } | { kind: 'none' }}
 */
export function waitingRestartSignIn(home, state, nowMs) {
  if (isPassed(state.steps.model_key)) return { kind: 'none' }
  const listener = readSignInState(home)
  if (listener?.kind !== 'waiting' || listener.sink !== 'stage' || !isPidAlive(listener.pid) || nowMs >= listener.expiresAt)
    return { kind: 'none' }
  return { kind: 'waiting', reason: waitingResult(listener.url, false).reason, url: listener.url }
}
