// Windows-only parts of `kovo setup`: the restart hand-off (key + app front-loaded without blocking, images prefetched
// in the background, then always the "Restart now / Later" choice), the visible "Kovo setup" resume window surface
// (its toasts), and copying the lab repo to where the sandbox reads it.
import { mkdirSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { chatOf, wayBack } from './agent-chat.mjs'
import { redactText } from './fix-prompt.mjs'
import { prepareEmulateBuild } from './lab-emulate.mjs'
import { noteKeyLine } from './key-line.mjs'
import { onKovoVm } from './lab-vm.mjs'
import { keyReceived } from './model-key-state.mjs'
import { isPidAlive, readSignInState, waitingResult } from './openrouter-signin.mjs'
import { pickNamedApp } from './named-app.mjs'
import { machineFolders } from './runtime/index.mjs'
import { readPrivateFile, retryWhileOpen, writePrivateFile } from './private-file.mjs'
import { emitKeySaved } from './setup-key-prompt.mjs'
import { mayUseKeptKey } from './setup-kept-key.mjs'
import { setUpByPerson } from './setup-person.mjs'
import { PERSON_NEXT, readyReader } from './setup-ready.mjs'
import { liveSignInUrl, normalizeRemediation, modelOutcome } from './setup-recovery.mjs'
import { isPassed, loadSetupState, saveSetupState, statusData } from './setup-state.mjs'
import { resolveStackConfig } from './stack.mjs'
import { wrapWords } from './terminal-progress.mjs'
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

/** Which step of setup this is: `[3/7]`. */
export const stepNumber = (steps, step) => `[${steps.indexOf(step) + 1}/${steps.length}]`

/** The margin of the resume window's banner. */
export const WINDOW_MARGIN = '  '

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
  const margin = `${WINDOW_MARGIN}${lead}`
  const width = columns === null ? Infinity : Math.max(20, columns - 1 - margin.length)
  return wrapWords(part.slice(lead.length), width).map(l => `${margin}${l}`)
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
/** Without an agent the next step is in the window. */
const WINDOW_SAYS = 'The Kovo setup window shows what to do next.'

/** Where the window (`resume.ps1`) reads the way back to the chat, and where it moves that once it has opened the chat. */
const wayBackFile = home => join(home, 'run', 'back-to-chat.json')
const openedFile = home => join(home, 'run', 'back-to-chat-opened.json')

/**
 * Leave the status of the answer for the window (`resume.ps1`): the exit code only says whether setup failed, not whether it needs
 * the user.
 * @param {string} home @param {import('./agent-envelope.mjs').AgentStatus} status
 */
export function leaveAnswer(home, status) {
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writePrivateFile(join(home, 'run', 'setup-answer.json'), `${JSON.stringify({ status })}\n`)
}

/** Where `path` really leads, or null when nothing (that this user can read) is there. */
export function realPath(path) {
  try {
    return realpathSync.native(path)
  } catch {
    return null
  }
}

/**
 * The record of a restart that Windows still has to do, with the chat whose agent runs this call: the window offers the way back
 * to it afterwards. A call without an agent keeps the chat of the one before.
 * @param {SetupSurface['kind']} surface @param {import('./setup-state.mjs').SetupRestart} restart
 * @returns {import('./setup-state.mjs').SetupRestart}
 */
export const withChat = (ctx, surface, restart) =>
  surface === 'agent' ? { ...restart, chat: chatOf(ctx.env, ctx.cwd, ctx.now()) } : restart

/**
 * An agent calls after the restart: the user is back in a chat, so none is left to offer.
 * @param {string} home @param {SetupSurface['kind']} surface @param {import('./setup-state.mjs').SetupState} state
 * @returns {import('./setup-state.mjs').SetupState} `state` itself when nothing changes
 */
export function chatIsBack(home, surface, state) {
  if (surface !== 'agent' || state.restart?.chat === undefined) return state
  const { chat: _, ...restart } = state.restart
  const next = { ...state, restart }
  saveSetupState(home, next)
  // The window may be reading one of them.
  for (const file of [wayBackFile(home), openedFile(home)]) retryWhileOpen(() => rmSync(file, { force: true }))
  return next
}

/** Whether the window has opened the chat of `since` before. */
function wasOpened(home, since) {
  try {
    return JSON.parse(readPrivateFile(openedFile(home))).since === since
  } catch (error) {
    if (error.code === 'ENOENT') return false
    // Unreadable: opening the chat a second time would be worse than not offering it.
    return true
  }
}

/** The setup state for the window's last words, which must not hide why setup stopped when the file is damaged. */
function stateForWindow(home, nowMs) {
  try {
    return loadSetupState(home, nowMs)
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * Leave the way back to the chat for the window, which offers it once this command ends.
 * @param {string} home @param {boolean} running whether Kovo runs
 * @returns {import('./agent-chat.mjs').WayBack | null} null: no agent asked for the restart, or Windows has not restarted yet, so
 *   the chat can still be open
 */
function leaveWayBack(ctx, deps, home, running) {
  const state = stateForWindow(home, ctx.now())
  const chat = state?.restart?.chat
  if (chat === undefined || state.restartPending) return null
  const path = Object.keys(ctx.env).find(name => name.toUpperCase() === 'PATH')
  const way = wayBack(chat, {
    appFolder: state.app === null || state.app.kind === 'url' ? null : state.app.path,
    profile: ctx.homedir,
    path: path === undefined ? '' : ctx.env[path],
    running,
    realPath: deps.realPath,
  })
  const left = wasOpened(home, chat.since) ? { ...way, steps: [] } : way
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writePrivateFile(wayBackFile(home), `${JSON.stringify(left)}\n`)
  return left
}

/** What the notification says of the way back, with the link a click on it opens when the chat needs just that. */
function backToast(way) {
  // Where Kovo cannot open the chat, the window has the program, the folder and the words to write.
  if (way === null || way.steps.length === 0) return { body: BACK_TO_AGENT, link: undefined }
  const [{ start }] = way.steps
  return way.steps.length === 1 && start.kind === 'link'
    ? { body: 'Click here, or press Enter in the Kovo setup window, to go back to your chat.', link: start.link }
    : { body: 'Press Enter in the Kovo setup window to go back to your chat.', link: undefined }
}

/**
 * The resume window's final word, and the way back to the chat ({@link leaveWayBack}): once setup is complete, a toast with the
 * next step (back to the chat when an agent drives setup, see `readyReader`); when the agent moves next (an unfinished `ok`, a
 * lab file to write), a toast that sends the user there, like the window's own last line (`resume.ps1`), or to the window when no
 * agent drives setup; on any other stop
 * (needs_human, error, env_missing, lab_boot_failed, ...), a toast (attributed to "Kovo") with the message the window prints. No
 * toast opens a sign-in page: the click would come before the explanation.
 * @param {{ status: string, message: string, data: Record<string, any> }} stop
 * @param {string} home the Kovo home (its setup state says who drives setup)
 */
export async function notifyStopped(ctx, deps, stop, home) {
  const running = stop.status === 'lab_file_needed' || stop.status === 'ok'
  const { body, link } = setUpByPerson(home, ctx.now())
    ? { body: WINDOW_SAYS, link: undefined }
    : backToast(leaveWayBack(ctx, deps, home, running))
  if (running && stop.data?.complete !== true) return deps.notify(ctx, 'Kovo is running', body, link)
  if (stop.status === 'ok') {
    const reader = readyReader('resume_window', loadSetupState(home, ctx.now()))
    if (reader === 'agent') throw new CliError('The resume window is never read by an agent.')
    return reader === 'person' ? deps.notify(ctx, READY_TITLE, PERSON_NEXT) : deps.notify(ctx, READY_TITLE, body, link)
  }
  const title = stop.status === 'needs_human' ? 'Kovo setup needs you' : 'Kovo setup stopped'
  return deps.notify(ctx, title, toastText(stop.message))
}

/**
 * @typedef {{ kind: 'host' | 'distro' | 'vm', path: string }} LabCopy the repo as the engine reads it
 * @typedef {LabCopy | { kind: 'blocked', reason: string, remediation: object[] }} LabSource
 */

/**
 * Put the repo where the lab's engine reads it, and say where that is. On the kovo WSL distro the repo is copied into the
 * distro's own filesystem (reading C: through /mnt was 15-20x slower); the Kovo VM on Linux and on a Mac shares no host files, so
 * the repo is mirrored at the same path in the guest; everywhere else the host path is used as is, also in a Mac's VM that still
 * shares the home folder (`sandbox-folders.mjs`): there a mirror would write into the user's own folder. Kovo's Emulate build context is
 * written into the host repo first (`prepareEmulateBuild`), so every copy carries the current one.
 *
 * A lab boot calls this once, after its other writes to `.kovo/` (`lab-boot.mjs` `labSource`): the boot has no other way to
 * a path for the engine, so no boot builds from a copy older than those writes. A restore calls it only when the copy is
 * older than a write (`lab-files.mjs` `trackLabWrites`). Both call it again when a file of the lab changes while Kovo reads it
 * (`lab-file-reads.mjs`). A running lab bind-mounts the copy, so a poll never calls it.
 * @param {(where: string, amount: import('./terminal-progress.mjs').Amount | null) => void} onCopy called when a copy starts, and
 *   as it goes on where the amount is known
 * @returns {Promise<LabSource>}
 */
export async function labSource(ctx, deps, runtime, repo, onCopy) {
  const emulate = prepareEmulateBuild(repo)
  if (emulate.kind === 'failed')
    return { kind: 'blocked', reason: emulate.reason, remediation: [{ title: 'Retry the lab boot', command: 'kovo lab boot --json' }] }
  const mirrored = async () => {
    onCopy('the Kovo VM', null)
    const copy = await deps.mirrorLabRepo(ctx, repo)
    return copy.kind === 'mirrored' ? { kind: 'vm', path: repo } : { kind: 'blocked', reason: copy.reason, remediation: [] }
  }
  if (onKovoVm(ctx)) return mirrored()
  if (ctx.platform !== 'win32' && ctx.platform !== 'darwin') return { kind: 'host', path: repo }
  const engine = await runtime.ensureRunning()
  const finish = [{ title: 'Finish preparing the sandbox', command: 'kovo setup --json' }]
  if (engine.kind !== 'ready') return { kind: 'blocked', reason: engine.reason ?? 'The Kovo sandbox is not running.', remediation: finish }
  if (ctx.platform === 'darwin') {
    const folders = await machineFolders(ctx, engine.engine)
    if (folders.kind === 'none') return mirrored()
    if (folders.kind !== 'unknown') return { kind: 'host', path: repo }
    return { kind: 'blocked', reason: `Kovo could not tell which folders its VM shares: ${folders.reason}.`, remediation: finish }
  }
  if (engine.engine !== 'wsl-kovo') return { kind: 'host', path: repo }
  const copying = amount => onCopy('the Kovo sandbox', amount)
  copying(null)
  const imported = await deps.importRepo(ctx, repo, copying)
  return imported.kind === 'imported' ? { kind: 'distro', path: imported.distroPath } : imported
}

/**
 * Model key without blocking the restart prompt: the environment's key, or a background browser sign-in that keeps the key
 * itself (a typed or piped key is kept before this). Anything unfinished is `pending` with its model_key outcome; the
 * model_key step settles it after restart.
 * @returns {Promise<{ kind: 'staged' } | { kind: 'pending', outcome: ReturnType<typeof modelOutcome> }>}
 */
async function frontLoadModelKey(ctx, flags, deps, home) {
  const prepared = String(ctx.env.OPENROUTER_API_KEY ?? '').trim()
    ? await deps.prepareOpenRouter(ctx, { keyStdin: false })
    : await deps.browserSignIn(ctx, home, {
        sink: 'stage', conn: null, forceBrowser: Boolean(flags['browser-signin']), inChat: false,
      })
  if (prepared.kind === 'prepared') {
    await deps.stageModel(ctx, home, prepared)
    return { kind: 'staged' }
  }
  if (prepared.kind === 'staged') return { kind: 'staged' }
  if (prepared.kind === 'remote') noteKeyLine(home, ctx.now())
  return { kind: 'pending', outcome: modelOutcome(prepared, liveSignInUrl(ctx, home, flags)) }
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
 * A key typed at `--key-prompt` is kept by now. With an agent driving setup it stops here (the agent asks the app and
 * restart questions); with no agent, setup goes on.
 * @param {import('./setup-key-prompt.mjs').KeyPromptMode} keyPrompt
 */
export async function handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt) {
  const warnings = []
  const data = {}
  /** What the agent relays from `message` before the restart: the live sign-in link, then the app question. */
  const asks = []
  // A key that an earlier install saved is looked for once Kovo runs.
  if (!keyReceived(home) && !flags['skip-model-key'] && !mayUseKeptKey(home, state, flags)) {
    show('model_key', true)
    const key = await frontLoadModelKey(ctx, flags, deps, home)
    // The sign-in records (or supersedes) its failure in the state file: later saves must not write it back.
    state = loadSetupState(home, ctx.now())
    if (key.kind === 'pending') {
      asks.push(redactText(key.outcome.reason))
      data.signInUrl = key.outcome.data?.signInUrl ?? null
    }
  }
  if (keyPrompt.kind === 'save_and_stop') return emitKeySaved(emit, flags, home, state, statusData(state, 'boot'))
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
  if (isPassed(state.steps.model_key) || keyReceived(home)) return { kind: 'none' }
  const listener = readSignInState(home)
  if (listener?.kind !== 'waiting' || listener.sink !== 'stage' || !isPidAlive(listener.pid) || nowMs >= listener.expiresAt)
    return { kind: 'none' }
  return { kind: 'waiting', reason: waitingResult(listener.url, false).reason, url: listener.url }
}
