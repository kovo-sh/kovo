// Background OpenRouter browser sign-in for `kovo setup` (step `model_key`).
//
// A coding agent's tool call times out after about two minutes, so `kovo setup --json` must never block on the user.
// The PKCE loopback listener runs in a DETACHED child process (this file is its entry point) for up to 15 minutes.
// The child owns the PKCE verifier and the key in memory only; it writes non-secret progress to
// `<kovoHome>/run/openrouter-signin.json` (+ a pidfile), with which process it is (`process-identity.mjs`). Setup reads that file on
// every run:
//   waiting -> needs_human with the same live URL; saved -> the step is done; staged -> the key is kept; failure -> recorded durably
//   (`signin-failure.mjs`), then a fresh listener and a `retry` result that leads with the failure; an ended link ->
//   a fresh one, and the message says so.
// Kovo never opens the sign-in page: the message says what it is for, and the user clicks the link.
// The code comes back in one of two ways (`SignInWay`): the browser calls the listener, or, where a browser cannot reach this computer
// (SSH, a container), the page shows the code and the user brings it. Without the verifier nobody can use that code, and it works once.
// The file is of the newest listener. One that lost its place, because the computer slept until its link had ended for example, writes
// nothing any more and keeps no key: each look at whose file it is and the write after it are one turn (`inFileTurn`). Before it saves a
// key through the server it looks as well, but that call is no part of a turn.
import { existsSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { agentWaits, WAIT_COMMAND } from './agent-wait.mjs'
import { startDetachedNode } from './detached-process.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import {
  isRemoteSession, keyPromptCommand, LINK_ENDED, OPENROUTER_KEYS_URL, prepareOpenRouter, saveOpenRouter, SIGN_IN_TIMEOUT_MS,
} from './openrouter-auth.mjs'
import { redactText } from './fix-prompt.mjs'
import { forgetKeyLine } from './key-line.mjs'
import { loadOffAnswer, resolveConnection } from './rpc.mjs'
import { isPlace, OPENROUTER_PLACE, OTHER_PROVIDERS } from './model-providers.mjs'
import { HOST_PROCESSES, isSameProcess, isSurelySameProcess, processMark } from './process-identity.mjs'
import { runWindowsPowerShell } from './runtime/command-context.mjs'
import { acquireLockFile, lockRecord, mtimeOrNull } from './setup-lock.mjs'
import { aboutNow, loadSetupState, SIGN_IN_STAGES } from './setup-state.mjs'
import { recordSignInFailure, supersedeSignInFailure } from './signin-failure.mjs'
import { CliError, createContext } from './util.mjs'

const STATE_FILE = 'openrouter-signin.json'
const PID_FILE = 'openrouter-signin.pid'
const CODE_FILE = 'openrouter-signin-code'
const CLAIM_FILE = 'openrouter-signin.claim'
/** How long setup waits for a fresh listener to publish its sign-in URL. */
const LISTENER_START_MS = 10_000

/**
 * @typedef {'save' | 'stage'} SignInSink  save = through the running Kovo server; stage = kept in
 *   `pendingKeyFile` until that runs
 * @typedef {'callback' | 'code'} SignInWay  how the code comes back: the browser calls the listener, or the user brings it
 * @typedef {{ sink: SignInSink, way: SignInWay, home: string, conn: {url: string, origin: string} | null,
 *   openRouterOrigin?: string, timeoutMs: number, madeAt: number }} ListenerConfig `madeAt`: when setup started it, in milliseconds: a
 *   later one takes the place of an earlier one
 * @typedef {{source: string, profileId: string, profileName: string, model: string,
 *   credit: import('./openrouter-auth.mjs').CreditStatus}} SavedProfile
 * @typedef {({kind:'waiting', pid:number, sink:SignInSink, url:string, expiresAt:number}
 *   | {kind:'saved', pid:number, sink:'save', profile:SavedProfile, said?:string[], setupId?:string|null}
 *   | {kind:'staged', pid:number, sink:SignInSink}
 *   | ({kind:'needs_human', pid:number, sink:SignInSink, action:string, url:string|null} & SignInFailure)
 *   | ({kind:'blocked', pid:number, sink:SignInSink} & SignInFailure)) & {way: SignInWay, madeAt?: number}
 *   & import('./process-identity.mjs').ProcessMark} ListenerState `saved.setupId`: whose server got the key (`aboutNow`), null
 *   for that of the first setup; `saved.said`: what the user has to know of the save; a listener of an older Kovo says neither
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {({kind:'ready', said:string[] | null} & SavedProfile) | {kind:'staged'}
 *   | {kind:'needs_human', reason:string, action:string, url:string, way:SignInWay}
 *   | {kind:'retry', failure:SignInFailure, reason:string, action:string, url:string, way:SignInWay} the previous listener failed
 *     (now recorded); a fresh one waits at `url`, and `reason` explains that link
 *   | {kind:'in_chat'} not signed in yet, and the user's coding agent is the one to explain it (`inChat`): no listener started
 *   | {kind:'blocked', reason:string, remediation:{title:string, command:string}[]}} SignInResult
 */

/** `<kovoHome>/run`: pid, lock and progress files of background Kovo processes. */
export const runDir = home => join(home, 'run')
export const signInStatePath = home => join(runDir(home), STATE_FILE)
const pidPath = home => join(runDir(home), PID_FILE)
/**
 * The one accepted key that waits here until the Kovo server can save it: DPAPI-encrypted on Windows, elsewhere a file only the
 * user can read.
 */
export const pendingKeyFile = home => join(home, process.platform === 'win32' ? '.openrouter-setup.dpapi' : '.openrouter-setup.key')

/** What is in {@link pendingKeyFile} right now (never shown: outside Windows it is the key), or null. @param {string} home */
export function pendingKeyRecord(home) {
  try {
    return readPrivateFile(pendingKeyFile(home))
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** Forget the kept key `record`, unless a newer one has replaced it since. @param {string} home @param {string | null} record */
export function dropPendingKey(home, record) {
  if (record === null) return
  inFileTurn(home, () => {
    if (pendingKeyRecord(home) === record) rmSync(pendingKeyFile(home), { force: true })
  })
}

/**
 * True while `pid` names a live process (EPERM: alive but owned by someone else): for a process this call started or has just told
 * apart. Whether a recorded one still lives, `isSameProcess` says.
 */
export function isPidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return error?.code === 'EPERM'
  }
}

/** A look at the lock file while another process has its turn, which takes one read and one write. */
const TURN_LOOK_MS = 10
const turnCell = new Int32Array(new SharedArrayBuffer(4))

/**
 * Look at the sign-in's file or the kept key and change it, one process at a time. One that died in its turn is taken over.
 * @template T @param {string} home @param {() => T} change @returns {T}
 */
function inFileTurn(home, change) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  for (;;) {
    const turn = acquireLockFile(join(runDir(home), CLAIM_FILE), lockRecord(process.pid, Date.now()), 'held')
    if (turn.kind === 'acquired') {
      try {
        return change()
      } finally {
        turn.release()
      }
    }
    Atomics.wait(turnCell, 0, 0, TURN_LOOK_MS)
  }
}

/** What the file says of the listener that wrote it: its process, which one of that number, and when setup started it. */
const writerOf = ({ pid, identity, processStart, madeAt }) => JSON.stringify([pid, identity, processStart, madeAt])

/**
 * Is the file, as it was read, of the listener `mine`? One that is gone, or that nobody can read, is nobody's.
 * @param {ListenerState | null} there @param {Parameters<typeof writerOf>[0]} mine
 */
const isOwn = (there, mine) => there !== null && writerOf(there) === writerOf(mine)

/**
 * A listener writes how it stands, unless the file is another one's by now.
 * @param {string} home @param {ListenerState} state @param {boolean} isFirst its first word: it takes the place of an older one then
 * @returns {boolean} whether the file is its own
 */
const writeState = (home, state, isFirst) =>
  inFileTurn(home, () => {
    const there = readSignInState(home)
    const isFree = there === null || (there.madeAt ?? 0) < (state.madeAt ?? 0)
    if (!isOwn(there, state) && !(isFirst && isFree)) return false
    writePrivateFile(signInStatePath(home), `${JSON.stringify(state)}\n`)
    return true
  })

/** @returns {ListenerState | null} */
export function readSignInState(home) {
  let parsed
  try {
    parsed = JSON.parse(readPrivateFile(signInStatePath(home)))
  } catch {
    return null
  }
  const known = ['waiting', 'saved', 'staged', 'needs_human', 'blocked']
  if (!parsed || !known.includes(parsed.kind) || !Number.isSafeInteger(parsed.pid)) return null
  if (listenerFailure(parsed) === null && (parsed.kind === 'needs_human' || parsed.kind === 'blocked')) return null
  // A listener of an older Kovo does not say it.
  return { ...parsed, way: parsed.way === 'code' ? 'code' : 'callback' }
}

const codePath = home => join(runDir(home), CODE_FILE)

/** The code the user brought, for the listener `pid`. @returns {string} what {@link dropSignInCode} takes */
export function giveSignInCode(home, pid, code) {
  const record = JSON.stringify({ pid, code })
  writePrivateFile(codePath(home), record)
  return record
}

/** @returns {string | null} */
function signInCodeRecord(home) {
  try {
    return readPrivateFile(codePath(home))
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** The file with the code `record` goes, unless a newer one is in its place. @param {string} home @param {string} record */
export function dropSignInCode(home, record) {
  if (signInCodeRecord(home) === record) rmSync(codePath(home), { force: true })
}

/** The code for the listener `pid`, whose file goes at once. @returns {string | null} */
function takeSignInCode(home, pid) {
  const record = signInCodeRecord(home)
  if (record === null) return null
  const given = JSON.parse(record)
  // That of a newer listener stays for it.
  if (given.pid !== pid) return null
  rmSync(codePath(home), { force: true })
  return given.code
}

/** The failure a finished listener published, else null. @returns {SignInFailure | null} */
export function listenerFailure(state) {
  if (state.kind !== 'needs_human' && state.kind !== 'blocked') return null
  const ok = SIGN_IN_STAGES.includes(state.stage) && typeof state.reason === 'string' && typeof state.at === 'string'
  return ok ? { stage: state.stage, reason: state.reason, at: state.at } : null
}

/** The listener of `state` as `process-identity.mjs` takes it: one of an older Kovo left no mark, only when it wrote the file. */
const listenerOf = (home, state) =>
  /** @type {const} */ ([{ ...state, startedAt: state.expiresAt }, () => mtimeOrNull(signInStatePath(home)) ?? NaN])

/** Can the link of `state` still be used: it has time left, and its very listener lives. */
const isLinkOpen = (home, state, nowMs) =>
  state.kind === 'waiting' && nowMs < state.expiresAt && isSameProcess(...listenerOf(home, state))

/**
 * Did this sign-in save its key in a server that Kovo has no more? One that does not say where is for the server to answer.
 * @param {string} home @param {Extract<ListenerState, { kind: 'saved' }>} state
 */
export function isInOtherServer(home, { setupId }) {
  const now = aboutNow(home)
  return setupId !== undefined && now !== null && setupId !== (now.setupId ?? null)
}

/**
 * The background sign-in as it stands now: `waiting` only while its link can still be used, `saved` only while Kovo has the server that got
 * the key. A listener writes how it ended and then
 * exits, so what a gone one left is read once more. One that is gone without a word (the computer slept or restarted) left a link
 * that has ended.
 * @param {string} home @param {number} nowMs @returns {ListenerState | null}
 */
export function signInNow(home, nowMs) {
  const first = readSignInState(home)
  if (first?.kind === 'saved' && isInOtherServer(home, first)) return null
  if (first?.kind !== 'waiting' || isLinkOpen(home, first, nowMs)) return first
  const last = readSignInState(home)
  if (last?.kind !== 'waiting' || isLinkOpen(home, last, nowMs)) return last
  const { pid, sink, way, expiresAt } = last
  const at = new Date(expiresAt).toISOString()
  return { kind: 'needs_human', pid, sink, way, stage: 'link_ended', at, reason: LINK_ENDED, action: '', url: null }
}

/**
 * `kovo status --json`: record a failure the listener published, without starting or stopping a listener.
 * @param {string} home @param {number} nowMs @returns {import('./setup-state.mjs').SetupState | null} the updated
 *   state, or null when there is no failure to report
 */
export function recordListenerFailure(home, nowMs) {
  const state = signInNow(home, nowMs)
  const failure = state && listenerFailure(state)
  return failure ? recordSignInFailure(home, failure, nowMs) : null
}

/** Real OS process port; tests inject a fake `{ kill, isAlive }`. */
export const osProcessPort = { kill: (pid, sig) => process.kill(pid, sig), isAlive: isPidAlive }

/**
 * Stop a running listener and forget its progress, and a line for a typed key: another key or link takes its place, or none is wanted.
 * @param {string} home @returns {boolean} whether a listener was stopped; a process that only has its number is left alone
 */
export function stopSignInListener(home, port = osProcessPort) {
  // No turn without a run folder: then no listener was ever there.
  const isStopped = existsSync(runDir(home)) && inFileTurn(home, () => endListener(home, port))
  forgetKeyLine(home)
  return isStopped
}

/** @param {string} home @param {Pick<typeof osProcessPort, 'kill' | 'isAlive'>} port @returns {boolean} whether one was stopped */
function endListener(home, port) {
  const state = readSignInState(home)
  let isStopped = false
  // One whose link has ended ends by itself.
  if (
    state?.kind === 'waiting' && Date.now() < state.expiresAt &&
    isSurelySameProcess(...listenerOf(home, state), { ...HOST_PROCESSES, answers: port.isAlive })
  ) {
    try {
      port.kill(state.pid)
      isStopped = true
    } catch {
      // Already gone between the liveness check and the signal.
    }
  }
  rmSync(signInStatePath(home), { force: true })
  rmSync(pidPath(home), { force: true })
  rmSync(codePath(home), { force: true })
  return isStopped
}

/**
 * Whose key waits: a line above the key says so, which can be read without decrypting it. A file without one has an OpenRouter key.
 * @param {string} home @returns {import('./model-providers.mjs').ModelPlace}
 */
export const pendingKeyPlace = home => splitRecord(pendingKeyRecord(home) ?? '').place

/** @param {string} record */
function splitRecord(record) {
  const [provider, region, asked] = record.split('\n', 1)[0].split(' ')
  // An older Kovo did not say it, and wrote `us` only when the user had asked for that.
  const isAsked = asked === 'asked' || (asked === undefined && region === 'us')
  const place = { provider, region, ...(isAsked ? { isAsked: true } : {}) }
  return isPlace(place) ? { place, text: record.slice(record.indexOf('\n') + 1) } : { place: OPENROUTER_PLACE, text: record }
}

/** The key as {@link pendingKeyFile} holds it: on Windows encrypted with DPAPI for the current user. */
async function protectedText(ctx, text) {
  if (ctx.platform !== 'win32') return text
  const result = await runWindowsPowerShell(
    ctx,
    '$ErrorActionPreference = "Stop"; ' +
      '$secret = ConvertTo-SecureString ([Console]::In.ReadToEnd()) -AsPlainText -Force; ConvertFrom-SecureString $secret',
    { input: Buffer.from(text, 'utf8').toString('base64') },
  )
  if (result.code !== 0 || !/^[0-9a-f]+$/i.test(result.stdout.trim()))
    throw new CliError('Could not protect the model key.')
  return result.stdout.trim()
}

/**
 * The line above a kept key; `noted`: setup knows that region, and the user has not asked for it now.
 * @param {import('./model-providers.mjs').ModelPlace} place
 */
export const pendingKeyHead = ({ provider, region, isAsked }) =>
  provider === 'openrouter' ? '' : `${provider} ${region} ${isAsked ? 'asked' : 'noted'}\n`

/**
 * Keep an accepted key until the server can save it; it replaces an older one.
 * @param {() => boolean} [mayKeep] asked in the turn of the write: a listener whose place is taken keeps no key
 * @returns {Promise<boolean>} whether the key is kept
 */
export async function stageModel(ctx, home, { key, source, credit, place = OPENROUTER_PLACE }, mayKeep = () => true) {
  const text = `${pendingKeyHead(place)}${await protectedText(ctx, JSON.stringify({ key, source, credit }))}`
  return inFileTurn(home, () => {
    if (!mayKeep()) return false
    writePrivateFile(pendingKeyFile(home), text)
    return true
  })
}

/**
 * The user wants `place` now: a kept key of another provider is not saved any more, and one of the same provider is for
 * the region they ask for.
 * @param {string} home @param {import('./model-providers.mjs').ModelPlace} place
 */
export function movePendingKey(home, place) {
  if (pendingKeyRecord(home) === null) return
  inFileTurn(home, () => {
    const record = pendingKeyRecord(home)
    if (record === null) return
    const { place: before, text } = splitRecord(record)
    if (before.provider !== place.provider) rmSync(pendingKeyFile(home), { force: true })
    else if (place.isAsked) writePrivateFile(pendingKeyFile(home), `${pendingKeyHead(place)}${text}`)
  })
}

const UNREADABLE = 'The model key that Kovo kept is unreadable. Run kovo setup --reset to start again.'

/** The kept key; on Windows only the same user can decrypt it. */
export async function readStagedModel(ctx, home) {
  const { place, text: kept } = splitRecord(readPrivateFile(pendingKeyFile(home)))
  if (ctx.platform !== 'win32') {
    try {
      return { ...JSON.parse(kept), place }
    } catch {
      // Without the cause: a JSON error quotes the text, which is the key.
      throw new CliError(UNREADABLE)
    }
  }
  const result = await runWindowsPowerShell(
    ctx,
    '$ErrorActionPreference = "Stop"; ' +
      '$secret = ConvertTo-SecureString ([Console]::In.ReadToEnd()); ' +
      '[Net.NetworkCredential]::new("", $secret).Password',
    { input: kept },
  )
  if (result.code === 0) {
    try {
      return { ...JSON.parse(Buffer.from(result.stdout.trim(), 'base64').toString('utf8')), place }
    } catch {
      throw new CliError(UNREADABLE)
    }
  }
  throw new CliError('Could not unlock the kept model key as this Windows user.')
}

/**
 * The child half: wait for the code, validate the key, then save or stage it. Never throws.
 * @param {ReturnType<typeof createContext>} ctx @param {ListenerConfig} config @param {number} pid
 */
export async function runSignInListener(ctx, config, pid = process.pid) {
  const { home, sink, way } = config
  const self = { pid, ...processMark(pid), madeAt: config.madeAt }
  const isMine = () => isOwn(readSignInState(home), self)
  let isFirst = true
  const publish = state => {
    const isWritten = writeState(home, { ...self, sink, way, ...state }, isFirst)
    isFirst = false
    return isWritten
  }
  const at = () => new Date(ctx.now()).toISOString()
  /** @param {import('./openrouter-auth.mjs').ConnectNeedsHuman | import('./openrouter-auth.mjs').ConnectBlocked} r */
  const fail = r =>
    publish(
      r.kind === 'needs_human'
        ? { kind: 'needs_human', stage: r.stage, at: at(), reason: r.reason, action: r.action, url: r.url }
        : { kind: 'blocked', stage: r.stage, at: at(), reason: r.reason },
    )
  /** The browser tab that delivered the code; it waits until the key is saved (or staged) or fails. */
  let answer = null
  const connected = () => ({ kind: /** @type {const} */ ('connected'), agentWaits: agentWaits(home, 'model_key') })
  /** Another one has the file, so nothing is written there either. */
  const replaced = () => {
    answer?.({ kind: 'replaced' })
    return false
  }
  try {
    const prepared = await prepareOpenRouter(ctx, {
      openRouterOrigin: config.openRouterOrigin,
      timeoutMs: config.timeoutMs,
      ...(way === 'code' ? { takeCode: () => takeSignInCode(home, pid) } : {}),
      publishUrl: url => {
        // Ends this listener. Nobody reads why: the file is not its own.
        if (!publish({ kind: 'waiting', url, expiresAt: ctx.now() + config.timeoutMs })) throw new CliError('A newer sign-in waits.')
      },
    })
    if (prepared.kind !== 'prepared') return fail(prepared) // prepareOpenRouter already answered the tab
    answer = prepared.answer
    if (sink === 'stage') {
      if (!(await stageModel(ctx, home, prepared, isMine))) return replaced()
      answer(connected())
      return publish({ kind: 'staged' })
    }
    if (config.conn === null) throw new CliError('No Kovo server to save the OpenRouter key to.')
    const session = resolveConnection({ ...ctx, env: {} }, { home, url: config.conn.url })
    if (!isMine()) return replaced()
    const state = loadSetupState(home, ctx.now())
    // Nobody reads this process: the call of setup that takes the key up says it.
    /** @type {string[]} */
    const said = []
    const before = { state, say: (/** @type {string} */ text) => void said.push(text) }
    const saved = await saveOpenRouter(ctx, { ...session, origin: config.conn.origin }, prepared, before)
    if (saved.kind === 'ready') {
      answer(connected())
      const { source, profileId, profileName, model, credit } = saved
      const now = aboutNow(home)
      return publish({
        kind: 'saved',
        ...(now === null ? {} : { setupId: now.setupId ?? null }),
        profile: { source, profileId, profileName, model, credit },
        said,
      })
    }
    if (!saved.answered) {
      // The server has said nothing against the key, and the user does not sign in twice: the next call of setup saves it.
      if (!(await stageModel(ctx, home, prepared, isMine))) return replaced()
      answer(connected())
      return publish({ kind: 'staged' })
    }
    answer({ kind: 'failed', reason: saved.reason })
    return fail(saved)
  } catch (error) {
    const reason = redactText(error?.message ?? error, { max: 500 })
    answer?.({ kind: 'failed', reason })
    // Before a key exists only the wait for the code can throw; after it, the key is being staged or saved.
    return publish({ kind: 'blocked', stage: answer ? 'key_save' : 'callback', at: at(), reason })
  }
}

/** Default spawner: this module as a detached, hidden Node process that outlives `kovo setup`. */
function spawnDetached(ctx, config) {
  // The listener is the browser path only: the shared spawner drops the variables with a key.
  return startDetachedNode({ entry: fileURLToPath(import.meta.url), payload: config, env: ctx.env })
}

/** Saving the key makes one short test call to the model; an account without credit still passes setup. */
const WHY = 'Kovo needs access to an AI model to test your app. OpenRouter provides it and bills your own OpenRouter account: ' +
  'setting up needs no credit (one test message, under a cent), only a scan does.'
const REPLACED = 'This is a fresh link: the earlier one has ended.'

/** The link of {@link waitingResult} whose page shows a code. */
const codeResult = (ctx, url, fresh) => ({
  kind: /** @type {const} */ ('needs_human'),
  way: /** @type {const} */ ('code'),
  reason: `${fresh ? '' : 'Waiting for the code of the OpenRouter sign-in. '}${WHY} ` +
    `Open this link on any device, sign in or sign up, and approve Kovo: ${url} (or skip this now and add a key later). ` +
    'The page then shows a code: copy it and paste it here. The code may go into the chat; a key never may. ' +
    `Or make a key at ${OPENROUTER_KEYS_URL} and type it in your own terminal with \`${keyPromptCommand(ctx)}\`. ${OTHER_PROVIDERS}`,
  action: `Open ${url} on any device, approve Kovo, and paste the code here.`,
  url,
})

/**
 * What the user reads about a waiting sign-in; an agent relays `reason` word for word.
 * @param {Parameters<typeof keyPromptCommand>[0]} ctx @param {{ url: string, way: SignInWay }} link
 * @param {boolean} fresh this call made the link (else an earlier call did, and Kovo still waits)
 */
export const waitingResult = (ctx, { url, way }, fresh) => (way === 'code' ? codeResult(ctx, url, fresh) : {
  kind: /** @type {const} */ ('needs_human'),
  way,
  reason: fresh
    ? `${WHY} Click this link, sign in or sign up, and approve Kovo: ${url} (or skip this now and add a key later). ${OTHER_PROVIDERS}`
    : `Waiting for the OpenRouter sign-in. Sign in and approve Kovo: ${url} (sign up there if you ` +
      `have no account, or skip this now and add a key later). ${WHY} ${OTHER_PROVIDERS}`,
  action: `Sign in to OpenRouter and approve Kovo: ${url} Then run ${WAIT_COMMAND}.`,
  url,
})

/**
 * One non-blocking look at the background sign-in; starts a listener when none is live. Returns within ~10 s.
 * @param {ReturnType<typeof createContext>} ctx @param {string} home
 * @param {{ sink: SignInSink, conn: {url:string, origin:string} | null, forceBrowser: boolean, forceCode: boolean,
 *   inChat: boolean, openRouterOrigin?: string, timeoutMs?: number,
 *   spawnListener?: (ctx: object, config: ListenerConfig) => number }} options `forceBrowser`, `forceCode`: the
 *   way the user named; else a link keeps the way of the one before, and over SSH the user brings the code; `inChat`: nobody here can
 *   explain a link (the window after a Windows restart), so only a sign-in that is finished counts
 * @returns {Promise<SignInResult>}
 */
export async function browserSignIn(ctx, home, options) {
  const state = readSignInState(home)
  const isCode = !options.forceBrowser && (options.forceCode || isRemoteSession(ctx.env) || state?.way === 'code')
  /** @type {SignInWay} */
  const way = isCode ? 'code' : 'callback'
  /** @type {SignInFailure | null} */
  let prior = null
  // A link from before the server ran still works: its key is kept, and saved by the call after it.
  if (state && (state.sink === options.sink || state.sink === 'stage')) {
    switch (state.kind) {
      case 'saved':
        stopSignInListener(home)
        return { kind: 'ready', ...state.profile, said: state.said ?? null }
      case 'staged':
        // Else that key has been saved, or removed, since.
        if (pendingKeyRecord(home) === null) break
        stopSignInListener(home)
        return { kind: 'staged' }
      case 'waiting':
        if (!options.inChat && state.way === way && isLinkOpen(home, state, ctx.now()))
          return waitingResult(ctx, state, false)
        break
      case 'needs_human':
      case 'blocked':
        prior = listenerFailure(state)
        // Durable before the progress file is replaced below.
        if (prior) recordSignInFailure(home, prior, ctx.now())
        break
      default:
        throw new CliError('Unexpected OpenRouter sign-in state.')
    }
  }
  if (options.inChat) return { kind: 'in_chat' }
  const replaced = state?.kind === 'waiting' || prior?.stage === 'link_ended'
  stopSignInListener(home)
  const config = {
    sink: options.sink,
    way,
    home,
    conn: options.conn,
    openRouterOrigin: options.openRouterOrigin,
    timeoutMs: options.timeoutMs ?? SIGN_IN_TIMEOUT_MS,
    madeAt: ctx.now(),
  }
  const pid = (options.spawnListener ?? spawnDetached)(ctx, config)
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  writePrivateFile(pidPath(home), `${pid}\n`)
  const deadline = ctx.now() + LISTENER_START_MS
  for (;;) {
    const now = readSignInState(home)
    if (now?.pid === pid && now.kind === 'waiting') {
      // This newer sign-in supersedes a recorded failure (the `retry` result below still names it once).
      supersedeSignInFailure(home, ctx.now())
      const waiting = waitingResult(ctx, { url: now.url, way }, true)
      // Of a refused code, too: the page of the earlier link still shows one, which is worth nothing now.
      const said = replaced || (prior && way === 'code') ? { ...waiting, reason: `${waiting.reason} ${REPLACED}` } : waiting
      return prior && !replaced ? { ...said, kind: 'retry', failure: prior } : said
    }
    if (now?.pid === pid && now.kind === 'blocked')
      return {
        kind: 'blocked',
        reason: now.reason,
        remediation: [{ title: 'Retry the sign-in', command: 'kovo setup --json' }],
      }
    if (ctx.now() >= deadline || !isPidAlive(pid))
      return {
        kind: 'blocked',
        reason: 'Kovo could not start the OpenRouter sign-in listener.',
        remediation: [
          {
            title: 'Give Kovo an existing OpenRouter key instead',
            command: 'kovo setup --json --key-stdin',
          },
        ],
      }
    await ctx.sleep(100)
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const config = JSON.parse(process.argv[2] ?? '{}')
  const ctx = createContext({ env: process.env, stdout: () => {}, stderr: () => {} })
  // No `await` here: what `loadOffAnswer` loads is built on this module too, and would wait for its end.
  void loadOffAnswer().then(() => runSignInListener(ctx, config)).then(() => process.exit(0))
}
