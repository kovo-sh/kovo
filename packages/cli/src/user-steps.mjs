// What the user does outside the chat while setup stands still: the admin script on Linux, the restart of Windows, and a vendor's key
// typed in their own terminal. Each has one function that says whether that is over, from files Kovo has on this computer. `kovo
// status` and `kovo wait` both take their word for it from here.
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { labProjectName } from './lab-engine.mjs'
import { runDir } from './openrouter-signin.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { mtimeOrNull } from './setup-lock.mjs'
import { nextStep } from './setup-state.mjs'
import { nameEnd } from './told.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {{ kind: 'waiting', what: string } | { kind: 'over', said: string, end: import('./told.mjs').End }} UserTurn `waiting`: only the
 *   user can go on, with `what`; `over`: it is the agent's turn
 * @typedef {{ repo: string, vendor: string, label: string, said: string | null }} VendorKeyAsk `said`: what was recorded, null until
 *   then
 */

/** @param {string} file @returns {string | null} */
function readOrNull(file) {
  try {
    return readPrivateFile(file)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/**
 * The admin script that the open step of setup asks for.
 * @param {{ platform: string, homedir: string }} ctx @param {import('./setup-state.mjs').SetupState} state
 * @returns {UserTurn | null} null: none is asked for, or an older Kovo wrote it, which does not say when it ends
 */
export function adminTurn(ctx, state) {
  const step = nextStep(state)
  if (ctx.platform !== 'linux' || step === null) return null
  const { enableScript, enableEnded } = linuxPaths(ctx.homedir)
  // A script of before stays when the user took another way.
  if (!JSON.stringify(state.steps[step]).includes(enableScript) || !existsSync(enableScript)) return null
  const ended = readOrNull(enableEnded)
  if (ended === null) return null
  const code = ended.trim().split('\n').at(-1)
  if (code === '') return { kind: 'waiting', what: 'the admin script that the user runs' }
  return {
    kind: 'over',
    end: { thing: 'admin_script', mark: `${mtimeOrNull(enableEnded)} ${code}` },
    said: code === '0' ? 'The admin script is done.' : 'The admin script ended with an error, which stands in the terminal it ran in.',
  }
}

/**
 * The boot id of now while Windows still has to restart, else null, also when Windows does not say.
 * @param {object} ctx @param {{ bootId: (ctx: object) => Promise<string> }} deps @param {import('./setup-state.mjs').SetupState} state
 */
export async function bootIdNow(ctx, deps, state) {
  if (!state.restartPending) return null
  try {
    return await deps.bootId(ctx)
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * The end of the boot in which Kovo asked for the restart.
 * @param {{ bootId: string }} restart @returns {import('./told.mjs').End}
 */
const restartEnd = ({ bootId }) => ({ thing: 'restart', mark: bootId })

/**
 * A setup goes on after what the user had to do outside the chat, so its answer is about what comes then.
 * @param {{ platform: string, homedir: string } & import('./told.mjs').Names} ctx @param {string} home
 * @param {import('./setup-state.mjs').SetupState} state one that waits no more for the restart of Windows
 */
export function goesOnAfterUser(ctx, home, state) {
  if (state.restartPending && state.restart !== undefined) nameEnd(ctx, home, restartEnd(state.restart))
  const script = adminTurn(ctx, state)
  if (script?.kind === 'over') nameEnd(ctx, home, script.end)
}

/**
 * The restart of Windows that setup needs.
 * @param {import('./setup-state.mjs').SetupState} state @param {string | null} bootId {@link bootIdNow}
 * @returns {UserTurn | null} null: none is needed, or the user has not said yet whether now or later
 */
export function restartTurn(state, bootId) {
  if (!state.restartPending) return null
  if (bootId !== null && state.restart !== undefined && state.restart.bootId !== bootId)
    return { kind: 'over', said: 'Windows has restarted.', end: restartEnd(state.restart) }
  const { choice = 'pending' } = state.restart ?? {}
  return choice === 'pending' ? null : { kind: 'waiting', what: 'the restart of Windows' }
}

const ASK_PREFIX = 'vendor-key-'
const askFile = (home, repo, vendor) => join(runDir(home), `${ASK_PREFIX}${labProjectName(repo)}-${vendor}.json`)

/** @param {string} home @returns {{ file: string, ask: VendorKeyAsk }[]} */
function vendorKeyAsks(home) {
  if (!existsSync(runDir(home))) return []
  const names = readdirSync(runDir(home)).filter(name => name.startsWith(ASK_PREFIX) && name.endsWith('.json'))
  return names.flatMap(name => {
    const file = join(runDir(home), name)
    const text = readOrNull(file)
    return text === null ? [] : [{ file, ask: JSON.parse(text) }]
  })
}

/** An agent was given the line with which the user types a key. @param {string} home @param {Omit<VendorKeyAsk, 'said'>} ask */
export function askVendorKey(home, ask) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  writePrivateFile(askFile(home, ask.repo, ask.vendor), `${JSON.stringify({ ...ask, said: null })}\n`)
}

/**
 * The choice for that vendor is recorded, whichever it is.
 * @param {string} home @param {string} repo @param {string} vendor @param {string} said
 */
export function vendorKeyCame(home, repo, vendor, said) {
  const asked = vendorKeyAsks(home).find(({ ask }) => ask.repo === repo && ask.vendor === vendor)
  if (asked !== undefined) writePrivateFile(asked.file, `${JSON.stringify({ ...asked.ask, said })}\n`)
}

/** The lab of `repo` starts: that asks again for what it still needs. @param {string} home @param {string} repo */
export function dropVendorKeys(home, repo) {
  for (const { file, ask } of vendorKeyAsks(home)) if (ask.repo === repo) rmSync(file, { force: true })
}

/** @param {string} repo @param {string} vendor */
export const vendorKeyThing = (repo, vendor) => `vendor_key:${vendor}:${repo}`

/**
 * The keys that the user types in their own terminal, by app.
 * @param {string} home @returns {{ repo: string, vendor: string, turn: UserTurn }[]}
 */
export const vendorKeyTurns = home =>
  vendorKeyAsks(home).map(({ file, ask: { repo, vendor, label, said } }) => ({
    ...{ repo, vendor },
    turn: said === null
      ? { kind: /** @type {const} */ ('waiting'), what: `the ${label} key that the user types in their own terminal` }
      : { kind: /** @type {const} */ ('over'), said, end: { thing: vendorKeyThing(repo, vendor), mark: `${mtimeOrNull(file)}` } },
  }))
