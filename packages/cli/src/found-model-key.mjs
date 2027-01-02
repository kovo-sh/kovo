// @ts-check
// Which model key is there already, and from where: the one place that answers it (`findModelKey`). Read only, and quiet: a key
// leaves this module only as `key`, and what Kovo says about it has at most its last four characters.
//
// Not looked at, on purpose:
//   - `.env` files of the app or of any repository: such a key belongs to the app.
//   - The login shell of the user. Starting it runs their profile, which can wait for ever, so it needs a time limit of its own.
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { isOpenRouter, MODEL_PROVIDERS, OPENROUTER_PLACE, providerAt } from './model-providers.mjs'
import { runWindowsPowerShell } from './runtime/command-context.mjs'

/**
 * @typedef {'env' | 'user_env' | 'opencode'} FoundSource `user_env`: the variables Windows keeps for the user, which a program that
 *   was started before the key was set does not have
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {{ key: string, source: FoundSource, from: string, place: ModelPlace }} KeyThere `from`: where it is, as it stands after
 *   "the OpenRouter key "; `place`: whose key it is
 * @typedef {({ kind: 'environment' } & KeyThere) | { kind: 'kept' } | ({ kind: 'tool' | 'other_provider', yes: string } & KeyThere)
 *   | { kind: 'none' }} FoundKey `environment`: the user set it for programs like Kovo; `kept`: Kovo's own data of an earlier install
 *   should have one, which only its server can tell; `tool`: another program saved it for itself, so the user has to agree first;
 *   `other_provider`: a key of a provider the user has not chosen, so they are asked too; `yes`: what a yes means
 * @typedef {(ctx: any, variable: string) => Promise<string>} UserKey `windowsUserKey`
 * @typedef {{ env: Record<string, string | undefined>, homedir: string, platform: string, readTextFile: (path: string) => string }} KeyCtx
 */

/**
 * The programs whose saved key Kovo knows how to read: only those whose own documentation says where the file is. A next one goes here.
 * OpenCode (opencode.ai/docs/troubleshooting, "Storage"; opencode.ai/docs/providers, "Credentials"): `~/.local/share/opencode/auth.json`,
 * on Windows `%USERPROFILE%\.local\share\opencode\auth.json`. It finds the folder with `xdg-basedir`, so XDG_DATA_HOME moves it. An
 * entry with a key is `{ "openrouter": { "type": "api", "key": "…" } }`; the other types (`oauth`, `wellknown`) hold no such key.
 * @type {readonly { source: FoundSource, tool: string, file: (ctx: KeyCtx) => string, keyIn: (saved: any) => unknown }[]}
 */
const TOOLS = Object.freeze([
  {
    source: 'opencode',
    tool: 'OpenCode',
    file: ({ env, homedir }) => join(env.XDG_DATA_HOME || join(homedir, '.local', 'share'), 'opencode', 'auth.json'),
    keyIn: saved => (saved?.openrouter?.type === 'api' ? saved.openrouter.key : null),
  },
])

/** All that is ever shown of a key. @param {string} key */
export const keyEnding = key => key.slice(-4)

/** By this Kovo knows a key again: all that it records of one. Nobody can get the key from it. @param {string} key */
export const keyMark = key => createHash('sha256').update(key).digest('hex').slice(0, 16)

/** @param {unknown} value */
const text = value => (typeof value === 'string' ? value.trim() : '')

/** The key a tool saved, or ''. No file, one Kovo may not read, and one of another shape are all the same: there is no key. */
function savedKey(/** @type {KeyCtx} */ ctx, /** @type {Pick<typeof TOOLS[number], 'file' | 'keyIn'>} */ { file, keyIn }) {
  try {
    return text(keyIn(JSON.parse(ctx.readTextFile(file(ctx)))))
  } catch {
    // Nothing is said about it: the error of a JSON text can quote the key.
    return ''
  }
}

/**
 * The variable as Windows keeps it for the user, or ''.
 * @param {Parameters<typeof runWindowsPowerShell>[0]} ctx @param {string} variable of `model-providers.mjs`
 */
export async function windowsUserKey(ctx, variable) {
  const read = await runWindowsPowerShell(ctx, `[Environment]::GetEnvironmentVariable('${variable}', 'User')`)
  return read.code === 0 ? text(read.stdout) : ''
}

/** @param {ModelPlace} place @param {FoundSource} source @param {string[]} values of the provider's variables @returns {KeyThere[]} */
const keysThere = (place, source, values) =>
  values.flatMap((key, n) => (key === '' ? [] : [{ key, source, from: `from ${providerAt(place).variables[n]}`, place }]))

/** The keys of one provider in the environment of this program. @param {KeyCtx} ctx @param {ModelPlace} place */
const ownKeys = (ctx, place) => keysThere(place, 'env', providerAt(place).variables.map(variable => text(ctx.env[variable])))

/** Those that Windows keeps for the user. @param {KeyCtx} ctx @param {ModelPlace} place @param {UserKey} userKey */
const userKeys = async (ctx, place, userKey) =>
  ctx.platform === 'win32'
    ? keysThere(place, 'user_env', await Promise.all(providerAt(place).variables.map(variable => userKey(ctx, variable))))
    : []

/**
 * The first key that is there: the environment, then the kept one, then another tool's. Last, when the user has not chosen a provider,
 * the key of another one, if only one other provider has a key: between two, Kovo would have to guess.
 * @param {KeyCtx} ctx
 * @param {{ passed: readonly string[], kept: boolean, asks: boolean, place: ModelPlace, chosen: boolean,
 *   windowsUserKey: UserKey }} look `passed`: the marks of the keys that do not count, because the
 *   provider refused them, the user wants another one, or Kovo has saved them already; `kept`: an earlier install recorded a key;
 *   `asks`: somebody is there to answer whether Kovo may use a key; `place`: whose key setup wants; `chosen`: the user named that provider
 * @returns {Promise<FoundKey>}
 */
export async function findModelKey(ctx, { passed, kept, asks, place, chosen, windowsUserKey: userKey }) {
  const counts = (/** @type {string} */ key) => key !== '' && !passed.includes(keyMark(key))
  const first = (/** @type {KeyThere[]} */ keys) => keys.find(({ key }) => counts(key))
  // Windows is only asked when it has to be: that starts a program.
  const own = first(ownKeys(ctx, place)) ?? first(await userKeys(ctx, place, userKey))
  if (own !== undefined) return { kind: 'environment', ...own }
  if (kept) return { kind: 'kept' }
  if (!asks || !isOpenRouter(place)) return { kind: 'none' }
  for (const { tool, source, ...entry } of TOOLS) {
    const key = savedKey(ctx, entry)
    const from = `that ${tool} saved`
    if (counts(key)) return { kind: 'tool', yes: `use the key ${from}`, key, source, from, place: OPENROUTER_PLACE }
  }
  if (chosen) return { kind: 'none' }
  const region = /** @type {const} */ ('any')
  const others = MODEL_PROVIDERS.filter(({ id }) => id !== place.provider).map(({ id }) => ({ provider: id, region }))
  const keys = await Promise.all(others.map(async at => [...ownKeys(ctx, at), ...(await userKeys(ctx, at, userKey))]))
  const [only = [], ...more] = keys.filter(there => there.length > 0)
  const other = more.length === 0 ? first(only) : undefined
  return other === undefined ? { kind: 'none' } : { kind: 'other_provider', yes: `use that ${providerAt(other.place).name} key`, ...other }
}
