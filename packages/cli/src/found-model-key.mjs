// @ts-check
// Which OpenRouter key is there already, and from where: the one place that answers it (`findModelKey`). Read only, and quiet: a key
// leaves this module only as `key`, and what Kovo says about it has at most its last four characters.
//
// Not looked at, on purpose:
//   - `.env` files of the app or of any repository: such a key belongs to the app.
//   - The login shell of the user. Starting it runs their profile, which can wait for ever, so it needs a time limit of its own.
import { join } from 'node:path'
import { runWindowsPowerShell } from './runtime/command-context.mjs'

const VARIABLE = 'OPENROUTER_API_KEY'

/**
 * @typedef {'env' | 'user_env' | 'opencode'} FoundSource `user_env`: the variables Windows keeps for the user, which a program that
 *   was started before the key was set does not have
 * @typedef {{ key: string, source: FoundSource, from: string }} KeyThere `from`: the place, as it stands after "the OpenRouter key "
 * @typedef {({ kind: 'environment' } & KeyThere) | { kind: 'kept' } | ({ kind: 'tool', tool: string } & KeyThere) | { kind: 'none' }}
 *   FoundKey `environment`: the user set it for programs like Kovo; `kept`: Kovo's own data of an earlier install should have one, which
 *   only its server can tell; `tool`: another program saved it for itself, so the user has to agree first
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

/** All that is ever shown or recorded of a key. @param {string} key */
export const keyEnding = key => key.slice(-4)

/** @param {unknown} value */
const text = value => (typeof value === 'string' ? value.trim() : '')

/** The key a tool saved, or ''. No file, one Kovo may not read, and one of another shape are all the same: there is no key. */
function savedKey(/** @type {KeyCtx} */ ctx, /** @type {typeof TOOLS[number]} */ { file, keyIn }) {
  try {
    return text(keyIn(JSON.parse(ctx.readTextFile(file(ctx)))))
  } catch {
    // Nothing is said about it: the error of a JSON text can quote the key.
    return ''
  }
}

/** The variable as Windows keeps it for the user, or ''. @param {Parameters<typeof runWindowsPowerShell>[0]} ctx */
export async function windowsUserKey(ctx) {
  const read = await runWindowsPowerShell(ctx, `[Environment]::GetEnvironmentVariable('${VARIABLE}', 'User')`)
  return read.code === 0 ? text(read.stdout) : ''
}

/**
 * The first key that is there: the environment, then the kept one, then another tool's.
 * @param {KeyCtx} ctx
 * @param {{ passed: readonly string[], kept: boolean, tools: boolean, windowsUserKey: (ctx: any) => Promise<string> }} look `passed`: the
 *   endings of the keys that do not count, because OpenRouter refused them or the user wants another one; `kept`: an earlier install
 *   recorded a key; `tools`: somebody is there to answer whether Kovo may use another tool's key
 * @returns {Promise<FoundKey>}
 */
export async function findModelKey(ctx, { passed, kept, tools, windowsUserKey: userKey }) {
  const counts = (/** @type {string} */ key) => key !== '' && !passed.includes(keyEnding(key))
  const own = text(ctx.env[VARIABLE])
  if (counts(own)) return { kind: 'environment', key: own, source: 'env', from: `from ${VARIABLE}` }
  if (ctx.platform === 'win32') {
    const key = await userKey(ctx)
    if (counts(key)) return { kind: 'environment', key, source: 'user_env', from: `from ${VARIABLE}` }
  }
  if (kept) return { kind: 'kept' }
  for (const entry of tools ? TOOLS : []) {
    const key = savedKey(ctx, entry)
    if (counts(key)) return { kind: 'tool', tool: entry.tool, key, source: entry.source, from: `that ${entry.tool} saved` }
  }
  return { kind: 'none' }
}
