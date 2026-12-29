// Compose reads env files on every call and quotes what it does not understand in them, and so a part of a secret. Whoever runs it
// with an env file of the user's does it through `composeHiding`: a lab (`labCompose`) and Kovo's own stack (`stack-engine.mjs`).

/**
 * @typedef {{ name: string, value: string }} Secret one `NAME=value` of an env file
 * @typedef {{ code: number, stdout: string, stderr: string }} ComposeResult
 * @typedef {object} EnvFiles the env files of one Compose project, read anew at each question
 * @property {() => string | null} problem why Compose would refuse one of them, with no value in it and without a period: callers put it
 *   into a sentence of their own
 * @property {() => Secret[]} secrets everything in them that Compose's own words can hold
 * @property {(secrets: Secret[]) => (text: string) => string} hide takes these secrets out of what Compose said
 * @property {(secrets: Secret[]) => (line: string) => string} hideLine the same for a line of a call that still runs
 */

/** A variable in a value, as Compose fills it in: `$NAME`, `${NAME}`, `${NAME:-default}`, `${NAME:?message}`. */
const VARIABLE = /\$(?:\{([A-Za-z_]\w*)(?::?([-+?])([^}]*))?\}|([A-Za-z_]\w*))/g

/**
 * What else Compose can quote of a value with a `$` in it, such as the password `ab$cd-ef`: it takes `cd` for a variable, warns
 * about it by name, and goes on with `ab-ef`. Kovo's own variables are no secret, and `readLabModel` reads their names there.
 * @param {Secret} secret @param {Map<string, string>} known the variables of the env files @returns {Secret[]}
 */
function partsAroundVariables({ name, value }, known) {
  const parts = []
  let filled = ''
  let at = 0
  for (const match of value.matchAll(VARIABLE)) {
    const [whole, braced, operator, words = '', bare] = match
    const variable = braced ?? bare
    const before = value.slice(at, match.index)
    parts.push(before, words, ...(known.has(variable) || variable.startsWith('KOVO_') ? [] : [variable]))
    filled += before + (known.get(variable) ?? (operator === '-' ? words : ''))
    at = match.index + whole.length
  }
  if (parts.length === 0) return []
  const rest = value.slice(at)
  return [...parts, rest, filled + rest].filter(part => /[\p{L}\p{N}]/u.test(part)).map(part => ({ name, value: part }))
}

/** These secrets, and what Compose can make of them. @param {Secret[]} secrets @param {Secret[]} entries all of the env files */
export function quotableSecrets(secrets, entries) {
  const known = new Map(entries.map(({ name, value }) => [name, value]))
  return [...secrets, ...secrets.flatMap(secret => partsAroundVariables(secret, known))]
}

/**
 * Compose bound to its env files. It checks them before every call, and gives nobody what Compose says about a problem before their
 * values are out of it. A file Compose cannot read is an answer like any other failed call, with the problem as the error.
 *
 * What a call that worked prints on stdout is what was asked for, and comes as it is.
 * @template {{ onLine?: (line: string) => void }} O
 * @param {(command: string[], options: O) => Promise<ComposeResult>} run @param {EnvFiles} files
 * @returns {(command: string[], options?: O) => Promise<ComposeResult>}
 */
export function composeHiding(run, { problem, secrets, hide, hideLine }) {
  const unread = stderr => ({ code: 1, stdout: '', stderr })
  return async (command, options = /** @type {O} */ ({})) => {
    const refused = problem()
    if (refused !== null) return unread(refused)
    const before = secrets()
    const { onLine } = options
    const line = hideLine(before)
    const watched = onLine === undefined ? {} : { onLine: (/** @type {string} */ text) => onLine(line(text)) }
    const result = await run(command, { ...options, ...watched })
    // The user may have saved a file while Compose was at work.
    const since = result.code === 0 ? null : problem()
    if (since !== null) return unread(since)
    const clean = hide([...before, ...secrets()])
    return { ...result, stdout: result.code === 0 ? result.stdout : clean(result.stdout), stderr: clean(result.stderr) }
  }
}
