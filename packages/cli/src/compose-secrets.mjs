// Compose reads env files on every call and quotes what it does not understand in them, and so a part of a secret. Whoever runs it
// with an env file of the user's does it through `composeHiding`: a lab (`labCompose`) and Kovo's own stack (`stack-engine.mjs`).

/**
 * @typedef {{ name: string, value: string }} Secret one `NAME=value` of an env file
 * @typedef {{ code: number, stdout: string, stderr: string }} ComposeResult
 */

/**
 * @template {Secret} S @template {object} F
 * @typedef {object} EnvFiles the env files of one Compose project, read anew at each question
 * @property {() => string | null} problem why Compose would refuse one of them, with no value in it and without a period: callers put it
 *   into a sentence of their own
 * @property {() => S[]} secrets everything in them that Compose's own words can hold
 * @property {(secrets: S[], command: string[]) => (text: string, stream?: 'stdout') => string} hide takes these secrets out of what
 *   Compose said; without `stream` it is not known to be from stdout alone
 * @property {(secrets: S[]) => (line: string) => string | null} hideLine the same for a line of a call that still runs; null: a line to
 *   leave out
 * @property {(result: ComposeResult | null, hidden: (text: string) => string, options: any) => F} facts what Kovo itself has to know of
 *   an answer, read here because a value can be the very word it looks for; `hidden` is for every text in it. Null: Compose was not asked
 */

/** A variable in a value, as Compose fills it in: `$NAME`, `${NAME}`, `${NAME:-default}`, `${NAME:?message}`. */
const VARIABLE = /\$(?:\{([A-Za-z_]\w*)(?::?([-+?])([^}]*))?\}|([A-Za-z_]\w*))/g

/**
 * What else Compose can quote of a value with a `$` in it, such as the password `ab$cd-ef`: it takes `cd` for a variable, warns
 * about it by name, and goes on with `ab-ef`. Kovo's own variables are no secret, and `readLabModel` reads their names there.
 * @template {Secret} S @param {S} secret @param {Map<string, string>} known the variables of the env files @returns {S[]}
 */
function partsAroundVariables(secret, known) {
  const { value } = secret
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
  return [...parts, rest, filled + rest].filter(part => /[\p{L}\p{N}]/u.test(part)).map(part => ({ ...secret, value: part }))
}

/**
 * These secrets, and what Compose can make of them. @template {Secret} S @param {S[]} secrets @param {Secret[]} entries all of the
 * env files @returns {S[]}
 */
export function quotableSecrets(secrets, entries) {
  const known = new Map(entries.map(({ name, value }) => [name, value]))
  return [...secrets, ...secrets.flatMap(secret => partsAroundVariables(secret, known))]
}

/**
 * Compose bound to its env files. It checks them before every call, and gives nobody what Compose says about a problem before their
 * values are out of it. A file Compose cannot read is an answer like any other failed call, with the problem as the error.
 *
 * What a call that worked prints on stdout is what was asked for, and comes as it is.
 * @template {{ onLine?: (line: string) => void }} O @template {Secret} S @template {object} F
 * @param {(command: string[], options: O) => Promise<ComposeResult>} run @param {EnvFiles<S, F>} files
 * @returns {(command: string[], options?: O) => Promise<ComposeResult & F>}
 */
export function composeHiding(run, { problem, secrets, hide, hideLine, facts }) {
  const unread = (/** @type {string} */ stderr) => ({ code: 1, stdout: '', stderr, ...facts(null, text => text, {}) })
  return async (command, options = /** @type {O} */ ({})) => {
    const refused = problem()
    if (refused !== null) return unread(refused)
    const before = secrets()
    const { onLine } = options
    const line = hideLine(before)
    const showLine = (/** @type {string} */ text) => {
      const shown = line(text)
      if (shown !== null) onLine?.(shown)
    }
    const watched = onLine === undefined ? {} : { onLine: showLine }
    const result = await run(command, { ...options, ...watched })
    // The user may have saved a file while Compose was at work.
    const since = result.code === 0 ? null : problem()
    if (since !== null) return unread(since)
    const clean = hide([...before, ...secrets()], command)
    const stdout = result.code === 0 ? result.stdout : clean(result.stdout, 'stdout')
    return { ...result, stdout, stderr: clean(result.stderr), ...facts(result, clean, options) }
  }
}
