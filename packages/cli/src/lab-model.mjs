// Reads what `docker compose config --format json` made of the lab file, and stops a lab file that uses a `KOVO_...`
// variable with no value. Kovo itself fills those (`.kovo/.env`), and compose only warns and puts a blank string there: an
// app that does not need the value to build or start would come up looking healthy with broken sign-in.
import { readFileSync } from 'node:fs'
import { parseDotenv } from './dotenv-read.mjs'
import { redactText } from './fix-prompt.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'

/**
 * Compose's words for a variable no env file sets: a warning (its log line escapes the quotes, its terminal line does not), or for
 * `${NAME:?}` an error.
 */
const UNSET = /The \\?"(KOVO_\w+)\\?" variable is not set|required variable (KOVO_\w+) is missing a value/g
/** `$$` (an escaped dollar), `${NAME}`, `${NAME-default}` (the default does not cover an empty value) or `$NAME`. */
const REFERENCE = /\$(?:\$|\{(\w+)[}-]|(\w+))/g
const YAML_COMMENT = /(^|\s)#.*$/gm

/**
 * The normalized model, or why the boot stops here.
 * @param {import('./lab-network.mjs').RunResult} normalized the `compose config` run
 * @param {{ text: string, shown: string, envFiles: string[], names: Record<string, string> }} lab `text`: the lab file; `shown`: its
 *   repo-relative path; `envFiles`: host paths of the env files compose got, lowest precedence first; `names`: the variables whose value
 *   Kovo gave Compose itself, whatever the env files say (`lab-own-names.mjs`)
 * @returns {{ kind: 'model', model: any } | { kind: 'refused', fixBy: 'compose_file' | 'kovo',
 *   services: import('./lab-boot.mjs').FailedLabService[], hint: string }}
 */
export function readLabModel(normalized, { text, shown, envFiles, names }) {
  const compose = log => [{ name: 'compose', healthy: false, logTail: boundedLogTail(log) }]
  const rejected = normalized.code !== 0
  let model = null
  if (!rejected) {
    try {
      model = JSON.parse(normalized.stdout)
    } catch (error) {
      const hint = `Kovo could not read the normalized compose model: ${redactText(String(error), { max: 200 })}`
      return { kind: 'refused', fixBy: 'kovo', services: [], hint }
    }
  }
  // First: a blank value can also be why compose rejects the file.
  const empty = new Set([...emptyVariables(envFiles)].filter(name => !Object.hasOwn(names, name)))
  const blank = blankKovoVariables({ stderr: normalized.stderr, text, empty, model })
  if (blank.length > 0) {
    const [names, have] = [blank.join(', '), blank.length === 1 ? 'has' : 'have']
    const hint =
      `${shown} uses ${names}, which ${have} no value, so the app would start with blank settings (for example a broken ` +
      'sign-in). Kovo writes its KOVO_ variables to .kovo/.env itself, for what .kovo/lab.json turns on: check that the name ' +
      'is spelled as in the install guide and that .kovo/lab.json turns on what it belongs to, then retry. If both are ' +
      'right, this is a Kovo problem, not your lab file.'
    // The model holds the lab's resolved values: only compose's own warnings go into the log.
    return { kind: 'refused', fixBy: 'kovo', services: compose(normalized.stderr), hint }
  }
  if (rejected) {
    const hint = `docker compose rejected ${shown}: ${lastLine(normalized)}. Fix the file, then retry.`
    return { kind: 'refused', fixBy: 'compose_file', services: compose(output(normalized)), hint }
  }
  return { kind: 'model', model }
}

/** `KOVO_` names whose value is empty once every env file is read. @param {string[]} envFiles @returns {Set<string>} */
function emptyVariables(envFiles) {
  const values = new Map(envFiles.flatMap(file => parseDotenv(readFileSync(file, 'utf8')).map(e => [e.name, e.value])))
  return new Set([...values].flatMap(([name, value]) => (name.startsWith('KOVO_') && value === '' ? [name] : [])))
}

/**
 * The `KOVO_` variables the lab file uses that have no value, sorted: those compose says are not set, those an env file
 * sets to nothing (no warning), and `environment` / `build.args` entries passed through by name alone (null in the model).
 * @param {{ stderr: string, text: string, empty: Set<string>, model: any }} lab `model`: null when compose gave none
 * @returns {string[]}
 */
export function blankKovoVariables({ stderr, text, empty, model }) {
  const blank = new Set([...stderr.matchAll(UNSET)].map(m => m[1] ?? m[2]))
  for (const [, braced, bare] of text.replace(YAML_COMMENT, '').matchAll(REFERENCE)) {
    const name = braced ?? bare
    if (name !== undefined && empty.has(name)) blank.add(name)
  }
  for (const service of Object.values(model?.services ?? {}))
    for (const given of [service?.environment, service?.build?.args])
      for (const [name, value] of Object.entries(given ?? {}))
        if (name.startsWith('KOVO_') && (value === null || (value === '' && empty.has(name)))) blank.add(name)
  return [...blank].sort()
}
