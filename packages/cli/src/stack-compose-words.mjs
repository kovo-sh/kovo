// What Compose says about Kovo's own stack, told without a part of a value of its `.env` (`<Kovo home>/.env`): the words of
// `compose-errors.mjs`, as for a lab. `stack-engine.mjs` runs Compose and gives nobody a text that has not been through here.
import { existsSync, readFileSync } from 'node:fs'
import { composeErrorTeller, composeLineTeller } from './compose-errors.mjs'
import { quotableSecrets } from './compose-secrets.mjs'
import { dotenvProblemText, dotenvValuesToHide, parseDotenv, readDotenv } from './dotenv-read.mjs'
import { PROJECT_LABEL } from './lab-network.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { stackPaths } from './stack-files.mjs'
import { printedCommand } from './user-command.mjs'

/** The settings of the stack's own compose file, and so no secrets. */
export const STACK_SETTINGS = Object.freeze([
  'KOVO_VERSION', 'KOVO_IMAGE', 'KOVO_WORKER_IMAGE', 'KOVO_PORT', 'KOVO_BIND_HOST', 'KOVO_DOCKER_SOCK',
  'KOVO_PUBLIC_ORIGIN', 'KOVO_TELEMETRY', 'KOVO_WORKER_SCRATCH_VOLUME', 'DO_NOT_TRACK',
  'KOVO_OFFLINE', 'KOVO_ZDR_MODE',
])

/**
 * Why compose would refuse the `.env` of the Kovo home, or null. Asked before compose runs: its own message quotes the text around
 * the problem, which can be a part of a secret, and `kovo down` hands it the terminal. @param {string} home @returns {string | null}
 */
export function stackEnvProblem(home) {
  const file = stackPaths(home).env
  const refusal = existsSync(file) ? readDotenv(readFileSync(file, 'utf8')).refusal : null
  return refusal === null ? null : `Docker Compose cannot read Kovo's settings: ${dotenvProblemText(refusal, file)}, then retry`
}

/**
 * Everything of the `.env` of the Kovo home that Compose's own words can hold. A plain value of Kovo's own settings stays readable
 * (`port 8000 is already allocated`). @param {string} home @returns {import('./lab-secret-scrub.mjs').NamedSecret[]}
 */
export function stackSecrets(home) {
  const file = stackPaths(home).env
  if (!existsSync(file)) return []
  const text = readFileSync(file, 'utf8')
  const secrets = dotenvValuesToHide(text).filter(({ name, value }) => value.includes('$') || !STACK_SETTINGS.includes(name))
  return quotableSecrets(secrets.map(secret => ({ ...secret, from: file })), parseDotenv(text))
}

/**
 * @typedef {object} StackCall what Compose runs on
 * @property {string} home @property {string} project @property {string[]} args the project arguments of the call
 * @property {string[]} command @property {{ platform: string }} ctx the shell the printed command is for
 * @property {{ composeArgv(args: string[]): string[], dockerArgv(args: string[]): string[] }} runtime
 */

/** For the user's own terminal: what shows the text that Kovo holds back. @param {StackCall} call @param {string} text */
function showsText({ project, args, ctx, runtime }, text) {
  const line = (/** @type {string[]} */ [program, ...words]) => printedCommand(program, words, ctx)
  // Never `up` itself: without the settings Kovo gives it, it would start another stack.
  if (!text.includes('Error response from daemon')) return line(runtime.composeArgv([...args, 'config', '--quiet']))
  const containers = line(runtime.dockerArgv(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`]))
  return `${line(runtime.dockerArgv(['inspect', '--format', '{{.Name}} {{.State.Error}}']))} $(${containers})`
}

/** @param {StackCall} call @param {string} text what Compose said @returns {import('./compose-errors.mjs').ComposeCall} */
function composeCall(call, text) {
  const { home, project, runtime } = call
  const files = stackPaths(home)
  // Settings of the user's own are used in the user's own file.
  const file = existsSync(files.userOverride) ? files.userOverride : files.compose
  const paths = [home, files.compose, files.pin, files.localLab, files.userOverride, files.env]
  return {
    ...{ project, file, called: "Kovo's compose file", text: existsSync(file) ? readFileSync(file, 'utf8') : '' },
    // Compose in the WSL distro reads them at another path.
    paths: [...paths, ...paths.map(path => /** @type {string} */ (runtime.composeArgv([path]).at(-1)))],
    command: showsText(call, text),
  }
}

/** What a container printed, with its name in front (`kovo-1  | listening`): no error of Compose. */
const LOG_LINE = /^[\w.-]+-\d+ +\| /

/**
 * Tells what Compose said on this call, with no value of these secrets in it. A word of a value is everywhere in what a program in a
 * container printed (`exec`, `logs`), so only whole values go out of that. Without a terminal in the container (`exec -T`) stdout is
 * the program's alone. On stderr nothing tells its words from those of Compose, which reads its files before it runs the program:
 * there all of it counts as Compose's.
 * @param {StackCall} call @param {import('./lab-secret-scrub.mjs').NamedSecret[]} secrets
 * @returns {(text: string, stream?: 'stdout') => string}
 */
export function stackErrorTeller(call, secrets) {
  const whole = labSecretScrub(secrets)
  const tell = (/** @type {string} */ text) => composeErrorTeller(composeCall(call, text), secrets)(text)
  if (call.command[0] === 'exec' && call.command[1] === '-T')
    return (text, stream) => (stream === 'stdout' ? whole(String(text ?? '')) : tell(text))
  if (call.command[0] !== 'logs') return tell
  return text => {
    const lines = String(text ?? '').split('\n')
    const said = lines.filter(line => !LOG_LINE.test(line)).join('\n')
    const printed = lines.filter(line => LOG_LINE.test(line)).join('\n')
    return [whole(printed), tell(said)].filter(part => part !== '').join('\n')
  }
}

/**
 * The same for the lines of a call that still runs. Null: nothing to show, because the line can be the rest of a held back message.
 * @param {StackCall} call @param {import('./lab-secret-scrub.mjs').NamedSecret[]} secrets @returns {(line: string) => string | null}
 */
export function stackLineTeller(call, secrets) {
  const whole = labSecretScrub(secrets)
  const tell = composeLineTeller(text => composeCall(call, text), secrets)
  return line => (call.command[0] === 'logs' && LOG_LINE.test(line) ? whole(line) : tell(line))
}
