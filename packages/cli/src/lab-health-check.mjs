// What the health check of a lab's container said itself. Docker keeps the answers of the last checks of a container, and a program that
// the image lacks shows only there: the log of the app is that of one that runs well.
import { boundedLogTail } from './lab-network.mjs'

/**
 * @typedef {{ exitCode: number, output: string[] }} HealthAnswer the last failed answer of a check; `output`: its lines, without secrets
 */

/** Docker cuts the output of a check after this many bytes and writes `...` there (moby, `daemon/health.go`, `maxOutputLen`). */
const DOCKER_CUTS_AT = 4096
const MAIL = /[\w.+%-]+(?:@|%40)(?:[\w-]+\.)+[a-z]{2,}/gi

/** Half a secret at the cut is not found by its value: the word that was cut goes. @param {string} said */
const withoutCutWord = said => (Buffer.byteLength(said) < DOCKER_CUTS_AT ? said : said.replace(/\S+$/, '...'))

/**
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} engine @param {string} id the container
 * @param {(text: string) => string} scrub hides the lab's secrets
 * @returns {Promise<HealthAnswer | null>} null: Docker has no failed answer, or did not say
 */
export async function lastHealthAnswer(engine, id, scrub) {
  const said = await engine.docker(['inspect', '--type', 'container', '--format', '{{json .State.Health}}', id])
  if (said.code !== 0 || said.stdout.trim() === '') return null
  const last = JSON.parse(said.stdout)?.Log?.at(-1)
  if (last === undefined || last.ExitCode === 0) return null
  // Hidden before the lines are cut to length, so that no half of a secret stays.
  const text = scrub(withoutCutWord(String(last.Output ?? '').trimEnd()))
  return { exitCode: last.ExitCode, output: boundedLogTail(text).map(line => line.replace(MAIL, '[mail address]')) }
}

/** How Docker's own answer begins when it cannot run the program of a `CMD` check; its exit code is then -1, as after a timeout. */
const CANNOT_EXEC = 'OCI runtime exec failed'

/**
 * Whether the check itself cannot run, so that waiting does not help: the shell did not find its program (127) or may not run it (126),
 * or Docker could not. @param {HealthAnswer} answer
 */
export const cannotRun = ({ exitCode, output }) =>
  exitCode === 126 || exitCode === 127 || (exitCode === -1 && output.some(line => line.startsWith(CANNOT_EXEC)))

/** The sentence for each service whose check failed. @param {import('./lab-boot-result.mjs').FailedLabService[]} services */
export const healthAnswersText = services =>
  services.flatMap(({ name, check }) => {
    if (check === undefined) return []
    const last = check.output.at(-1)
    return [` The health check of ${name} failed (exit code ${check.exitCode}) and said ${last === undefined ? 'nothing' : `"${last}"`}.`]
  }).join('')
