// What the lab adds to a sign-in that failed on the server: whether the app signs its users in at Kovo's own Firebase service, and
// which outside hosts the app's own server asked for meanwhile. The sign-in browser sees the page's requests alone; the server's go
// through the lab's egress gate, which writes a line for each one it refuses. Kovo's stand-in for an Auth0 tenant writes one for each call
// that the lab does not have, whatever became of the sign-in.
import { labProjectName } from './lab-boot.mjs'
import { EGRESS_SERVICE, sortedUnique } from './lab-egress-gate.mjs'
import { egressReport } from './lab-egress-report.mjs'
import { addressFormOf, labEngine } from './lab-engine.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { readLabFirebase } from './lab-firebase-config.mjs'
import { readLabSignIn } from './lab-idp.mjs'
import { ANSI_ESCAPES, lastLine, output, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { missingCalls } from './lab-refused-calls.mjs'
import { isReadByName, labContainers } from './lab-logs.mjs'
import { readLabRecord } from './lab-record.mjs'
import { wrongNames, wrongNamesText } from './lab-wrong-names.mjs'
import { personaLab } from './persona-context.mjs'
import { NO_LAB } from './persona-sign-in-observed.mjs'
import { resolveHome } from './rpc.mjs'
import { CliError, urlOrNull } from './util.mjs'

/**
 * @typedef {import('./persona-sign-in-observed.mjs').RefusedToApp} RefusedToApp
 * @typedef {import('./persona-sign-in-observed.mjs').SignInLab} SignInLab
 * @typedef {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} Docker
 * @typedef {{ kind: 'read', calls: string[] } | { kind: 'unread', reason: string }} MissingCalls the calls of the app's Auth0 tenant that
 *   the lab does not have, such as `GET /api/v2/clients`
 */

/**
 * What a container that Kovo adds to the lab has logged since `since`.
 * @param {Docker} engine @param {string} project the lab's compose project @param {string} service @param {string} what how it is called
 * @param {Date} since @returns {Promise<{ kind: 'read', logs: import('./lab-network.mjs').RunResult } | { kind: 'unread', reason: string }>}
 */
async function helperLog(engine, project, service, what, since) {
  try {
    const labels = [`label=${PROJECT_LABEL}=${project}`, `label=${SERVICE_LABEL}=${service}`]
    const listed = await engine.docker(['ps', '-q', '--no-trunc', ...labels.flatMap(label => ['--filter', label])])
    if (listed.code !== 0) return { kind: 'unread', reason: lastLine(listed) }
    const [id] = listed.stdout.split(/\s+/).filter(Boolean)
    if (id === undefined) return { kind: 'unread', reason: `${what} does not run` }
    const logs = await engine.docker(['logs', '--since', since.toISOString(), id])
    return logs.code === 0 ? { kind: 'read', logs } : { kind: 'unread', reason: lastLine(logs) }
  } catch (error) {
    // The sandbox is off or gone: the sign-in's own verdict stands without this.
    if (!(error instanceof CliError)) throw error
    return { kind: 'unread', reason: error.message }
  }
}

/**
 * The hosts the lab's gate has refused to the running app since `since`.
 * @param {Docker} engine @param {string} project the lab's compose project
 * @param {Date} since @returns {Promise<RefusedToApp>}
 */
export async function hostsRefusedToApp(engine, project, since) {
  const log = await helperLog(engine, project, EGRESS_SERVICE, "the lab's egress gate", since)
  if (log.kind === 'unread') return log
  return { kind: 'read', hosts: sortedUnique(egressReport(log.logs, 'runtime').attempts.map(({ host }) => host)) }
}

/**
 * What was asked of the lab's Auth0 tenant in vain since `since`; nothing for a lab without one.
 * @param {() => Docker} engineOf asked for only when the lab has one @param {import('./project-resolve.mjs').ProjectLab} lab
 * @param {Date} since @returns {Promise<MissingCalls>}
 */
export async function missingTenantCalls(engineOf, { repo, name }, since) {
  const signIn = readLabSignIn(repo)
  if (signIn.kind !== 'on' || !signIn.providers.some(({ kind }) => kind === 'auth0')) return { kind: 'read', calls: [] }
  const log = await helperLog(engineOf(), name, LAB_EXT_SERVICE, "Kovo's sign-in provider", since)
  return log.kind === 'unread' ? log : { kind: 'read', calls: missingCalls(output(log.logs)) }
}

/**
 * What the app's own services have logged since `since` of a secure name that leads nowhere between containers, in one sentence with a
 * leading space; '' for nothing, and for a lab without such names.
 * @param {() => Docker} engineOf asked for only when the lab has such names @param {string} home
 * @param {import('./project-resolve.mjs').ProjectLab} lab @param {Date} since @returns {Promise<string>}
 */
export async function wrongNamesSince(engineOf, home, { name }, since) {
  if (addressFormOf(readLabRecord(home, name)?.origin ?? '') === 'plain') return ''
  const unread = (/** @type {string} */ reason) => ` Kovo could not read what the app logged meanwhile (${reason}).`
  try {
    const engine = engineOf()
    const listed = await labContainers(engine, name)
    if (listed.kind === 'failed') return unread(listed.reason)
    const logs = await Promise.all(listed.containers.filter(c => !isReadByName(c.name)).map(async ({ id, name: service }) =>
      ({ service, said: await engine.docker(['logs', '--since', since.toISOString(), id]) })))
    const failed = logs.find(({ said }) => said.code !== 0)
    const read = logs.filter(({ said }) => said.code === 0)
      .map(({ service, said }) => ({ service, lines: output(said).replace(ANSI_ESCAPES, '').split(/\r?\n/) }))
    const text = wrongNamesText(wrongNames(name, listed.containers.map(c => c.name), read))
    return (text && ` ${text}`) + (failed === undefined ? '' : unread(lastLine(failed.said)))
  } catch (error) {
    // The sandbox is off or gone: the accounts' own verdicts stand without this.
    if (!(error instanceof CliError)) throw error
    return unread(error.message)
  }
}

/** @param {MissingCalls} missing @returns {string} with a leading space; '' when nothing was missing */
export function missingCallsText(missing) {
  if (missing.kind === 'unread') return ` Kovo could not read which calls of the Auth0 tenant the lab lacks (${missing.reason}).`
  return missing.calls.length === 0 ? ''
    : ` Meanwhile the app called its Auth0 tenant at addresses that this lab does not have: ${missing.calls.join(', ')}. What needs them `
      + 'fails in the lab; `kovo guide auth0` says what the lab has.'
}

/** The app's own service, when `url` is at the address its last boot gave it. @param {import('./lab-record.mjs').LabRecord | null} record @param {string} url */
const serviceAt = (record, url) => (record !== null && record.origin === urlOrNull(url)?.origin ? record.restore?.service ?? null : null)

/**
 * What the lab of `project` adds to a failed sign-in that began at `since`.
 * @param {any} ctx @param {{ dir?: string }} flags @param {import('./persona-context.mjs').PersonaProject} project
 * @param {import('./persona-sign-in-observed.mjs').SignInObservation} signIn @param {Date} since
 * @returns {Promise<SignInLab>}
 */
export async function signInLab(ctx, flags, project, signIn, since) {
  const home = resolveHome(ctx, flags.dir)
  const lab = await personaLab(ctx, home, project)
  if (lab === null) return NO_LAB
  const firebase = readLabFirebase(lab.repo).kind === 'on'
  const name = labProjectName(lab.repo)
  const { cause } = signIn
  const failed = cause?.kind === 'no_session_after_provider' ? cause.returned?.url ?? null : null
  const service = failed === null ? null : serviceAt(readLabRecord(home, name), failed)
  if (cause?.kind !== 'app_did_not_finish') return { ...NO_LAB, project: name, service, firebase }
  return { project: name, service, firebase, refusedToApp: await hostsRefusedToApp(labEngine(ctx, home), name, since) }
}
