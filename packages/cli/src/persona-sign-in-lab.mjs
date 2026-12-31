// What the lab adds to a sign-in that failed on the server: whether the app signs its users in at Kovo's own Firebase service, and
// which outside hosts the app's own server asked for meanwhile. The sign-in browser sees the page's requests alone; the server's go
// through the lab's egress gate, which writes a line for each one it refuses.
import { labProjectName } from './lab-boot.mjs'
import { EGRESS_SERVICE, sortedUnique } from './lab-egress-gate.mjs'
import { egressReport } from './lab-egress-report.mjs'
import { labEngine } from './lab-engine.mjs'
import { readLabFirebase } from './lab-firebase-config.mjs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { personaLab } from './persona-context.mjs'
import { NO_LAB } from './persona-sign-in-observed.mjs'
import { resolveHome } from './rpc.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-sign-in-observed.mjs').RefusedToApp} RefusedToApp
 * @typedef {import('./persona-sign-in-observed.mjs').SignInLab} SignInLab
 */

/**
 * The hosts the lab's gate has refused to the running app since `since`.
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} engine @param {string} project the lab's compose project
 * @param {Date} since @returns {Promise<RefusedToApp>}
 */
export async function hostsRefusedToApp(engine, project, since) {
  try {
    return await readRefused(engine, project, since)
  } catch (error) {
    // The sandbox is off or gone: the sign-in's own verdict stands without this.
    if (!(error instanceof CliError)) throw error
    return { kind: 'unread', reason: error.message }
  }
}

/** @type {typeof hostsRefusedToApp} */
async function readRefused(engine, project, since) {
  const labels = [`label=${PROJECT_LABEL}=${project}`, `label=${SERVICE_LABEL}=${EGRESS_SERVICE}`]
  const gate = await engine.docker(['ps', '-q', '--no-trunc', ...labels.flatMap(label => ['--filter', label])])
  if (gate.code !== 0) return { kind: 'unread', reason: lastLine(gate) }
  const [id] = gate.stdout.split(/\s+/).filter(Boolean)
  if (id === undefined) return { kind: 'unread', reason: "the lab's egress gate does not run" }
  const logs = await engine.docker(['logs', '--since', since.toISOString(), id])
  if (logs.code !== 0) return { kind: 'unread', reason: lastLine(logs) }
  return { kind: 'read', hosts: sortedUnique(egressReport(logs, 'runtime').attempts.map(({ host }) => host)) }
}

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
  if (signIn.cause?.kind !== 'app_did_not_finish') return { ...NO_LAB, project: name, firebase }
  return { project: name, firebase, refusedToApp: await hostsRefusedToApp(labEngine(ctx, home), name, since) }
}
