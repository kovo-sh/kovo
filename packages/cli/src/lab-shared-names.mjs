// Names that two labs can both have. Kovo is on the network of every lab, and inside Kovo a plain service name such as `api`
// leads to one container only, whichever lab Docker picks. So a boot adds only a lab's own names to its project (`labAlias`),
// which lead nowhere else. A project may still have a plain one: an older Kovo stored it, or somebody added it because the
// app's own code calls it. While another running lab has that name too, a scan could report that app's behaviour as this
// one's. The Kovo server then starts no scan (`src/server/orchestration/run-own-addresses.ts`), and here no lab starts that
// would bring this about, also not under a scan that is running.
import { redactText } from './fix-prompt.mjs'
import { labDnsNames } from './lab-compose-policy.mjs'
import { labAlias } from './lab-engine.mjs'
import {
  containerNetworks, endpointNames, kovoContainer, LAB_PROJECT_PREFIX, leaveLabNetworks, PROJECT_LABEL,
} from './lab-network.mjs'
import { labRecords } from './lab-record.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { labFolder } from './lab-stop.mjs'
import { inspected } from './stack-owner.mjs'
import { kovoCommand } from './user-command.mjs'
import { isNonTerminalRunStatus, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ now: () => number, platform: string }} Ctx
 * @typedef {{ tested: string, origin: string, other: string }} SharedName the project of the lab `tested` has `origin`, and the lab
 *   `other` has a container of that name too (both are compose projects)
 * @typedef {{ kind: 'free' } | { kind: 'shared', name: SharedName } | { kind: 'failed', reason: string }} NameCheck
 * @typedef {{ kind: 'free' } | { kind: 'refused', reason: string, fixes: { text: string, command: string }[] }} StartCheck
 */

const RUNNING = Object.freeze(['ps', '-q', '--no-trunc', '--filter', `label=${PROJECT_LABEL}`])
const DESCRIBE = Object.freeze([
  'container', 'inspect', '--format',
  `{"Project":{{json (index .Config.Labels "${PROJECT_LABEL}")}},"Networks":{{json .NetworkSettings.Networks}}}`,
])

/**
 * The names of each lab's running containers that Kovo can look up now. Labs stop at any time: a container that is gone since
 * the listing has no name any more. @param {LabEngine} engine @param {string} kovoId
 * @returns {Promise<{ kind: 'read', names: Map<string, Set<string>> } | { kind: 'failed', reason: string }>} by compose project
 */
async function visibleNames(engine, kovoId) {
  /** @type {{ Project: string, Networks: Record<string, any> | null }[]} */
  let containers
  try {
    containers = await inspected(engine.docker, 'running containers', [...RUNNING], [...DESCRIBE])
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
  const theirs = containers.filter(({ Project }) => Project.startsWith(LAB_PROJECT_PREFIX))
  /** @type {Map<string, Set<string>>} */
  const names = new Map()
  if (theirs.length === 0) return { kind: 'read', names }
  const kovo = await containerNetworks(engine, kovoId)
  if (kovo === null) return { kind: 'failed', reason: "Kovo could not inspect its own container's networks" }
  for (const { Project, Networks } of theirs) {
    const seen = Object.entries(Networks ?? {}).filter(([network]) => Object.hasOwn(kovo, network))
    const own = seen.flatMap(([, endpoint]) => endpointNames(endpoint)).map(name => String(name).toLowerCase())
    names.set(Project, new Set([...(names.get(Project) ?? []), ...own]))
  }
  return { kind: 'read', names }
}

const hostOf = (/** @type {string} */ origin) => new URL(origin).hostname

/** The addresses whose name another lab can have too: only this lab's own names start with its own part. */
function plainNames(/** @type {string} */ project, /** @type {string[]} */ origins) {
  const own = labAlias(project, 'x').slice(0, -1)
  return origins.filter(origin => URL.canParse(origin) && !hostOf(origin).startsWith(own))
}

/** Whether another lab can have the name in this address too. @param {string} project @param {string} origin */
export const isPlainName = (project, origin) => plainNames(project, [origin]).length > 0

/**
 * Whether any of these addresses of a lab could lead to another running lab.
 * @param {LabEngine} engine @param {string} kovoId @param {string} project @param {string[]} origins @returns {Promise<NameCheck>}
 */
export async function sharedNameOf(engine, kovoId, project, origins) {
  const plain = plainNames(project, origins)
  if (plain.length === 0) return { kind: 'free' }
  const seen = await visibleNames(engine, kovoId)
  if (seen.kind === 'failed') return seen
  for (const [other, names] of seen.names) {
    const origin = other === project ? undefined : plain.find(o => names.has(hostOf(o)))
    if (origin !== undefined) return { kind: 'shared', name: { tested: project, origin, other } }
  }
  return { kind: 'free' }
}

/** The app folder of a lab, else its compose project. @param {Ctx} ctx @param {string} home @param {string} project */
const labTitle = (ctx, home, project) => labFolder(ctx, home, project) ?? project

/** Why an address may lead to the wrong app. @param {Ctx} ctx @param {string} home @param {SharedName} name */
export const sharedNameReason = (ctx, home, { tested, origin, other }) =>
  `Kovo tests the app of ${labTitle(ctx, home, tested)} at ${origin}, and the lab of ${labTitle(ctx, home, other)} has a container ` +
  `named ${hostOf(origin)} too, so that address could lead to the wrong app`

/** How to end it: `stop` is the lab to stop. @param {Ctx} ctx @param {string} home @param {SharedName} name @param {string} stop */
function waysOut(ctx, home, { tested, origin }, stop) {
  const repo = labFolder(ctx, home, stop)
  const away = repo === null ? `Remove the containers of ${stop} in Docker` : `Stop the lab of ${repo} (this deletes the lab's data)`
  const app = labTitle(ctx, home, tested)
  return {
    text: `${away}, or take ${origin} out of the project of ${app} in the dashboard and run ` +
      `\`${namedLabBoot(ctx, app, labFileOf(home, app), '--force')}\`, which gives the container an address that no other lab has`,
    command: repo === null ? null : kovoCommand(['lab', 'down', '--repo', repo, '--json'], ctx),
  }
}

/**
 * The runs that can still send a request, as the server says it (`openRuns`): it looks at all of them. `null`: an older server
 * does not say. Its lists for the dashboard are no answer, because they leave out an older run that still goes on.
 * @param {any} workspace `workspaceData()`
 * @returns {{ id: string, projectId: string, projectName: string, status: string }[] | null}
 */
function sendingNow({ projects = [], openRuns }) {
  if (projects.length === 0) return [] // a run belongs to a project
  return Array.isArray(openRuns) ? openRuns.filter(run => run.sendsRequests) : null
}

/**
 * What a run under way is, and how it ends: one that has ended before (a retest of its finding, a proof) cannot be stopped.
 * @param {Ctx} ctx @param {{ id: string, projectName: string, status: string }} run
 * @returns {{ what: string, text: string, command: string | null }}
 */
function endOf(ctx, { id, projectName, status }) {
  const name = redactText(projectName)
  if (!isNonTerminalRunStatus(status))
    return { what: `A finished scan of ${name} still has work under way, such as a retest,`, text: 'Wait until it has ended', command: null }
  const text = 'Wait until that scan has ended, or stop it (this keeps its findings)'
  return { what: `A scan of ${name} is running`, text, command: kovoCommand(['runs', 'stop', id, '--json'], ctx) }
}

/**
 * Whether a lab may run beside the labs and scans that run now: not when an address that a project has would then lead to two
 * labs, or a scan whose own lab is stopped would test this one.
 * @param {Ctx} ctx @param {LabEngine} engine @param {LabRpc} rpc @param {string} home
 * @param {{ project: string, projectId: string | null, model: any }} lab `model`: its lab file as compose reads it
 * @returns {Promise<StartCheck>}
 */
export async function mayStartLab(ctx, engine, rpc, home, { project, projectId, model }) {
  const kovo = await kovoContainer(engine)
  // No Kovo server, so nothing looks up a name; the start itself says what is wrong with it.
  if (kovo.kind === 'failed') return { kind: 'free' }
  const refused = reason => ({ kind: /** @type {const} */ ('refused'), reason, fixes: [] })
  const seen = await visibleNames(engine, kovo.id)
  if (seen.kind === 'failed') return refused(`Kovo could not check which names the running labs have: ${seen.reason}.`)
  const services = Object.entries(model.services ?? {})
  const mine = new Set(services.flatMap(([name, service]) => labDnsNames(name, service ?? {}).map(({ dns }) => dns.toLowerCase())))
  const others = [...seen.names].filter(([other, names]) => other !== project && [...mine].some(name => names.has(name)))

  try {
    const workspace = (await rpc('workspaceData', undefined)) ?? {}
    const projects = workspace.projects ?? []
    const stored = async id => {
      if (!projects.some(p => p?.id === id)) return []
      const { assets } = await rpc('projectData', { projectId: id })
      return (assets ?? []).filter(a => !a?.thirdParty && URL.canParse(a?.origin)).map(a => a.origin)
    }
    const records = labRecords(home)
    const ownOrigins = await stored(projectId)
    for (const [other, names] of others) {
      const theirs = await stored(records.find(lab => lab.project === other)?.record.projectId ?? null)
      const pairs = [
        { tested: project, origin: ownOrigins.find(o => names.has(hostOf(o))), other },
        { tested: other, origin: theirs.find(o => mine.has(hostOf(o))), other: project },
      ]
      for (const { origin, ...pair } of pairs) {
        if (origin === undefined) continue
        const name = { ...pair, origin }
        const { text, command } = waysOut(ctx, home, name, other)
        const reason = `${sharedNameReason(ctx, home, name)}. Kovo did not start this lab. ${text}.`
        return { kind: 'refused', reason, fixes: command === null ? [] : [{ text, command }] }
      }
    }
    const sending = sendingNow(workspace)
    if (sending === null) {
      const reason = 'The Kovo server is older than this CLI and does not say which scans run, so Kovo did not start this lab.'
      return { kind: 'refused', reason, fixes: [{ text: 'Update the Kovo server', command: kovoCommand(['upgrade', '--json'], ctx) }] }
    }
    for (const run of sending) {
      const origin = run.projectId === projectId ? undefined : (await stored(run.projectId)).find(o => mine.has(hostOf(o)))
      if (origin === undefined) continue
      const { what, text, command } = endOf(ctx, run)
      const reason = `${what} and tests ${origin}, and this lab has a container named ${hostOf(origin)} too, so the scan could ` +
        `test the wrong app. Kovo did not start this lab. ${text}.`
      return { kind: 'refused', reason, fixes: command === null ? [] : [{ text, command }] }
    }
    return { kind: 'free' }
  } catch (error) {
    if (isQuestion(error)) throw error
    return refused(`Kovo could not check which addresses its projects have: ${redactText(error?.message ?? error)}.`)
  }
}

/**
 * The same question once Kovo is on the lab's networks. Two labs that start at the same moment do not see each other before
 * that: a new Kovo server is on neither one's networks. If the lab may not stay, Kovo leaves it, and then `stop` ends it.
 * @param {LabEngine} engine @param {string} kovoId @param {string} project @param {() => Promise<StartCheck>} beside
 * @param {() => Promise<string>} stop what to add to the reason @returns {Promise<StartCheck>}
 */
export async function mayKeepLab(engine, kovoId, project, beside, stop) {
  const check = await beside()
  if (check.kind === 'free') return check
  const left = await leaveLabNetworks(engine, kovoId, project)
  const stillOn = left.kind === 'failed' ? ` ${left.reason}.` : ''
  return { ...check, reason: check.reason + stillOn + (await stop()) }
}
