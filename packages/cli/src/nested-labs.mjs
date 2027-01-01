// @ts-check
// Kovo runs one lab of two whose app folders lie one inside the other, or are one folder under two names. Two apps side by side in a
// repository are apart, and one lab for the whole repository is one lab.
//
//   a start     looks first (`startApart`) and starts nothing while such a lab runs, or is started by Docker or by Kovo's start list
//   one rests   its containers start only through Kovo, which looks at its folder before each start, whoever stopped it
//               (`startOnlyThroughKovo`)
//   two run     an older Kovo could start both: the next setup, boot or restore stops the inner one, or the later one of one folder
//   its folder  a lab also stops when its path leads to another folder than the one it was started with, or its lab file is gone. Kovo
//               does not start it either then, whoever asks: that is the lab of another app (`folderNow`). Where Kovo cannot know whose
//               lab it is, the user says it (`whyOff`, `lab-without-record.mjs`)
//
// The Kovo VM on Linux and on a Mac has its copy of an app at the app's own path, so all of this counts there too. Kovo's WSL distro has
// each copy in a folder of its own, side by side: there two labs are always apart.
import { existsSync } from 'node:fs'
import { join, parse, resolve } from 'node:path'
import { appFolders, folderAt, isSameFolder, labFolders } from './app-folder.mjs'
import { markRead, readJob, runningJobs, unreadableJob } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName } from './lab-engine.mjs'
import {
  folderNow, hasNoStartRecord, hasOtherFolder, hasStartRecord, isStoppedByUser, isYesFor, labsToBringBack, lastStartAt, leadsNow,
  mayLeadAway, placeAt, startedLabFile, stoppedByDownAt, unreadableLab, wasStarted,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { APP_FOLDER_VOLUME } from './lab-mount-policy.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { newsOf } from './lab-news.mjs'
import { labsToStart } from './lab-start-list.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { isOn, labContainers, restLab, startOnlyThroughKovo, startsOnlyThroughKovo } from './lab-stop.mjs'
import { stepsWithin } from './path-containment.mjs'
import { loadSetupState } from './setup-state.mjs'
import { startedEngine } from './stack-started.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./app-folder.mjs').Folder} Folder
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string } & import('./told.mjs').Names} Ctx
 * @typedef {{ project: string, repo: string, at: Folder, way: Folder[] }} Lab `way`: every folder on the way to it
 * @typedef {'apart' | 'same' | 'inside' | 'around'} Lies
 * @typedef {import('./lab-folders.mjs').SameApp} SameApp
 * @typedef {{ kind: 'stands', since: string } | { kind: 'starting', at: number } | { kind: 'rests' }} Stand `stands`: it runs, or
 *   something starts it by itself; `starting`: so far only its background job runs
 * @typedef {{ kind: 'other_folder' } | { kind: 'led_elsewhere', now: string } | { kind: 'no_lab_file', file: string } | { kind: 'inside' | 'same', other: string }} Why
 * @typedef {{ repo: string, job: 'end' | 'ours' }} Target the lab a command is about. `ours`: this process is the lab's background job
 * @typedef {{ project: string, repo: string, why: Why }} Due a lab that has to stop
 * @typedef {import('./lab-shared-names.mjs').StartCheck} StartCheck
 * @typedef {import('./lab-news.mjs').LabNews | import('./lab-news.mjs').Happened<'other_folder'>} StartWarning
 *   `other_folder`: a folder made anew is at the lab's path
 */

/** @param {string} path @returns {Folder} */
const folderOf = path => folderAt(path) ?? { real: resolve(path), id: null }

/** @param {string} project @param {string} repo @returns {Lab} */
function labAt(project, repo) {
  const at = folderOf(repo)
  // A link can lead to another drive, whose root is another one.
  const way = [...new Set([resolve(repo), at.real])].flatMap(path => {
    const { root } = parse(path)
    return existsSync(root) ? [root, ...stepsWithin(root, path, process.platform)] : [path]
  })
  return { project, repo, at, way: way.map(folderOf) }
}

/**
 * Every lab this Kovo knows, the one at `repo` first.
 * @param {Ctx} ctx @param {string} home @param {string | null} repo @returns {Lab[]}
 */
function knownLabs(ctx, home, repo) {
  const repos = [...(repo === null ? [] : [repo]), ...labFolders(home), ...appFolders(loadSetupState(home, ctx.now()))]
  return [...new Set(repos)].map(path => labAt(labProjectName(path), path))
}

/** How the folder of `other` lies to that of `lab`. @param {string} home @param {Lab} lab @param {Lab} other @returns {Lies} */
function lies(home, lab, other) {
  if (startedEngine(home) === 'wsl-kovo') return 'apart'
  if (isSameFolder(lab.at, other.at)) return 'same'
  if (lab.way.some(step => isSameFolder(step, other.at))) return 'around'
  return other.way.some(step => isSameFolder(step, lab.at)) ? 'inside' : 'apart'
}

/** Whether this container runs, or Docker starts it when it starts itself. @param {import('./lab-stop.mjs').LabContainer} container */
function isUp(container) {
  const { policy, state } = container
  if (!['created', 'exited', 'dead'].includes(state.Status)) return true
  if (state.Status === 'created' || startsOnlyThroughKovo(container)) return false
  // Docker does not say whether somebody stopped it. One that Docker itself could not start has an error, and it tries again.
  if (policy.Name === 'on-failure') return state.ExitCode !== 0
  return policy.Name === 'always' || (policy.Name === 'unless-stopped' && state.Error !== '')
}

/** The lab's background job at work, else null. @param {Pick<Ctx, 'now'>} ctx @param {string} home @param {string} project */
function jobAt(ctx, home, project) {
  const name = labJobOf(project)
  return runningJobs(home, ctx.now()).includes(name) ? (readJob(home, name)?.startedAt ?? null) : null
}

/**
 * How each of these labs stands. Throws when Docker does not say.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {Lab[]} labs @returns {Promise<Map<string, Stand>>}
 */
async function standsOf(ctx, engine, home, labs) {
  const listed = await labsToStart(engine)
  if (listed.kind === 'failed') throw new Error(listed.reason)
  /** @type {Map<string, Stand>} */
  const stands = new Map()
  for (const { project } of labs) {
    const containers = await labContainers(engine, project)
    const at = jobAt(ctx, home, project)
    const isStanding = listed.projects.includes(project) || containers.some(isUp)
    const since = containers.map(({ state }) => state.StartedAt).sort().at(-1) ?? ''
    stands.set(project, isStanding ? { kind: 'stands', since } : at === null ? { kind: 'rests' } : { kind: 'starting', at })
  }
  return stands
}

export const reasonOf = (/** @type {any} */ error) => redactText(error?.message ?? error)

/**
 * The labs that stand and have to stop. Docker is asked only when the folders give a reason to.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {Target | null} target
 * @returns {Promise<{ kind: 'read', due: Due[], resting: string[] } | { kind: 'failed', reason: string }>} `resting`: the projects that
 *   rest, or have to, beside one that goes on
 */
async function labsDue(ctx, engineOf, home, target) {
  const labs = knownLabs(ctx, home, target?.repo ?? null)
  const alone = labs.flatMap(/** @returns {Due[]} */ ({ project, repo }) => {
    const isTarget = repo === target?.repo
    // What a job is starting right now, it has looked at itself.
    if (!(isTarget && target?.job === 'ours') && jobAt(ctx, home, project) !== null) return []
    const led = folderNow(home, project, repo)
    if (led.kind === 'unclear') return []
    if (led.kind === 'elsewhere' || led.kind === 'back') return [{ project, repo, why: { kind: 'led_elsewhere', now: led.now } }]
    if (hasOtherFolder(home, project, repo)) return [{ project, repo, why: { kind: 'other_folder' } }]
    // The file it runs from, not the one that a command names.
    const started = isTarget ? startedLabFile(home, project) : null
    const file = started === null ? null : join(repo, started)
    return file === null || existsSync(file) ? [] : [{ project, repo, why: { kind: 'no_lab_file', file } }]
  })
  const pairs = labs.flatMap((lab, i) => labs.slice(i + 1).flatMap(other => {
    const how = lies(home, lab, other)
    return how === 'apart' ? [] : [{ lab, other, how }]
  }))
  const inPair = new Set(pairs.flatMap(({ lab, other }) => [lab, other]))
  const asked = labs.filter(lab => inPair.has(lab) || alone.some(({ repo }) => repo === lab.repo))
  if (asked.length === 0) return { kind: 'read', due: [], resting: [] }
  /** @type {Map<string, Stand>} */
  let stands
  try {
    stands = await standsOf(ctx, engineOf(), home, asked)
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'failed', reason: reasonOf(error) }
  }
  const due = alone.filter(({ project }) => stands.get(project)?.kind === 'stands')
  for (const { lab, other, how } of pairs) {
    const [mine, theirs] = [lab, other].map(({ project }) => (due.some(one => one.project === project) ? undefined : stands.get(project)))
    if (mine?.kind !== 'stands' || theirs?.kind !== 'stands') continue
    const [stays, stops] = how === 'inside' || (how === 'same' && mine.since <= theirs.since) ? [lab, other] : [other, lab]
    due.push({ project: stops.project, repo: stops.repo, why: { kind: how === 'same' ? 'same' : 'inside', other: stays.repo } })
  }
  const isDue = (/** @type {Lab} */ { project }) => due.some(one => one.project === project)
  const goesOn = (/** @type {Lab} */ lab) => stands.get(lab.project)?.kind === 'stands' && !isDue(lab)
  const rests = (/** @type {Lab} */ lab) => stands.get(lab.project)?.kind === 'rests' || isDue(lab)
  const resting = pairs.flatMap(({ lab, other }) =>
    [[lab, other], [other, lab]].flatMap(([one, beside]) => (rests(one) && goesOn(beside) ? [one.project] : [])))
  return { kind: 'read', due, resting: [...new Set(resting)] }
}

/** @param {Why} why */
function whyText(why) {
  switch (why.kind) {
    case 'other_folder':
      return 'the folder at that path is not the one the lab was started with'
    case 'led_elsewhere':
      return `that path leads to ${why.now} now, and led elsewhere when the lab was started`
    case 'no_lab_file':
      return `its lab file ${why.file} is not there any more`
    case 'inside':
      return `its folder is inside ${why.other}, which has a lab too, and Kovo runs one of the two at a time`
    case 'same':
      return `it is the same folder as ${why.other}, which has a lab too, and Kovo runs one of the two at a time`
    default:
      return assertNever(why, 'reason to stop a lab')
  }
}

/** @param {Pick<Ctx, 'platform'>} ctx @param {string} repo */
export const stopCommand = (ctx, repo) => kovoCommand(['lab', 'stop', '--app-folder', repo, '--json'], ctx)

/**
 * Stop the labs that have to, with their data kept. What rests beside one that goes on starts only through Kovo from here on.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {Target | null} target
 * @returns {Promise<{ said: string[], news: import('./lab-news.mjs').LabNews[], stopped: string[], failed: string[] }>} `said`, `news`: for
 *   the user, as sentences and as warnings; `stopped`, `failed`: app folders
 */
async function settleLabs(ctx, engineOf, home, target) {
  const read = await labsDue(ctx, engineOf, home, target)
  const code = 'lab_stopped'
  /** @type {import('./lab-news.mjs').LabNews[]} */
  const news = []
  const done = { stopped: /** @type {string[]} */ ([]), failed: /** @type {string[]} */ ([]) }
  const end = () => ({ ...done, news, said: news.map(({ message }) => message) })
  if (read.kind === 'failed') {
    news.push({ code, message: `Kovo could not check which labs run: ${read.reason}.` })
    if (target !== null) done.failed.push(target.repo)
    return end()
  }
  const running = new Set()
  for (const { project, repo, why } of read.due) {
    const isOurs = repo === target?.repo && target.job === 'ours'
    const stop = await restLab(ctx, engineOf(), home, project, isOurs ? 'ours' : { stopped: `The lab was stopped: ${whyText(why)}.` })
    done[stop.kind === 'failed' ? 'failed' : 'stopped'].push(repo)
    if (stop.kind === 'failed') running.add(project)
    const stopped = `Kovo stopped the lab of ${repo} and kept its data`
    if (stop.kind !== 'failed') news.push({ code, message: `${stopped}: ${whyText(why)}.`, past: `${stopped}.` })
    else {
      const next = `Run \`${stopCommand(ctx, repo)}\`.`
      news.push({ code, message: `Kovo could not stop the lab of ${repo} (${redactText(stop.reason)}): ${whyText(why)}. ${next}` })
    }
  }
  for (const project of read.resting.filter(one => !running.has(one))) {
    try {
      await startOnlyThroughKovo(engineOf(), home, project)
    } catch (error) {
      if (isQuestion(error)) throw error
      news.push({ code, message: `Do not start the containers of ${project} yourself: Kovo could not prevent that (${reasonOf(error)}).` })
    }
  }
  return end()
}

/** The lab of a command that is not the lab's job. @param {string | null} repo @returns {Target | null} */
const targetOf = repo => (repo === null ? null : { repo, job: 'end' })

/**
 * {@link settleLabs} for a command that finds its lab running and may start nothing (`kovo setup`, `kovo lab boot`).
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string | null} repo the command's app
 */
export const settleBefore = (ctx, engineOf, home, repo) => settleLabs(ctx, engineOf, home, targetOf(repo))

/**
 * What `kovo status` says about labs that the next setup stops. It stops none.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string | null} repo setup's app
 * @returns {Promise<{ code: string, message: string }[]>} warnings
 */
export async function labsDueWarnings(ctx, engineOf, home, repo) {
  const read = await labsDue(ctx, engineOf, home, targetOf(repo))
  const code = 'lab_to_stop'
  if (read.kind === 'failed') return [{ code, message: `Kovo could not check which labs run: ${read.reason}.` }]
  return read.due.map(({ repo: of, why }) =>
    ({ code, message: `The lab of ${of} still runs: ${whyText(why)}. The next \`kovo setup --json\` stops it and keeps its data.` }))
}

/**
 * Why the last job of this lab did not bring it back; null when it did, when it was no restore, or when it was given up on purpose and that
 * has been said.
 * @param {string} home @param {string} project
 */
function whyNotBack(home, project) {
  // {@link whyNotNow} says that.
  if (unreadableJob(home, labJobOf(project)) !== null) return null
  const job = readJob(home, labJobOf(project))
  if (job?.kind !== 'finished' || job.task.kind !== 'lab_restore' || job.result.kind === 'ready') return null
  if (job.result.kind === 'cancelled' && job.read === true) return null
  const result = /** @type {{ hint?: string, reason?: string }} */ (job.result)
  return result.hint ?? result.reason ?? null
}

/**
 * Is this lab being started, or has a restore of it ended since `kovo down`?
 * @param {Ctx} ctx @param {string} home @param {string} project
 */
export function isTried(ctx, home, project) {
  const job = readJob(home, labJobOf(project))
  const isEnded = job?.kind === 'finished' && job.task.kind === 'lab_restore' && job.startedAt >= stoppedByDownAt(home, project)
  return isEnded || jobAt(ctx, home, project) !== null
}

/**
 * What `kovo status` and `kovo setup` say about labs that Kovo could not bring back, after `kovo down` for example.
 * The failure counts as read then, so that the command named here starts the lab, and does not only tell the failure again.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {string | null} skip the app folder of the lab of which the answer speaks itself
 * @returns {Promise<{ code: string, message: string }[]>} warnings
 */
export async function labsLeftOffWarnings(ctx, engineOf, home, skip) {
  const failed = knownLabs(ctx, home, null).filter(({ repo }) => repo !== skip).flatMap(lab => {
    const why = whyNotBack(home, lab.project)
    // Of one that the user stopped, or that Kovo does not start by itself, Kovo speaks in other words.
    const isMeant = why !== null && wasStarted(home, lab.project) && !isStoppedByUser(home, lab.project) &&
      whyHeld(ctx, home, lab.repo) === null
    return isMeant ? [{ lab, why }] : []
  })
  if (failed.length === 0) return []
  const code = 'lab_stays_off'
  let stands
  try {
    stands = await standsOf(ctx, engineOf(), home, failed.map(({ lab }) => lab))
  } catch (error) {
    if (isQuestion(error)) throw error
    return [{ code, message: `Kovo could not check which labs run: ${reasonOf(error)}.` }]
  }
  return failed.filter(({ lab }) => stands.get(lab.project)?.kind === 'rests').map(({ lab: { project, repo }, why }) => {
    markRead(ctx, home, labJobOf(project), end => end.kind === 'finished')
    const command = namedLabBoot(ctx, repo, labFileOf(home, repo))
    return { code, message: `Kovo could not bring back the lab of ${repo}, which stays off until it is started with \`${command}\`: ${why}` }
  })
}

/** @type {Record<Exclude<Lies, 'apart'>, string>} */
const LIES = {
  around: 'is inside the folder of another lab',
  inside: 'contains the folder of another lab',
  same: 'is also the folder of another lab',
}

/**
 * The labs whose folders lie inside this one's or around it, and why this one may not run beside them: one stands. Of two that are being
 * started, the first one goes on. A lab that only waits for its turn is not being started.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo
 * @returns {Promise<{ others: { lab: Lab, how: Exclude<Lies, 'apart'> }[], taken: Extract<StartCheck, { kind: 'refused' }> | null }>}
 */
async function labsAround(ctx, engine, home, repo) {
  const [mine, ...known] = knownLabs(ctx, home, repo)
  const near = known.map(lab => ({ lab, how: lies(home, mine, lab) }))
  const others = near.flatMap(({ lab, how }) => (how === 'apart' ? [] : [{ lab, how }]))
  if (others.length === 0) return { others, taken: null }
  const stands = await standsOf(ctx, engine, home, others.map(({ lab }) => lab))
  const own = jobAt(ctx, home, mine.project)
  for (const { lab, how } of others) {
    const stand = stands.get(lab.project)
    if (stand === undefined || stand.kind === 'rests') continue
    if (stand.kind === 'starting' && own !== null) {
      const isFirst = how === 'inside' || (how === 'same' && mine.project < lab.project)
      if (own < stand.at || (own === stand.at && isFirst)) continue
    }
    const command = stopCommand(ctx, lab.repo)
    const text = `Stop the lab of ${lab.repo} (its data stays)`
    const does = stand.kind === 'starting' ? 'is being started' : 'runs or starts by itself'
    const reason = `The app folder ${repo} ${LIES[how]} that ${does}: ${lab.project}, in ${lab.repo}. Kovo runs one of the two at a time ` +
      `and did not start this lab. ${text} with \`${command}\`, then start this one again.`
    return { others, taken: { kind: 'refused', reason, fixes: [{ text, command }] } }
  }
  return { others, taken: null }
}

/**
 * Why a lab that Kovo brings back by itself stays off at its turn: somebody has started another one in its folder or around it since. Null
 * when there is none, and when Docker does not say: then its start does.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @returns {Promise<string | null>}
 */
export async function whyGivesWay(ctx, engine, home, repo) {
  try {
    return (await labsAround(ctx, engine, home, repo)).taken?.reason ?? null
  } catch (error) {
    if (isQuestion(error)) throw error
    return null
  }
}

/**
 * Whether the path of this lab still leads where it led, and no lab stands whose folder lies inside this one's or around it
 * ({@link labsAround}). When it may run, the others start only through Kovo from here on.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @param {SameApp | null} sameApp
 * @returns {Promise<StartCheck>}
 */
export async function mayRunHere(ctx, engine, home, repo, sameApp) {
  // Asked again after a build, and once the containers run: by then the path can lead elsewhere.
  const elsewhere = refusal(await whyAsk(ctx, () => engine, home, repo, { sameApp }))
  if (elsewhere !== null) return elsewhere
  let around
  try {
    around = await labsAround(ctx, engine, home, repo)
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'refused', reason: `Kovo could not check which labs run, so it did not start this one: ${reasonOf(error)}.`, fixes: [] }
  }
  if (around.taken !== null) return around.taken
  for (const { lab, how } of around.others) {
    try {
      await startOnlyThroughKovo(engine, home, lab.project)
    } catch (error) {
      if (isQuestion(error)) throw error
      const reason = `The app folder ${repo} ${LIES[how]}, in ${lab.repo}, which has to stay stopped while this one runs. Kovo could ` +
        `not make sure of that, so it did not start this lab: ${reasonOf(error)}.`
      return { kind: 'refused', reason, fixes: [] }
    }
  }
  return { kind: 'free' }
}

/**
 * How somebody keeps the data of a lab whose path leads elsewhere now. @param {string} home @param {string} repo
 * @param {import('./lab-folders.mjs').LedElsewhere} led
 */
function keepsDataText(home, repo, { then, now }) {
  const back = then === resolve(repo) ? `With the folder itself back at ${repo}` : `Once that path leads to ${then} again`
  const other = wasStarted(home, labProjectName(now)) ? `${now} has a lab of its own, with other data` : `under ${now} it starts empty`
  return `${back}, this lab goes on with its data; ${existsSync(now) ? other : `nothing is at ${now}`}.`
}

/**
 * @typedef {{ now: string, reason: string, fixes: { text: string, command: string }[] }} Said
 * @typedef {Said & ({ kind: 'elsewhere' | 'unclear' } | { kind: 'back', then: string })} OtherPlace `then`: the folder of the last start
 * @typedef {Said & { kind: 'unchecked' }} Unchecked nobody can say what is on the path of the lab, so nobody can say yes to it either
 * @typedef {OtherPlace | Unchecked | Said & { kind: 'other_folder' | 'unfinished' | 'unknown_place' }} Off why Kovo does not start a lab
 *   by itself. `other_folder`: another folder, or none, is at the same path now; `unfinished`: nothing says which folder its first start
 *   used; `unknown_place`: the system does not say where the path leads
 * @typedef {{ kind: 'unknown', reason: string }} Unknown Docker did not say whether an earlier start left something of the lab
 * @typedef {{ asked?: string, sameApp?: SameApp | null }} Answer `asked`: the lab file that the command names, else the one Kovo knows;
 *   `sameApp`: the user's yes, which counts while the path leads where it led then
 */

/** The links on the path of a lab, for the user. @param {{ at: string, to: string }[]} links */
export const linksText = links => links.map(({ at, to }) => `${at} is a link to ${to}`).join(', and ')

/**
 * Where a path that may lead away (`mayLeadAway`) leads, and by which links, as a clause after "its path".
 * @param {import('./lab-folders.mjs').LeadsNow} led
 */
export function leadsText(led) {
  if (led.kind === 'unread') return `could not be checked, because ${led.why}`
  const { now, links } = led
  return `${now === null ? 'leads through a link, and the system does not say where to' : `leads to ${now} now`}: ${linksText(links)}`
}

/**
 * Why no command starts a lab whose path nobody can check; null when Kovo can.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} repo @returns {Unchecked | null}
 */
function whyUnchecked(ctx, repo) {
  const led = leadsNow(repo)
  if (led.kind === 'read') return null
  const reason = `Kovo does not start the lab of ${repo}: its path ${leadsText(led)}. The lab goes on with its data once Kovo can check ` +
    `that path again. If nobody needs the lab, \`${stopCommand(ctx, repo)}\` leaves it off for good.`
  return { kind: 'unchecked', now: repo, reason, fixes: [] }
}

/**
 * Why Kovo does not start the lab of `repo` with the folder that is there now, and the commands for a boot; null when it may.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo
 * @param {Answer} [answer]
 * @returns {OtherPlace | null}
 */
export function otherPlace(ctx, home, repo, { asked, sameApp = null } = {}) {
  const led = folderNow(home, labProjectName(repo), repo)
  if ((led.kind === 'back' || led.kind === 'unclear') && isYesFor(sameApp, repo)) return null
  const isThere = asked !== undefined && existsSync(resolve(repo, asked))
  switch (led.kind) {
    case 'same':
      return null
    case 'elsewhere': {
      const { kind, then, now } = led
      const reason = `Kovo does not start the lab of ${repo}: that path leads to ${now} now, and led to ` +
        `${then} when the lab was last started. The data and the results of this lab ` +
        'belong to the app it was started with. Put the folder back, or name the other folder itself. ' +
        keepsDataText(home, repo, led)
      const text = 'Or start a lab of its own for the other folder'
      // The folder there now may have a lab of its own, with a lab file of its own.
      const command = namedLabBoot(ctx, now, isThere ? asked : labFileOf(home, now, labFileOf(home, repo)))
      return { kind, now, reason, fixes: existsSync(now) ? [{ text, command }] : [] }
    }
    case 'back': {
      const { kind, then, now } = led
      const command = namedLabBoot(ctx, repo, isThere ? asked : labFileOf(home, repo), '--same-app')
      return { kind, then, now, ...folderQuestion(repo, command, { kind, then, now }) }
    }
    case 'unclear': {
      const { kind, now, links } = led
      const why = 'an older Kovo started it and did not write down where the path led'
      const command = namedLabBoot(ctx, repo, isThere ? asked : labFileOf(home, repo), '--same-app')
      return { kind, now, ...folderQuestion(repo, command, { kind: 'unknown', now, links, why }) }
    }
    default:
      return assertNever(led, 'folder of a lab')
  }
}

/** Kovo cannot see that somebody put a folder back, so it says what that means: the question still comes, until the user has said yes. */
const BACK_IN_PLACE = "If the user has put the lab's own folder back, it is the right one again, and only the user's yes is missing."

/**
 * The question whether the folder at the path of a lab is the lab's: the one place that words it, for setup, status, `kovo lab boot` and
 * `kovo up`. The step that it offers has the same name whether the lab runs or is off, which Kovo's own files do not tell.
 * @param {string} repo @param {string} command the user's yes
 * @param {{ kind: 'back', then: string, now: string }
 *   | { kind: 'unknown', now: string | null, links: { at: string, to: string }[], why: string }} place `back`: the last start used
 *   another folder; `unknown`: nothing says which one it used. `now`: null when the system does not say it; `why`: as a clause
 */
function folderQuestion(repo, command, place) {
  const fixes = [{ text: "Confirm the folder, if the user says that it is the lab's own", command }]
  if (place.kind === 'back') {
    const { then, now } = place
    const reason = `The last start of the lab of ${repo} used another folder: that path led to ${then} then, and leads to ${now} now. ` +
      `${BACK_IN_PLACE} Is the app in ${now} the one this lab belongs to? If so, the lab goes on with its data, which the app in ` +
      `${then} may have changed: \`${command}\`. If the lab belongs to the app in ${then}, it goes on once that path leads there again.`
    return { reason, fixes }
  }
  const { now, links, why } = place
  const to = now === null ? 'The system does not say where it leads' : `It leads to ${now} now`
  const where = links.length === 0
    ? `No link is on that path, but the folder there now can be another one. ${BACK_IN_PLACE} ${to}`
    : `On that path, ${linksText(links)}. ${to}`
  const reason = `Kovo does not know whether the lab of ${repo} still belongs to the folder at that path: ${why}. ${where}. ` +
    `Is that the app this lab was started with? If so, the lab goes on with its data: \`${command}\`. If not, put the folder back first.`
  return { reason, fixes }
}

/** @param {Pick<Ctx, 'platform'>} ctx @param {string} repo */
const goneText = (ctx, repo) =>
  `No folder is at ${repo} any more, so Kovo did not start its lab. The lab goes on with its data once the folder is ` +
  `back. If nobody needs the lab, \`${stopCommand(ctx, repo)}\` leaves it off for good.`

/** That a lab runs whose folder the user has to confirm. @param {string} repo */
export const runsText = repo => `The lab of ${repo} runs, and Kovo does not start it again by itself until the user confirms the folder.`

/**
 * Why Kovo does not start by itself a lab without a start record (`labsWithoutRecord`), as far as Kovo's own files tell.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo @param {boolean} runs whether containers of it run: then
 *   the reason says that first, and never that the lab is off
 * @param {string} [asked] the lab file that the command names, else the one Kovo knows
 * @returns {Off}
 */
export function whyOldOff(ctx, home, repo, runs, asked) {
  const unchecked = whyUnchecked(ctx, repo)
  if (unchecked !== null) return unchecked
  const off = whyNotByItself(ctx, home, repo, runs, asked)
  return runs ? { ...off, reason: `${runsText(repo)} ${off.reason}` } : off
}

/** @type {typeof whyOldOff} */
function whyNotByItself(ctx, home, repo, runs, asked) {
  const place = otherPlace(ctx, home, repo, { asked })
  if (place !== null) return place
  const led = leadsNow(repo)
  const { now, links } = led.kind === 'read' ? led : { now: null, links: [] }
  const other = refusedFolder(ctx, home, repo, runs)
  const isGone = !existsSync(repo)
  const gone = runs
    ? `No folder is at ${repo} any more. If nobody needs the lab, stop it with \`${stopCommand(ctx, repo)}\`.`
    : goneText(ctx, repo)
  if (other !== null) {
    const there = other.fixes.map(({ text, command }) => ` ${text}: \`${command}\`.`).join('')
    const running = isGone ? gone : `The folder there is not the one the lab was started with.${there}`
    return { kind: 'other_folder', now: now ?? repo, reason: runs ? running : other.reason, fixes: other.fixes }
  }
  if (isGone) return { kind: 'unfinished', now: repo, reason: gone, fixes: [] }
  const why = hasNoStartRecord(home, labProjectName(repo))
    ? 'Kovo has no record of where the path led when it was last started'
    : `its first start did not end, ${runs ? 'its containers run, ' : ''}and Kovo did not write down where the path led`
  const labFile = asked !== undefined && existsSync(resolve(repo, asked)) ? asked : labFileOf(home, repo)
  const command = namedLabBoot(ctx, repo, labFile, '--same-app')
  const question = folderQuestion(repo, command, { kind: 'unknown', now, links, why })
  return now === null ? { kind: 'unknown_place', now: repo, ...question } : { kind: 'unfinished', now, ...question }
}

/**
 * Why Kovo does not start this lab by itself, as far as its own files tell, for every command; null when they do not hold it back.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo @param {Answer} [answer] @returns {Off | null}
 */
export const whyHeld = (ctx, home, repo, answer = {}) => otherPlace(ctx, home, repo, answer) ??
  (hasNoStartRecord(home, labProjectName(repo)) && !isYesFor(answer.sameApp, repo) ? whyOldOff(ctx, home, repo, false, answer.asked) : null)

/**
 * Is anything of this lab in Docker: a container, also a stopped one, or a volume? The volume of the app's folder does not count: it holds
 * nothing of its own, and a boot makes it before it writes down its start.
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'something', runs: boolean } | { kind: 'nothing' } | Unknown>}
 */
export async function inDocker(engine, project) {
  /** @param {string[]} list @returns {Promise<string[] | { reason: string }>} */
  const ask = async (...list) => {
    const listed = await engine.docker([...list, '--filter', `label=${PROJECT_LABEL}=${project}`])
    return listed.code === 0 ? listed.stdout.split(/\s+/).filter(Boolean) : { reason: redactText(lastLine(listed)) }
  }
  const containers = await ask('ps', '-aq')
  if ('reason' in containers) return { kind: 'unknown', ...containers }
  if (containers.length > 0) {
    const running = await ask('ps', '-q')
    return 'reason' in running ? { kind: 'unknown', ...running } : { kind: 'something', runs: running.length > 0 }
  }
  const volumes = await ask('volume', 'ls', '-q')
  if ('reason' in volumes) return { kind: 'unknown', ...volumes }
  return volumes.some(name => name !== `${project}_${APP_FOLDER_VOLUME}`) ? { kind: 'something', runs: false } : { kind: 'nothing' }
}

/**
 * Why Kovo does not boot by itself a lab that it cannot restore; null when it may: with the folder of the last start, with the user's yes
 * to the one that is there, or when Docker has no data of the lab that the app would run on.
 * @param {Pick<Ctx, 'platform'>} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} repo @param {Answer} [answer]
 * @returns {Promise<Off | Unknown | null>}
 */
export async function whyNoBoot(ctx, engineOf, home, repo, answer = {}) {
  const project = labProjectName(repo)
  if (isYesFor(answer.sameApp, repo) || (hasStartRecord(home, project) && !hasOtherFolder(home, project, repo))) return null
  const left = await inDocker(engineOf(), project)
  switch (left.kind) {
    case 'nothing':
      return null
    case 'something':
      return whyOldOff(ctx, home, repo, left.runs, answer.asked)
    case 'unknown': {
      const reason = `Kovo did not start the lab of ${repo}, because Docker did not say whether an earlier start left something of it: ` +
        left.reason
      return { kind: 'unknown', reason }
    }
    default:
      return assertNever(left, 'what is left of a lab')
  }
}

/**
 * Why Kovo does not start this lab by itself; null when it may. Docker is asked only about a lab of which no start ended, or at whose path
 * another folder is now.
 * @param {Pick<Ctx, 'platform'>} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} repo @param {Answer} [answer]
 * @returns {Promise<Off | Unknown | null>}
 */
export const whyOff = async (ctx, engineOf, home, repo, answer = {}) =>
  whyHeld(ctx, home, repo, answer) ?? whyNoBoot(ctx, engineOf, home, repo, answer)

/**
 * Why a boot that somebody asks for does not start this lab before the user has answered; null when it may. A path that nobody can check
 * is refused, also with the user's yes. Else {@link otherPlace}, and a lab
 * of which no start is on record while Docker has something of it: when its path leads through a link, or the user said yes to another
 * folder than the one that is there now. A plain folder counts as the lab's own.
 * @param {Pick<Ctx, 'platform'>} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} repo @param {Answer} answer
 * @returns {Promise<Off | Unknown | null>}
 */
export async function whyAsk(ctx, engineOf, home, repo, answer) {
  const place = whyUnchecked(ctx, repo) ?? otherPlace(ctx, home, repo, answer)
  if (place !== null || wasStarted(home, labProjectName(repo))) return place
  const isPlain = !mayLeadAway(leadsNow(repo)) && (answer.sameApp ?? null) === null
  return isPlain ? null : whyNoBoot(ctx, engineOf, home, repo, answer)
}

/**
 * Is that a question for the user? Else Kovo refuses, or does not know. @param {Off | Unknown | null} off @returns {off is Off}
 */
const isAsked = off => off !== null && !['elsewhere', 'unchecked', 'unknown'].includes(off.kind)

/** @param {Off | Unknown | null} off @returns {Extract<StartCheck, { kind: 'refused' }> | null} */
const refusal = off => (off === null ? null : { kind: 'refused', reason: off.reason, fixes: off.kind === 'unknown' ? [] : off.fixes })

/**
 * Why Kovo does not start by itself the lab of `repo` whose folder was moved away, cloned anew or made again since its last start; null
 * when it may. A boot, which somebody asks for, starts it with the folder that is there. @param {Pick<Ctx, 'platform'>} ctx
 * @param {string} home @param {string} repo @param {boolean} [runs] @returns {Extract<StartCheck, { kind: 'refused' }> | null}
 */
function refusedFolder(ctx, home, repo, runs = false) {
  if (!hasOtherFolder(home, labProjectName(repo), repo)) return null
  if (!existsSync(repo)) return { kind: 'refused', reason: goneText(ctx, repo), fixes: [] }
  const text = runs ? 'Confirm the folder that is there now' : 'Start the lab with the folder that is there now'
  const command = namedLabBoot(ctx, repo, labFileOf(home, repo))
  const reason = `The folder at ${repo} is not the one the lab was started with, so Kovo did not start it by itself. ` +
    `${text}: \`${command}\`.`
  return { kind: 'refused', reason, fixes: [{ text, command }] }
}

/**
 * Why Kovo does not start this lab, which has to come back, by itself as things are now; null when it may. Ask it when the lines are made
 * and again right before the start, as a lab can wait for long. `unreadable`: this user may not read what Kovo wrote down of the lab, so
 * nobody here can say whether somebody starts it, or with which folder.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo
 * @returns {{ kind: 'folder' | 'unreadable', reason: string } | null}
 */
export function whyNotNow(ctx, home, repo) {
  const project = labProjectName(repo)
  const unread = unreadableJob(home, labJobOf(project)) ?? unreadableLab(home, project)
  if (unread !== null) {
    const reason = `Kovo did not start the lab of ${repo} by itself: this user may not read ${unread.file}, which belongs to ` +
      `${unread.owner}. Once this user may read it, the next \`kovo setup --json\` brings the lab back.`
    return { kind: 'unreadable', reason }
  }
  const place = whyHeld(ctx, home, repo) ?? refusedFolder(ctx, home, repo)
  return place === null ? null : { kind: 'folder', reason: place.reason }
}

/**
 * The labs that a start of Kovo brings back (`labsToBringBack`), and those that stay off as things are now ({@link whyNotNow}).
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home
 * @returns {{ starting: string[], off: { repo: string, reason: string }[] }} app folders
 */
export function labsComingBack(ctx, home) {
  const labs = labsToBringBack(home).map(({ repo }) => ({ repo, place: whyNotNow(ctx, home, repo) }))
  return {
    starting: inOrder(home, labs.flatMap(({ repo, place }) => (place === null ? [repo] : []))),
    off: labs.flatMap(({ repo, place }) => (place === null ? [] : [{ repo, reason: place.reason }])),
  }
}

/**
 * A lab whose path has come to lead elsewhere while it started: Kovo stops it, whatever else the start failed for.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @param {string} said the failure
 * @returns {Promise<string>} what to add to it, or ''
 */
export async function stopLedElsewhere(ctx, engine, home, repo, said) {
  const place = otherPlace(ctx, home, repo)
  if (place === null || place.kind === 'unclear') return ''
  return `${said.includes(place.reason) ? '' : ` ${place.reason}`}${await restNow(ctx, engine, home, repo)}`
}

/** Stop the lab that this job is about. @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo */
async function restNow(ctx, engine, home, repo) {
  const stop = await restLab(ctx, engine, home, labProjectName(repo), 'ours')
  if (stop.kind === 'failed') return ` Kovo could not stop the lab (${redactText(stop.reason)}). Run \`${stopCommand(ctx, repo)}\`.`
  return stop.kind === 'stopped' ? ' Kovo stopped the lab, and its data stays.' : ''
}

/**
 * What a boot says of a folder that was moved here, cloned anew or made again since the last start.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo
 */
function otherFolderText(ctx, home, repo) {
  const down = kovoCommand(['lab', 'down', '--repo', repo, '--json'], ctx)
  const boot = namedLabBoot(ctx, repo, labFileOf(home, repo))
  return `The folder at ${repo} is another one than at the last start of this lab, and the lab goes on with the data that is in its ` +
    `volumes and with its project in Kovo. To start the lab empty instead, run \`${down}\`, which deletes the lab's data, and then ` +
    `\`${boot}\`.`
}

/**
 * What the lab of `repo` may start with, right before its containers change: what took its time until then may have moved its path. Throws
 * the question whether that is the lab's folder.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @param {SameApp | null} sameApp
 * @returns {Promise<{ kind: 'here', place: import('./lab-folders.mjs').Place } | Extract<StartCheck, { kind: 'refused' }>>} `place`: from
 *   before the look
 */
export async function placeToStart(ctx, engine, home, repo, sameApp) {
  const unchecked = refusal(whyUnchecked(ctx, repo))
  if (unchecked !== null) return unchecked
  const place = placeAt(repo)
  const why = await whyAsk(ctx, () => engine, home, repo, { sameApp })
  if (isAsked(why)) return askInstead(ctx, engine, home, repo, why)
  return refusal(why) ?? { kind: 'here', place }
}

/** That the folder at the path of a lab may have been the wrong one while the lab ran. */
export const RAN_ON_DATA = "The app in that folder may have run on this lab's data"

/**
 * The question of a start, thrown: whichever command reads the end of its job asks the user (`isQuestion`). What runs of a lab whose path
 * leads through a link stops first: nothing says that the app there is the lab's.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @param {Off} off @returns {Promise<never>}
 */
async function askInstead(ctx, engine, home, repo, off) {
  const isLed = mayLeadAway(leadsNow(repo))
  const ran = isLed && (await maybeRuns(engine, labProjectName(repo))) ? ` ${RAN_ON_DATA}.` : ''
  throw new CliError(`${off.reason}${ran}${isLed ? await restNow(ctx, engine, home, repo) : ''}`, {
    status: 'needs_human',
    remediation: off.fixes.map(({ text, command }) => ({ code: 'next_step', message: text, command })),
  })
}

/** Whether anything of a lab runs; also when Docker does not say. @param {LabEngine} engine @param {string} project */
async function maybeRuns(engine, project) {
  try {
    return (await labContainers(engine, project)).some(isOn)
  } catch (error) {
    if (isQuestion(error)) throw error
    return true
  }
}

/**
 * Start a lab when it may run here. What had to stop first is in the result, whatever that is.
 * @template {import('./lab-boot-result.mjs').LabBootResult} R
 * @param {Ctx} ctx
 * @param {{ engine: LabEngine, home: string, repo: string, otherFolder: 'start' | 'refuse', sameApp: SameApp | null }} lab
 *   `otherFolder`: whether to start it with another folder than last time: only a boot, which somebody asks for, does; `sameApp`: the
 *   user's yes that the job has with it
 * @param {(refused: Extract<StartCheck, { kind: 'refused' }>) => R} refused @param {() => Promise<R>} start @returns {Promise<R>}
 */
export async function startApart(ctx, { engine, home, repo, otherFolder, sameApp }, refused, start) {
  const why = await (otherFolder === 'refuse' ? whyOff : whyAsk)(ctx, () => engine, home, repo, { sameApp })
  const elsewhere = refusal(why)
  const other = elsewhere === null && !isYesFor(sameApp, repo) ? refusedFolder(ctx, home, repo) : null
  const { said, news, failed } = await settleLabs(ctx, () => engine, home, { repo, job: 'ours' })
  /** @type {StartWarning[]} */
  const warnings = [...news]
  // Without a folder there, the boot says what is missing.
  if (other !== null && otherFolder === 'start' && existsSync(repo))
    warnings.push({
      code: 'other_folder',
      message: otherFolderText(ctx, home, repo),
      past: `The folder at ${repo} was another one than the start before had, and the lab went on with the data in its volumes and ` +
        'with its project in Kovo.',
    })
  /** @returns {Promise<R>} */
  const run = async () => {
    if (otherFolder === 'start' && isAsked(why)) return askInstead(ctx, engine, home, repo, why)
    if (elsewhere !== null) return refused(elsewhere)
    if (failed.includes(repo)) return refused({ kind: 'refused', reason: 'Kovo did not start this lab.', fixes: [] })
    if (other !== null && otherFolder === 'refuse') return refused(other)
    const may = await mayRunHere(ctx, engine, home, repo, sameApp)
    return may.kind === 'refused' ? refused(may) : start()
  }
  try {
    return withSaid(await run(), warnings)
  } catch (error) {
    if (isQuestion(error)) Object.assign(error, { message: [error.message, ...said].join(' '), labNews: news })
    throw error
  }
}

/** @template {import('./lab-boot-result.mjs').LabBootResult} R @param {R} result @param {StartWarning[]} said @returns {R} */
export function withSaid(result, said) {
  if (said.length === 0) return result
  const text = said.map(({ message }) => message).join(' ')
  // Nobody may read this end: what was done is said then.
  const apart = { labNews: [...newsOf(/** @type {any} */ (result)), ...said] }
  switch (result.kind) {
    case 'ready':
      return { ...result, warnings: [...result.warnings, ...said] }
    case 'failed':
      return { ...result, ...apart, hint: `${result.hint} ${text}` }
    case 'needs_human':
    case 'vendor_choice':
      return { ...result, ...apart, reason: `${result.reason} ${text}` }
    case 'lab_file_missing':
      return { ...result, ...apart, said: `${result.said ?? ''} ${text}` }
    default:
      return assertNever(result, 'lab result')
  }
}

/**
 * App folders in the order in which their labs come back, a folder before those inside it. Of two labs that lie so, only the first one
 * runs: that is the one that was started last, as the user has moved on from the other.
 * @param {string} home @param {string[]} repos
 */
export function inOrder(home, repos) {
  /** @type {Lab[]} */
  const order = []
  const startedAt = (/** @type {Lab} */ { project }) => lastStartAt(home, project)
  for (const lab of repos.map(repo => labAt(labProjectName(repo), repo)).sort((a, b) => a.at.real.length - b.at.real.length)) {
    const at = order.findIndex(other => lies(home, lab, other) !== 'apart' && startedAt(lab) > startedAt(other))
    order.splice(at < 0 ? order.length : at, 0, lab)
  }
  return order.map(({ repo }) => repo)
}
