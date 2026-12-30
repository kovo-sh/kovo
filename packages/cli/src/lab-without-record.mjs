// @ts-check
// Labs that have no record of the real folder they were last started with (`labsWithoutRecord`). Kovo does not start one by itself. Nothing
// else does either after {@link holdOldLabs}, which setup, `kovo up`, `kovo upgrade` and a boot do before anything else of Kovo starts:
//
//   it rests   its containers start only through Kovo (`startOnlyThroughKovo`)
//   it runs    in a plain folder it goes on as it is, without its restart policies and off the list of what a start of Kovo's Docker
//              starts again. So it is off after a restart of the computer. Its next stop closes it like one that rests
//   it runs, and Kovo stops it at once and keeps its data ({@link whyStop}):
//              its path leads through a link: nothing says that the folder there now is the lab's. That holds for a link that was always
//              there too: such a lab needs one typed boot
//              `kovo down` had stopped it: Docker started it together with itself, and nobody looked at its folder
//              Kovo has started its own Docker since it last looked (`noteDockerStart`): the same
//
// Docker can start such a lab together with itself, before Kovo can ask it anything. So there is one list of these labs ({@link oldLabs})
// and one rule for each start and restart of Kovo's own Docker (`runtimeFor` and `closeMachineFolders` in `runtime/index.mjs`):
//
//   before     while the path of one of them leads through a link, Kovo asks and starts nothing ({@link askFirst}). The user's yes for
//              that lab (`yesFor`) is the answer, and so is a command that stops or removes such a lab
//   after      what Docker started of them without a yes stops at once, and the user reads what may have run ({@link afterDockerStart})
//
// `kovo lab boot` undoes all of that and writes the record (`beginStart`).
import { existsSync } from 'node:fs'
import { appFolders } from './app-folder.mjs'
import { runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName } from './lab-engine.mjs'
import {
  forgetDockerStart, hasStartRecord, isDockerStartNoted, isKeptByUninstall, isNotInDocker, isStoppedByDown, isStoppedByUser,
  labsWithoutRecord, leadsNow, markNotInDocker, noteDockerStart, wasStarted,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { tellLabNews } from './lab-news.mjs'
import { recordPath } from './lab-record.mjs'
import { holdLab, isOn, labContainers, labFolder, stopAndHold } from './lab-stop.mjs'
import { leadsText, RAN_ON_DATA, stopCommand, whyOldOff } from './nested-labs.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { yesFor } from './setup-job-poll.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string,
 *   sameApp?: import('./lab-folders.mjs').SameApp }} Ctx `sameApp`: the user's yes, given to this very command
 * @typedef {ReturnType<typeof import('./util.mjs').createContext> & Pick<Ctx, 'sameApp'>} CommandCtx
 * @typedef {{ code: string, message: string }} Warning
 */

/**
 * The labs of which Kovo does not know the folder, by project: `labsWithoutRecord`, and those of setup's apps of which nothing at all is on
 * record. An older Kovo can have left that of a first start that did not end. Whether there is a lab that no start ended of, only Docker
 * knows: once it had no container of it, it cannot start one.
 * @param {Ctx} ctx @param {string} home
 */
function oldLabs(ctx, home) {
  const { started, prepared } = labsWithoutRecord(home)
  const apps = setupApps(ctx, home).map(repo => labProjectName(repo)).filter(project => !wasStarted(home, project))
  return [...new Set([...started, ...[...prepared, ...apps].filter(project => !isNotInDocker(home, project))])]
}

/** The app folders that setup knows; none from a damaged setup file, which setup itself reports. @param {Ctx} ctx @param {string} home */
function setupApps(ctx, home) {
  try {
    return appFolders(loadSetupState(home, ctx.now()))
  } catch (error) {
    if (error instanceof CliError) return []
    throw error
  }
}

/** Is a boot or a restore of it at work? @param {Ctx} ctx @param {string} home @param {string} project */
const isStarting = (ctx, home, project) => runningJobs(home, ctx.now()).includes(labJobOf(project))

const reasonOf = (/** @type {any} */ error) => redactText(error?.message ?? error)

/**
 * Those that a start of Docker may run with the folder that a link leads to, and for which there is no yes of the user.
 * @param {CommandCtx} ctx @param {string} home @param {{ repo: string, asked?: string }} [named] the lab file that the command names
 * @returns {{ repo: string, off: import('./nested-labs.mjs').Off }[]}
 */
function ledThroughLink(ctx, home, named) {
  return oldLabs(ctx, home).flatMap(project => {
    const repo = labFolder(ctx, home, project)
    // Where no folder is, no app can run.
    if (repo === null || !existsSync(repo) || leadsNow(repo).links.length === 0 || yesFor(ctx, home, repo) !== null) return []
    return [{ repo, off: whyOldOff(ctx, home, repo, false, repo === named?.repo ? named.asked : undefined) }]
  })
}

/** @param {Pick<Ctx, 'platform'>} ctx @param {ReturnType<typeof ledThroughLink>} led */
function linkQuestion(ctx, led) {
  const why = 'Kovo did not start its Docker, which may start a lab together with itself, and nothing else either.'
  const back = 'Or put the folder back in place of the link, and run the same command again.'
  const downs = led.map(({ repo }) => ({ repo, command: kovoCommand(['lab', 'down', '--repo', repo, '--json'], ctx) }))
  const gone = downs.map(({ repo, command }) =>
    `If the user can do neither, \`${command}\` removes the lab of ${repo}. That deletes the data of that lab for good.`)
  const fixes = [
    ...led.flatMap(({ off }) => off.fixes),
    ...downs.map(({ repo, command }) =>
      ({ text: `Or remove the lab of ${repo}, only if the user wants that: it deletes the lab's data`, command })),
  ]
  return new CliError([why, ...led.map(({ off }) => off.reason), back, ...gone].join(' '), {
    status: 'needs_human',
    remediation: fixes.map(({ text, command }) => ({ code: 'lab_through_link', message: text, command })),
  })
}

/**
 * The question before a start of Kovo's own Docker, thrown. The command that it names for a user who has no answer, `kovo lab down`, needs
 * that Docker, as `kovo lab stop` of such a lab does: these two go on.
 * @param {CommandCtx} ctx @param {string} home @param {Parameters<typeof ledThroughLink>[2]} [named]
 */
export function askFirst(ctx, home, named) {
  const led = ledThroughLink(ctx, home, named)
  if (led.length > 0 && !led.some(({ repo }) => repo === ctx.takesDown)) throw linkQuestion(ctx, led)
}

/**
 * {@link askFirst} while that Docker is off, for a command that has to ask in its own answer: its background job starts it, for example.
 * @param {CommandCtx} ctx @param {string} home @param {Parameters<typeof ledThroughLink>[2]} [named]
 */
export async function refuseThroughLink(ctx, home, named) {
  if (ledThroughLink(ctx, home, named).length > 0 && (await ownDockerOff(ctx, home))) askFirst(ctx, home, named)
}

/** Before Kovo starts its own Docker, which may be on already. @param {CommandCtx} ctx @param {string} home */
export async function beforeDockerStart(ctx, home) {
  if (oldLabs(ctx, home).length > 0 && (await ownDockerOff(ctx, home))) beforeDockerRestart(ctx, home)
}

/** Before Kovo stops its own Docker, which is on, and starts it again. @param {CommandCtx} ctx @param {string} home */
export function beforeDockerRestart(ctx, home) {
  askFirst(ctx, home)
  if (oldLabs(ctx, home).length > 0) noteDockerStart(home)
}

/**
 * Kovo's own Docker answers: look at what it started together with itself, when Kovo started it since the last look.
 * @param {CommandCtx} ctx @param {string} home @param {import('./runtime/index.mjs').ReadyRuntime} runtime
 */
export async function afterDockerStart(ctx, home, runtime) {
  if (isDockerStartNoted(home)) await holdAndTell(ctx, () => labEngine({ ...ctx, stackRuntime: runtime }, home), home)
}

/** @param {string} text */
const capital = text => `${text.slice(0, 1).toUpperCase()}${text.slice(1)}`

/** What to call a lab in a sentence. @param {Ctx} ctx @param {string} home @param {string} project */
const nameOf = (ctx, home, project) => `the lab of ${labFolder(ctx, home, project) ?? project}`

/**
 * Why one of these labs that runs has to stop, for the user; null when it goes on, with the user's yes for example. That Docker started it
 * is said only when Kovo knows it.
 * @param {Ctx} ctx @param {string} home @param {string} project
 */
function whyStop(ctx, home, project) {
  const isDown = isStoppedByDown(home, project)
  const repo = labFolder(ctx, home, project)
  if (repo !== null && yesFor(ctx, home, repo) !== null) return null
  const led = repo === null ? null : leadsNow(repo)
  const leads = led === null || led.links.length === 0 ? null : leadsText(led)
  const byDocker = isDown || isDockerStartNoted(home)
  if (!byDocker && leads === null) return null
  const name = nameOf(ctx, home, project)
  const unknown = hasStartRecord(home, project)
    ? 'the folder at its path is not the one it was last started with'
    : 'Kovo has no record of the folder it was last started with'
  if (!byDocker) return `${capital(name)} runs, and its path ${leads}. ${capital(unknown)}.`
  const why = isDown ? 'although `kovo down` had stopped it' : `and ${unknown}`
  return `Docker started ${name} together with itself, ${why}.${leads === null ? '' : ` Its path ${leads}.`}`
}

/**
 * From now on nothing but `kovo lab boot` starts one of these labs. Those that run go on, except those that {@link whyStop} names.
 * Without such a lab Docker is not asked, and a second time changes nothing.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @returns {Promise<{ said: string[], failed: string[] }>} for the user. `said`: which labs Kovo stopped; `failed`: what Docker did not
 *   do or confirm
 */
export async function holdOldLabs(ctx, engineOf, home) {
  /** @type {Awaited<ReturnType<typeof holdOldLabs>>} */
  const done = { said: [], failed: [] }
  for (const project of oldLabs(ctx, home)) {
    const reason = whyStop(ctx, home, project)
    // The start that is at work gives it its policies, and must not lose them again.
    if (reason === null && isStarting(ctx, home, project)) continue
    const engine = engineOf()
    const { runs: isRunning, isThere, failure } = await holdLab(engine, home, project)
    if (!isThere && failure === null && !existsSync(recordPath(home, project))) markNotInDocker(home, project)
    if (failure !== null) {
      const name = nameOf(ctx, home, project)
      done.failed.push(`Docker may start ${name} by itself, because Kovo could not prevent that: ${redactText(failure)}.`)
    }
    if (!isRunning || reason === null) continue
    // It keeps the mark that it has: `kovo down` stopped it.
    const stop = await stopAndHold(engine, home, project)
    if (stop.kind !== 'failed') {
      done.said.push(`${reason} ${RAN_ON_DATA}. Kovo stopped it and kept the data.`)
      continue
    }
    const repo = labFolder(ctx, home, project)
    const next = repo === null ? '' : ` Run \`${stopCommand(ctx, repo)}\`.`
    done.failed.push(`${reason} ${RAN_ON_DATA}, and Kovo could not stop it for certain: ${redactText(stop.reason)}.${next}`)
  }
  if (done.failed.length === 0) forgetDockerStart(home)
  return done
}

/**
 * {@link holdOldLabs}, with what it did in the answer of the command (`lab-news.mjs`).
 * @param {CommandCtx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @returns {Promise<string[]>} what Docker did not do or confirm
 */
export async function holdAndTell(ctx, engineOf, home) {
  const { said, failed } = await holdOldLabs(ctx, engineOf, home)
  tellLabNews(ctx, [
    ...said.map(message => ({ code: /** @type {const} */ ('lab_stopped'), message })),
    ...failed.map(message => ({ code: /** @type {const} */ ('lab_may_start'), message })),
  ])
  return failed
}

/**
 * What setup, `kovo up` and status say of these labs: those that run, which Kovo does not start again by itself, those that are off, for
 * example since a restart of the computer, and those that the next setup stops. A lab that the user stopped, or that an uninstall kept, is
 * off on purpose. It changes nothing.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {(string | null)[]} named the app folders of the labs that the answer speaks of already
 * @returns {Promise<Warning[]>}
 */
export async function labsOffWarnings(ctx, engineOf, home, named) {
  /** @type {Warning[]} */
  const said = []
  for (const project of oldLabs(ctx, home).filter(one => !isStarting(ctx, home, one))) {
    const repo = labFolder(ctx, home, project)
    /** @type {import('./lab-stop.mjs').LabContainer[]} */
    let containers
    try {
      containers = await labContainers(engineOf(), project)
    } catch (error) {
      if (isQuestion(error)) throw error
      const message = `Kovo could not check whether ${nameOf(ctx, home, project)} runs: ${reasonOf(error)}.`
      said.push({ code: 'lab_not_checked', message })
      continue
    }
    if (containers.some(isOn)) {
      const why = whyStop(ctx, home, project)
      if (why !== null) {
        said.push({ code: 'lab_to_stop', message: `${why} The next \`kovo setup --json\` stops it and keeps its data.` })
        continue
      }
      // Of the app's own lab whose first start did not end, the answer itself says that it runs.
      if (repo !== null && named.includes(repo) && !existsSync(recordPath(home, project))) continue
      const message = repo === null
        ? `The lab ${project} runs, and Kovo has no record of its app folder, so Kovo does not start it again by itself. ` +
          '`kovo lab boot --json` in that folder confirms it.'
        : whyOldOff(ctx, home, repo, true).reason
      said.push({ code: 'lab_runs_unconfirmed', message })
      continue
    }
    const isMeant = containers.length > 0 && !isStoppedByUser(home, project) && !isKeptByUninstall(home, project) &&
      (repo === null || !named.includes(repo))
    if (!isMeant) continue
    const message = repo === null
      ? `The lab ${project} is off, and Kovo has no record of its app folder. \`kovo lab boot --json\` in that folder starts it.`
      : whyOldOff(ctx, home, repo, false).reason
    said.push({ code: 'lab_stays_off', message })
  }
  return said
}
