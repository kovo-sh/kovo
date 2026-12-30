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
// Docker can start such a lab together with itself, before Kovo can ask it anything. So while the path of one leads through a link, Kovo
// does not start its own Docker. Every start of that Docker goes through `runtimeFor` (`runtime/index.mjs`), which asks before it
// ({@link beforeDockerStart}, {@link beforeDockerRestart}) and looks after it ({@link afterDockerStart}).
//
// `kovo lab boot` undoes all of that and writes the record (`beginStart`). A lab that a background job starts right now is that job's.
import { existsSync } from 'node:fs'
import { appFolders } from './app-folder.mjs'
import { runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName } from './lab-engine.mjs'
import {
  forgetDockerStart, hasStartRecord, isDockerStartNoted, isKeptByUninstall, isStoppedByDown, isStoppedByUser, labsWithoutRecord, leadsNow,
  noteDockerStart, wasStarted,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { tellLabNews } from './lab-news.mjs'
import { recordPath } from './lab-record.mjs'
import { holdLab, isOn, labContainers, labFolder, stopLab } from './lab-stop.mjs'
import { leadsText, stopCommand, whyOldOff } from './nested-labs.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} Ctx
 * @typedef {ReturnType<typeof import('./util.mjs').createContext>} CommandCtx
 * @typedef {{ code: string, message: string }} Warning
 */

/** Those that no job starts now. @param {Ctx} ctx @param {string} home @param {string[]} projects */
function atRest(ctx, home, projects) {
  const jobs = runningJobs(home, ctx.now())
  return projects.filter(project => !jobs.includes(labJobOf(project)))
}

/**
 * Their projects, and those of which only Docker knows whether they were started. Of the first start of setup's app by an older Kovo
 * nothing at all may be on record: that counts where its path leads through a link.
 * @param {Ctx} ctx @param {string} home
 */
function oldLabs(ctx, home) {
  const { started, prepared } = labsWithoutRecord(home)
  const apps = setupApps(ctx, home).filter(repo => !wasStarted(home, labProjectName(repo)) && leadsNow(repo).links.length > 0)
  return atRest(ctx, home, [...new Set([...started, ...prepared, ...apps.map(repo => labProjectName(repo))])])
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

const reasonOf = (/** @type {any} */ error) => redactText(error?.message ?? error)

/**
 * The labs that a start of Docker may run with the folder that a link leads to. Kovo's own files tell. Of a folder that was only
 * prepared nothing was started, as far as they say.
 * @param {Ctx} ctx @param {string} home @returns {{ repo: string, off: import('./nested-labs.mjs').Off }[]}
 */
function ledThroughLink(ctx, home) {
  const { started, prepared } = labsWithoutRecord(home)
  return atRest(ctx, home, [...started, ...prepared.filter(project => hasStartRecord(home, project))]).flatMap(project => {
    const repo = labFolder(ctx, home, project)
    // Where no folder is, no app can run.
    if (repo === null || !existsSync(repo) || leadsNow(repo).links.length === 0) return []
    return [{ repo, off: whyOldOff(ctx, home, repo, false) }]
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
 * For a command whose background job starts Kovo's own Docker, and which has to ask in its own answer: throws the question while that
 * Docker is off and the path of one of these labs leads through a link. Nothing is started for it.
 * @param {CommandCtx} ctx @param {string} home
 * @param {string | null} booting the app folder of a typed `kovo lab boot`: that command asks the user about its lab itself
 */
export async function refuseThroughLink(ctx, home, booting) {
  const led = ledThroughLink(ctx, home)
  if (led.length > 0 && !led.some(({ repo }) => repo === booting) && (await ownDockerOff(ctx, home))) throw linkQuestion(ctx, led)
}

/** Before Kovo starts its own Docker, which may be on already. @param {CommandCtx} ctx @param {string} home */
export async function beforeDockerStart(ctx, home) {
  if (await ownDockerOff(ctx, home)) beforeDockerRestart(ctx, home)
}

/** Before Kovo stops its own Docker, which is on, and starts it again. @param {CommandCtx} ctx @param {string} home */
export function beforeDockerRestart(ctx, home) {
  const led = ctx.throughLink === 'go_on' ? [] : ledThroughLink(ctx, home)
  if (led.length > 0) throw linkQuestion(ctx, led)
  noteDockerStart(home)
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
 * Why one of these labs that runs has to stop, for the user; null when it goes on. That Docker started it is said only when Kovo knows it.
 * @param {Ctx} ctx @param {string} home @param {string} project
 */
function whyStop(ctx, home, project) {
  const isDown = isStoppedByDown(home, project)
  const repo = labFolder(ctx, home, project)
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
    const engine = engineOf()
    const { runs: isRunning, failure } = await holdLab(engine, home, project)
    if (failure !== null) {
      const name = nameOf(ctx, home, project)
      done.failed.push(`Docker may start ${name} by itself, because Kovo could not prevent that: ${redactText(failure)}.`)
    }
    const why = isRunning ? whyStop(ctx, home, project) : null
    if (why === null) continue
    // It keeps the mark that it has: `kovo down` stopped it.
    const stop = await stopLab(ctx, engine, home, project)
    const ran = "The app in that folder may have run on this lab's data"
    if (stop.kind !== 'failed') {
      done.said.push(`${why} ${ran}. Kovo stopped it and kept the data.`)
      continue
    }
    const repo = labFolder(ctx, home, project)
    const next = repo === null ? '' : ` Run \`${stopCommand(ctx, repo)}\`.`
    const open = "The app in that folder may have run on this lab's data, and Kovo could not stop it for certain"
    done.failed.push(`${why} ${open}: ${redactText(stop.reason)}.${next}`)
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
  for (const project of oldLabs(ctx, home)) {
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
