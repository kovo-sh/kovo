// @ts-check
// Labs that have no record of the real folder they were last started with (`hasNoStartRecord`). Kovo does not start one by itself, and
// after {@link holdOldLabs}, which setup, `kovo up`, `kovo upgrade` and a boot do before anything else of Kovo starts, nothing else does either:
//
//   it runs    it goes on as it is, without its restart policies and off the list of what a start of Kovo's Docker starts again. So it
//              is off after a restart of the computer. Its next stop closes it like one that rests
//   it rests   its containers start only through Kovo (`startOnlyThroughKovo`)
//   it runs although `kovo down` stopped it: Docker started it together with itself, and nobody looked at its folder. Kovo stops it
//   it runs, and its path leads through a link: nobody knows whether the link was there at its start. Kovo stops it, too
//   it runs, and Kovo has started its own Docker since it last looked (`noteDockerStart`): the same
//
// Docker can start such a lab together with itself, before Kovo can ask it anything. So while Kovo's own Docker is off, and the path of
// one leads through a link, Kovo does not start that Docker ({@link refuseThroughLink}).
//
// `kovo lab boot` undoes all of that and writes the record (`beginStart`). A lab that a background job starts right now is that job's.
import { existsSync } from 'node:fs'
import { redactText } from './fix-prompt.mjs'
import { runningJobs } from './background-job.mjs'
import {
  forgetDockerStart, isDockerStartNoted, isKeptByUninstall, isStoppedByDown, isStoppedByUser, labsWithoutRecord, linksOn, noStartRecord, staysOff,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { holdLab, isOn, labContainers, labFolder, stopLab } from './lab-stop.mjs'
import { labsComingBack, refusedByItself } from './nested-labs.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} Ctx
 * @typedef {{ code: string, message: string }} Warning
 */

/** Those that no job starts now. @param {Ctx} ctx @param {string} home @param {string[]} projects */
function atRest(ctx, home, projects) {
  const jobs = runningJobs(home, ctx.now())
  return projects.filter(project => !jobs.includes(labJobOf(project)))
}

/** Their projects, and those of which only Docker knows whether they were started. @param {Ctx} ctx @param {string} home */
function oldLabs(ctx, home) {
  const { started, prepared } = labsWithoutRecord(home)
  return atRest(ctx, home, [...started, ...prepared])
}

/** Why Kovo does not start this one by itself. @param {Ctx} ctx @param {string} home @param {string} project @param {string} repo */
const refusedOld = (ctx, home, project, repo) => refusedByItself(ctx, home, repo, staysOff(home, project, repo) ?? noStartRecord(repo))

const reasonOf = (/** @type {any} */ error) => redactText(error?.message ?? error)

/**
 * Before a command that may start Kovo's own Docker: throws, for the user to answer, while that Docker is off and the path of one of these
 * labs leads through a link. Kovo's own files tell, and nothing is started for it.
 * @param {Ctx} ctx @param {string} home
 * @param {string | null} booting the app folder of a typed `kovo lab boot`: the user has answered for that lab
 */
export async function refuseThroughLink(ctx, home, booting) {
  const led = atRest(ctx, home, labsWithoutRecord(home).started).flatMap(project => {
    const repo = labFolder(ctx, home, project)
    // Where no folder is, no app can run.
    const refused = repo === null || !existsSync(repo) || linksOn(repo).length === 0 ? null : refusedOld(ctx, home, project, repo)
    return refused === null ? [] : [{ repo, ...refused }]
  })
  if (led.length === 0 || led.some(({ repo }) => repo === booting) || !(await ownDockerOff(ctx, home))) return
  const why = "Kovo did not start its Docker, which may start a lab together with itself, and nothing else either."
  const back = 'Or put the folder back in place of the link, and run the same command again.'
  throw new CliError(`${why} ${led.map(({ reason }) => reason).join(' ')} ${back}`, {
    exitCode: 3,
    remediation: led.flatMap(({ fixes }) => fixes.map(({ text, command }) => ({ code: 'lab_through_link', message: text, command }))),
  })
}

const capital = (/** @type {string} */ text) => text[0].toUpperCase() + text.slice(1)

/** What to call a lab in a sentence. @param {Ctx} ctx @param {string} home @param {string} project */
const nameOf = (ctx, home, project) => `the lab of ${labFolder(ctx, home, project) ?? project}`

/**
 * Why one of these labs that runs has to stop, for the user; null when it goes on.
 * @param {Ctx} ctx @param {string} home @param {string} project
 */
function whyStop(ctx, home, project) {
  const name = nameOf(ctx, home, project)
  if (isStoppedByDown(home, project)) return `Docker started ${name} together with itself, although \`kovo down\` had stopped it.`
  const repo = labFolder(ctx, home, project)
  const links = repo === null ? [] : linksOn(repo).map(({ link, target }) => `${link} is a link to ${target}`)
  if (links.length === 0)
    return isDockerStartNoted(home) ? `Docker started ${name} together with itself, and Kovo has no record of the folder it was last started with.` : null
  return `${capital(name)} runs, its path leads through a link (${links.join(', ')}), and Kovo has no record of the folder it was last started with.`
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
    const name = nameOf(ctx, home, project)
    const { runs, failure } = await holdLab(engine, home, project)
    if (failure !== null)
      done.failed.push(`Docker may start ${name} by itself, because Kovo could not prevent that: ${redactText(failure)}.`)
    const why = runs ? whyStop(ctx, home, project) : null
    if (why === null) continue
    // It keeps the mark that it has: `kovo down` stopped it.
    const stop = await stopLab(ctx, engine, home, project)
    if (stop.kind !== 'failed') {
      done.said.push(`${why} The app in that folder ran on this lab's data. Kovo stopped it and kept the data.`)
      continue
    }
    const repo = labFolder(ctx, home, project)
    const next = repo === null ? '' : ` Run \`${kovoCommand(['lab', 'stop', '--app-folder', repo, '--json'], ctx)}\`.`
    done.failed.push(`${why} The app in that folder ran on this lab's data, and Kovo could not stop it: ${redactText(stop.reason)}.${next}`)
  }
  if (done.failed.length === 0) forgetDockerStart(home)
  return done
}

/**
 * What setup, `kovo up` and status say of the labs that Kovo does not start by itself (`refusedByItself`): those that `kovo down`
 * stopped, and those without a start record that are off for another reason, such as a restart of the computer. A lab that the user
 * stopped, or that an uninstall kept, is off on purpose. It changes nothing.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {string | null} app the folder of setup's app, of which setup and status speak themselves
 * @returns {Promise<Warning[]>}
 */
export async function labsOffWarnings(ctx, engineOf, home, app) {
  const old = oldLabs(ctx, home)
  /** @type {Warning[]} */
  const said = []
  const [on, resting] = [new Set(), new Set()]
  for (const project of old) {
    const name = nameOf(ctx, home, project)
    try {
      const containers = await labContainers(engineOf(), project)
      if (containers.some(isOn)) on.add(project)
      else if (containers.length > 0) resting.add(project)
    } catch (error) {
      said.push({ code: 'lab_not_checked', message: `Kovo could not check whether ${name} runs: ${reasonOf(error)}.` })
    }
    const why = on.has(project) ? whyStop(ctx, home, project) : null
    if (why !== null) said.push({ code: 'lab_to_stop', message: `${why} The next \`kovo setup --json\` stops it and keeps its data.` })
  }
  const down = labsComingBack(ctx, home).off.filter(({ project, repo }) => repo !== app && !on.has(project))
  const others = [...resting].filter(project =>
    !isStoppedByUser(home, project) && !isKeptByUninstall(home, project) && !down.some(lab => lab.project === project))
  return [
    ...down.map(({ code, reason }) => ({ code, message: reason })),
    ...others.flatMap(project => {
      const repo = labFolder(ctx, home, project)
      if (repo === app && app !== null) return []
      const off = repo === null ? null : refusedOld(ctx, home, project, repo)
      const message = off?.reason ??
        `The lab ${project} is off, and Kovo has no record of its app folder. \`kovo lab boot --json\` in that folder starts it.`
      return [{ code: 'lab_stays_off', message }]
    }),
    ...said,
  ]
}
