// @ts-check
// Labs that have no record of the real folder they were last started with (`labsWithoutRecord`). Kovo starts none by itself. Nothing else
// does after {@link holdOldLabs}, which every command that starts Kovo does first. One that rests starts only through Kovo then, and one
// that runs in a plain folder goes on until Docker or the computer starts again. {@link whyStop} says which ones stop at once.
//
// Docker can start such a lab together with itself, before Kovo can ask it anything. So one rule holds for each start and restart of
// Kovo's own Docker (`runtimeFor` and `closeMachineFolders` in `runtime/index.mjs`):
//
//   before     while the path of one of them leads through a link, Kovo asks and starts nothing ({@link askFirst}). The user's yes for
//              that lab (`yesFor`) is the answer, and so is a command that stops or removes such a lab
//   after      what Docker started of them without a yes stops at once, and the user reads what may have run ({@link afterDockerStart})
//   for good   before Kovo leaves this Docker for another one, no lab in it starts by itself any more. When Kovo stays after all, those
//              with a start record have their restart policies again ({@link leaveDocker}). A machine that is off is not started for that:
//              its next start by Kovo holds them ({@link leaveMachineOff})
//
// `kovo lab boot` undoes all of that and writes the record (`beginStart`).
import { existsSync } from 'node:fs'
import { runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName } from './lab-engine.mjs'
import {
  clearLetGo, dropLeftOff, forgetDockerStart, forgetStart, hasOtherFolder, hasStartRecord, isDockerStartNoted, isKeptByUninstall,
  isOwnFolder, isStoppedByDown, isStoppedByUser, labsLeftOff, labsLetGo, labsWithoutRecord, leadsNow, leaveOlderKovo, leavingLabs,
  markStoppedByDown, mayLeadAway, noteDockerStart, noteLeaving, noteLeftOff, rememberedLabFolders,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { lastLine } from './lab-network.mjs'
import { tellLabNews } from './lab-news.mjs'
import { recordedLabs, recordPath } from './lab-record.mjs'
import { labsToStart } from './lab-start-list.mjs'
import { forgetStanding } from './lab-state.mjs'
import {
  holdLab, isOn, labContainers, labFolder, letStart, setupFolders, startOnlyThroughKovo, startsByPolicy, stopAndHold,
} from './lab-stop.mjs'
import { inDocker, leadsText, RAN_ON_DATA, reasonOf, runsText, stopCommand, whyOldOff } from './nested-labs.mjs'
import { machineOf } from './runtime/own-machine.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { yesFor } from './setup-job-poll.mjs'
import { kovoCommand } from './user-command.mjs'
import { capital, CliError, isQuestion, readState } from './util.mjs'
import { CLI_VERSION } from './version.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string,
 *   sameApp?: import('./lab-folders.mjs').SameApp }} Ctx `sameApp`: the user's yes, given to this very command
 * @typedef {ReturnType<typeof import('./util.mjs').createContext> & Pick<Ctx, 'sameApp'>} CommandCtx
 * @typedef {{ code: string, message: string }} Warning
 */

/** The labs of which Kovo does not know the folder, by project. @param {Ctx} ctx @param {string} home */
export const oldLabs = (ctx, home) => labsWithoutRecord(home, setupApps(ctx, home))

/** The labs of setup's apps; null from a damaged setup file. @param {Ctx} ctx @param {string} home */
const setupApps = (ctx, home) => setupFolders(ctx, home)?.map(repo => labProjectName(repo)) ?? null

/** Is a boot or a restore of it at work? @param {Ctx} ctx @param {string} home @param {string} project */
const isStarting = (ctx, home, project) => runningJobs(home, ctx.now()).includes(labJobOf(project))

/**
 * Those that a start of Docker may run with the folder that a link leads to, and for which there is no yes of the user.
 * @param {CommandCtx} ctx @param {string} home @param {{ repo: string, asked?: string }} [named] the lab file that the command names
 * @returns {{ repo: string, off: import('./nested-labs.mjs').Off }[]}
 */
function ledThroughLink(ctx, home, named) {
  return oldLabs(ctx, home).flatMap(project => {
    const repo = labFolder(ctx, home, project)
    // Where no folder is, no app can run.
    if (repo === null || !existsSync(repo) || !mayLeadAway(leadsNow(repo))) return []
    if (repo !== ctx.takesDown && yesFor(ctx, home, repo) !== null) return []
    return [{ repo, off: whyOldOff(ctx, home, repo, false, repo === named?.repo ? named.asked : undefined) }]
  })
}

/** @param {Pick<Ctx, 'platform'>} ctx @param {ReturnType<typeof ledThroughLink>} led */
function linkQuestion(ctx, led) {
  const why = 'Kovo did not start its Docker, which may start a lab together with itself, and nothing else either.'
  const back = 'Or put the folder back in place of the link, and run the same command again.'
  const said = [why, ...led.map(({ off }) => off.reason), back]
  // The command for the folder that is there now is about another lab, and has to ask about this one first.
  const fixes = led.flatMap(({ off }) => (off.kind === 'elsewhere' ? [] : off.fixes))
  for (const { repo } of led) {
    const command = kovoCommand(['lab', 'down', '--repo', repo, '--json'], ctx)
    said.push(`If the user can do neither, \`${command}\` removes the lab of ${repo}. That deletes the data of that lab for good.`)
    fixes.push({ text: `Or remove the lab of ${repo}, only if the user wants that: it deletes the lab's data`, command })
  }
  const remediation = fixes.map(({ text, command }) => ({ code: 'lab_through_link', message: text, command }))
  return new CliError(said.join(' '), { status: 'needs_human', remediation })
}

/**
 * The question before a start of Kovo's own Docker, thrown. `kovo lab down` and `kovo lab stop` of such a lab need that Docker, and go on.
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

/**
 * Before Kovo stops its own Docker, which is on, and starts it again. @param {CommandCtx} ctx @param {string} home
 * @returns {() => void} to call when that Docker did not stop: what runs in it, it has not just started
 */
export function beforeDockerRestart(ctx, home) {
  askFirst(ctx, home)
  if (isDockerStartNoted(home) || oldLabs(ctx, home).length === 0) return () => {}
  noteDockerStart(home)
  return () => forgetDockerStart(home)
}

/**
 * Kovo's own Docker answers: look at what it started together with itself, when Kovo started it since the last look.
 * @param {CommandCtx} ctx @param {string} home @param {import('./runtime/index.mjs').ReadyRuntime} runtime
 */
export async function afterDockerStart(ctx, home, runtime) {
  const engineOf = () => labEngine({ ...ctx, stackRuntime: runtime }, home)
  if (isDockerStartNoted(home)) await holdAndTell(ctx, engineOf, home)
  if (machineOf(runtime.engine) !== null) await holdLeftOff(ctx, engineOf, home)
}

/**
 * Kovo is back in the machine that was off when it left ({@link leaveMachineOff}): its labs are as after any other leaving, held until
 * `kovo lab boot`. One that somebody starts right now is theirs. One that Docker did not let Kovo hold stays noted for the next command.
 * @param {CommandCtx} ctx @param {() => LabEngine} engineOf @param {string} home
 */
async function holdLeftOff(ctx, engineOf, home) {
  for (const project of labsLeftOff(home)) {
    if (!isStarting(ctx, home, project)) {
      const stop = await stopAndHold(engineOf(), home, project)
      const repo = labFolder(ctx, home, project)
      const began = `Docker started ${nameOf(ctx, home, project)} together with itself, because this machine was off when Kovo left it`
      const ran = repo === null || isOwnFolder(home, project, repo) ? '' : ` ${RAN_ON_DATA}.`
      const past = `${began}.${ran} Kovo stopped it and kept the data.`
      if (stop.kind === 'stopped') tellLabNews(ctx, [{ code: 'lab_stopped', message: past, past }])
      if (stop.kind === 'failed') {
        const next = repo === null ? '' : ` Run \`${stopCommand(ctx, repo)}\`.`
        const message = `Docker may start ${nameOf(ctx, home, project)} by itself, because Kovo could not prevent that: ${redactText(stop.reason)}.${next}`
        tellLabNews(ctx, [{ code: 'lab_may_start', message }])
        continue
      }
    }
    dropLeftOff(home, project)
  }
}

/** What to call a lab in a sentence. @param {Ctx} ctx @param {string} home @param {string} project */
const nameOf = (ctx, home, project) => `the lab of ${labFolder(ctx, home, project) ?? project}`

/**
 * Why one of these labs that runs has to stop, for the user; null when it goes on, with the user's yes for example. Its path leads through
 * a link, also one that was always there, or cannot be checked, `kovo down` had stopped it, or Kovo has started its Docker since it last
 * looked.
 * @param {Ctx} ctx @param {string} home @param {string} project
 */
function whyStop(ctx, home, project) {
  const isDown = isStoppedByDown(home, project)
  const repo = labFolder(ctx, home, project)
  if (repo !== null && yesFor(ctx, home, repo) !== null) return null
  const led = repo === null ? null : leadsNow(repo)
  const leads = led === null || !mayLeadAway(led) ? null : leadsText(led)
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
 * Does the next setup stop this lab, which runs, and ask about its folder? Then status asks already.
 * @param {Ctx} ctx @param {string} home @param {string} repo
 */
export function stopsToAsk(ctx, home, repo) {
  const project = labProjectName(repo)
  return oldLabs(ctx, home).includes(project) ? whyStop(ctx, home, project) !== null : hasOtherFolder(home, project, repo)
}

/**
 * Kovo is still in the Docker that it wanted to leave: the labs with a start record have the restart policies again that
 * {@link leaveDocker} took. One that ran then and does not now comes back with the next start of the labs that `kovo down` stopped. A lab
 * that was stopped on purpose since stays held, and so does one in another Docker. One that has to come back gets them now while it runs,
 * and else with its start. While another folder is at the path of a lab, Docker must not start it, so it waits until its own is back.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @returns {Promise<string[]>} what Docker did not do, for the user
 */
async function giveBack(ctx, engine, home) {
  const failed = []
  for (const [project, had] of Object.entries(leavingLabs(home))) {
    try {
      const isHeld = oldLabs(ctx, home).includes(project) || [isStoppedByUser, isKeptByUninstall].some(is => is(home, project))
      const isMarked = isStoppedByDown(home, project)
      const there = isHeld ? [] : (await labContainers(engine, project)).filter(({ id }) => Object.hasOwn(had, id))
      const here = isMarked && !there.some(isOn) ? [] : there
      const repo = labFolder(ctx, home, project)
      const isOwn = repo === null || isOwnFolder(home, project, repo)
      const begun = here.length > 0 && isOwn ? await letStart(engine, home, project) : null
      if (begun?.kind === 'failed') throw new Error(begun.reason)
      const isOff = here.some(one => had[one.id] && !isOn(one))
      if (isOff && !isMarked) markStoppedByDown(home, project, repo)
      if (here.length > 0 && !isOwn && !isOff) continue
      noteLeaving(home, Object.fromEntries(Object.entries(leavingLabs(home)).filter(([one]) => one !== project)))
    } catch (error) {
      if (isQuestion(error)) throw error
      failed.push(`Kovo could not give ${nameOf(ctx, home, project)} its restart policies back: ${reasonOf(error)}.`)
    }
  }
  return failed
}

/**
 * `kovo upgrade --back` let these labs go for an older Kovo, and this one starts instead, or again: those that rest start only through
 * Kovo again. All of them rested then. So when no other Kovo has started since, one that runs was started by Docker together with itself,
 * and stops. Else that Kovo may have started it for the user: it goes on, and the next stop holds it.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @returns {ReturnType<typeof holdOldLabs>}
 */
async function holdAgain(ctx, engineOf, home) {
  /** @type {Awaited<ReturnType<typeof holdOldLabs>>} */
  const done = { said: [], failed: [] }
  // The way back writes that no server is there, and every start of a Kovo writes itself into the same file.
  const { server, cliVersion } = readState(home)
  const isFirst = server === null && cliVersion === CLI_VERSION
  for (const project of labsLetGo(home)) {
    if (isStarting(ctx, home, project)) continue
    try {
      const runs = (await labContainers(engineOf(), project)).some(isOn)
      if (runs && isFirst) {
        const stop = await stopAndHold(engineOf(), home, project)
        if (stop.kind === 'failed') throw new Error(stop.reason)
        const past = `Docker started ${nameOf(ctx, home, project)} together with itself. Kovo stopped it and kept the data.`
        done.said.push({ code: 'lab_stopped', message: past, past })
      } else if (!runs) await startOnlyThroughKovo(engineOf(), home, project)
      clearLetGo(home, project)
    } catch (error) {
      if (isQuestion(error)) throw error
      done.failed.push(`${mayStartText(ctx, home, project)}: ${reasonOf(error)}.`)
    }
  }
  return done
}

/** @param {Ctx} ctx @param {string} home @param {string} project */
const mayStartText = (ctx, home, project) => `Docker may start ${nameOf(ctx, home, project)} by itself, because Kovo could not prevent that`

/**
 * From now on nothing but `kovo lab boot` starts one of these labs. Those that run go on, except those that {@link whyStop} names.
 * What a command that was cut off took from the other labs, they have again ({@link giveBack}), and those that rest are held again after
 * a way back to an older Kovo ({@link holdAgain}).
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {string | null} [own] the lab whose start is this very command: held like every other one until that start begins
 * @returns {Promise<{ said: import('./lab-news.mjs').LabNews[], failed: string[] }>} for the user. `said`: which labs Kovo
 *   stopped; `failed`: what Docker did not do or confirm
 */
export async function holdOldLabs(ctx, engineOf, home, own = null) {
  /** @type {Awaited<ReturnType<typeof holdOldLabs>>} */
  const done = { said: [], failed: Object.keys(leavingLabs(home)).length === 0 ? [] : await giveBack(ctx, engineOf(), home) }
  const again = await holdAgain(ctx, engineOf, home)
  done.said.push(...again.said)
  done.failed.push(...again.failed)
  for (const project of oldLabs(ctx, home)) {
    // The start that is at work elsewhere gives it its policies, and must not lose them again.
    if (project !== own && whyStop(ctx, home, project) === null && isStarting(ctx, home, project)) continue
    const engine = engineOf()
    let { runs: isRunning, isThere, failure } = await holdLab(engine, home, project)
    const isGone = !isThere && failure === null && !existsSync(recordPath(home, project))
    const isEmpty = isGone && (await inDocker(engine, project)).kind === 'nothing'
    const isStarted = !oldLabs(ctx, home).includes(project)
    if (isStarted) {
      // A start of it began meanwhile, and wrote its record: it is a lab like any other.
      const begun = await letStart(engine, home, project)
      failure = begun.kind === 'failed' ? begun.reason : null
    } else if (isGone) (isEmpty ? forgetStart : leaveOlderKovo)(home, project)
    const reason = isStarted ? null : whyStop(ctx, home, project)
    if (failure !== null) done.failed.push(`${mayStartText(ctx, home, project)}: ${redactText(failure)}.`)
    if (!isRunning || reason === null) continue
    // It keeps the mark that it has: `kovo down` stopped it.
    const stop = await stopAndHold(engine, home, project)
    if (stop.kind !== 'failed') {
      const past = `Kovo stopped ${nameOf(ctx, home, project)} and kept its data, on which the app in another folder may have run.`
      done.said.push({ code: 'lab_stopped', message: `${reason} ${RAN_ON_DATA}. Kovo stopped it and kept the data.`, past })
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
 * @param {CommandCtx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string | null} [own]
 * @returns {Promise<string[]>} what Docker did not do or confirm
 */
export async function holdAndTell(ctx, engineOf, home, own) {
  const { said, failed } = await holdOldLabs(ctx, engineOf, home, own)
  tellLabNews(ctx, [
    ...said,
    ...failed.map(message => ({ code: /** @type {const} */ ('lab_may_start'), message })),
  ])
  return failed
}

/** Every lab that Kovo knows of, by project. @param {Ctx} ctx @param {string} home @returns {string[]} */
function knownLabs(ctx, home) {
  const known = [...rememberedLabFolders(home).map(({ project }) => project), ...recordedLabs(home), ...(setupApps(ctx, home) ?? [])]
  return [...new Set(known.filter(one => !one.includes('.')))]
}

/**
 * {@link leaveDocker} for a machine that is off: nothing runs in it, and it is not started to be told so. Which labs Docker would start
 * with it only that Docker knows, so all are written down for its next start ({@link holdLeftOff}). Nothing is taken from them: when Kovo
 * stays after all, there is nothing to give back.
 * @param {Ctx} ctx @param {string} home
 */
export const leaveMachineOff = (ctx, home) => noteLeftOff(home, knownLabs(ctx, home))

/**
 * Kovo leaves the Docker it runs in, and what it notes of its labs from then on is about another one. So each lab is held here before
 * `stop`, whatever is on record of it. When Docker does not confirm that, or `stop` fails, Kovo stays, and this throws, with the policies
 * given back ({@link giveBack}); where Docker cannot do that now, or this process is killed, by the next command that starts Kovo. The
 * caller ends that with `hasLeft`, once it has written down that Kovo has left.
 * @param {CommandCtx} ctx @param {string} home @param {() => Promise<void>} stop ends Kovo, and that Docker, there
 */
export async function leaveDocker(ctx, home, stop) {
  const known = knownLabs(ctx, home)
  if (known.length === 0) return stop()
  const engine = labEngine(ctx, home)
  try {
    await holdEach(ctx, engine, home, known)
    await stop()
  } catch (error) {
    // What went wrong first is what the user has to know, and what is not given back here is still noted.
    await giveBack(ctx, engine, home).catch(() => [])
    throw error
  }
}

/**
 * A Docker that does not start holds up nothing, and the user reads it.
 * @param {CommandCtx} ctx @param {LabEngine} engine @param {string} home @param {string[]} projects
 */
async function holdEach(ctx, engine, home, projects) {
  try {
    const answer = await engine.docker(['version'])
    if (answer.code !== 0) throw new Error(lastLine(answer))
  } catch (error) {
    if (isQuestion(error)) throw error
    const message = `Kovo could not look at its labs in the Docker that it leaves: ${reasonOf(error)}. That Docker may start them.`
    return tellLabNews(ctx, [{ code: 'lab_may_start', message }])
  }
  const listed = await labsToStart(engine)
  for (const project of projects) {
    const failure = await noteTaken(ctx, engine, home, project, listed.kind === 'read' && listed.projects.includes(project)) ??
      (await holdLab(engine, home, project)).failure
    // One that runs on has no policies: a boot that finds it here again starts it.
    forgetStanding(home, project)
    if (failure !== null)
      throw new CliError(`Kovo did not leave its Docker, which may start ${nameOf(ctx, home, project)} by itself: ${redactText(failure)}`)
  }
}

/**
 * Written down before it is taken: which containers of a lab with a start record have a restart policy or run, and whether they run. A
 * lab that Docker still has to start counts as one that runs. One whose start Kovo has just ended has its mark (`markComesBack`).
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} project @param {boolean} isListed
 * @returns {Promise<string | null>} why Docker did not say it
 */
async function noteTaken(ctx, engine, home, project, isListed) {
  if (oldLabs(ctx, home).includes(project)) return null
  try {
    const had = (await labContainers(engine, project)).filter(one => isListed || startsByPolicy(one) || isOn(one))
    const { [project]: before, ...others } = leavingLabs(home)
    const now = Object.fromEntries(had.map(one => [one.id, isListed || isOn(one)]))
    if (had.length > 0) noteLeaving(home, { ...others, [project]: { ...now, ...before } })
    return null
  } catch (error) {
    if (isQuestion(error)) throw error
    return reasonOf(error)
  }
}

/**
 * What setup, `kovo up` and status say of these labs, whether they run, are off, or are to stop. One that the user stopped, or that an
 * uninstall kept, is off on purpose. It changes nothing.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {(string | null)[]} named the app folders of the labs that the answer speaks of already
 * @param {string | null} [asked] the one whose folder the answer itself asks about: when it runs, only that is said here
 * @returns {Promise<Warning[]>}
 */
export async function labsOffWarnings(ctx, engineOf, home, named, asked = null) {
  /** @param {string} project @returns {Promise<Warning[]>} */
  const say = async project => {
    const repo = labFolder(ctx, home, project)
    const isNamed = repo !== null && named.includes(repo)
    // The user has said yes, and the answer tells of that start.
    if (isNamed && yesFor(ctx, home, repo) !== null) return []
    const boot = 'and Kovo has no record of its app folder. `kovo lab boot --json` in that folder'
    let runs
    try {
      const containers = await labContainers(engineOf(), project)
      if (containers.length === 0) return []
      runs = containers.some(isOn)
    } catch (error) {
      if (isQuestion(error)) throw error
      return [{ code: 'lab_not_checked', message: `Kovo could not check whether ${nameOf(ctx, home, project)} runs: ${reasonOf(error)}.` }]
    }
    if (!runs) {
      if (isNamed || isStoppedByUser(home, project) || isKeptByUninstall(home, project)) return []
      const message = repo === null ? `The lab ${project} is off, ${boot} starts it.` : whyOldOff(ctx, home, repo, false).reason
      return [{ code: 'lab_stays_off', message }]
    }
    const why = whyStop(ctx, home, project)
    if (why !== null) return [{ code: 'lab_to_stop', message: `${why} The next \`kovo setup --json\` stops it and keeps its data.` }]
    // Of the app's own lab whose first start did not end, the answer itself says that it runs.
    if (isNamed && !existsSync(recordPath(home, project))) return []
    const message = repo === null
      ? `The lab ${project} runs, ${boot} confirms it. Until then Kovo does not start it again by itself.`
      : repo === asked ? runsText(repo) : whyOldOff(ctx, home, repo, true).reason
    return [{ code: 'lab_runs_unconfirmed', message }]
  }
  return (await Promise.all(oldLabs(ctx, home).filter(project => !isStarting(ctx, home, project)).map(say))).flat()
}
