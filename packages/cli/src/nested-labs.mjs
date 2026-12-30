// @ts-check
// Kovo runs one lab of two whose app folders lie one inside the other, or are one folder under two names. Two apps side by side in a
// repository are apart, and one lab for the whole repository is one lab.
//
//   a start     looks first (`startApart`) and starts nothing while such a lab runs, or is started by Docker or by Kovo's start list
//   one rests   its containers start only through Kovo, which looks at its folder before each start, whoever stopped it
//               (`startOnlyThroughKovo`)
//   two run     an older Kovo could start both: the next setup, boot or restore stops the inner one, or the later one of one folder
//   its folder  a lab also stops when its path leads to another folder than the one it was started with, or its lab file is gone. When the
//               path leads elsewhere (`ledElsewhere`), Kovo does not start it either, whoever asks: that is the lab of another app.
//               By itself Kovo starts less (`whyOff`): never a lab whose last start it has not written down,
//               and then nothing else starts it either (`lab-without-record.mjs`)
//
// The Kovo VM on Linux and on a Mac has its copy of an app at the app's own path, so all of this counts there too. Kovo's WSL distro has
// each copy in a folder of its own, side by side: there two labs are always apart.
import { existsSync } from 'node:fs'
import { join, parse, resolve } from 'node:path'
import { appFolders, folderAt, isSameFolder, labFolders } from './app-folder.mjs'
import { readJob, runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from './lab-engine.mjs'
import {
  hasOtherFolder, hasStartRecord, labsToBringBack, ledElsewhere, leftItsPlace, linksOn, noStartRecord, startedLabFile, staysOff,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { recordPath } from './lab-record.mjs'
import { APP_FOLDER_VOLUME } from './lab-mount-policy.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { labsToStart } from './lab-start-list.mjs'
import { labContainers, restLab, startOnlyThroughKovo, startsOnlyThroughKovo } from './lab-stop.mjs'
import { stepsWithin } from './path-containment.mjs'
import { loadSetupState } from './setup-state.mjs'
import { startedEngine } from './stack-started.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever } from './util.mjs'

/**
 * @typedef {import('./app-folder.mjs').Folder} Folder
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-folders.mjs').StaysOff} StaysOff
 * @typedef {{ kind: 'unknown', reason: string }} Unknown Docker did not say whether something of the lab is there
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} Ctx
 * @typedef {{ project: string, repo: string, at: Folder, way: Folder[] }} Lab `way`: every folder on the way to it
 * @typedef {'apart' | 'same' | 'inside' | 'around'} Lies
 * @typedef {{ kind: 'stands', since: string } | { kind: 'starting', at: number } | { kind: 'rests' }} Stand `stands`: it runs, or
 *   something starts it by itself; `starting`: so far only its background job runs
 * @typedef {{ kind: 'other_folder' } | { kind: 'led_elsewhere', now: string } | { kind: 'no_lab_file', file: string } | { kind: 'inside' | 'same', other: string }} Why
 * @typedef {{ repo: string, job: 'end' | 'ours' }} Target the lab a command is about. `ours`: this process is the lab's background job
 * @typedef {{ project: string, repo: string, why: Why }} Due a lab that has to stop
 * @typedef {import('./lab-shared-names.mjs').StartCheck} StartCheck
 * @typedef {{ code: 'lab_stopped', message: string }} StoppedWarning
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

/** The lab's background job at work, else null. @param {Ctx} ctx @param {string} home @param {string} project */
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

const reasonOf = (/** @type {any} */ error) => redactText(error?.message ?? error)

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
    const led = leftItsPlace(home, project, repo)
    if (led !== null) return [{ project, repo, why: { kind: 'led_elsewhere', now: led.now } }]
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

/** @param {Ctx} ctx @param {string} repo */
const stopCommand = (ctx, repo) => kovoCommand(['lab', 'stop', '--app-folder', repo, '--json'], ctx)

/**
 * Stop the labs that have to, with their data kept. What rests beside one that goes on starts only through Kovo from here on: it may
 * have been stopped by an older Kovo.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {Target | null} target
 * @returns {Promise<{ said: string[], stopped: string[], failed: string[] }>} `said`: for the user; `stopped`, `failed`: app folders
 */
async function settleLabs(ctx, engineOf, home, target) {
  const read = await labsDue(ctx, engineOf, home, target)
  if (read.kind === 'failed')
    return { said: [`Kovo could not check which labs run: ${read.reason}.`], stopped: [], failed: target === null ? [] : [target.repo] }
  /** @type {Awaited<ReturnType<typeof settleLabs>>} */
  const done = { said: [], stopped: [], failed: [] }
  const running = new Set()
  for (const { project, repo, why } of read.due) {
    const stop = await restLab(ctx, engineOf(), home, project, repo === target?.repo ? target.job : 'end')
    done[stop.kind === 'failed' ? 'failed' : 'stopped'].push(repo)
    if (stop.kind === 'failed') running.add(project)
    done.said.push(stop.kind === 'failed'
      ? `Kovo could not stop the lab of ${repo} (${redactText(stop.reason)}): ${whyText(why)}. Run \`${stopCommand(ctx, repo)}\`.`
      : `Kovo stopped the lab of ${repo} and kept its data: ${whyText(why)}.`)
  }
  for (const project of read.resting.filter(one => !running.has(one))) {
    try {
      await startOnlyThroughKovo(engineOf(), home, project)
    } catch (error) {
      done.said.push(`Do not start the containers of ${project} yourself: Kovo could not prevent that (${reasonOf(error)}).`)
    }
  }
  return done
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

/** @type {Record<Exclude<Lies, 'apart'>, string>} */
const LIES = {
  around: 'is inside the folder of another lab',
  inside: 'contains the folder of another lab',
  same: 'is also the folder of another lab',
}

/**
 * Whether no lab stands whose folder lies inside this one's or around it. Of two that are being started, the first one goes on. When it
 * may run, the others start only through Kovo from here on.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo @returns {Promise<StartCheck>}
 */
export async function mayRunHere(ctx, engine, home, repo) {
  const [mine, ...known] = knownLabs(ctx, home, repo)
  const near = known.map(lab => ({ lab, how: lies(home, mine, lab) }))
  const others = near.flatMap(({ lab, how }) => (how === 'apart' ? [] : [{ lab, how }]))
  if (others.length === 0) return { kind: 'free' }
  let stands
  try {
    stands = await standsOf(ctx, engine, home, others.map(({ lab }) => lab))
  } catch (error) {
    return { kind: 'refused', reason: `Kovo could not check which labs run, so it did not start this one: ${reasonOf(error)}.`, fixes: [] }
  }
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
    return { kind: 'refused', reason, fixes: [{ text, command }] }
  }
  for (const { lab, how } of others) {
    try {
      await startOnlyThroughKovo(engine, home, lab.project)
    } catch (error) {
      const reason = `The app folder ${repo} ${LIES[how]}, in ${lab.repo}, which has to stay stopped while this one runs. Kovo could ` +
        `not make sure of that, so it did not start this lab: ${reasonOf(error)}.`
      return { kind: 'refused', reason, fixes: [] }
    }
  }
  return { kind: 'free' }
}

/** Why Kovo does not start the lab of a path that leads elsewhere now. @param {string} repo @param {import('./lab-folders.mjs').LedElsewhere} led */
export const elsewhereText = (repo, { then, now }) =>
  `Kovo does not start the lab of ${repo}: that path leads to ${now} now, and led to ${then} when the lab was last started. ` +
  'The data and the results of this lab belong to the app it was started with. Put the folder back, or name the other folder itself.'

/** The command that names the other folder; none when nothing is there. @param {Pick<Ctx, 'platform'>} ctx @param {string} now */
const elsewhereFixes = (ctx, now) =>
  existsSync(now)
    ? [{ text: 'Or start a lab of its own for the other folder', command: kovoCommand(['lab', 'boot', '--repo', now, '--json'], ctx) }]
    : []

/**
 * The refusal of a lab whose path leads elsewhere now; null when it may start. It changes nothing.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo @returns {Extract<StartCheck, { kind: 'refused' }> | null}
 */
export function refusedElsewhere(ctx, home, repo) {
  const led = ledElsewhere(home, labProjectName(repo), repo)
  return led === null ? null : { kind: 'refused', reason: elsewhereText(repo, led), fixes: elsewhereFixes(ctx, led.now) }
}

/**
 * Is anything of this lab in Docker: a container, also a stopped one, or a volume? The volume of the app's folder does not count: it holds
 * nothing of its own, and a boot makes it before it writes down its start.
 * @param {LabEngine} engine @param {string} project @returns {Promise<{ kind: 'something', runs: boolean } | { kind: 'nothing' } | Unknown>}
 */
async function inDocker(engine, project) {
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
 * Why Kovo does not start this lab by itself; null when it may. Docker is asked only about a lab without a record of a start that ended,
 * when nobody wrote down its folder or another one is there now: with something of it in Docker an earlier start did not end. Else this is
 * its first boot.
 * @param {() => LabEngine} engineOf @param {string} home @param {string} repo @returns {Promise<StaysOff | Unknown | null>}
 */
export async function whyOff(engineOf, home, repo) {
  const project = labProjectName(repo)
  const off = staysOff(home, project, repo)
  if (off !== null || existsSync(recordPath(home, project))) return off
  const isOther = hasStartRecord(home, project)
  if (isOther && !hasOtherFolder(home, project, repo)) return null
  const left = await inDocker(engineOf(), project)
  switch (left.kind) {
    case 'nothing':
      return null
    case 'something':
      return { ...noStartRecord(repo), ...(isOther && { kind: 'other_folder' }), ...(left.runs && { runs: true }) }
    case 'unknown': {
      const reason = `Kovo did not start the lab of ${repo}, because Docker did not say whether an earlier start left something of it: ${left.reason}`
      return { kind: 'unknown', reason }
    }
    default:
      return assertNever(left, 'what is left of a lab')
  }
}

/**
 * Where the path of a lab that stays off leads now, by which links, and why that keeps it off.
 * @param {string} repo @param {StaysOff} off
 */
function whyOffText(repo, off) {
  const links = linksOn(repo).map(({ link, target }) => `${link} is a link to ${target}`).join(', ')
  const leads = `its path leads to ${off.now ?? 'a place that the system does not name'} now${links === '' ? '' : ` (${links})`}`
  switch (off.kind) {
    case 'other_folder':
      return `${leads}, and the folder there is not the one that the lab was last started with`
    case 'no_start_record':
      return `${leads}, and Kovo has no record of the folder it was last started with`
    case 'left_its_place':
      return `${leads}, and led to ${off.then} when the lab was last started`
    default:
      return assertNever(off, 'reason to leave a lab off')
  }
}

/**
 * Why Kovo does not start a lab by itself, what to ask the user, and the command for after their yes; null when it may start.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home @param {string} repo
 * @param {StaysOff | Unknown | null} off as {@link whyOff} says, or `staysOff` for a lab that has a record
 * @returns {Extract<StartCheck, { kind: 'refused' }> | null}
 */
export function refusedByItself(ctx, home, repo, off) {
  const project = labProjectName(repo)
  const elsewhere = refusedElsewhere(ctx, home, repo)
  if (elsewhere !== null || off === null) return elsewhere
  if (off.kind === 'unknown') return { kind: 'refused', reason: off.reason, fixes: [] }
  const labFile = startedLabFile(home, project) ?? LAB_COMPOSE_FILE
  const named = resolve(repo, labFile) === resolve(repo, LAB_COMPOSE_FILE) ? [] : ['--compose-file', labFile]
  const command = kovoCommand(['lab', 'boot', '--repo', repo, ...named, '--json'], ctx)
  const state = 'runs' in off
    ? `The first start of the lab of ${repo} did not end, its containers run, and Kovo does not go on with it by itself`
    : `The lab of ${repo} is off`
  const reason = `${state}: ${whyOffText(repo, off)}. Ask the user whether the app in that folder is theirs. Only when ` +
    `they say yes, start the lab with the data that was kept: \`${command}\`.`
  return { kind: 'refused', reason, fixes: [{ text: 'Only after the user said that the app in that folder is theirs', command }] }
}

/**
 * The labs that a start of Kovo brings back (`labsToBringBack`), and those that stay off ({@link refusedByItself}). These keep their mark.
 * @param {Pick<Ctx, 'platform'>} ctx @param {string} home
 * @returns {{ starting: string[], off: { project: string, repo: string, code: 'lab_led_elsewhere' | 'lab_stays_off', reason: string }[] }} app folders
 */
export function labsComingBack(ctx, home) {
  const labs = labsToBringBack(home).map(({ project, repo }) =>
    ({ project, repo, refused: refusedByItself(ctx, home, repo, staysOff(home, project, repo)) }))
  return {
    starting: outerFirst(labs.flatMap(({ repo, refused }) => (refused === null ? [repo] : []))),
    off: labs.flatMap(({ project, repo, refused }) => {
      const code = ledElsewhere(home, project, repo) === null ? 'lab_stays_off' : 'lab_led_elsewhere'
      return refused === null ? [] : [{ project, repo, code, reason: refused.reason }]
    }),
  }
}

/**
 * Start a lab when it may run here. What had to stop first is in the result, whatever that is.
 * @template {import('./lab-boot-result.mjs').LabBootResult} R
 * @param {Ctx} ctx @param {{ engine: LabEngine, home: string, repo: string, otherFolder: 'start' | 'refuse' }} lab
 *   `otherFolder`: whether to start it with another folder than last time: only a boot, which somebody asks for, does
 * @param {(refused: Extract<StartCheck, { kind: 'refused' }>) => R} refused @param {() => Promise<R>} start @returns {Promise<R>}
 */
export async function startApart(ctx, { engine, home, repo, otherFolder }, refused, start) {
  const elsewhere = otherFolder === 'refuse'
    ? refusedByItself(ctx, home, repo, await whyOff(() => engine, home, repo))
    : refusedElsewhere(ctx, home, repo)
  const { said, failed } = await settleLabs(ctx, () => engine, home, { repo, job: 'ours' })
  /** @returns {Promise<R>} */
  const run = async () => {
    if (elsewhere !== null) return refused(elsewhere)
    if (failed.includes(repo)) return refused({ kind: 'refused', reason: 'Kovo did not start this lab.', fixes: [] })
    if (otherFolder === 'refuse' && hasOtherFolder(home, labProjectName(repo), repo)) {
      const text = 'Start the lab with the folder that is there now'
      const command = kovoCommand(['lab', 'boot', '--repo', repo, '--json'], ctx)
      const reason = `The folder at ${repo} is not the one the lab was started with, so Kovo did not start it by itself. ` +
        `${text}: \`${command}\`.`
      return refused({ kind: 'refused', reason, fixes: [{ text, command }] })
    }
    const may = await mayRunHere(ctx, engine, home, repo)
    return may.kind === 'refused' ? refused(may) : start()
  }
  return withSaid(await run(), said)
}

/** @template {import('./lab-boot-result.mjs').LabBootResult} R @param {R} result @param {string[]} said @returns {R} */
export function withSaid(result, said) {
  if (said.length === 0) return result
  const text = said.join(' ')
  switch (result.kind) {
    case 'ready': {
      const warnings = said.map(message => ({ code: /** @type {const} */ ('lab_stopped'), message }))
      return { ...result, warnings: [...result.warnings, ...warnings] }
    }
    case 'failed':
      return { ...result, hint: `${result.hint} ${text}` }
    case 'needs_human':
    case 'vendor_choice':
      return { ...result, reason: `${result.reason} ${text}` }
    case 'lab_file_missing':
      return { ...result, said: `${result.said} ${text}` }
    default:
      return assertNever(result, 'lab result')
  }
}

/** App folders, a folder before those inside it: of two that come back at once, the first one runs. @param {string[]} repos */
const outerFirst = repos =>
  repos.map(repo => ({ repo, depth: folderOf(repo).real.length })).sort((a, b) => a.depth - b.depth).map(({ repo }) => repo)
