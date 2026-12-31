// The way back from an update (`kovo upgrade --back`), and what every start of a new server says about it.
//
// The server saves a copy of its database before it changes the database to a new form (`PRAGMA user_version`), and only it knows
// the forms: `src/server/storage/store-before-migration.ts`, which this file runs in a container of its image. What the server
// cannot know is which Kovo ran before. `formerServers` in `kovo-cli.json` has that: for each form the last server that used it.
//
// On Windows an older Kovo needs more than its database: it reads its files through the drives, which this one has turned off in Kovo's
// WSL distro (`runtime/windows-folders.mjs`). So the way back ends with that. Cut off before the database is back, this version works as
// before; after it, this version still does (it updates the database again), and `--back` once more does what is left.
//
// On every system the older Kovo does not know how this one holds a lab that rests (`lab-stop.mjs`), so the way back ends that before the
// machine goes off. Only a lab whose folder may be another one by now stays held, and the answer names it.
import { refuseWhileScanning } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import { earlierKovo } from './install-behind.mjs'
import { checkHealth, resolveHome } from './rpc.mjs'
import { olderNeedsFolders, usersFilesInMachine } from './runtime/index.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { labsInTheWay, leaveSandbox, whyNotNow } from './sandbox-folders.mjs'
import { refusalBefore } from './server-refusal.mjs'
import { ask, confirm } from './setup-host.mjs'
import { withJsonFlag } from './setup-state.mjs'
import { compose, dockerFailure, requireStack, resolveStackConfig, stackRuntime } from './stack-engine.mjs'
import { SERVICES, renderPinFile, stackPaths, writeAtomic, writeState } from './stack-files.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { kovoCommand, printedCommand } from './user-command.mjs'
import { capital, CliError, readState } from './util.mjs'

/** The server's name in the Compose file; Compose knows its image. */
const [SERVER] = SERVICES
const PROGRAM = 'src/server/storage/store-before-migration.ts'
/** Where the server has its data volume, in the Compose file. */
const DATA = '/data'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {{ from: number | null, byForm: Record<string, ServerPin> }} FormerServers `from`: the form the database had before an
 *   update whose server has not become healthy yet; null when none is under way
 * @typedef {{ kind: 'failed', reason: string }} Failed
 * @typedef {{ kind: 'none' }
 *   | { kind: 'database', form: number, copy: { form: number, madeAt: number } | null, refusal: string | null }} Look
 * @typedef {{ kind: 'back', form: number, kept: string } | { kind: 'nothing_to_put_back' }} Back
 */

/**
 * Run the server's own program on its database, beside a server that may be running.
 * @template {'look' | 'back'} A
 * @param {A} action @returns {Promise<(A extends 'look' ? Look : Back) | Failed>}
 */
async function onDatabase(ctx, config, action) {
  const res = await compose(ctx, config, ['run', '--rm', '--no-deps', '-T', SERVER, 'node', PROGRAM, action])
  if (res.code !== 0) return { kind: 'failed', reason: dockerFailure("Kovo's look at its database", res).message }
  try {
    return JSON.parse(String(res.stdout).trim().split('\n').at(-1) ?? '')
  } catch {
    return { kind: 'failed', reason: "Kovo's look at its database gave no answer." }
  }
}

/** @param {string} home @returns {FormerServers} */
const formerServers = home => readState(home).formerServers ?? { from: null, byForm: {} }

/**
 * Before the server of another version starts: refuse one that would not open the database, or has no room for the copy, while the
 * server from before is still untouched; and remember that one. The pin file names the new image already, and the state does not yet.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {(line: string) => void} say
 */
export async function beforeNewServer(ctx, config, say) {
  const { home } = config
  const before = readState(home)
  const ranAs = before.server?.pinned ?? null
  if (before.tag === undefined || JSON.stringify(ranAs) === JSON.stringify(config.pin)) return
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') return say(`[kovo] Kovo could not look at its database before the update: ${look.reason}`)
  if (look.kind === 'none') return
  if (look.refusal !== null) {
    if (before.kovoImage && before.workerImage) writeAtomic(stackPaths(home).pin, renderPinFile(before))
    throw new CliError(look.refusal, { hint: 'Kovo changed nothing, and the server from before was left as it was.' })
  }
  if (formerServers(home).from !== null && (await checkHealth(ctx, { url: config.url, origin: config.origin })).ok) newServerWorks(home)
  const { from, byForm } = formerServers(home)
  // A server that never worked is none to go back to.
  const known = from !== null || ranAs === null ? byForm : { ...byForm, [look.form]: ranAs }
  writeState(home, { formerServers: { from: from ?? look.form, byForm: known } })
}

/**
 * That the last start of the server failed for a reason that it named, for `kovo status`; null when it did not.
 * @param {string} home @param {string} command what goes on with it @returns {string | null}
 */
export function refusedStart(home, command) {
  const refusal = refusalBefore(home)
  if (refusal === null) return null
  const what = formerServers(home).from === null
    ? 'Kovo is not running: its server did not start.'
    : 'An update of Kovo is not finished: its new server did not start.'
  return `${what} ${refusal} Once this is solved, \`${command}\` goes on.`
}

/** The new server is healthy: a start that fails later is no failed update. @param {string} home */
export function newServerWorks(home) {
  const former = formerServers(home)
  if (former.from !== null) writeState(home, { formerServers: { ...former, from: null } })
}

/** Is this the Kovo that used the database in this form last? @param {ReturnType<typeof resolveStackConfig>} config @param {number} form */
const isThisOne = (config, form) => JSON.stringify(formerServers(config.home).byForm[form]) === JSON.stringify(config.pin)

/** Can the Kovo to go back to read its files only once its machine is as it was then? */
const needsFolders = async (ctx, config, form) =>
  !isThisOne(config, form) && olderNeedsFolders(ctx, (await stackRuntime(ctx, config)).engine)

/** The labs that the Kovo to go back to cannot start; none when that is this one. @returns {ReturnType<typeof labsInTheWay>} */
const labsOfThisOne = async (ctx, config, form) =>
  (isThisOne(config, form) ? { kind: 'read', due: false, stay: [] } : labsInTheWay(ctx, config))

/** Is there an update to take back that left the database in this form: known, not healthy yet, or taken back but for the sandbox? */
function isUpdated({ home }, form) {
  const { from, byForm } = formerServers(home)
  return byForm[form] !== undefined || from !== null || readState(home).server === null
}

/**
 * How to get the Kovo that used the database in this form, as a sentence and its commands.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {{ dir?: string }} flags @param {number} form
 * @returns {{ text: string, fixes: { text: string, command: string }[] }}
 */
function installEarlier(ctx, config, flags, form) {
  const start = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  const pin = formerServers(config.home).byForm[form]
  if (pin === undefined) return { text: `Install the version you had before, then run \`${start}\`.`, fixes: [] }
  const { name, command, starts } = earlierKovo(ctx, pin)
  if (isThisOne(config, form)) {
    return { text: `This is ${name}, which fits: start it with \`${start}\`.`, fixes: [{ text: 'Start Kovo', command: start }] }
  }
  const install = { text: `Install ${name}`, command: starts ? `${command}${start.slice('kovo up'.length)}` : command }
  const text = `To install ${name}, run \`${install.command}\``
  if (starts) return { text: `${text}, which starts it too.`, fixes: [install] }
  return { text: `${text}, then \`${start}\`.`, fixes: [install, { text: 'Then start it', command: start }] }
}

/**
 * The error of a server that did not become healthy. After an update it says what gets the user back.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {{ dir?: string, json?: boolean }} flags
 * @param {string} failure a clause without its period @param {string} hint @returns {Promise<CliError>}
 */
export async function unhealthyError(ctx, config, flags, failure, hint) {
  const { from } = formerServers(config.home)
  if (from === null) return new CliError(`${failure}.`, { hint })
  const look = await onDatabase(ctx, config, 'look')
  const back = backCommand(ctx, flags)
  const next = (/** @type {string} */ message, /** @type {string} */ command) =>
    ({ code: 'next_step', message, command: flags.json ? withJsonFlag(command) : command })
  if (look.kind !== 'database') {
    const text = `To go back, install the version you had before; if that one cannot open the database, run \`${back}\` first.`
    return new CliError(`${failure}. ${text}`, { hint })
  }
  if (look.refusal !== null) {
    writeState(config.home, { refusal: look.refusal })
    return new CliError(`${failure}. ${look.refusal}`, { hint })
  }
  if (look.form > from) {
    const text = `The update changed Kovo's database, so the version before cannot open it as it is. To go back, run \`${back}\`.`
    return new CliError(`${failure}. ${text}`, { hint, remediation: [next('Take the update back', back)] })
  }
  if (await needsFolders(ctx, config, look.form)) {
    const text = `The update did not change Kovo's database, but ${machineHere(ctx)} has to be made ready for the version before. ` +
      `To go back, run \`${back}\`.`
    return new CliError(`${failure}. ${text}`, { hint, remediation: [next('Take the update back', back)] })
  }
  const labs = await labsOfThisOne(ctx, config, look.form)
  if (labs.kind === 'failed' || labs.due) {
    const but = labs.kind === 'failed'
      ? `Kovo could not check whether the version before can start the labs: ${labs.reason}`
      : 'the version before cannot start the labs that this one stopped'
    const text = `The update did not change Kovo's database, but ${but}. To go back, run \`${back}\`.`
    return new CliError(`${failure}. ${text}`, { hint, remediation: [next('Take the update back', back)] })
  }
  const { text, fixes } = installEarlier(ctx, config, flags, look.form)
  const remediation = fixes.map(fix => next(fix.text, fix.command))
  const so = labs.stay.length === 0 ? 'going back needs no more than the version before' : 'the version before can open it as it is'
  const unchanged = `The update did not change Kovo's database, so ${so}.`
  const held = labs.stay.map(lab => heldText(ctx, lab, back))
  return new CliError([`${failure}.`, unchanged, text, ...held].join(' '), { hint, remediation })
}

/** @param {object} ctx @param {{ dir?: string }} flags */
const backCommand = (ctx, flags) => kovoCommand(['upgrade', '--back', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)

/** @param {number} at milliseconds since 1970 */
const minute = at => `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

/**
 * `kovo upgrade --back`: put the copy from before the last update that changed the database in its place.
 * @param {object} ctx @param {{ dir?: string, url?: string, force?: boolean, yes?: boolean, json?: boolean }} flags
 * @param {import('./stack.mjs').Emit | null} emit with `--json` @param {{ interactive?: boolean, ask?: typeof ask }} [overrides] for tests
 * @returns {Promise<number>}
 */
export async function cmdBack(ctx, flags, emit, overrides = {}) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const say = emit === null ? ctx.err : () => {}
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') throw new CliError(look.reason)
  const copy = look.kind === 'none' || look.copy === null || look.copy.form >= look.form ? null : look.copy
  const opens = look.kind === 'database' && (await needsFolders(ctx, config, (copy ?? look).form))
  const again = backCommand(ctx, flags)
  const mayBeLeft = copy === null && look.kind === 'database' && isUpdated(config, look.form)
  const labs = mayBeLeft && !opens ? await labsOfThisOne(ctx, config, look.form) : { kind: 'read', due: false, stay: [] }
  if (labs.kind === 'failed') {
    throw new CliError(`Kovo changed nothing: it could not check whether the version before can start the labs: ${labs.reason}.`, {
      hint: `Go back once more before you install the version before: ${again}`,
      remediation: [{ code: 'next_step', message: 'Go back once more', command: flags.json ? withJsonFlag(again) : again }],
    })
  }
  if (copy === null && !(mayBeLeft && (opens || labs.due))) {
    const { text, fixes } = look.kind === 'none' ? { text: '', fixes: [] } : installEarlier(ctx, config, flags, look.form)
    const earlier = fixes.length === 0 ? '' : ` The version before can open the database as it is. ${text}`
    const none = `There is no copy of an older database to go back to, so Kovo changed nothing.${earlier}`
    throw new CliError([none, ...labs.stay.map(lab => heldText(ctx, lab, again))].join(' '))
  }
  await refuseWhileScanning(ctx, config, flags, { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo', say })
  if (opens) {
    const busy = await whyNotNow(ctx, config, async () => ({ kind: 'none' }))
    if (busy !== null) {
      throw new CliError(`Kovo changed nothing: going back ends ${machineHere(ctx)}, and ${busy}.`, {
        hint: 'When that is over, go back again.',
      })
    }
  }
  const files = opens ? await filesText(ctx, home) : ''
  if (copy === null) {
    say('[kovo] Stopping the Kovo server ...')
    await stopServer(ctx, config)
    noServerNow(home)
    return leaveToEarlier(ctx, config, flags, emit, { form: look.form, kept: null, opens, files })
  }

  const lost = `This puts Kovo's database back as it was on ${minute(copy.madeAt)}, before the update. What was done in Kovo since ` +
    `then is lost to the older version: scans, findings, accounts, settings and model keys.${files}`
  if (!flags.yes) {
    const same = [...(flags.force ? ['--force'] : []), ...(flags.dir ? ['--dir', flags.dir] : [])]
    const yes = kovoCommand(['upgrade', '--back', '--yes', ...same], ctx)
    if (emit !== null || !inTerminal(overrides)) {
      throw new CliError(`${lost} Kovo has changed nothing yet: it goes back only after a yes.`, {
        status: 'needs_human',
        hint: `Only after a yes: ${yes}`,
        remediation: [{ code: 'next_step', message: 'Only after the user said yes', command: yes }],
      })
    }
    if ((await confirm(overrides.ask ?? ask, `${lost} Go back?`, 'no')) !== 'yes') {
      ctx.out('Kovo changed nothing.')
      return 0
    }
  }

  say('[kovo] Stopping the Kovo server ...')
  await stopServer(ctx, config)
  const back = await onDatabase(ctx, config, 'back')
  if (back.kind !== 'back') {
    const why = back.kind === 'failed' ? back.reason : 'The copy is gone.'
    throw new CliError(`Kovo did not go back: ${redactText(why, { max: Number.POSITIVE_INFINITY })} The server is stopped.`, {
      hint: 'To start this version again, run `kovo up`.',
    })
  }
  noServerNow(home)
  return leaveToEarlier(ctx, config, flags, emit, { form: back.form, kept: back.kept, opens, files })
}

/** The next start is a new server's for this database, whichever it is. @param {string} home */
const noServerNow = home => writeState(home, { server: null, refusal: null, formerServers: { ...formerServers(home), from: null } })

/**
 * What the user's own containers wrote into Kovo's sandbox where the older Kovo sees this computer's folders; '' when there is nothing.
 * @param {object} ctx @param {string} home
 */
async function filesText(ctx, home) {
  const users = await usersFilesInMachine(ctx, home)
  if (users.kind === 'failed')
    throw new CliError(`Kovo changed nothing: it could not look for files of yours in ${machineHere(ctx)} (${redactText(users.reason)}).`)
  if (users.paths.length === 0) return ''
  return ` These files stay in Kovo's sandbox, where the version before does not see them: ${users.paths.join(', ')}. A container of ` +
    'yours starts there with the folder on Windows instead. They are back at their place after the next update.'
}

/** @param {object} ctx @param {import('./lab-stop.mjs').LabNotLetGo} lab @param {string} again the command of the way back */
function heldText(ctx, { project, repo, why }, again) {
  const lab = `The lab of ${repo ?? project}`
  const rests = 'Its data stays, and the version before cannot start it.'
  if (why.kind === 'failed') {
    const reason = redactText(why.reason).replace(/\.$/, '')
    return `${lab} is not ready for the version before: ${reason}. ${rests} To make it ready, run \`${again}\`.`
  }
  const boot = kovoCommand(['lab', 'boot', ...(repo === null ? [] : ['--repo', repo]), '--json'], ctx)
  return `${lab} stays off, because Kovo cannot tell that the folder at its path is still the lab's. ${rests} This version starts it ` +
    `again, once the user has said whose folder that is: \`${boot}\`${repo === null ? ' in the folder of its app' : ''}.`
}

/**
 * The command that removes the newer database for good. The version before has no command for it, so it is one of Docker's, in the
 * container of the server. @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {string} kept
 */
async function removeCommand(ctx, config, kept) {
  const runtime = await stackRuntime(ctx, config)
  const host = 'dockerHost' in runtime ? runtime.dockerHost : null
  const isNamed = host === null || runtime.dockerArgv([]).includes(host)
  const words = ['exec', `${config.project}-${SERVER}-1`, 'rm', `${DATA}/${kept}`]
  const [program, ...args] = runtime.dockerArgv([...(isNamed ? [] : ['--host', host]), ...words])
  return printedCommand(program, args, ctx)
}

async function stopServer(ctx, config) {
  const stopped = await compose(ctx, config, ['stop', SERVER])
  if (stopped.code !== 0) throw dockerFailure('`docker compose stop`', stopped)
}

/**
 * The last part of the way back, with the database in its earlier form and the server stopped: the sandbox, and what is left to do.
 * @param {{ form: number, kept: string | null, opens: boolean, files: string }} at `kept`: the newer database, where this call put it
 *   aside; `files`: {@link filesText}
 */
async function leaveToEarlier(ctx, config, flags, emit, { form, kept, opens, files }) {
  const database = ["Kovo's database is as it was before the update, and the server is stopped."]
  if (kept !== null) {
    database.push(`The newer database stays beside it as ${kept}, in Kovo's data. When you are sure that you do not need it any more, ` +
      `this removes it for good, while Kovo runs: \`${await removeCommand(ctx, config, kept)}\`.`)
  }
  const again = backCommand(ctx, flags)
  const left = await leaveSandbox(ctx, config, opens)
  if (left.kind === 'failed') {
    const todo = 'Go back once more before you install the version before'
    const what = opens ? `${machineHere(ctx)} is` : 'the labs are'
    throw new CliError(`${database.join(' ')} But ${what} not ready for the version before: ${left.reason}. ${todo}.`, {
      hint: again,
      remediation: [{ code: 'next_step', message: todo, command: again }],
    })
  }
  const { text, fixes } = installEarlier(ctx, config, flags, form)
  const message = [
    ...database,
    ...(opens ? [`${capital(machineHere(ctx))} is off, and set as the version before needs it.`] : []),
    ...(files === '' ? [] : [files.trim()]),
    ...left.held.map(lab => heldText(ctx, lab, again)),
    text,
    kept === null ? 'Do not start this version before that.' : 'This version would update the database again, so do not start it before that.',
  ].join(' ')
  if (emit !== null) return emit('ok', message, { kind: 'back', form, kept }, fixes)
  ctx.out(message)
  return 0
}
