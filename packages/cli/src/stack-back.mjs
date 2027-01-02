// The way back from an update (`kovo upgrade --back`), and what every start of a new server says about it.
//
// The server saves a copy of its database before it changes the database to a new form (`PRAGMA user_version`), and only it knows
// the forms: `src/server/storage/store-before-migration.ts`, which this file runs in a container of its image. Which Kovo ran before, and
// whether this update changed the database, is in the records of `server-worked.mjs`. Each answer asks them and the database anew.
//
// On Windows an older Kovo needs more than its database: it reads its files through the drives, which this one has turned off in Kovo's
// WSL distro (`runtime/windows-folders.mjs`). So the way back ends with that. Cut off before the database is back, this version works as
// before; after it, this version still does (it updates the database again), and `--back` once more does what is left: `halfBack` in the
// state is the form of a database that is back while the rest is not, so that no call takes the copy of an earlier update for its own.
//
// What comes after the database is the same at every try ({@link leaveToEarlier}), so `halfBack` is there before the database is, and goes
// only once the answer is out. An update that left the database alone keeps its own record in `servers` until then, and one whose database
// was put back does not: so each try knows whether one was ({@link isLeftAlone}). The database that comes back may find no key for an AI
// model: then the key is to be given again (`model-key-after-back.mjs`).
//
// On every system the older Kovo does not know how this one holds a lab that rests (`lab-stop.mjs`), so the way back ends that before the
// machine goes off. Only a lab whose folder may be another one by now stays held. The question before the way back names it, with the
// command that settles it while this version still runs ({@link labsToSettle}), and so does the answer after it. Until the server of this
// version has worked once, the labs without a start record are still the older Kovo's: what this one took from them they have back as soon
// as a start fails ({@link orLabsAsBefore}), and after a command that was cut off with `--back`. They are held before the server starts,
// and not only once it works: on the way there Docker or its machine can restart, and a lab that runs behind a link has to stop at once.
import { resolve } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { refuseWhileScanning, UncheckedScansError } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import { earlierKovo, isBeforeInstaller } from './install-behind.mjs'
import { checkHealth, resolveHome } from './rpc.mjs'
import { olderNeedsFolders, usersFilesInMachine } from './runtime/index.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { labEngine } from './lab-engine.mjs'
import { keepHeldInUpdate, labsHeldInUpdate } from './lab-folders.mjs'
import { giveLabsBack } from './lab-stop.mjs'
import { whyOldOff } from './nested-labs.mjs'
import { labsInTheWay, leaveSandbox, whyNotNow } from './sandbox-folders.mjs'
import { databaseWork, refusalBefore, RefusedError, stopFailedServer } from './server-refusal.mjs'
import { healthyServer } from './server-pin.mjs'
import { isUnproven, isUpdateOpen, serversOf, withoutOwn, withStartOf } from './server-worked.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { ask, confirm } from './setup-host.mjs'
import { withJsonFlag } from './setup-state.mjs'
import { keyQuestion, leaveKeyToEarlier } from './model-key-after-back.mjs'
import { compose, dockerFailure, requireStack, resolveStackConfig, stackRuntime } from './stack-engine.mjs'
import { SERVICES, renderPinFile, stackPaths, writeAtomic, writeState } from './stack-files.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { kovoCommand, printedCommand } from './user-command.mjs'
import { INSTALL_DIR, KOVO_IMAGE_REPOSITORY } from './version.mjs'
import { assertNever, capital, CliError, isQuestion, readState, StillRunning } from './util.mjs'

/** The server's name in the Compose file; Compose knows its image. */
const [SERVER] = SERVICES
const PROGRAM = 'src/server/storage/store-before-migration.ts'
/** Where the server has its data volume, in the Compose file. */
const DATA = '/data'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {ReturnType<typeof resolveStackConfig>} StackConfig
 * @typedef {import('./server-worked.mjs').Copy} Copy
 * @typedef {import('./server-worked.mjs').Servers} Servers
 * @typedef {{ kind: 'failed', reason: string }} Failed
 * @typedef {{ kind: 'none' }
 *   | import('./server-worked.mjs').Database} Look
 * @typedef {import('./server-worked.mjs').ModelKeys} ModelKeys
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
    const said = JSON.parse(String(res.stdout).trim().split('\n').at(-1) ?? '')
    // The image of an earlier Kovo has no word about an older copy.
    return said.kind === 'database' ? { ...said, older: said.older ?? null } : said
  } catch {
    return { kind: 'failed', reason: "Kovo's look at its database gave no answer." }
  }
}

/**
 * The state with the server that runs. A release from before the installer writes down its tag only, and leaves what is there about a
 * server as it was: nothing, or null after a way back.
 * @param {Record<string, any>} state @returns {Record<string, any>}
 */
const withFirstServer = state => (!state.server && isBeforeInstaller(state.tag ?? '')
  ? { ...state, server: { pinned: { kind: 'release', tag: state.tag } } }
  : state)

/**
 * Before the server of another version starts: refuse one that would not open the database, or has no room for the copy, while the
 * server from before is still untouched; and remember that one. The pin file names the new image already, and the state does not yet.
 * @param {object} ctx @param {StackConfig} config @param {(line: string) => void} say
 */
export async function beforeNewServer(ctx, config, say) {
  const { home } = config
  const before = withFirstServer(readState(home))
  if (before.tag === undefined) return
  const healthy = await healthyServer(ctx, config)
  const isHere = isDeepStrictEqual(before.server?.pinned, config.pin)
  if (isHere) {
    // Nobody had waited for it.
    if (isUnproven(before) && healthy(config.pin)) newServerWorks(config)
    const { own } = serversHere(config, { kind: 'none' })
    // Another version was tried since, and Docker never started it: its record goes. And the user can have put back another database by
    // hand since a start that failed.
    const isLast = !before.servers?.length || isDeepStrictEqual(before.servers.at(-1).pin, config.pin)
    if (isLast && !isOpenIn({ own })) return
  }
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') say(`[kovo] Kovo could not look at its database before the update: ${look.reason}`)
  // One that was here already says itself why it does not start.
  if (!isHere && look.kind === 'database' && look.refusal !== null) {
    if (before.kovoImage && before.workerImage) writeAtomic(stackPaths(home).pin, renderPinFile(before))
    throw new CliError(look.refusal, { hint: 'Kovo changed nothing, and the server from before was left as it was.' })
  }
  // The server of this version makes a new database, so there is nothing to take back.
  if (look.kind === 'none') return void writeState(home, { worked: null, halfBack: null })
  const servers = withStartOf(before, config.pin, { look: look.kind === 'failed' ? null : look, healthy })
  // `worked`: also when it had worked before another version ran. `formerServers`: an older Kovo that comes back takes no update for open.
  const formerServers = { byForm: {}, ...before.formerServers, from: null }
  writeState(home, { worked: null, halfBack: null, servers, formerServers })
}

/**
 * That the last start of the server failed for a reason that it named, for `kovo status`; null when it did not.
 * @param {string} home @param {string} command what goes on with it @returns {string | null}
 */
export function refusedStart(home, command) {
  const refusal = refusalBefore(home)
  if (refusal === null) return null
  const what = !isUnproven(readState(home))
    ? 'Kovo is not running: its server did not start.'
    : 'An update of Kovo is not finished: its new server did not start.'
  const before = versionBefore(home)
  return `${what} ${refusal} Once this is solved, \`${command}\` goes on.${before === null ? '' : ` ${before.text}`}`
}

/**
 * How to use the version before again, when the last start ended an update with a refusal and left the database alone; else null.
 * @param {string} home @returns {VersionBefore | null}
 */
export function versionBefore(home) {
  const state = readState(home)
  return refusalBefore(home) !== null && isUnproven(state) ? state.versionBefore ?? null : null
}

/**
 * What there is to say of an update whose server is not healthy, for `kovo status`: why it did not start, that it is still at work on
 * the database, or that it is stopped, as far as Docker says. Null when no update is under way. It starts no Docker.
 * @param {object} ctx @param {string} home @param {string} command what goes on with it @returns {Promise<string | null>}
 */
export async function unfinishedStart(ctx, home, command) {
  const refused = refusedStart(home, command)
  if (refused !== null || !isUnproven(readState(home))) return refused
  const what = 'An update of Kovo is not finished:'
  const work = await workSeen(ctx, home)
  switch (work.kind) {
    case 'at_work':
      return `${what} ${work.how}. \`${command}\` goes on waiting for it.`
    case 'stopped':
      return `${what} its new server is stopped, so nothing changes Kovo's database now. \`${command}\` starts it again.`
    case 'tries_again':
    case 'not_at_work':
      return `${what} its new server is not healthy. \`${command}\` goes on with it.`
    case 'unknown':
      // As right after a power cut, while Docker is off.
      return `${what} \`${command}\` goes on with it.`
    default:
      return assertNever(work, 'work on the database')
  }
}

/** {@link databaseWork} for a command that only looks. @returns {ReturnType<typeof databaseWork>} */
async function workSeen(ctx, home) {
  try {
    if (await ownDockerOff(ctx, home)) return { kind: 'unknown' }
    return await databaseWork(ctx, resolveStackConfig(ctx, home))
  } catch (error) {
    if (!(error instanceof CliError) || isQuestion(error)) throw error
    return { kind: 'unknown' }
  }
}

/** The server of this version is healthy, and the labs are this version's. @param {StackConfig} config */
export function newServerWorks({ home, pin }) {
  if (isDeepStrictEqual(readState(home).worked, pin)) return
  keepHeldInUpdate(home)
  writeState(home, { worked: pin })
}

/**
 * Start the server, and when that fails, for whatever reason, give the labs back what this version took from them while its server had
 * never worked. @template T @param {object} ctx @param {{ dir?: string }} flags @param {() => Promise<T>} start @returns {Promise<T>}
 */
export async function orLabsAsBefore(ctx, flags, start) {
  try {
    return await start()
  } catch (error) {
    // That failure is what the user has to know. What Docker does not give back now is still on record for the next try and for `--back`.
    await labsAsBefore(ctx, flags).catch(() => {})
    // Only now, as a lab can be in the way of the version before. When Docker fails here, the refusal is still what the user has to know.
    throw error instanceof RefusedError ? await orVersionBefore(ctx, flags, error).catch(() => error) : error
  }
}

/** @param {object} ctx @param {{ dir?: string, json?: boolean }} flags @param {RefusedError} error @returns {Promise<CliError>} */
async function orVersionBefore(ctx, flags, error) {
  const { config, isStopped } = error
  if (!isOpenIn(serversHere(config, { kind: 'none' }))) return error
  const before = await findVersionBefore(ctx, config, flags, await onDatabase(ctx, config, 'look'), isStopped)
  if (before === null) return error
  writeState(config.home, { versionBefore: before })
  return new CliError(`${error.message} ${error.hint} ${before.text}`, { remediation: nextSteps(before.fixes, flags) })
}

/**
 * {@link versionBefore} after a refusal. Its line comes at once when nothing else is to be done first: `--back` would change nothing and
 * name that same line. Null when an earlier start of this update has changed the database, or no other version opens it, also for lack of
 * room.
 * @typedef {{ text: string, fixes: { text: string, command: string }[] }} VersionBefore
 * @param {object} ctx @param {StackConfig} config @param {{ dir?: string }} flags @param {Look | Failed} look @param {boolean} isStopped
 * @returns {Promise<VersionBefore | null>}
 */
async function findVersionBefore(ctx, config, flags, look, isStopped) {
  if (look.kind === 'database' && look.logFits === false) return null
  const servers = serversHere(config, look)
  const { kind } = wayBack(config, servers, look)
  const form = look.kind === 'database' ? look.form : servers.own?.form ?? null
  if ((kind !== 'as_it_is' && kind !== 'unknown') || isThisOne(config, servers, form)) return null
  const labs = await labsOfThisOne(ctx, config, servers, form, false)
  const isFree = labs.kind === 'read' && !labs.due && unseenLab(labs) === undefined
  const back = backCommand(ctx, flags)
  const { text, fixes } = isStopped && isFree && !(await needsFolders(ctx, config, servers, form))
    ? await installBefore(ctx, config, flags, servers, form)
    : { text: `For that, run \`${back}\`.`, fixes: [{ text: 'Take the update back', command: back }] }
  const can = 'Until that is solved, you can use the version before again'
  const said = kind === 'as_it_is'
    ? `${can} with nothing lost, because the update did not change Kovo's database. ${text}`
    : `${can}. ${text} ${GO_ON}`
  const held = isFree ? labs.stay.map(lab => heldText(ctx, config.home, lab, back)) : []
  return { text: [said, ...held].join(' '), fixes }
}

/** @param {{ text: string, command: string }[]} fixes @param {{ json?: boolean }} flags */
const nextSteps = (fixes, flags) => fixes.map(({ text, command }) =>
  ({ code: 'next_step', message: text, command: flags.json ? withJsonFlag(command) : command }))

/** @param {object} ctx @param {{ dir?: string }} flags */
async function labsAsBefore(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  if (labsHeldInUpdate(home).length > 0) await giveLabsBack(labEngine(ctx, home, resolveStackConfig(ctx, home, flags)), home)
}

/** @param {StackConfig} config @param {Look | Failed} look */
const serversHere = (config, look) => serversOf(readState(config.home), look, config.pin)

/** Is an update of this version under way that nobody knows to have worked? @param {Pick<Servers, 'own'>} servers */
const isOpenIn = ({ own }) => own !== null && own.known !== 'worked'

/**
 * Is the database of this update back, and the rest not? Any server that was started since then ends that. A call that was cut off right
 * after the database was back has left the server of this version on record.
 * @param {StackConfig} config @param {Look | Failed} look
 */
function isHalfBack({ home, pin }, look) {
  const { server, halfBack, tag } = readState(home)
  return look.kind === 'database' && halfBack === look.form && (server === null || tag === pin.tag)
}

/** With the way back begun: did this update leave the database alone, so that none was put back? @param {StackConfig} config */
const isLeftAlone = ({ home, pin }) => isDeepStrictEqual(readState(home).servers?.at(-1)?.pin, pin)

const NOT_SEEN = 'Kovo could not see whether this update changed its database'
/**
 * What gets the database back from here: `--back` itself and every place that names a way back go by this.
 * @typedef {{ kind: 'copy', copy: Copy, older: Copy | null } | { kind: 'as_it_is', older: Copy | null }
 *   | { kind: 'either', copy: Copy, older: Copy | null } | { kind: 'no_copy', damaged: Copy | null, older: Copy | null }
 *   | { kind: 'unseen', damaged: Copy, older: Copy | null } | { kind: 'unknown' }} WayBack
 *   `copy`: this update changed the database, and the version before needs the copy from right before that; `as_it_is`: it did not, so the
 *   version before opens the database as it is; `either`: nothing tells, or no failed update of this version is under way; `no_copy`: the
 *   version before cannot open the database, and there is no copy for it, or only a damaged one; `unseen`: nothing tells whether this
 *   update changed the database, and the copy that could be its own is damaged; `unknown`: nobody saw the database. `older`: a copy that
 *   an update before this one left. To put it in place would take back both, with all that was done between them
 * @param {StackConfig} config @param {Servers} servers @param {Look | Failed} look @returns {WayBack}
 */
function wayBack(config, { own }, look) {
  if (look.kind !== 'database') return { kind: 'unknown' }
  const { form, copy, older } = look
  // The copy of this update is in its place already, so one that is there is from an update before it.
  if (isHalfBack(config, look)) return { kind: 'as_it_is', older: copy }
  const before = own?.form ?? null
  // After an update that worked, whoever goes back is told what is lost, and which version needs no copy.
  if (isReadable(copy) && (before === null || !isOpenIn({ own }))) return { kind: 'either', copy, older }
  if (own !== null && before === null && copy !== null) return { kind: 'unseen', damaged: copy, older }
  // A server changes the database to its own form only. Another one was put back by hand.
  const isOther = own !== null && own.reads !== null && own.reads !== form
  if (before === null || form <= before || isOther) return { kind: 'as_it_is', older: copy }
  if (copy?.form !== before) return { kind: 'no_copy', damaged: null, older: copy }
  return isReadable(copy) ? { kind: 'copy', copy, older } : { kind: 'no_copy', damaged: copy, older }
}

/**
 * {@link wayBack} for who asks for it: when no other version opens the database as it is, the only way goes by the copy.
 * @param {StackConfig} config @param {Servers} servers @param {Look | Failed} look @returns {WayBack}
 */
function wayAsked(config, servers, look) {
  const way = wayBack(config, servers, look)
  if (look.kind !== 'database' || way.kind !== 'as_it_is' || servers.own === null) return way
  return isReadable(way.older) && isThisOne(config, servers, look.form) ? { kind: 'either', copy: way.older, older: look.older } : way
}

/** @param {Copy | null} copy @returns {copy is Copy} */
const isReadable = copy => copy !== null && copy.since !== 'unknown'

/** Is this the Kovo to go back to for this form? @param {StackConfig} config @param {Servers} servers */
const isThisOne = (config, servers, form) => isDeepStrictEqual(servers.opens(form), config.pin)

/**
 * The copy from before the version to go back to, as a sentence; '' when there is none to name, or that version is known to have worked. Each
 * `--back` goes one update back, and asks before it puts a copy in place.
 * @param {object} ctx @param {Servers} servers @param {number | null} form the one of the version to go back to
 * @param {Copy | null} older @param {string} how the command, and how often
 */
function furtherBack(ctx, servers, form, older, how) {
  const to = servers.at(form)
  const pin = older ? servers.opens(older.form) : undefined
  if (!isReadable(older) || pin === undefined || older.since === 'work') return ''
  if (to.kind !== 'nobody' && to.first.known === 'worked') return ''
  const name = to.kind === 'nobody' ? 'that version' : earlierKovo(ctx, to.first.pin).name
  return ` Only if ${name} does not work either, run ${how}: it asks first, then it puts back the copy of ${minute(older.madeAt)}, from ` +
    `before the update from ${earlierKovo(ctx, pin).name}. What was done in Kovo since then is lost to that version.`
}

/** @param {Extract<WayBack, { kind: 'unseen' }>} way */
const notSeen = ({ damaged }) => `${NOT_SEEN}, and the copy of ${minute(damaged.madeAt)} is damaged`
const GO_ON = 'If that version cannot open the database, go on with this one: nothing is lost with that.'

const NO_OTHER = 'Kovo knows no other version that ran here and can open the database as it is'

/** Can the Kovo to go back to read its files only once its machine is as it was then? */
const needsFolders = async (ctx, config, servers, form) =>
  !isThisOne(config, servers, form) && olderNeedsFolders(ctx, (await stackRuntime(ctx, config)).engine)

/** The labs that the Kovo to go back to cannot start; none when that is this one. @returns {ReturnType<typeof labsInTheWay>} */
const labsOfThisOne = async (ctx, config, servers, form, opens) =>
  (isThisOne(config, servers, form) ? { kind: 'read', due: false, stay: [] } : labsInTheWay(ctx, config, opens))

/** A lab that stays only because Docker did not show it: `--back` can still make it ready. @param {{ stay: any[] }} labs */
const unseenLab = ({ stay }) => stay.find(({ why }) => why.kind === 'failed')

/** Is there an update to take back that left the database in this form: known, not healthy yet, or taken back but for the sandbox? */
const isUpdated = ({ home }, { own, opens }, form) =>
  labsHeldInUpdate(home).length > 0 || own !== null || opens(form) !== undefined || readState(home).server === null

/**
 * How to get the Kovo of this server, as a sentence and its commands.
 * @param {object} ctx @param {StackConfig} config @param {{ dir?: string }} flags
 * @param {ServerPin | undefined} pin undefined: nobody knows which one it was
 * @returns {Promise<{ text: string, fixes: { text: string, command: string }[] }>}
 */
async function installEarlier(ctx, config, flags, pin) {
  const start = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  if (pin !== undefined && isDeepStrictEqual(pin, config.pin)) {
    const { name } = earlierKovo(ctx, pin)
    return { text: `This is ${name}, which fits: start it with \`${start}\`.`, fixes: [{ text: 'Start Kovo', command: start }] }
  }
  const earlier = earlierKovo(ctx, pin)
  if (earlier.kind === 'unnamed') return howToFind(ctx, config, `Install the version you had before, then run \`${start}\`.`)
  const { kind, name } = earlier
  const command = kind === 'installs' ? earlier.command : `${earlier.command}${start.slice('kovo up'.length)}`
  const then = kind === 'installs' ? `, then \`${start}\`.` : ', which starts it too.'
  // `kovo uninstall` takes the CLI and the server of one home: of another one, this server would run on.
  const isOfHome = resolve(ctx.installDir ?? INSTALL_DIR) === resolve(config.home, 'cli')
  const removes = isOfHome
    ? ` Once ${name} works, \`kovo uninstall\` removes this one and keeps the data. That stops the server, so run the line of ${name} ` +
      'once more after it.'
    : ''
  const stays = kind === 'runs_beside'
    ? ` This newer Kovo stays installed, and its next start would update Kovo and its database again.${removes}`
    : ''
  if (pin === undefined) {
    return howToFind(ctx, config, `Put the number of the version you had before in place of <version>, and run \`${command}\`${then}${stays}`)
  }
  const fixes = [{ text: `Install ${name}`, command }, ...(kind === 'installs' ? [{ text: 'Then start it', command: start }] : [])]
  return { text: `To install ${name}, run \`${command}\`${then}${stays}`, fixes }
}

/** {@link installEarlier} when nobody knows which version it was. @param {object} ctx @param {StackConfig} config @param {string} then */
async function howToFind(ctx, config, then) {
  const images = await dockerLine(ctx, config, ['image', 'ls', KOVO_IMAGE_REPOSITORY])
  return {
    text: `Kovo does not know which version that was: \`${images}\` lists those that are still there. ${then}`,
    fixes: [{ text: 'See which versions of Kovo ran here', command: images }],
  }
}

/** {@link installEarlier} for the version to go back to with this form, and for another one that may open the database too. */
async function installBefore(ctx, config, flags, servers, form) {
  const to = servers.at(form)
  const { text, fixes } = await installEarlier(ctx, config, flags, to.kind === 'nobody' ? undefined : to.first.pin)
  const other = to.kind === 'nobody' ? null : to.kind === 'sure' ? to.last : to.instead
  if (other === null) return { text, fixes }
  const [first, second] = [to.first, other].map(({ pin }) => capital(earlierKovo(ctx, pin).name))
  const unknown = other.reads === null
    ? 'could not see whether it opens the database. If it does:'
    : 'did not see whether it worked. If it did:'
  const when = to.kind === 'sure'
    ? `${second} was started after that one, and Kovo ${unknown}`
    : `Kovo could not see whether ${first} or ${second} had the database last. If that version cannot open it:`
  return { text: `${text} ${when} ${(await installEarlier(ctx, config, flags, other.pin)).text} Nothing is lost with either.`, fixes }
}

/**
 * The error of a server that did not become healthy. After an update it says what gets the user back, and only once the server is
 * stopped: what the database is like then, it stays. One that is still changing the database, in its first try, stays on, and no way back
 * is named.
 * @param {object} ctx @param {StackConfig} config @param {'up' | 'upgrade'} command that waited
 * @param {{ dir?: string, json?: boolean }} flags its own @param {string} failure a clause without its period
 * @param {string} inspect where to look for the cause @returns {Promise<CliError>}
 */
export async function unhealthyError(ctx, config, command, flags, failure, inspect) {
  const work = await databaseWork(ctx, config)
  if (work.kind === 'at_work') {
    const text = `The update of Kovo takes longer: ${work.how}. ` +
      'Nothing has failed, and Kovo did not stop it. Run the same command again: it goes on waiting.'
    return new StillRunning(text, sameCommand(ctx, command, flags))
  }
  // Before the labs are looked at, so that the answer names none that is as it was.
  await giveLabsBack(labEngine(ctx, config.home, config), config.home)
  if (!isOpenIn(serversHere(config, { kind: 'none' }))) return new CliError(`${failure}.`, { hint: inspect })
  const back = backCommand(ctx, flags)
  // With a hint, `kovo up --json` would have that in place of the commands.
  const named = (/** @type {string} */ message, /** @type {{ code: string, message: string, command: string }[]} */ remediation,
    /** @type {string[]} */ rest = []) => new CliError([message, inspect, ...rest].join(' '), { remediation })
  const next = (/** @type {string} */ message, /** @type {string} */ command) =>
    ({ code: 'next_step', message, command: flags.json ? withJsonFlag(command) : command })
  // Who cannot read its log cannot know that it is not in the middle of a long change.
  const stop = work.kind === 'unknown'
    ? { kind: 'failed', reason: 'Docker did not say whether it is at work on the database' }
    : await stopFailedServer(ctx, config)
  const isStopped = stop.kind !== 'failed'
  const server = isStopped
    ? 'Kovo stopped the new server, so nothing changes its database now; the same command starts it again.'
    : `The new server was not stopped (${stop.reason}), so it may still change Kovo's database.`
  const takeBack = (/** @type {string} */ why, further = '') => {
    const text = `${why}To go back, run \`${back}\`${isStopped ? '' : ', which stops it first'}.${further}`
    return named(`${failure}. ${server} ${text}`, [next('Take the update back', back)])
  }
  const look = await onDatabase(ctx, config, 'look')
  const servers = serversHere(config, look)
  // What is seen now is for a later update too.
  writeState(config.home, { servers: servers.runs })
  const way = wayBack(config, servers, look)
  const isRefused = look.kind === 'database' && look.refusal !== null
  if (way.kind === 'copy' && (way.copy.since === 'work' || way.copy.since === 'served') && !(isStopped && isRefused)) {
    const isOver = way.copy.since === 'work'
    // A start that fails later is no failed update.
    if (isOver) writeState(config.home, { servers: [...servers.runs.slice(0, -1), { ...servers.own, known: 'worked' }] })
    const again = sameCommand(ctx, command, flags)
    const text = `This version ${isOver ? 'has' : 'may have'} worked since its update, and going on with it loses nothing: once the ` +
      `cause is solved, run \`${again}\`. \`${back}\` asks first, then it puts back the copy of ${minute(way.copy.madeAt)}, from before that ` +
      'update: what was done in Kovo since then is lost to the version before.'
    return named(`${failure}. ${server} ${text}`, [next('Start it again', again)])
  }
  // What is seen now may not last. Only an older copy is known to be the wrong one whatever the server does.
  if (!isStopped && (way.kind === 'copy' || (way.kind === 'as_it_is' && way.older === null))) return takeBack('')
  if (isStopped && isRefused) {
    const before = await findVersionBefore(ctx, config, flags, look, isStopped)
    writeState(config.home, { refusal: look.refusal, versionBefore: before })
    const said = `${failure}. ${server} ${look.refusal}${before === null ? '' : ` ${before.text}`}`
    return before === null ? new CliError(said, { hint: inspect }) : named(said, nextSteps(before.fixes, flags))
  }
  const twice = `\`${back}\` twice. The second time`
  if (way.kind === 'copy') {
    const further = furtherBack(ctx, servers, way.copy.form, way.older, twice)
    const keeps = further === '' ? '' : ` Nothing from before this update is lost with that.${further}`
    return takeBack("The update changed Kovo's database, so the version before cannot open it as it is. ", keeps)
  }
  if (way.kind === 'no_copy') return new CliError(`${failure}. ${server} ${noCopy(way)}`, { hint: inspect })
  if (look.kind !== 'database') {
    // `--back` looks once more, and asks before anything is lost.
    const { text } = await installBefore(ctx, config, flags, servers, servers.own.form)
    return takeBack('Kovo could not see how its database is. ', ` If that cannot see it either, nothing is lost with this: ${text}`)
  }

  const { form } = look
  const isItself = isThisOne(config, servers, form)
  const notYet = isStopped ? "did not change Kovo's database" : "has not changed Kovo's database so far"
  const unchanged = `${servers.hadBefore(form) ? 'This start' : 'The update'} ${notYet}`
  const seen = way.kind === 'either' ? NOT_SEEN : way.kind === 'unseen' ? notSeen(way) : unchanged
  if (await needsFolders(ctx, config, servers, form)) {
    return takeBack(`${seen}, but ${machineHere(ctx)} has to be made ready for the version before. `)
  }
  const labs = await labsOfThisOne(ctx, config, servers, form, false)
  const unseen = labs.kind === 'failed' ? labs : unseenLab(labs)?.why
  if (labs.kind === 'failed' || labs.due || unseen !== undefined) {
    const but = unseen !== undefined
      ? `Kovo could not check whether the version before can start the labs: ${redactText(unseen.reason).replace(/\.$/, '')}`
      : 'the version before cannot start the labs that this one stopped'
    return takeBack(`${seen}, but ${but}. `)
  }
  const { text, fixes } = await installBefore(ctx, config, flags, servers, form)
  const further = way.kind === 'as_it_is' ? furtherBack(ctx, servers, form, way.older, isItself ? `\`${back}\`` : twice) : ''
  const held = labs.stay.map(lab => heldText(ctx, config.home, lab, back))
  const remediation = fixes.map(fix => next(fix.text, fix.command))
  const enough = labs.stay.length === 0 ? 'going back needs no more than the version before' : 'the version before can open it as it is'
  const which = isItself ? `, and ${NO_OTHER}` : `, so ${enough}`
  const so = way.kind === 'as_it_is' && isStopped ? which : ''
  const lost = way.kind === 'either'
    ? ` It asks first, then it puts back the copy of ${minute(way.copy.madeAt)}, and what was done in Kovo since then is lost.`
    : ''
  const orBack = so === '' ? [`If that version cannot open the database, run \`${back}\` with this one first.${lost}`] : []
  const ifNot = way.kind === 'unseen' ? [GO_ON] : orBack
  const message = [`${failure}.`, server, `${seen}${so}.`, `${text}${further}`, ...ifNot].join(' ')
  // The labs come last: a long message is cut at its end.
  return named(message, remediation, held)
}

/** The command that runs now, once more. @param {object} ctx @param {string} command @param {Record<string, any>} flags as typed */
const sameCommand = (ctx, command, flags) => kovoCommand([command, ...Object.entries(flags).flatMap(([flag, value]) =>
  (value === undefined || value === false ? [] : [`--${flag}`, ...(value === true ? [] : [String(value)])]))], ctx)

/** @param {object} ctx @param {{ dir?: string }} flags */
const backCommand = (ctx, flags) => kovoCommand(['upgrade', '--back', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)

/** @param {Extract<WayBack, { kind: 'no_copy' }>} way */
function noCopy({ damaged, older }) {
  const copy = damaged !== null
    ? `the copy of ${minute(damaged.madeAt)}, from before the update, is damaged`
    : `there is no copy ${older === null ? 'from before the update' : 'for that version'}`
  const other = older === null ? '' : ` The copy of ${minute(older.madeAt)} is for a version before that one.`
  return `The update changed Kovo's database, so the version before cannot open it, and ${copy}. ` +
    `Nothing in the database is lost: go on with this version, or with a newer one.${other}`
}

/** @param {number} at milliseconds since 1970 */
const minute = at => `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

/**
 * `kovo upgrade --back`: put the copy from before the last update that changed the database in its place.
 * @param {object} ctx @param {{ dir?: string, url?: string, force?: boolean, yes?: boolean, json?: boolean }} flags
 * @param {import('./stack.mjs').Emit | null} emit with `--json` @param {{ interactive?: boolean, ask?: typeof ask }} [overrides] for tests
 * @param {Did} [did] so far @returns {Promise<number>}
 */
export async function cmdBack(ctx, flags, emit, overrides = {}, did = 'changed nothing') {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const say = emit === null ? ctx.err : () => {}
  const untouched = await serverUntouched(ctx, config)
  if (untouched !== null) return leaveUntouched(ctx, config, flags, emit, untouched)
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') throw new CliError(did === STOPPED_LATE ? `${look.reason} Kovo ${did}.` : look.reason)
  const isHalf = isHalfBack(config, look)
  // That call came to this step next.
  if (isHalf && readState(home).server !== null) noServerNow(config, look.form, look.form)
  const servers = serversHere(config, look)
  const way = wayAsked(config, servers, look)
  if (way.kind === 'no_copy') throw new CliError(`Kovo ${did}. ${noCopy(way)}`)
  const copy = way.kind === 'copy' || way.kind === 'either' ? way.copy : null
  const full = look.kind === 'database' && look.logFits === false
    ? "No version of Kovo opens the database before its disk has room: finished work is still in the database's log."
    : ''
  const older = way.kind === 'unknown' ? null : way.older
  const opens = look.kind === 'database' && (await needsFolders(ctx, config, servers, (copy ?? look).form))
  const again = backCommand(ctx, flags)
  const mayBeLeft = copy === null && look.kind === 'database' && isUpdated(config, servers, look.form)
  const asks = !flags.yes && (copy !== null || mayBeLeft)
  const labs = look.kind === 'database' && (asks || (mayBeLeft && !opens))
    ? await labsOfThisOne(ctx, config, servers, (copy ?? look).form, opens)
    : { kind: 'read', due: false, stay: [] }
  if (labs.kind === 'failed') {
    throw labsNotReady(flags, again, `Kovo ${did}: it could not check whether the version before can start the labs: ${labs.reason}.`)
  }
  const settle = asks ? labsToSettle(ctx, home, labs.stay) : null
  if (copy === null && settle !== null && !(await saidYes(ctx, flags, emit, overrides, settle, did))) return 0
  const isSandboxDue = mayBeLeft && (opens || labs.due || isHalf)
  const stopping = { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo', keeps: false, say }
  if (copy === null && !isSandboxDue) {
    // A new server that is not healthy may still change the database: what is said here has to be true afterwards too.
    const isOpen = look.kind === 'database' && isOpenIn(servers) && !(await checkHealth(ctx, config)).ok
    const isBefore = look.kind === 'database' && (servers.own !== null || servers.opens(look.form) !== undefined)
    const { text } = isBefore ? await installBefore(ctx, config, flags, servers, look.form) : { text: '' }
    const isItself = look.kind === 'database' && isThisOne(config, servers, look.form)
    const which = isItself ? ` ${capital(NO_OTHER)}.` : way.kind === 'unseen' ? '' : ' The version before can open the database as it is.'
    const earlier = full !== '' ? ` ${full}` : text === '' ? '' : `${which} ${text}${way.kind === 'unseen' ? ` ${GO_ON}` : ''}`
    if (isOpen) {
      try {
        await refuseWhileScanning(ctx, config, flags, stopping)
      } catch (error) {
        if (!(error instanceof UncheckedScansError)) throw error
        const ends = 'The start of that version ends the new server, and a scan in it.'
        throw new CliError(`${error.message}. The update has not changed Kovo's database so far.${earlier} ${ends}`, { hint: error.hint })
      }
      say('[kovo] Stopping the Kovo server ...')
      await stopServer(ctx, config)
      if (await isChangedSince(ctx, config, look.form)) return cmdBack(ctx, flags, emit, overrides, STOPPED_LATE)
    }
    const further = isOpen ? furtherBack(ctx, servers, look.form, older, `\`${again}\` once more`) : ''
    // This update is taken back with that, so the next call is about the one before.
    if (further !== '') noServerNow(config, null)
    const has = way.kind === 'unseen' ? notSeen(way) : !older
      ? 'There is no copy of an older database to go back to'
      : look.kind === 'database' && servers.hadBefore(look.form)
        ? `This start did not change Kovo's database, and the copy of ${minute(older.madeAt)} is from before this version had it so`
        : `There is no copy from this update to go back to, and the one of ${minute(older.madeAt)} is from an update before it`
    const none = `${has}, so Kovo ${isOpen ? 'only stopped its server' : did}.${earlier}${further}`
    throw new CliError([none, ...labs.stay.map(lab => heldText(ctx, home, lab, again))].join(' '))
  }
  await refuseWhileScanning(ctx, config, flags, stopping)
  if (opens) {
    const busy = await whyNotNow(ctx, config, async () => ({ kind: 'none' }))
    if (busy !== null) {
      throw new CliError(`Kovo ${did}: going back ends ${machineHere(ctx)}, and ${busy}.`, {
        hint: 'When that is over, go back again.',
      })
    }
  }
  const files = opens ? await filesText(ctx, home, did) : ''
  if (copy === null) {
    say('[kovo] Stopping the Kovo server ...')
    await stopServer(ctx, config)
    if (await isChangedSince(ctx, config, look.form)) return cmdBack(ctx, flags, emit, overrides, STOPPED_LATE)
    if (!isHalf) leaveDatabaseAlone(config, servers, look.form)
    const keys = isHalf && !isLeftAlone(config) ? look : null
    const said = [full, files.trim()].filter(Boolean).join(' ')
    return leaveToEarlier(ctx, config, flags, emit, servers, { form: look.form, copy: null, older, keys, opens, files: said })
  }

  const [earlier, last] = [copy.form, look.form].map(servers.opens)
  const before = earlier === undefined ? 'before the update' : `before the update from ${earlierKovo(ctx, earlier).name}`
  const isUnseen = way.kind === 'either' && servers.own?.form === null
  const needsNone = last !== undefined && !isDeepStrictEqual(last, config.pin)
  // This version had it in this form before its last start, and may have changed it in an earlier one.
  const isItself = isThisOne(config, servers, look.form)
  // The version before had it in this form, and nobody saw which one that was.
  const isSame = way.kind === 'either' && !needsNone && !isItself && servers.own?.form === look.form
  // The way that loses nothing comes first. Who has taken this update back already, and asks once more, means the copy.
  const isFirst = (isUnseen && !isItself) || isSame || (needsNone && servers.own !== null)
  const first = !opens && !labs.due && isFirst && full === ''
    ? await installBefore(ctx, config, flags, servers, look.form)
    : { text: '', fixes: [] }
  const other = needsNone && (!isUnseen || first.text === '')
    ? ` ${capital(earlierKovo(ctx, last).name)} can open the database as it is, with nothing lost${full === '' ? '' : ', once its disk has room'}. ` +
      `${full}${first.text}`.trimEnd()
    : ''
  const tryFirst = first.text === '' ? '' : ` First try the version before: nothing is lost with that. ${first.text} ` +
    'Only if that version cannot open the database, go back with this one.'
  const unseen = isUnseen || isSame ? `${isSame ? "This update did not change Kovo's database" : NOT_SEEN}.${tryFirst} ` : ''
  // Nobody saw this version work, and it may have: then going on with it loses nothing.
  const hasServed = first.text === '' && isOpenIn(servers) && (copy.since === 'work' || copy.since === 'served')
  const goOn = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  const firstFixes = hasServed ? [{ text: 'Start this version again', command: goOn }] : first.fixes
  const going = hasServed ? `A server of Kovo has run since then, and going on with this version loses nothing: \`${goOn}\`. ` : ''
  const key = keyQuestion(home, copy)
  const lost = `${unseen}This puts Kovo's database back as it was on ${minute(copy.madeAt)}, ${before}. ${going}What was done in Kovo since ` +
    `then is lost to the older version: scans, findings, accounts, settings and model keys.${key}${other}${files}`
  if (asks) {
    // A server that does not work, or is stopped for the way back already, starts no lab: then they are only named.
    const named = settle ?? { text: labs.stay.map(lab => heldText(ctx, home, lab, again)).join(' '), fixes: [] }
    const text = named.text === '' ? lost : `${lost} ${named.text}`
    if (!(await saidYes(ctx, flags, emit, overrides, { text, fixes: [...named.fixes, ...firstFixes] }, did))) return 0
  }

  say('[kovo] Stopping the Kovo server ...')
  await stopServer(ctx, config)
  writeState(home, { halfBack: copy.form })
  const back = await onDatabase(ctx, config, 'back')
  if (back.kind !== 'back') {
    const why = back.kind === 'failed' ? back.reason : 'The copy is gone.'
    throw new CliError(`Kovo did not go back: ${redactText(why, { max: Number.POSITIVE_INFINITY })} The server is stopped, and ` +
      `\`${goOn}\` starts this version again.`, { hint: `To start this version again, run \`${goOn}\`.` })
  }
  noServerNow(config, back.form, back.form)
  const kept = { kept: back.kept, madeAt: copy.madeAt }
  return leaveToEarlier(ctx, config, flags, emit, servers, { form: back.form, copy: kept, older, keys: copy, opens, files })
}

/** The server ended between the first look and the next one, and the database is not the one of the first look. */
const STOPPED_LATE = 'stopped its server, which had changed the database by then'

/** @typedef {'changed nothing' | typeof STOPPED_LATE} Did what the way back has done before its yes, after "Kovo" */

/**
 * The question before the way back. Without a terminal it is thrown.
 * @param {object} ctx @param {{ dir?: string, force?: boolean }} flags @param {import('./stack.mjs').Emit | null} emit
 * @param {{ interactive?: boolean, ask?: typeof ask }} overrides
 * @param {{ text: string, fixes: { text: string, command: string }[] }} what `fixes`: what to do first instead
 * @param {Did} did @returns {Promise<boolean>}
 */
async function saidYes(ctx, flags, emit, overrides, { text, fixes }, did) {
  const same = [...(flags.force ? ['--force'] : []), ...(flags.dir ? ['--dir', flags.dir] : [])]
  const yes = kovoCommand(['upgrade', '--back', '--yes', ...same], ctx)
  if (emit !== null || !inTerminal(overrides)) {
    const only = fixes.length === 0 ? 'Only after the user said yes' : 'Go back all the same, only after the user said yes'
    const yet = did === STOPPED_LATE ? `Kovo ${did}` : 'Kovo has changed nothing yet'
    throw new CliError(`${text} ${yet}: it goes back only after a yes.`, {
      status: 'needs_human',
      hint: `Only after a yes: ${yes}`,
      remediation: [...fixes, { text: only, command: yes }].map(fix => ({ code: 'next_step', message: fix.text, command: fix.command })),
    })
  }
  const question = fixes.length === 0 ? 'Go back?' : 'Go back all the same?'
  if ((await confirm(overrides.ask ?? ask, `${text} ${question}`, 'no')) === 'yes') return true
  const start = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  ctx.out(`Kovo ${did}.${did === STOPPED_LATE ? ` To start this version again, run \`${start}\`.` : ''}`)
  return false
}

/**
 * The labs that would stay off after the way back, each with what settles it while this version still runs; null when there is none, or
 * when this version cannot start a lab now: its server has not worked yet, or the way back has begun.
 * @param {object} ctx @param {string} home @param {import('./lab-stop.mjs').LabNotLetGo[]} stay
 * @returns {{ text: string, fixes: { text: string, command: string }[] } | null}
 */
function labsToSettle(ctx, home, stay) {
  if (stay.length === 0 || isUpdateOpen(home) || !readState(home).server) return null
  const labs = stay.map(({ project, repo, why }) => {
    const lab = `The lab of ${repo ?? project}`
    if (why.kind === 'failed')
      return { text: `${lab} may stay off too: Kovo could not look at it (${redactText(why.reason).replace(/\.$/, '')}).`, fixes: [] }
    const off = `${lab} would stay off, because Kovo cannot tell that the folder at its path is still the lab's. Its data stays.`
    if (repo === null) {
      const command = kovoCommand(['lab', 'boot', '--json'], ctx)
      return { text: `${off} To settle that, run \`${command}\` in the folder of its app.`, fixes: [] }
    }
    const { reason, fixes } = settledBy(ctx, home, repo)
    return { text: `${off} ${reason}`, fixes }
  })
  const first = 'Before you go back, settle what is open about the labs: that needs this version. Then go back again.'
  return { text: [first, ...labs.map(({ text }) => text)].join(' '), fixes: labs.flatMap(({ fixes }) => fixes) }
}

/**
 * The server from before an update that held labs and was cut off before it changed anything of Kovo; null when there is none.
 * @returns {Promise<ServerPin | null>}
 */
async function serverUntouched(ctx, config) {
  const { server, tag } = readState(config.home)
  const ranAs = server?.pinned ?? null
  if (ranAs === null || JSON.stringify(ranAs) === JSON.stringify(config.pin) || tag !== ranAs.tag) return null
  if (olderNeedsFolders(ctx, (await stackRuntime(ctx, config)).engine)) return null
  const labs = await labsInTheWay(ctx, config, false)
  return labs.kind === 'read' && labs.due ? ranAs : null
}

/** Only the labs are to be left to the version before. Its own program may not know how to look at the database. @param {ServerPin} pin */
async function leaveUntouched(ctx, config, flags, emit, pin) {
  const again = backCommand(ctx, flags)
  const left = await leaveSandbox(ctx, config, false)
  if (left.kind === 'failed') throw labsNotReady(flags, again, `The labs are not ready for the version before: ${left.reason}.`)
  const { text, fixes } = await installEarlier(ctx, config, flags, pin)
  const labs = left.held.map(lab => heldText(ctx, config.home, lab, again))
  const message = ['The update had not changed the server of Kovo or its database yet.', ...labs, text].join(' ')
  if (emit !== null) return emit('ok', message, { kind: 'back', form: null, kept: null }, fixes)
  ctx.out(message)
  return 0
}

/** @param {{ json?: boolean }} flags @param {string} again the command of the way back @param {string} what */
function labsNotReady(flags, again, what) {
  const todo = 'Go back once more before you install the version before'
  const command = flags.json ? withJsonFlag(again) : again
  return new CliError(`${what} ${todo}.`, { hint: again, remediation: [{ code: 'next_step', message: todo, command }] })
}

/**
 * The update is taken back, so its record goes, and the next start is a new server's for this database, whichever it is.
 * @param {StackConfig} config @param {number | null} halfBack the form of the database while the sandbox is still to be left; null: it is not
 * @param {number | null} [copied] the form of the copy that took the place of the database
 */
function noServerNow(config, halfBack, copied = null) {
  const servers = withoutOwn(serversHere(config, { kind: 'none' }), copied)
  writeState(config.home, { server: null, halfBack, refusal: null, servers })
}

/**
 * The same for an update that left the database alone. Its record stays until all is done, see {@link isLeftAlone}; without one, each try
 * finds the database and the labs as the first did.
 * @param {StackConfig} config @param {Servers} servers @param {number} form of the database
 */
function leaveDatabaseAlone(config, { own }, form) {
  const { runs } = serversHere(config, { kind: 'none' })
  // `runs` is without a later version that Docker never started. Its tag goes with it: with that, the next try would not see this record
  // as the one of this version.
  const tried = own === null ? {} : { tag: own.pin.tag }
  writeState(config.home, { ...tried, server: null, halfBack: own === null ? null : form, refusal: null, servers: runs })
}

/** All of the way back is done, and the answer is out. @param {StackConfig} config */
function endWayBack(config) {
  const { servers, halfBack = null } = readState(config.home)
  const isOwnLeft = halfBack !== null && isLeftAlone(config)
  writeState(config.home, { halfBack: null, ...(isOwnLeft ? { servers: servers.slice(0, -1) } : {}) })
}

/**
 * What the user's own containers wrote into Kovo's sandbox where the older Kovo sees this computer's folders; '' when there is nothing.
 * @param {object} ctx @param {string} home @param {Did} did
 */
async function filesText(ctx, home, did) {
  const users = await usersFilesInMachine(ctx, home)
  if (users.kind === 'failed')
    throw new CliError(`Kovo ${did}: it could not look for files of yours in ${machineHere(ctx)} (${redactText(users.reason)}).`)
  if (users.paths.length === 0) return ''
  return ` These files stay in Kovo's sandbox, where the version before does not see them: ${users.paths.join(', ')}. A container of ` +
    'yours starts there with the folder on Windows instead. They are back at their place after the next update.'
}

/**
 * What is open about the folder of a lab that stays off, and the commands that settle it: the same before the way back and after it.
 * @param {object} ctx @param {string} home @param {string} repo
 */
function settledBy(ctx, home, repo) {
  const { kind, reason, fixes } = whyOldOff(ctx, home, repo, false)
  // That command starts another lab.
  return { reason, fixes: kind === 'elsewhere' ? [] : fixes }
}

/**
 * @param {object} ctx @param {string} home @param {import('./lab-stop.mjs').LabNotLetGo} lab
 * @param {string} again the command of the way back
 */
function heldText(ctx, home, { project, repo, why }, again) {
  const lab = `The lab of ${repo ?? project}`
  if (why.kind === 'failed') {
    const reason = redactText(why.reason).replace(/\.$/, '')
    return `${lab} is not ready for the version before: ${reason}. Its data stays. To make it ready, run \`${again}\`.`
  }
  const settled = repo === null ? undefined : settledBy(ctx, home, repo).fixes[0]
  // Without one that settles it, a boot says what is open.
  const boot = settled?.command ?? kovoCommand(['lab', 'boot', ...(repo === null ? [] : ['--repo', repo]), '--json'], ctx)
  return `${lab} stays off, because Kovo cannot tell that the folder at its path is still the lab's. Its data stays. Start ` +
    `it only with this version, once the user has said whose folder that is: \`${boot}\`` +
    `${repo === null ? ' in the folder of its app' : ''}.`
}

/** One of Docker's commands, for the Docker that Kovo uses. @param {object} ctx @param {StackConfig} config @param {string[]} words */
async function dockerLine(ctx, config, words) {
  const runtime = await stackRuntime(ctx, config)
  const host = 'dockerHost' in runtime ? runtime.dockerHost : null
  const isNamed = host === null || runtime.dockerArgv([]).includes(host)
  const [program, ...args] = runtime.dockerArgv([...(isNamed ? [] : ['--host', host]), ...words])
  return printedCommand(program, args, ctx)
}

/** With the server stopped: did it change the database after the look that found it in this form? @param {number} form */
async function isChangedSince(ctx, config, form) {
  const now = await onDatabase(ctx, config, 'look')
  if (now.kind === 'failed') throw new CliError(`${now.reason} Kovo stopped its server, and could not see whether the database has changed.`)
  return now.kind === 'database' && now.form !== form
}

async function stopServer(ctx, config) {
  const stopped = await compose(ctx, config, ['stop', SERVER])
  if (stopped.code !== 0) throw dockerFailure('`docker compose stop`', stopped)
}

/**
 * The end of the way back, with the database in its earlier form and the server stopped: setup's notes, the sandbox, and what is left to
 * do. Each try does all of it.
 * @param {Servers} servers
 * @param {{ form: number, copy: { kept: string, madeAt: number } | null, older: Copy | null, keys: ModelKeys | null, opens: boolean,
 *   files: string }} at `copy`: the one that this call put in place, and `kept`: the newer database, where it is now. Who did not put it
 *   there does not know which one that is; `older`: one from an update before that is still there; `keys`: of the database that this
 *   call or one before it put back, null when none did; `files`: {@link filesText}
 */
async function leaveToEarlier(ctx, config, flags, emit, servers, { form, copy, older, keys, opens, files }) {
  // Nothing in setup's notes is about an update that left the database alone.
  const key = keys === null ? { text: '', fixes: [] } : leaveKeyToEarlier(ctx, config.home, keys)
  const kept = copy?.kept ?? null
  const when = copy === null ? '' : ` on ${minute(copy.madeAt)},`
  const database = [`Kovo's database is as it was${when} before the update, and the server is stopped.`]
  if (kept !== null) {
    // The version before has no command for it, so it is one of Docker's, in the container of the server.
    const remove = await dockerLine(ctx, config, ['exec', `${config.project}-${SERVER}-1`, 'rm', `${DATA}/${kept}`])
    database.push(`The newer database stays beside it as ${kept}, in Kovo's data. When you are sure that you do not need it any more, ` +
      `this removes it for good, while Kovo runs: \`${remove}\`.`)
  }
  const again = backCommand(ctx, flags)
  const left = await leaveSandbox(ctx, config, opens)
  if (left.kind === 'failed') {
    const what = opens ? `${machineHere(ctx)} is` : 'the labs are'
    throw labsNotReady(flags, again, `${database.join(' ')} But ${what} not ready for the version before: ${left.reason}.`)
  }
  const { text, fixes } = await installBefore(ctx, config, flags, servers, form)
  // The answer names this same command for a lab that is not ready, so the next call is still about that one.
  const isDone = left.held.every(({ why }) => why.kind !== 'failed')
  const further = isDone ? furtherBack(ctx, servers, form, older, `\`${again}\` once more`) : ''
  const message = [
    ...database,
    ...(opens ? [`${capital(machineHere(ctx))} is off, and set as the version before needs it.`] : []),
    ...(files === '' ? [] : [files.trim()]),
    ...left.held.map(lab => heldText(ctx, config.home, lab, again)),
    text,
    kept === null ? 'Do not start this version before that.' : 'This version would update the database again, so do not start it before that.',
    ...(key.text === '' ? [] : [key.text]),
  ].join(' ') + further
  if (emit === null) ctx.out(message)
  const code = emit === null ? 0 : await emit('ok', message, { kind: 'back', form, kept }, [...fixes, ...key.fixes])
  if (isDone) endWayBack(config)
  return code
}
