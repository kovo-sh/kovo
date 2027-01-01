// The way back from an update (`kovo upgrade --back`), and what every start of a new server says about it.
//
// The server saves a copy of its database before it changes the database to a new form (`PRAGMA user_version`), and only it knows
// the forms: `src/server/storage/store-before-migration.ts`, which this file runs in a container of its image. What the server
// cannot know is which Kovo ran before. `formerServers` in `kovo-cli.json` has that: for each form the last server that used it.
//
// Whether a server has worked must not hang on a command that waited for it (`--no-wait`, Ctrl-C, a wait that ran out). So each start of
// another version writes down anew what it finds, and what came after a copy is read from the database and the server's own files.
//
// On Windows an older Kovo needs more than its database: it reads its files through the drives, which this one has turned off in Kovo's
// WSL distro (`runtime/windows-folders.mjs`). So the way back ends with that. Cut off before the database is back, this version works as
// before; after it, this version still does (it updates the database again), and `--back` once more does what is left.
//
// On every system the older Kovo does not know how this one holds a lab that rests (`lab-stop.mjs`), so the way back ends that before the
// machine goes off. Only a lab whose folder may be another one by now stays held. The question before the way back names it, with the
// command that settles it while this version still runs ({@link labsToSettle}), and so does the answer after it. Until the server of this
// version has worked once, the labs without a start record are still the older Kovo's: what this one took from them they have back as soon
// as a start fails ({@link orLabsAsBefore}), and after a command that was cut off with `--back`. They are held before the server starts,
// and not only once it works: on the way there Docker or its machine can restart, and a lab that runs behind a link has to stop at once.
import { isDeepStrictEqual } from 'node:util'
import { refuseWhileScanning, UncheckedScansError } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import { earlierKovo } from './install-behind.mjs'
import { checkHealth, resolveHome } from './rpc.mjs'
import { olderNeedsFolders, usersFilesInMachine } from './runtime/index.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { labEngine } from './lab-engine.mjs'
import { keepHeldInUpdate, labsHeldInUpdate } from './lab-folders.mjs'
import { giveLabsBack } from './lab-stop.mjs'
import { whyOldOff } from './nested-labs.mjs'
import { labsInTheWay, leaveSandbox, whyNotNow } from './sandbox-folders.mjs'
import { databaseWork, refusalBefore, stopFailedServer } from './server-refusal.mjs'
import { isUpdateOpen } from './server-worked.mjs'
import { ownDockerOff } from './sandbox-stop.mjs'
import { ask, confirm } from './setup-host.mjs'
import { withJsonFlag } from './setup-state.mjs'
import { compose, dockerFailure, requireStack, resolveStackConfig, stackRuntime } from './stack-engine.mjs'
import { SERVICES, renderPinFile, stackPaths, writeAtomic, writeState } from './stack-files.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { kovoCommand, printedCommand } from './user-command.mjs'
import { assertNever, capital, CliError, isQuestion, readState, StillRunning } from './util.mjs'

/** The server's name in the Compose file; Compose knows its image. */
const [SERVER] = SERVICES
const PROGRAM = 'src/server/storage/store-before-migration.ts'
/** Where the server has its data volume, in the Compose file. */
const DATA = '/data'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {{ from: number | null, byForm: Record<string, ServerPin>, ranLast?: { form: number, server: ServerPin } | null }} FormerServers
 *   `from`: the form the database had right before this version started; null once a command saw this version healthy, or after the way
 *   back. `byForm`: a server that used the database in this form. `ranLast`: the one that was started last before this version, when
 *   `byForm` has another one for that form and nothing tells whether this one got to the database
 * @typedef {{ form: number, madeAt: number, since: 'work' | 'served' | 'nothing' }} Copy `since`: what came after it was made, see
 *   `store-before-migration.ts`
 * @typedef {{ kind: 'failed', reason: string }} Failed
 * @typedef {{ kind: 'none' }
 *   | { kind: 'database', form: number, copy: Copy | null, older: Copy | null, refusal: string | null }} Look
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
  // Also when it had worked before another version ran.
  writeState(home, { worked: null })
  const look = await onDatabase(ctx, config, 'look')
  if (look.kind === 'failed') return say(`[kovo] Kovo could not look at its database before the update: ${look.reason}`)
  if (look.kind === 'none') return
  if (look.refusal !== null) {
    if (before.kovoImage && before.workerImage) writeAtomic(stackPaths(home).pin, renderPinFile(before))
    throw new CliError(look.refusal, { hint: 'Kovo changed nothing, and the server from before was left as it was.' })
  }
  const { from, byForm } = formerServers(home)
  // This version once more, after a start that Docker failed: it can have changed the database by then.
  if (before.tag === config.tag && from !== null) return
  const ran = lastStarted(before, config.tag)
  const known = byForm[look.form]
  const isSeen = from === null || (await checkHealth(ctx, { url: config.url, origin: config.origin })).ok
  // In a form that no server had before, the last one brought it. Else it may have failed before it got to the database.
  const isSure = known === undefined || isSeen || isDeepStrictEqual(known, ran)
  writeState(home, {
    formerServers: {
      from: look.form,
      byForm: ran !== null && isSure ? { ...byForm, [look.form]: ran } : byForm,
      ranLast: ran !== null && !isSure ? { form: look.form, server: ran } : null,
    },
  })
}

/**
 * The server that was started last before this version; null when nobody knows its pin. A command that was cut off has saved the tag of
 * its server, and no more.
 * @param {string} own the tag of this version @returns {ServerPin | null}
 */
function lastStarted({ tag, server }, own) {
  const pin = server?.pinned ?? null
  if (pin === null || pin.tag === tag) return pin
  return tag === own || tag.startsWith('sha-') ? null : { kind: 'release', tag }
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

/**
 * What there is to say of an update whose server is not healthy, for `kovo status`: why it did not start, that it is still at work on
 * the database, or that it is stopped, as far as Docker says. Null when no update is under way. It starts no Docker.
 * @param {object} ctx @param {string} home @param {string} command what goes on with it @returns {Promise<string | null>}
 */
export async function unfinishedStart(ctx, home, command) {
  const refused = refusedStart(home, command)
  if (refused !== null || formerServers(home).from === null) return refused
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

/** A start that fails later is no failed update. @param {string} home */
function endUpdate(home) {
  const former = formerServers(home)
  if (former.from !== null) writeState(home, { formerServers: { ...former, from: null } })
}

/** The server of this version is healthy, and the labs are this version's. @param {ReturnType<typeof resolveStackConfig>} config */
export function newServerWorks({ home, pin }) {
  endUpdate(home)
  if (JSON.stringify(readState(home).worked) === JSON.stringify(pin)) return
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
    throw error
  }
}

/** @param {object} ctx @param {{ dir?: string }} flags */
async function labsAsBefore(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  if (labsHeldInUpdate(home).length > 0) await giveLabsBack(labEngine(ctx, home, resolveStackConfig(ctx, home, flags)), home)
}

/**
 * What gets the database back from here: `--back` itself and every place that names a way back go by this. A copy says itself from which
 * form it is, and the state says which one the database had before an update that is not over. So a copy of another form is from an
 * update before that: to put it in place would take back both, with all that was done between them.
 * @typedef {{ kind: 'copy', copy: Copy, older: Copy | null } | { kind: 'as_it_is', older: Copy | null }
 *   | { kind: 'no_copy', older: Copy | null } | { kind: 'unknown' }} WayBack
 *   `copy`: the version before needs it; `as_it_is`: the version before opens the database as it is; `no_copy`: it cannot open the
 *   database, and there is no copy for it; `unknown`: nobody saw the database. `older`: a copy that an update before this one left
 * @param {string} home @param {Look | Failed} look @returns {WayBack}
 */
function wayBack(home, look) {
  if (look.kind !== 'database') return { kind: 'unknown' }
  const { form, copy, older } = look
  const { from } = formerServers(home)
  // Nothing tells from which update it is: who puts it in place is told its time and what is lost.
  if (from === null) return copy !== null ? { kind: 'copy', copy, older } : { kind: 'as_it_is', older: null }
  if (form <= from) return { kind: 'as_it_is', older: copy }
  return copy?.form === from ? { kind: 'copy', copy, older } : { kind: 'no_copy', older: copy }
}

/** The server that used the database in this form last. @returns {ServerPin | undefined} */
const serverAt = ({ home }, form) => formerServers(home).byForm[form]

/** Is this the Kovo that used the database in this form last? @param {ReturnType<typeof resolveStackConfig>} config @param {number} form */
const isThisOne = (config, form) => JSON.stringify(serverAt(config, form)) === JSON.stringify(config.pin)

/**
 * The way back to the version before the one before, as a sentence; '' when there is none to name. It is none once work was saved since:
 * then the version before has worked. Else nobody knows, and the copy is there. Each `--back` goes one update back, and asks before it
 * puts a copy in place.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {number} form the one of the version before
 * @param {Copy | null} older @param {string} how the command, and how often
 */
function furtherBack(ctx, config, form, older, how) {
  const server = older ? serverAt(config, older.form) : undefined
  if (!older || server === undefined || older.since === 'work') return ''
  const before = serverAt(config, form)
  const first = before === undefined ? 'that version' : earlierKovo(ctx, before).name
  return ` Only if ${first} does not work either, run ${how}: it asks first, then it puts back the copy of ${minute(older.madeAt)}, from ` +
    `before the update from ${earlierKovo(ctx, server).name}. What was done in Kovo since then is lost to that version.`
}

/** Can the Kovo to go back to read its files only once its machine is as it was then? */
const needsFolders = async (ctx, config, form) =>
  !isThisOne(config, form) && olderNeedsFolders(ctx, (await stackRuntime(ctx, config)).engine)

/** The labs that the Kovo to go back to cannot start; none when that is this one. @returns {ReturnType<typeof labsInTheWay>} */
const labsOfThisOne = async (ctx, config, form, opens) =>
  (isThisOne(config, form) ? { kind: 'read', due: false, stay: [] } : labsInTheWay(ctx, config, opens))

/** Is there an update to take back that left the database in this form: known, not healthy yet, or taken back but for the sandbox? */
function isUpdated({ home }, form) {
  const { from, byForm } = formerServers(home)
  return labsHeldInUpdate(home).length > 0 || byForm[form] !== undefined || from !== null || readState(home).server === null
}

/**
 * How to get the Kovo of this server, as a sentence and its commands.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {{ dir?: string }} flags
 * @param {ServerPin | undefined} pin undefined: nobody knows which one it was
 * @returns {{ text: string, fixes: { text: string, command: string }[] }}
 */
function installEarlier(ctx, config, flags, pin) {
  const start = kovoCommand(['up', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)
  if (pin === undefined) return { text: `Install the version you had before, then run \`${start}\`.`, fixes: [] }
  const { name, command, starts } = earlierKovo(ctx, pin)
  if (JSON.stringify(pin) === JSON.stringify(config.pin)) {
    return { text: `This is ${name}, which fits: start it with \`${start}\`.`, fixes: [{ text: 'Start Kovo', command: start }] }
  }
  const install = { text: `Install ${name}`, command: starts ? `${command}${start.slice('kovo up'.length)}` : command }
  const text = `To install ${name}, run \`${install.command}\``
  if (starts) return { text: `${text}, which starts it too.`, fixes: [install] }
  return { text: `${text}, then \`${start}\`.`, fixes: [install, { text: 'Then start it', command: start }] }
}

/** {@link installEarlier} for the version before, whose database has this form, with the one that ran last when that is another one. */
function installBefore(ctx, config, flags, form) {
  const { text, fixes } = installEarlier(ctx, config, flags, serverAt(config, form))
  const { ranLast } = formerServers(config.home)
  if (!ranLast || ranLast.form !== form || isDeepStrictEqual(ranLast.server, config.pin)) return { text, fixes }
  const { name } = earlierKovo(ctx, ranLast.server)
  const last = installEarlier(ctx, config, flags, ranLast.server).text
  const other = `${name} was started after that one, and Kovo did not see whether it worked. If it did: ${last} ` +
    'Nothing is lost with either.'
  return { text: `${text} ${other}`, fixes }
}

/**
 * The error of a server that did not become healthy. After an update it says what gets the user back, and only once the server is
 * stopped: what the database is like then, it stays. One that is still changing the database, in its first try, stays on, and no way back
 * is named.
 * @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config @param {'up' | 'upgrade'} command that waited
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
  const { from } = formerServers(config.home)
  if (from === null) return new CliError(`${failure}.`, { hint: inspect })
  const back = backCommand(ctx, flags)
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
    return new CliError(`${failure}. ${server} ${text}`, { hint: inspect, remediation: [next('Take the update back', back)] })
  }
  const look = await onDatabase(ctx, config, 'look')
  const way = wayBack(config.home, look)
  const isRefused = look.kind === 'database' && look.refusal !== null
  if (way.kind === 'copy' && (way.copy.since === 'work' || way.copy.since === 'served') && !(isStopped && isRefused)) {
    const isOver = way.copy.since === 'work'
    if (isOver) endUpdate(config.home)
    const again = sameCommand(ctx, command, flags)
    const text = `This version ${isOver ? 'has' : 'may have'} worked since its update, and going on with it loses nothing: once the ` +
      `cause is solved, run \`${again}\`. \`${back}\` asks first, then it puts back the copy of ${minute(way.copy.madeAt)}, from before that ` +
      'update: what was done in Kovo since then is lost to the version before.'
    return new CliError(`${failure}. ${server} ${text}`, { hint: inspect, remediation: [next('Start it again', again)] })
  }
  // What is seen now may not last. Only an older copy is known to be the wrong one whatever the server does.
  if (!isStopped && (way.kind === 'copy' || (way.kind === 'as_it_is' && way.older === null))) return takeBack('')
  if (isStopped && isRefused) {
    writeState(config.home, { refusal: look.refusal })
    return new CliError(`${failure}. ${server} ${look.refusal}`, { hint: inspect })
  }
  const twice = `\`${back}\` twice. The second time`
  if (way.kind === 'copy') {
    const further = furtherBack(ctx, config, way.copy.form, way.older, twice)
    const keeps = further === '' ? '' : ` Nothing from before this update is lost with that.${further}`
    return takeBack("The update changed Kovo's database, so the version before cannot open it as it is. ", keeps)
  }
  if (way.kind === 'no_copy') return new CliError(`${failure}. ${server} ${noCopy(way.older)}`, { hint: inspect })

  const form = look.kind === 'database' ? look.form : from
  const seen = way.kind === 'unknown'
    ? 'Kovo could not see how its database is'
    : isStopped ? "The update did not change Kovo's database" : "The update has not changed Kovo's database so far"
  if (await needsFolders(ctx, config, form)) {
    return takeBack(`${seen}, but ${machineHere(ctx)} has to be made ready for the version before. `)
  }
  const labs = await labsOfThisOne(ctx, config, form, false)
  if (labs.kind === 'failed' || labs.due) {
    const but = labs.kind === 'failed'
      ? `Kovo could not check whether the version before can start the labs: ${labs.reason}`
      : 'the version before cannot start the labs that this one stopped'
    return takeBack(`${seen}, but ${but}. `)
  }
  const { text, fixes } = installBefore(ctx, config, flags, form)
  const further = way.kind === 'as_it_is' ? furtherBack(ctx, config, form, way.older, twice) : ''
  const held = labs.stay.map(lab => heldText(ctx, config.home, lab, back))
  const remediation = fixes.map(fix => next(fix.text, fix.command))
  const enough = labs.stay.length === 0 ? 'going back needs no more than the version before' : 'the version before can open it as it is'
  const so = way.kind === 'as_it_is' && isStopped ? `, so ${enough}` : ''
  const ifNot = so === '' ? [`If that version cannot open the database, run \`${back}\` with this one first.`] : []
  const message = [`${failure}.`, server, `${seen}${so}.`, `${text}${further}`, ...ifNot, ...held].join(' ')
  return new CliError(message, { hint: inspect, remediation })
}

/** The command that runs now, once more. @param {object} ctx @param {string} command @param {Record<string, any>} flags as typed */
const sameCommand = (ctx, command, flags) => kovoCommand([command, ...Object.entries(flags).flatMap(([flag, value]) =>
  (value === undefined || value === false ? [] : [`--${flag}`, ...(value === true ? [] : [String(value)])]))], ctx)

/** @param {object} ctx @param {{ dir?: string }} flags */
const backCommand = (ctx, flags) => kovoCommand(['upgrade', '--back', ...(flags.dir ? ['--dir', flags.dir] : [])], ctx)

const NO_COPY = "The update changed Kovo's database, so the version before cannot open it, and there is no copy from before the update. " +
  'Nothing in the database is lost: go on with this version, or with a newer one.'

/** @param {Copy | null} older */
const noCopy = older => `${NO_COPY}${older ? ` The copy of ${minute(older.madeAt)} is from an update before it.` : ''}`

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
  const way = wayBack(home, look)
  if (way.kind === 'no_copy') throw new CliError(`Kovo ${did}. ${noCopy(way.older)}`)
  const copy = way.kind === 'copy' ? way.copy : null
  const older = way.kind === 'unknown' ? null : way.older
  const opens = look.kind === 'database' && (await needsFolders(ctx, config, (copy ?? look).form))
  const again = backCommand(ctx, flags)
  const mayBeLeft = copy === null && look.kind === 'database' && isUpdated(config, look.form)
  const asks = !flags.yes && (copy !== null || mayBeLeft)
  const labs = look.kind === 'database' && (asks || (mayBeLeft && !opens))
    ? await labsOfThisOne(ctx, config, (copy ?? look).form, opens)
    : { kind: 'read', due: false, stay: [] }
  if (labs.kind === 'failed') {
    throw new CliError(`Kovo ${did}: it could not check whether the version before can start the labs: ${labs.reason}.`, {
      hint: `Go back once more before you install the version before: ${again}`,
      remediation: [{ code: 'next_step', message: 'Go back once more', command: flags.json ? withJsonFlag(again) : again }],
    })
  }
  const settle = asks ? labsToSettle(ctx, home, labs.stay) : null
  if (copy === null && settle !== null && !(await saidYes(ctx, flags, emit, overrides, settle, did))) return 0
  const stopping = { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo', say }
  if (copy === null && !(mayBeLeft && (opens || labs.due))) {
    // A new server that is not healthy may still change the database: what is said here has to be true afterwards too.
    const isOpen = look.kind === 'database' && formerServers(home).from !== null &&
      !(await checkHealth(ctx, { url: config.url, origin: config.origin })).ok
    const { text, fixes } = look.kind === 'none' ? { text: '', fixes: [] } : installBefore(ctx, config, flags, look.form)
    const earlier = fixes.length === 0 ? '' : ` The version before can open the database as it is. ${text}`
    if (isOpen) {
      try {
        await refuseWhileScanning(ctx, config, flags, stopping)
      } catch (error) {
        if (!(error instanceof UncheckedScansError) || earlier === '') throw error
        const ends = 'The start of that version ends the new server, and a scan in it.'
        throw new CliError(`${error.message}. The update has not changed Kovo's database so far.${earlier} ${ends}`, { hint: error.hint })
      }
      say('[kovo] Stopping the Kovo server ...')
      await stopServer(ctx, config)
      if (await isChangedSince(ctx, config, look.form)) return cmdBack(ctx, flags, emit, overrides, STOPPED_LATE)
    }
    const further = isOpen ? furtherBack(ctx, config, look.form, older, `\`${again}\` once more`) : ''
    // This update is taken back with that, so the next call is about the one before.
    if (further !== '') noServerNow(home)
    const has = !older
      ? 'There is no copy of an older database to go back to'
      : `There is no copy from this update to go back to, and the one of ${minute(older.madeAt)} is from an update before it`
    const same = isOpen && earlier === '' ? ' The database is as it was.' : ''
    const none = `${has}, so Kovo ${isOpen ? 'only stopped its server' : did}.${same}${earlier}${further}`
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
    noServerNow(home)
    return leaveToEarlier(ctx, config, flags, emit, { form: look.form, copy: null, older, opens, files })
  }

  const [earlier, last] = [copy.form, look.form].map(form => serverAt(config, form))
  const before = earlier === undefined ? 'before the update' : `before the update from ${earlierKovo(ctx, earlier).name}`
  const other = last === undefined || isThisOne(config, look.form)
    ? ''
    : ` ${capital(earlierKovo(ctx, last).name)} can open the database as it is, with nothing lost.`
  const lost = `This puts Kovo's database back as it was on ${minute(copy.madeAt)}, ${before}. What was done in Kovo since ` +
    `then is lost to the older version: scans, findings, accounts, settings and model keys.${other}${files}`
  if (asks) {
    // A server that does not work, or is stopped for the way back already, starts no lab: then they are only named.
    const named = settle ?? { text: labs.stay.map(lab => heldText(ctx, home, lab, again)).join(' '), fixes: [] }
    const text = named.text === '' ? lost : `${lost} ${named.text}`
    if (!(await saidYes(ctx, flags, emit, overrides, { text, fixes: named.fixes }, did))) return 0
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
  const kept = { kept: back.kept, madeAt: copy.madeAt }
  return leaveToEarlier(ctx, config, flags, emit, { form: back.form, copy: kept, older, opens, files })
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
  if (formerServers(config.home).from !== null || olderNeedsFolders(ctx, (await stackRuntime(ctx, config)).engine)) return null
  const labs = await labsInTheWay(ctx, config, false)
  return labs.kind === 'read' && labs.due ? ranAs : null
}

/** Only the labs are to be left to the version before. Its own program may not know how to look at the database. @param {ServerPin} pin */
async function leaveUntouched(ctx, config, flags, emit, pin) {
  const again = backCommand(ctx, flags)
  const left = await leaveSandbox(ctx, config, false)
  if (left.kind === 'failed') throw labsNotReady(flags, again, `The labs are not ready for the version before: ${left.reason}.`)
  const { text, fixes } = installEarlier(ctx, config, flags, pin)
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

/** The next start is a new server's for this database, whichever it is. @param {string} home */
const noServerNow = home => writeState(home, { server: null, refusal: null, formerServers: { ...formerServers(home), from: null } })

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
 * The last part of the way back, with the database in its earlier form and the server stopped: the sandbox, and what is left to do.
 * @param {{ form: number, copy: { kept: string, madeAt: number } | null, older: Copy | null, opens: boolean, files: string }} at `copy`:
 *   the one that this call put in place, and `kept`: the newer database, where it is now; `older`: one from an update before that is still
 *   there; `files`: {@link filesText}
 */
async function leaveToEarlier(ctx, config, flags, emit, { form, copy, older, opens, files }) {
  const kept = copy?.kept ?? null
  const when = copy === null ? '' : ` on ${minute(copy.madeAt)},`
  const database = [`Kovo's database is as it was${when} before the update, and the server is stopped.`]
  if (kept !== null) {
    database.push(`The newer database stays beside it as ${kept}, in Kovo's data. When you are sure that you do not need it any more, ` +
      `this removes it for good, while Kovo runs: \`${await removeCommand(ctx, config, kept)}\`.`)
  }
  const again = backCommand(ctx, flags)
  const left = await leaveSandbox(ctx, config, opens)
  if (left.kind === 'failed') {
    const what = opens ? `${machineHere(ctx)} is` : 'the labs are'
    throw labsNotReady(flags, again, `${database.join(' ')} But ${what} not ready for the version before: ${left.reason}.`)
  }
  const { text, fixes } = installBefore(ctx, config, flags, form)
  const message = [
    ...database,
    ...(opens ? [`${capital(machineHere(ctx))} is off, and set as the version before needs it.`] : []),
    ...(files === '' ? [] : [files.trim()]),
    ...left.held.map(lab => heldText(ctx, config.home, lab, again)),
    text,
    kept === null ? 'Do not start this version before that.' : 'This version would update the database again, so do not start it before that.',
  ].join(' ') + furtherBack(ctx, config, form, older, `\`${again}\` once more`)
  if (emit !== null) return emit('ok', message, { kind: 'back', form, kept }, fixes)
  ctx.out(message)
  return 0
}
