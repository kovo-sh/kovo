// The servers that ran on Kovo's database here, and what the database itself says about them. Nothing here hangs on a command that waited
// for a server and saw it healthy (`--no-wait`, Ctrl-C, a wait that ran out, a start that failed).
//
// `servers` in `kovo-cli.json` has a record for each version whose server was started over another one, written before that start: its pin,
// the form that the database had then, and the form that is its own, which its image says. So whether an update changed the database is one
// comparison of two forms. When nobody could look at the database then, the forms of the servers before it may tell, and else Kovo says
// that it does not know. What is seen later goes into the record.
//
// A version that comes back does not change the database again. So it gets one more record for that start, and the one of the start that
// did change it stays as it was, for as long as the database has that form. When every later version was taken back, the two say the same.
//
// Which server came after which one is their place in the list, never a time: a clock can be set back between two starts.
//
// `worked` is the pin of the last server that was healthy. Until that is this version, an update is not over: the labs are still the
// earlier version's, and what this one does to them it writes down, to take it back when its server does not start (`lab-folders.mjs`,
// `hold`). An older Kovo does not know `worked` and leaves it as it is, but writes down which server it started. So once the update is
// over, both name this version.
import { isDeepStrictEqual } from 'node:util'
import { readState } from './util.mjs'
import { installSource, serverPin } from './version.mjs'

/**
 * @typedef {import('./version.mjs').ServerPin} ServerPin
 * @typedef {'started' | 'opened' | 'worked'} Known `opened`: it had the database in its form; `worked`: it was healthy too
 * @typedef {{ pin: ServerPin, reads: number | null, form: number | null, known: Known }} ServerRun
 *   `reads`: the form of its own; `form`: the one that the database had right before that start. null: not known
 * @typedef {{ form: number, madeAt: number, since: 'work' | 'served' | 'nothing' | 'unknown', modelKey?: ModelKey }} Copy `madeAt`: only
 *   for the user to read; `since`: what came after it was made, see `store-before-migration.ts`; `unknown`: the copy is damaged
 * @typedef {'there' | 'missing' | 'unknown'} ModelKey is the key of an AI model there that this database names?
 * @typedef {{ file: string, backAt: number, modelKey: ModelKey }} Newer the database that a way back took out of its place; `backAt`: when
 *   the one of now was last written to, only for the user to read
 * @typedef {{ kind: 'database', form: number, reads?: number, copy: Copy | null, older: Copy | null, newer?: Newer | null,
 *   modelKey?: ModelKey, files?: 'readable' | 'newer', refusal: string | null }} Database as the server's own program sees it; an older
 *   image does not say `reads`, `newer`, `modelKey` and `files`. `files: 'newer'`: this version left a file beside the database that an
 *   older one refuses
 */

/** @param {string} home */
export function isUpdateOpen(home) {
  const { tag, worked, server } = readState(home)
  // No Kovo has started a server here.
  if (tag === undefined) return false
  const own = JSON.stringify(serverPin(installSource()))
  return JSON.stringify(worked) !== own || (Boolean(server) && JSON.stringify(server.pinned) !== own)
}

const RANKS = /** @type {const} */ (['started', 'opened', 'worked'])
/** @param {ServerRun} run @param {Known} known @returns {ServerRun} */
const atLeast = (run, known) => (RANKS.indexOf(run.known) < RANKS.indexOf(known) ? { ...run, known } : run)

/**
 * A server that an older Kovo started, so it has no record: the form that the database has after it is its own. Once another server had it
 * in that form before, nothing tells whether this one ever did.
 * @param {ServerPin} pin @param {ServerRun[]} earlier @param {number | null} form of the database; null: not known @returns {ServerRun}
 */
const unrecorded = (pin, earlier, form) => (form !== null && earlier.some(run => run.reads === form)
  ? { pin, reads: null, form: null, known: 'started' }
  : { pin, reads: form, form: null, known: 'opened' })

/**
 * Did this server work? After the way back, `worked` is still about the version that was taken back.
 * @param {Record<string, any>} state @param {ServerRun} run
 */
const isWorking = ({ worked, server }, { pin }) => server !== null && isDeepStrictEqual(pin, worked)

/**
 * The records of a state, the last start last. One of an older Kovo has for a form the server that used it (`formerServers.byForm`), and
 * the form before an update that nobody saw work (`from`). That can be one from before this version, so it counts for this one only.
 * @param {Record<string, any>} state @param {ServerPin} pin of this version @returns {ServerRun[]}
 */
function recorded({ servers = [], formerServers, worked, server }, pin) {
  const older = Object.entries(formerServers?.byForm ?? {})
    .filter(([, pin]) => !servers.some(run => isDeepStrictEqual(run.pin, pin)))
    .map(([form, pin]) => unrecorded(pin, [], Number(form)))
  const isOpen = servers.length === 0 && (formerServers?.from ?? null) !== null && isDeepStrictEqual(server?.pinned ?? pin, pin)
  const open = isOpen ? [{ pin, reads: null, form: formerServers.from, known: /** @type {const} */ ('started') }] : []
  return [...older, ...servers, ...open].map(run => (isWorking({ worked, server }, run) ? atLeast(run, 'worked') : run))
}

/** Is the last record the one of this version, which was started last? @param {Record<string, any>} state @param {ServerPin} pin */
const isOwnLast = (state, pin) =>
  (state.servers === undefined || (state.tag ?? pin.tag) === pin.tag) && isDeepStrictEqual(recorded(state, pin).at(-1)?.pin, pin)

/**
 * Did this server change the database to its own form, and does it have that form still, as far as Kovo can see?
 * @param {ServerRun} run @param {Database | null} look
 */
const isChangeOf = ({ reads, form }, look) => reads !== null && form !== null && form < reads && (look === null || look.form === reads)

/** Was this version started over another one, and is not known to have worked? @param {Record<string, any>} state */
export const isUnproven = state => (state.servers === undefined
  ? (state.formerServers?.from ?? null) !== null
  : isOwnLast(state, serverPin(installSource())) && recorded(state, serverPin(installSource())).at(-1)?.known !== 'worked')

/**
 * The form of the database right before this server first started; null when nothing tells.
 * @param {ServerRun} run @param {number} form the one it had after this server @param {Database} look @param {ServerRun[]} earlier
 * @param {'earlier' | 'last' | 'not_begun'} place `last`: of all servers that a command tried to start;
 *   `not_begun`: its start ended before Docker said that it runs
 */
function formBefore(run, form, look, earlier, place) {
  if (run.form !== null) return run.form
  // A server changes the database to its own form only.
  if (run.reads !== null && run.reads !== form) return form
  const copy = [look.copy, look.older].find(one => one && one.form < form) ?? null
  // Nobody else can have brought the database to this form.
  if (copy !== null && earlier.length > 0 && earlier.every(({ reads }) => reads !== null && reads !== form)) return copy.form
  if (place === 'not_begun' && earlier.some(({ reads }) => reads === form)) return form
  // A later server may have removed the copy of this one, and a copy that is there may be the one of an earlier server.
  return place === 'earlier' || copy !== null ? null : form
}

/**
 * The records with what the database says about them now: from the last start back, as far as something tells.
 * @param {Record<string, any>} state @param {Database} look by the image of `pin` @param {ServerPin} pin @returns {ServerRun[]}
 */
function readInto(state, look, pin) {
  const read = recorded(state, pin).map(run => (isDeepStrictEqual(run.pin, pin) ? { ...run, reads: look.reads ?? run.reads } : run))
  const last = read.at(-1)?.pin
  // A version after it that was taken back can have removed its copy too.
  const isTried = state.servers === undefined || state.tag === last?.tag
  const isCutOff = state.servers !== undefined && isTried && !isDeepStrictEqual(state.server?.pinned, last)
  let { form } = look
  for (let i = read.length - 1; i >= 0; i -= 1) {
    const run = read[i]
    const place = i < read.length - 1 || !isTried ? 'earlier' : isCutOff ? 'not_begun' : 'last'
    const before = formBefore(run, form, look, read.slice(0, i), place)
    const isOther = run.reads !== null && run.reads !== form
    if (before === null) {
      if (run.known !== 'started') read[i] = { ...run, reads: run.reads ?? form }
      break
    }
    // The database was put back since, or another Kovo changed it.
    if (before > form || (before < form && isOther)) break
    read[i] = before < form
      ? atLeast({ ...run, form: before, reads: form }, 'opened')
      : { ...run, form: before, reads: run.reads ?? (run.known === 'started' ? null : form) }
    form = before
  }
  return read
}

/**
 * The records once the server of this version is taken back. `form`: of the copy that took the place of the database; null: none did.
 * @param {Servers} servers @param {number | null} form @returns {ServerRun[]}
 */
export function withoutOwn({ own, runs }, form) {
  const others = runs.filter(run => run !== own)
  if (form === null) return others
  return others
    // What this version did in an earlier start went with the database that had its form.
    .filter(run => !isDeepStrictEqual(run.pin, own?.pin) || run.reads === null || run.reads <= form)
    .map(run => {
      if (run.reads !== null) return run.reads > form ? { ...run, form: null } : run
      // A copy from before another update: the form that the database has now tells nothing about the servers after that one.
      return own?.form === form ? run : { ...run, known: 'started' }
    })
}

/**
 * The records for the start of another version: those of the servers that ran, and the one of this version at the end. A second try of this
 * version keeps what it has.
 * @param {Record<string, any>} state as the command before left it @param {ServerPin} pin of this version
 * @param {{ look: Database | null, healthy: (pin: ServerPin) => boolean }} seen right before the start. `look`: null
 *   when it failed; `healthy`: is the server that runs now the one of this pin, and healthy?
 * @returns {ServerRun[]}
 */
export function withStartOf(state, pin, { look, healthy }) {
  const read = look === null ? recorded(state, pin) : readInto(state, look, pin)
  const isTried = isOwnLast(state, pin)
  const ran = isTried && look === null ? read : thoseThatRan(state, read, look?.form ?? null, pin)
  const isAgain = isTried && ran === read
  const runs = ran
    .map((run, i, { length }) =>
      (isWorking(state, run) || (i === length - 1 && healthy(run.pin)) ? atLeast(run, 'worked') : run))
  const last = runs.at(-1)
  const isLast = last !== undefined && isDeepStrictEqual(last.pin, pin)
  // The user can have put back a database of another form since, by hand.
  const isPutBack = isLast && look !== null && look.form !== last.form && look.form !== last.reads
  // Without a start that began, this is the first one.
  if (isLast && isAgain && !isPutBack) return runs
  const own = runs.filter(run => isDeepStrictEqual(run.pin, pin))
  // The database has the form of this version already, so an earlier start of it can have brought it there, and this one does not.
  const still = own.filter(({ reads }) => look === null || reads === null || reads === look.form)
  const before = still.findLast(run => isChangeOf(run, look)) ?? still[0]
  const once = own.at(-1)
  const isHere = isDeepStrictEqual(state.server?.pinned, pin)
  // One that was there all the time, as Docker never started another one, is as it was. One that comes back had the database in its form
  // once, and has not worked in this start.
  const known = once === undefined || once.known === 'started' ? 'started' : isHere ? once.known : 'opened'
  return [...runs.filter(run => run === before || !own.includes(run)), {
    pin,
    reads: look?.reads ?? once?.reads ?? null,
    form: isLast && (look === null || isChangeOf(last, look)) ? last.form : look?.form ?? null,
    known,
  }]
}

/** The record of the version that a command last tried to start. @param {Record<string, any>} state @param {ServerRun[]} runs */
const lastTried = ({ servers, tag }, runs) => (servers !== undefined && runs.at(-1)?.pin.tag === tag ? runs.at(-1) : undefined)

/**
 * The same records when the last start began, and else without it.
 * @param {Record<string, any>} state @param {ServerRun[]} runs @param {number | null} form of the database @returns {ServerRun[]}
 */
function withoutUnbegun(state, runs, form) {
  const last = lastTried(state, runs)
  // A command that was cut off right after the start has not written down that server. The database may say that it ran.
  const hasChanged = last !== undefined && form !== null && last.form !== null && last.form < form
  return last === undefined || hasChanged || isDeepStrictEqual(last.pin, state.server?.pinned) ? runs : runs.slice(0, -1)
}

/**
 * The records before the start of another version: without one whose start never began, and with a server of an older Kovo, which has none.
 * @param {Record<string, any>} state @param {ServerRun[]} runs @param {number | null} form of the database @param {ServerPin} pin
 * @returns {ServerRun[]}
 */
function thoseThatRan(state, runs, form, pin) {
  const { tag, server } = state
  const ranAs = server?.pinned ?? null
  const last = lastTried(state, runs)
  const begun = withoutUnbegun(state, runs, form)
  if (ranAs === null || (last !== undefined && begun === runs)) return begun
  const again = begun.findLast(run => isDeepStrictEqual(run.pin, ranAs))
  const before = begun.filter(run => run !== again)
  const ran = [...before, again ?? unrecorded(ranAs, before, form)]
  // An older Kovo that was cut off has saved the tag of its server, and no more.
  const isCutOff = last === undefined && tag !== ranAs.tag && tag !== pin.tag && !tag.startsWith('sha-')
  return isCutOff ? [...ran, unrecorded({ kind: 'release', tag }, ran, form)] : ran
}

/**
 * What the records and the database say together, for a failed start and for the way back.
 * @typedef {{ own: ServerRun | null, runs: ServerRun[], hadBefore: (form: number) => boolean,
 *   at: (form: number | null) => GoBackTo, opens: (form: number) => ServerPin | undefined }} Servers
 *   `own`: the last start of this version over another one; null when there was none, or it was taken back. `hadBefore`: may
 *   this version have had the database in this form before that start? `at`: the server to go back to with the database in this form; this
 *   version itself when no other one that ran here opens it. `opens`: the pin of one that surely opens this form
 * @typedef {{ kind: 'nobody' } | { kind: 'sure', first: ServerRun, last: ServerRun | null }
 *   | { kind: 'unsure', first: ServerRun, instead: ServerRun | null }} GoBackTo
 *   `sure`: `first` is the best known of those that open it; `last` was started after it, and may open it too. `unsure`: nothing tells
 *   which one opens it. The last one is the likeliest, as each one leaves the database in its form; if not, it is `instead`
 * @param {Record<string, any>} state @param {{ kind: string }} look @param {ServerPin} pin of this version @returns {Servers}
 */
export function serversOf(state, look, pin) {
  const form = look.kind === 'database' ? /** @type {Database} */ (look).form : null
  const read = form === null ? recorded(state, pin) : readInto(state, /** @type {Database} */ (look), pin)
  const isTried = isOwnLast(state, pin)
  // Another version that Docker never started changed nothing, so the start before it is still the last one.
  const runs = isTried ? read : withoutUnbegun(state, read, form)
  const last = runs.at(-1)
  const isStillLast = runs !== read && isDeepStrictEqual(last?.pin, pin)
  const own = isTried || isStillLast ? last ?? null : null
  const isOwn = (/** @type {ServerRun} */ run) => own !== null && isDeepStrictEqual(run.pin, own.pin)
  const others = runs.filter(run => !isOwn(run))
  const best = (/** @type {ServerRun[]} */ some) =>
    some.toReversed().toSorted((a, b) => RANKS.indexOf(b.known) - RANKS.indexOf(a.known))[0]
  // The server right before did not leave the database in this form, so the user put it back by hand, and only this version surely opens it.
  const isOnly = (/** @type {number | null} */ form) =>
    form !== null && (others.at(-1)?.reads ?? null) !== null && others.every(({ reads }) => reads !== form)
  const ownBefore = (/** @type {number | null} */ form) =>
    runs.filter(run => (run !== own || isStillLast || isOnly(form)) && isOwn(run) && (form === null || run.reads === form))
  const insteadOf = (/** @type {ServerRun} */ last, /** @type {ServerRun[]} */ some) =>
    best(some.filter(run => !isDeepStrictEqual(run.pin, last.pin))) ?? null
  const fits = (/** @type {number | null} */ form) => others.filter(run => form === null || run.reads === form)
  return {
    own,
    runs,
    hadBefore: form => runs.some(run => run !== own && isOwn(run) && run.reads === form),
    at(form) {
      const mayOpen = others.filter(run => form === null || run.reads === form || run.reads === null)
      const last = mayOpen.at(-1)
      const itself = best(ownBefore(form))
      // Without the form of the database, only this version surely opens what it had before.
      const known = form === null && itself !== undefined ? undefined : best(fits(form))
      const first = known ?? itself
      if (last === undefined && first === undefined) return { kind: 'nobody' }
      if (first === undefined) return { kind: 'unsure', first: last, instead: insteadOf(last, mayOpen) }
      const isOther = known !== undefined && last === others.at(-1) && !isDeepStrictEqual(last?.pin, known.pin)
      return { kind: 'sure', first, last: isOther ? last ?? null : null }
    },
    opens: form => (best(fits(form)) ?? best(ownBefore(form)))?.pin,
  }
}
