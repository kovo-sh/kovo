// The servers that ran on Kovo's database here, and what the database itself says about them. Nothing here hangs on a command that waited
// for a server and saw it healthy (`--no-wait`, Ctrl-C, a wait that ran out, a start that failed).
//
// `servers` in `kovo-cli.json` has one record for each version whose server was started over another one, written before its first start:
// its pin, the form that the database had then, and the form that is its own, which its image says. So whether an update changed the
// database is one comparison of two forms. When nobody could look at the database then, the forms of the servers before it may tell, and
// else Kovo says that it does not know. What is seen later goes into the record.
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
 *   `reads`: the form of its own; `form`: the one that the database had right before its first start. null: not known
 * @typedef {{ form: number, madeAt: number, since: 'work' | 'served' | 'nothing' }} Copy `madeAt`: only for the user to read;
 *   `since`: what came after it was made, see `store-before-migration.ts`
 * @typedef {{ kind: 'database', form: number, reads?: number, copy: Copy | null, older: Copy | null,
 *   refusal: string | null }} Database as the server's own program sees it; an older image does not say `reads`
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
  return [...older, ...servers, ...open].map(run => (isDeepStrictEqual(run.pin, worked) ? atLeast(run, 'worked') : run))
}

/** Is the last record the one of this version, which was started last? @param {Record<string, any>} state @param {ServerPin} pin */
const isOwnLast = (state, pin) =>
  (state.servers === undefined || (state.tag ?? pin.tag) === pin.tag) && isDeepStrictEqual(recorded(state, pin).at(-1)?.pin, pin)

/** Was this version started over another one, and is not known to have worked? @param {Record<string, any>} state */
export const isUnproven = state => (state.servers === undefined
  ? (state.formerServers?.from ?? null) !== null
  : isOwnLast(state, serverPin(installSource())) && recorded(state, serverPin(installSource())).at(-1)?.known !== 'worked')

/**
 * The form of the database right before this server first started; null when nothing tells.
 * @param {ServerRun} run @param {number} form the one it had after this server @param {Database} look @param {ServerRun[]} earlier
 * @param {'earlier' | 'last' | 'not_begun'} place `last`: of all servers; `not_begun`: its start ended before Docker said that it runs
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
  const isCutOff = state.servers !== undefined && state.tag === last?.tag && !isDeepStrictEqual(state.server?.pinned, last)
  let { form } = look
  for (let i = read.length - 1; i >= 0; i -= 1) {
    const run = read[i]
    const before = formBefore(run, form, look, read.slice(0, i), i < read.length - 1 ? 'earlier' : isCutOff ? 'not_begun' : 'last')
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
 * The records for the start of another version: those of the servers that ran, and the one of this version at the end. A second try of this
 * version keeps what it has.
 * @param {Record<string, any>} state as the command before left it @param {ServerPin} pin of this version
 * @param {{ look: Database | null, healthy: (pin: ServerPin) => boolean }} seen right before the start. `look`: null
 *   when it failed; `healthy`: is the server that runs now the one of this pin, and healthy?
 * @returns {ServerRun[]}
 */
export function withStartOf(state, pin, { look, healthy }) {
  const read = look === null ? recorded(state, pin) : readInto(state, look, pin)
  const isAgain = isOwnLast(state, pin)
  const runs = (isAgain && look === null ? read : thoseThatRan(state, read, look?.form ?? null, pin))
    .map((run, i, { length }) =>
      (isDeepStrictEqual(run.pin, state.worked) || (i === length - 1 && healthy(run.pin)) ? atLeast(run, 'worked') : run))
  // Without a start that began, this is the first one.
  if (isAgain && isDeepStrictEqual(runs.at(-1)?.pin, pin)) return runs
  const once = runs.find(run => isDeepStrictEqual(run.pin, pin))
  return [...runs.filter(run => !isDeepStrictEqual(run.pin, pin)), {
    pin,
    reads: look?.reads ?? once?.reads ?? null,
    form: look?.form ?? null,
    // It had the database in its form once, and has not worked in this start.
    known: once === undefined || once.known === 'started' ? 'started' : 'opened',
  }]
}

/**
 * The records before the start of another version: without one whose start never began, and with a server of an older Kovo, which has none.
 * @param {Record<string, any>} state @param {ServerRun[]} runs @param {number | null} form of the database @param {ServerPin} pin
 * @returns {ServerRun[]}
 */
function thoseThatRan({ tag, server, servers }, runs, form, pin) {
  const ranAs = server?.pinned ?? null
  const last = servers !== undefined && runs.at(-1)?.pin.tag === tag ? runs.at(-1) : undefined
  // A command that was cut off right after the start has not written down that server. The database may say that it ran.
  const hasChanged = last !== undefined && form !== null && last.form !== null && last.form < form
  if (last !== undefined && (hasChanged || isDeepStrictEqual(last.pin, ranAs))) return runs
  const begun = runs.filter(run => run !== last)
  if (ranAs === null) return begun
  const before = begun.filter(run => !isDeepStrictEqual(run.pin, ranAs))
  const ran = [...before, begun.findLast(run => isDeepStrictEqual(run.pin, ranAs)) ?? unrecorded(ranAs, before, form)]
  // An older Kovo that was cut off has saved the tag of its server, and no more.
  const isCutOff = last === undefined && tag !== ranAs.tag && tag !== pin.tag && !tag.startsWith('sha-')
  return isCutOff ? [...ran, unrecorded({ kind: 'release', tag }, ran, form)] : ran
}

/**
 * What the records and the database say together, for a failed start and for the way back.
 * @typedef {{ own: ServerRun | null, runs: ServerRun[], at: (form: number | null) => GoBackTo,
 *   opens: (form: number) => ServerPin | undefined }} Servers
 *   `own`: the start of this version over another one; null when there was none, or it was taken back. `at`: the server to go back to with
 *   the database in this form. `opens`: the pin of one that surely opens this form
 * @typedef {{ kind: 'nobody' } | { kind: 'sure', first: ServerRun, last: ServerRun | null }
 *   | { kind: 'unsure', first: ServerRun, instead: ServerRun | null }} GoBackTo
 *   `sure`: `first` is the best known of those that open it; `last` was started after it, and may open it too. `unsure`: nothing tells
 *   which one opens it. The last one is the likeliest, as each one leaves the database in its form; if not, it is `instead`
 * @param {Record<string, any>} state @param {{ kind: string }} look @param {ServerPin} pin of this version @returns {Servers}
 */
export function serversOf(state, look, pin) {
  const runs = look.kind === 'database' ? readInto(state, /** @type {Database} */ (look), pin) : recorded(state, pin)
  const own = isOwnLast(state, pin) ? runs.at(-1) ?? null : null
  const others = runs.filter(run => run !== own)
  const best = (/** @type {ServerRun[]} */ some) =>
    some.toReversed().toSorted((a, b) => RANKS.indexOf(b.known) - RANKS.indexOf(a.known))[0]
  const fits = (/** @type {number | null} */ form) => others.filter(run => form === null || run.reads === form)
  return {
    own,
    runs,
    at(form) {
      const mayOpen = others.filter(run => form === null || run.reads === form || run.reads === null)
      const last = mayOpen.at(-1)
      if (last === undefined) return { kind: 'nobody' }
      const first = best(fits(form))
      if (first === undefined) return { kind: 'unsure', first: last, instead: best(mayOpen.slice(0, -1)) ?? null }
      return { kind: 'sure', first, last: last !== first && last === others.at(-1) ? last : null }
    },
    opens: form => best(fits(form))?.pin,
  }
}
